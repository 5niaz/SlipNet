package app.slipnet.data.backup

import android.content.Context
import android.content.Intent
import android.database.sqlite.SQLiteDatabase
import app.slipnet.BuildConfig
import app.slipnet.data.local.database.SlipNetDatabase
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.SecureRandom
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Full backup / restore of Nilmah net: all profiles and chains (Room DB),
 * all settings (DataStore), data-usage counters, and WARP identities
 * (MASQUE / Aether). Optional password encryption (AES-256-GCM, PBKDF2).
 *
 * Restore is staged: the file is validated, saved as pending, and applied on
 * the next app start before the database or settings are opened.
 */
object BackupManager {

    const val FORMAT = 1
    private val ENC_MAGIC = "NMBK1".toByteArray()
    private const val MANIFEST = "manifest.json"
    private const val PENDING = "pending_restore.zip"
    private const val PBKDF2_ITER = 120_000

    data class Manifest(
        val created: Long,
        val versionName: String,
        val dbVersion: Int,
        val profiles: Int,
        val chains: Int,
        val files: List<String>
    )

    class WrongPasswordException : Exception("Wrong password")
    class NeedsPasswordException : Exception("This backup is password protected")
    class InvalidBackupException(msg: String) : Exception(msg)

    // ── Which files are backed up (relative to the app data dir) ──

    private fun dataDir(context: Context): File = context.filesDir.parentFile!!

    private fun collectFiles(context: Context): List<Pair<String, File>> {
        val base = dataDir(context)
        val out = ArrayList<Pair<String, File>>()
        val db = context.getDatabasePath(SlipNetDatabase.DATABASE_NAME)
        if (db.exists()) out.add("databases/${db.name}" to db)
        fun addDir(rel: String) {
            val dir = File(base, rel)
            if (!dir.isDirectory) return
            dir.walkTopDown().filter { it.isFile }.forEach { f ->
                out.add(f.relativeTo(base).invariantSeparatorsPath to f)
            }
        }
        addDir("files/datastore")
        addDir("files/aether")
        addDir("files/masque")
        val usage = File(base, "shared_prefs/data_usage.xml")
        if (usage.exists()) out.add("shared_prefs/data_usage.xml" to usage)
        return out
    }

    private fun isAllowedPath(p: String): Boolean {
        if (p.contains("..") || p.startsWith("/")) return false
        return p == "databases/${SlipNetDatabase.DATABASE_NAME}" ||
            p.startsWith("files/datastore/") || p.startsWith("files/aether/") ||
            p.startsWith("files/masque/") || p == "shared_prefs/data_usage.xml"
    }

    private fun checkpoint(context: Context) {
        val db = context.getDatabasePath(SlipNetDatabase.DATABASE_NAME)
        if (!db.exists()) return
        try {
            SQLiteDatabase.openDatabase(db.path, null, SQLiteDatabase.OPEN_READWRITE).use {
                it.rawQuery("PRAGMA wal_checkpoint(FULL)", null).use { c -> c.moveToFirst() }
            }
        } catch (_: Exception) {}
    }

    private fun dbInfo(file: File): Triple<Int, Int, Int> {
        // (user_version, profiles, chains)
        return try {
            SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
                val v = db.rawQuery("PRAGMA user_version", null).use { c -> if (c.moveToFirst()) c.getInt(0) else 0 }
                fun count(t: String) = try {
                    db.rawQuery("SELECT COUNT(*) FROM $t", null).use { c -> if (c.moveToFirst()) c.getInt(0) else 0 }
                } catch (_: Exception) { 0 }
                Triple(v, count("server_profiles"), count("profile_chains"))
            }
        } catch (_: Exception) { Triple(0, 0, 0) }
    }

    // ── Create ──

    fun createBackup(context: Context, password: String?): ByteArray {
        checkpoint(context)
        val files = collectFiles(context)
        val dbFile = context.getDatabasePath(SlipNetDatabase.DATABASE_NAME)
        val (ver, profiles, chains) = if (dbFile.exists()) dbInfo(dbFile) else Triple(0, 0, 0)
        val manifest = JSONObject()
            .put("app", "Nilmah net")
            .put("format", FORMAT)
            .put("created", System.currentTimeMillis())
            .put("versionName", BuildConfig.VERSION_NAME)
            .put("dbVersion", ver)
            .put("profiles", profiles)
            .put("chains", chains)
            .put("files", JSONArray(files.map { it.first }))
        val bos = ByteArrayOutputStream()
        ZipOutputStream(bos).use { zip ->
            zip.putNextEntry(ZipEntry(MANIFEST))
            zip.write(manifest.toString(2).toByteArray())
            zip.closeEntry()
            for ((rel, f) in files) {
                zip.putNextEntry(ZipEntry(rel))
                f.inputStream().use { it.copyTo(zip) }
                zip.closeEntry()
            }
        }
        val zipBytes = bos.toByteArray()
        return if (password.isNullOrEmpty()) zipBytes else encrypt(zipBytes, password)
    }

    // ── Encryption ──

    private fun key(password: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITER, 256)
        val raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).encoded
        return SecretKeySpec(raw, "AES")
    }

    private fun encrypt(data: ByteArray, password: String): ByteArray {
        val rnd = SecureRandom()
        val salt = ByteArray(16).also(rnd::nextBytes)
        val iv = ByteArray(12).also(rnd::nextBytes)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key(password, salt), GCMParameterSpec(128, iv))
        return ENC_MAGIC + salt + iv + c.doFinal(data)
    }

    fun isEncrypted(bytes: ByteArray): Boolean =
        bytes.size > ENC_MAGIC.size && bytes.copyOfRange(0, ENC_MAGIC.size).contentEquals(ENC_MAGIC)

    private fun decrypt(bytes: ByteArray, password: String): ByteArray {
        val o = ENC_MAGIC.size
        val salt = bytes.copyOfRange(o, o + 16)
        val iv = bytes.copyOfRange(o + 16, o + 28)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(password, salt), GCMParameterSpec(128, iv))
        return try { c.doFinal(bytes, o + 28, bytes.size - o - 28) } catch (e: Exception) { throw WrongPasswordException() }
    }

    private fun plainZip(bytes: ByteArray, password: String?): ByteArray {
        if (!isEncrypted(bytes)) return bytes
        if (password.isNullOrEmpty()) throw NeedsPasswordException()
        return decrypt(bytes, password)
    }

    // ── Inspect / restore ──

    fun inspect(bytes: ByteArray, password: String?): Manifest {
        val zip = plainZip(bytes, password)
        var manifest: JSONObject? = null
        ZipInputStream(ByteArrayInputStream(zip)).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                if (e.name == MANIFEST) { manifest = JSONObject(zis.readBytes().toString(Charsets.UTF_8)); break }
            }
        }
        val m = manifest ?: throw InvalidBackupException("Not a Nilmah net backup")
        if (m.optInt("format") > FORMAT) throw InvalidBackupException("Backup is from a newer app version")
        val files = m.optJSONArray("files")?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
        return Manifest(
            m.optLong("created"), m.optString("versionName"), m.optInt("dbVersion"),
            m.optInt("profiles"), m.optInt("chains"), files
        )
    }

    /** Validate and stage a restore; it is applied on the next app start. */
    fun stageRestore(context: Context, bytes: ByteArray, password: String?): Manifest {
        val m = inspect(bytes, password)
        val currentDb = context.getDatabasePath(SlipNetDatabase.DATABASE_NAME)
        val currentVer = if (currentDb.exists()) dbInfo(currentDb).first else 0
        if (currentVer > 0 && m.dbVersion > currentVer) {
            throw InvalidBackupException("Backup is from a newer app version. Update the app first.")
        }
        File(context.filesDir, PENDING).writeBytes(plainZip(bytes, password))
        return m
    }

    /**
     * Apply a staged restore. Must run before Hilt/Room/DataStore open
     * (called at the start of Application.onCreate).
     */
    fun applyPendingRestore(context: Context) {
        val pending = File(context.filesDir, PENDING)
        if (!pending.exists()) return
        try {
            val base = dataDir(context)
            val entries = LinkedHashMap<String, ByteArray>()
            ZipInputStream(pending.inputStream()).use { zis ->
                while (true) {
                    val e = zis.nextEntry ?: break
                    if (e.isDirectory || e.name == MANIFEST || !isAllowedPath(e.name)) continue
                    entries[e.name] = zis.readBytes()
                }
            }
            if (entries.isEmpty()) return
            // Replace the database and settings as a whole.
            val db = context.getDatabasePath(SlipNetDatabase.DATABASE_NAME)
            if (entries.keys.any { it.startsWith("databases/") }) {
                listOf(db, File(db.path + "-wal"), File(db.path + "-shm"), File(db.path + "-journal"))
                    .forEach { it.delete() }
            }
            if (entries.keys.any { it.startsWith("files/datastore/") }) {
                File(base, "files/datastore").deleteRecursively()
            }
            for ((rel, data) in entries) {
                val target = File(base, rel)
                target.parentFile?.mkdirs()
                target.writeBytes(data)
            }
        } catch (_: Exception) {
            // leave current data as is
        } finally {
            pending.delete()
        }
    }

    /** Relaunch the app so the staged restore is applied. */
    fun restartApp(context: Context) {
        val launch = context.packageManager.getLaunchIntentForPackage(context.packageName)
        val component = launch?.component
        if (component != null) {
            context.startActivity(Intent.makeRestartActivityTask(component))
        }
        Runtime.getRuntime().exit(0)
    }
}
