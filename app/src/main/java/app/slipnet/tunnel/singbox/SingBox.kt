package app.slipnet.tunnel.singbox

import android.content.Context
import android.util.Log
import app.slipnet.tunnel.v2ray.V2rayNode
import app.slipnet.tunnel.v2ray.XrayConfigBuilder
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Runtime for sing-box profiles: runs the official sing-box core (SagerNet/sing-box,
 * GPL-3.0), bundled unmodified as libsingbox.so, with a config from [SingBoxConfig.buildRuntime].
 */
object SingBox {
    private const val TAG = "SingBox"
    private const val BINARY = "libsingbox.so"
    const val VERSION = "1.14.9"

    fun binaryPath(context: Context) = context.applicationInfo.nativeLibraryDir + "/" + BINARY
    fun isAvailable(context: Context) = File(binaryPath(context)).exists()

    private fun workDir(context: Context, name: String) = File(context.filesDir, "singbox/$name").apply { mkdirs() }
    private fun freePort(): Int = ServerSocket(0).use { it.localPort }

    /** The source for a profile: subscriptions are downloaded fresh, falling back to the last copy. */
    fun resolveContent(node: V2rayNode): Pair<String, SingBoxConfig.Options?> {
        val o = SingBoxConfig.options(node)
        if (o.url.isBlank()) return o.content to null
        return try {
            val text = app.slipnet.tunnel.clash.Clash.download(o.url, o.userAgent)
            text to o.copy(content = text, updatedAt = System.currentTimeMillis())
        } catch (e: Exception) {
            Log.w(TAG, "Subscription download failed: ${e.message}; using last copy")
            if (o.content.isBlank()) throw RuntimeException("Subscription download failed: ${e.message}")
            o.content to null
        }
    }

    class Instance(private val name: String) {
        @Volatile var process: Process? = null
        val log = CopyOnWriteArrayList<String>()
        @Volatile var controllerPort = 0
        @Volatile var secret = ""
        @Volatile var lastError: String? = null

        fun start(
            context: Context, node: V2rayNode, listenHost: String, listenPort: Int,
            upstream: XrayConfigBuilder.Upstream?, only: String? = null,
            contentOverride: String? = null,
            routing: app.slipnet.domain.model.RoutingOptions? = null, iran: Pair<List<String>, List<String>>? = null,
            onLine: (String) -> Unit = {}
        ): Result<Unit> {
            stop()
            if (!isAvailable(context)) return Result.failure(RuntimeException("sing-box core is not in this build for this CPU"))
            log.clear(); lastError = null
            val o = SingBoxConfig.options(node)
            val content = contentOverride ?: try { resolveContent(node).first } catch (e: Exception) { return Result.failure(e) }
            val dir = workDir(context, name)
            controllerPort = freePort()
            secret = UUID.randomUUID().toString()
            val up = upstream?.let { SingBoxConfig.Upstream(it.host, it.port, it.username, it.password) }
            val cfg = try {
                SingBoxConfig.buildRuntime(o, content, listenHost, listenPort, controllerPort, secret, up,
                    app.slipnet.tunnel.clash.Clash.systemDns(context), only = only,
                    routing = routing, iran = iran, warn = { Log.w(TAG, it) })
            } catch (e: Exception) { return Result.failure(RuntimeException(e.message ?: "invalid config")) }
            val cfgFile = File(dir, "config.json")
            cfgFile.writeText(cfg)
            val pb = ProcessBuilder(binaryPath(context), "run", "-c", cfgFile.absolutePath, "-D", dir.absolutePath, "--disable-color")
                .directory(dir).redirectErrorStream(true)
            pb.environment()["HOME"] = dir.absolutePath
            pb.environment()["ENABLE_DEPRECATED_SPECIAL_OUTBOUNDS"] = "true"
            val proc = try { pb.start() } catch (e: Exception) { return Result.failure(e) }
            process = proc
            val reader = Thread({
                try {
                    val r = BufferedReader(InputStreamReader(proc.inputStream))
                    while (true) {
                        val line = r.readLine() ?: break
                        log.add(line); if (log.size > 80) log.removeAt(0)
                        if (line.startsWith("FATAL") || line.contains("FATAL[")) lastError = line.substringAfter("] ").trim().take(300)
                        onLine(line)
                    }
                } catch (_: Exception) {}
            }, "singbox-$name").apply { isDaemon = true; start() }

            val host = if (listenHost == "0.0.0.0" || listenHost == "::") "127.0.0.1" else listenHost
            val deadline = System.currentTimeMillis() + 12000
            while (System.currentTimeMillis() < deadline && proc.isAlive) {
                try {
                    Socket().use { it.connect(InetSocketAddress(host, listenPort), 300) }
                    return Result.success(Unit)
                } catch (_: Exception) { Thread.sleep(150) }
            }
            if (!proc.isAlive) try { reader.join(1500) } catch (_: Exception) {}
            val err = lastError ?: log.lastOrNull { it.isNotBlank() } ?: "core did not start"
            stop()
            return Result.failure(RuntimeException("sing-box: $err"))
        }

        private fun api(path: String, timeoutMs: Int = 3000): org.json.JSONObject? = try {
            val c = URL("http://127.0.0.1:$controllerPort$path").openConnection() as HttpURLConnection
            c.connectTimeout = 1000; c.readTimeout = timeoutMs
            c.setRequestProperty("Authorization", "Bearer $secret")
            try {
                if (c.responseCode !in 200..299) null
                else c.inputStream.bufferedReader().readText().let { if (it.isBlank()) org.json.JSONObject() else org.json.JSONObject(it) }
            } finally { c.disconnect() }
        } catch (_: Exception) { null }

        /** Outbound used now by the Auto group, or null. */
        fun current(): String? = api("/proxies/${SingBoxConfig.AUTO_TAG}")?.optString("now")?.takeIf { it.isNotBlank() }

        /** Real delay of one outbound (ms), or null when it failed. */
        fun delay(tag: String, timeoutMs: Int = 8000): Int? {
            val u = URLEncoder.encode(SingBoxConfig.TEST_URL, "UTF-8")
            val t = URLEncoder.encode(tag, "UTF-8").replace("+", "%20")
            return api("/proxies/$t/delay?timeout=$timeoutMs&url=$u", timeoutMs + 2000)?.optInt("delay", 0)?.takeIf { it > 0 }
        }

        fun isAlive() = process?.isAlive == true

        fun stop() {
            process?.let { p -> try { p.destroy(); Thread.sleep(300); if (p.isAlive) p.destroyForcibly() } catch (_: Exception) {} }
            process = null
        }
    }

    data class Result1(val tag: String, val type: String, val delayMs: Int?)

    /** Start once and test every outbound of a profile; fastest first. */
    fun testAll(context: Context, node: V2rayNode, onResult: (Result1) -> Unit = {}): Result<List<Result1>> {
        val content = try { resolveContent(node).first } catch (e: Exception) { return Result.failure(e) }
        val entries = SingBoxConfig.entries(content)
        if (entries.isEmpty()) return Result.failure(RuntimeException("No usable outbounds"))
        val inst = Instance("test-" + Integer.toHexString(node.hashCode()))
        val r = inst.start(context, node, "127.0.0.1", freePort(), null, contentOverride = content)
        if (r.isFailure) return Result.failure(r.exceptionOrNull()!!)
        try {
            val out = java.util.Collections.synchronizedList(mutableListOf<Result1>())
            val pool = java.util.concurrent.Executors.newFixedThreadPool(6)
            entries.forEach { e -> pool.submit { val d = inst.delay(e.tag); Result1(e.tag, e.type, d).also { out += it; onResult(it) } } }
            pool.shutdown(); pool.awaitTermination(60, java.util.concurrent.TimeUnit.SECONDS)
            return Result.success(out.sortedWith(compareBy({ it.delayMs == null }, { it.delayMs ?: 0 })))
        } finally { inst.stop() }
    }
}
