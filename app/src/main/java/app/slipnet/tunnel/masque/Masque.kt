package app.slipnet.tunnel.masque

import android.content.Context
import android.util.Log
import app.slipnet.tunnel.v2ray.V2rayNode
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

/**
 * MASQUE (Cloudflare WARP) following the Masque-Generator method
 * (github.com/DarknessShade/Masque-Generator, MIT):
 *  1. WARP key from a pool of key-generator APIs (Cloudflare workers), the next
 *     one tried when one fails or is rate limited (1015); direct registration
 *     with the bundled usque (MIT) as a last resort; or paste the JSON.
 *  2. Runs on Xray's native "masque" outbound (see XrayConfigBuilder.buildMasqueOutbound):
 *     SNI masking (tgju.org by default), H2 (TCP+TLS1.2) or H3 (QUIC), fragment / noise.
 *
 * The account JSON (private_key, endpoint_pub_key, ipv4, ipv6, ...) lives in
 * [V2rayNode.customJson]; [V2rayNode.address]/[V2rayNode.port] pick the endpoint,
 * [V2rayNode.mode] is "h2" or "h3", [V2rayNode.sni] the masking SNI,
 * [V2rayNode.fragmentEnabled] the fragment/noise masking.
 */
object Masque {
    private const val TAG = "Masque"
    private const val BINARY = "libusque.so"
    const val DEFAULT_SNI = "tgju.org"
    const val DEFAULT_ENDPOINT = "162.159.198.2"
    /** Key-generator API pool, as used by the Masque-Generator page. */
    val API_POOL = listOf(
        "https://masque.configwireguard.workers.dev/",
        "https://masque.configwireguard2.workers.dev/",
        "https://masque.configwireguard3.workers.dev/",
        "https://masque.configwireguard4.workers.dev/"
    )
    private var nextApi = 0
    /** SNI masking choices from the Masque-Generator list. */
    val SNIS = listOf(
        "tgju.org", "www.cloudflare.com", "repo.steampowered.com", "profile.activision.com",
        "store.steampowered.com", "dynu.com", "speed.cloudflare.com", "cdnjs.cloudflare.com",
        "cloudflare.dev", "research.cloudflare.com", "consumer-masque.cloudflareclient.com",
        "www.deepseek.com", "www.speedtest.net", "zt-masque.cloudflareclient.com",
        "www.microsoft.com", "www.apple.com", "www.bing.com", "www.oracle.com",
        "cdn.jsdelivr.net", "visa.com"
    )
    /** Endpoint presets (Masque-Generator "Official" + backup nodes). */
    val ENDPOINTS = listOf(
        "162.159.198.2", "162.159.199.2", "2606:4700:103::2", "2606:4700:104::2",
        "masque1.bestcf.eu.cc", "masque2.bestcf.eu.cc"
    )
    const val MODE_H3 = "h3"
    const val MODE_H2 = "h2"
    val PORTS = listOf(443, 8095, 8443, 4443, 1701, 4500, 500)
    /** Cloudflare WARP MASQUE ranges (162.159.197.x is WireGuard-WARP, not MASQUE). */
    val RANGES = listOf("162.159.198", "162.159.199")

    fun binaryPath(context: Context) = context.applicationInfo.nativeLibraryDir + "/" + BINARY
    fun isAvailable(context: Context) = File(binaryPath(context)).exists()

    fun isAccount(json: String): Boolean = try {
        val o = JsonParser.parseString(json).asJsonObject
        o.has("private_key") && o.has("endpoint_pub_key")
    } catch (_: Exception) { false }

    /**
     * New WARP key: API pool first (rotating, next one on failure), then
     * direct registration with usque. Returns the account JSON.
     */
    fun register(context: Context, onProgress: (String) -> Unit = {}): Result<String> {
        val errors = mutableListOf<String>()
        repeat(API_POOL.size) {
            val i = synchronized(this) { val v = nextApi; nextApi = (nextApi + 1) % API_POOL.size; v }
            val url = API_POOL[i]
            onProgress("Requesting a key from API ${i + 1}/${API_POOL.size}…")
            try {
                val c = (java.net.URL(url).openConnection() as java.net.HttpURLConnection).apply {
                    connectTimeout = 10000; readTimeout = 15000
                    setRequestProperty("User-Agent", "NilmahNet")
                }
                val code = c.responseCode
                val body = (if (code in 200..299) c.inputStream else c.errorStream)?.bufferedReader()?.readText().orEmpty()
                c.disconnect()
                if (code in 200..299 && isAccount(body)) return Result.success(normalize(body))
                errors += "API ${i + 1}: HTTP $code" + (if (body.contains("1015")) " (rate limited)" else "")
            } catch (e: Exception) {
                errors += "API ${i + 1}: ${e.javaClass.simpleName}"
            }
        }
        onProgress("API pool failed, registering directly with Cloudflare…")
        return registerDirect(context).recoverCatching {
            throw RuntimeException(errors.joinToString("; ") + "; direct: " + it.message)
        }
    }

    /** Keep only the account fields (drop extras such as "Creator"). */
    fun normalize(json: String): String {
        val o = JsonParser.parseString(json).asJsonObject
        val keep = JsonObject()
        for (k in listOf("private_key", "endpoint_pub_key", "endpoint_v4", "endpoint_v6", "license", "id", "access_token", "ipv4", "ipv6")) {
            o.get(k)?.let { keep.add(k, it) }
        }
        return keep.toString()
    }

    private fun registerDirect(context: Context): Result<String> {
        val bin = binaryPath(context)
        if (!File(bin).exists()) return Result.failure(RuntimeException("MASQUE core is not in this build (arm64 only)"))
        val dir = File(context.filesDir, "masque").apply { mkdirs() }
        val f = File(dir, "register-${System.currentTimeMillis()}.json")
        return try {
            val p = ProcessBuilder(bin, "-c", f.absolutePath, "register", "-a", "-n", "Nilmah net")
                .directory(dir).redirectErrorStream(true).start()
            val out = StringBuilder()
            val reader = Thread { try { p.inputStream.bufferedReader().forEachLine { out.appendLine(it) } } catch (_: Exception) {} }
            reader.start()
            if (!p.waitFor(40, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                return Result.failure(RuntimeException("Cloudflare registration timed out (api.cloudflareclient.com may be blocked; connect another VPN first, or paste a config)"))
            }
            reader.join(1000)
            if (!f.exists() || !isAccount(f.readText())) {
                val last = out.lines().lastOrNull { it.isNotBlank() }?.substringAfter("UTC ")?.take(200) ?: "unknown error"
                return Result.failure(RuntimeException("Registration failed: $last"))
            }
            Result.success(normalize(f.readText()))
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            f.delete()
        }
    }

    /** New MASQUE node from a usque account JSON. */
    fun nodeFromAccount(account: String, remark: String = ""): V2rayNode {
        val o = JsonParser.parseString(account).asJsonObject
        return V2rayNode(
            remark = remark, protocol = V2rayNode.PROTOCOL_MASQUE, address = DEFAULT_ENDPOINT, port = 443,
            sni = DEFAULT_SNI, mode = MODE_H2, customJson = normalize(account)
        )
    }

    // ---------------------------------------------------------------- scanner

    data class ScanResult(val ip: String, val port: Int, val rttMs: Long, val verifiedMs: Long? = null)

    /**
     * Phase 1: cheap probe of many ip:port pairs (QUIC version-negotiation for
     * HTTP/3, TCP connect for HTTP/2). Phase 2: real MASQUE connection through
     * usque on the fastest [verifyCount]; only those that pass are returned.
     */
    suspend fun scan(
        context: Context,
        node: V2rayNode,
        samples: Int = 300,
        verifyCount: Int = 12,
        onProgress: (String) -> Unit = {}
    ): List<ScanResult> = withContext(Dispatchers.IO) {
        val h2 = node.mode == MODE_H2
        val ports = PORTS
        val rnd = SecureRandom()
        val candidates = LinkedHashSet<Pair<String, Int>>()
        // Always include the known defaults
        for (r in RANGES) candidates += "$r.2" to 443
        while (candidates.size < samples) {
            val ip = RANGES[rnd.nextInt(RANGES.size)] + "." + (1 + rnd.nextInt(254))
            candidates += ip to ports[rnd.nextInt(ports.size)]
        }
        onProgress("Probing ${candidates.size} endpoints…")
        val sem = Semaphore(48)
        var done = 0
        val alive = coroutineScope {
            candidates.map { (ip, port) ->
                async {
                    sem.withPermit {
                        val rtt = if (h2) tcpProbe(ip, port) else quicProbe(ip, port)
                        synchronized(this@Masque) { done++ }
                        if (done % 50 == 0) onProgress("Probed $done/${candidates.size}")
                        rtt?.let { ScanResult(ip, port, it) }
                    }
                }
            }.awaitAll().filterNotNull()
        }.sortedBy { it.rttMs }
        if (alive.isEmpty()) return@withContext emptyList()
        onProgress("${alive.size} answered. Testing the fastest with a real MASQUE connection…")

        val top = alive.take(verifyCount)
        val vsem = Semaphore(3)
        var vdone = 0
        coroutineScope {
            top.map { r ->
                async {
                    vsem.withPermit {
                        val ms = verify(context, node, r.ip, r.port)
                        synchronized(this@Masque) { vdone++ }
                        onProgress("Verified $vdone/${top.size}")
                        r.copy(verifiedMs = ms)
                    }
                }
            }.awaitAll()
        }.filter { it.verifiedMs != null }.sortedBy { it.verifiedMs }
    }

    private fun quicProbe(ip: String, port: Int, timeoutMs: Int = 1200): Long? = try {
        DatagramSocket().use { s ->
            s.soTimeout = timeoutMs
            val rnd = SecureRandom()
            val pkt = ByteArray(1200)
            pkt[0] = 0xc0.toByte()
            // Unknown version 0x1a2a3a4a -> server answers with Version Negotiation
            pkt[1] = 0x1a; pkt[2] = 0x2a; pkt[3] = 0x3a; pkt[4] = 0x4a
            pkt[5] = 8; val dcid = ByteArray(8).also(rnd::nextBytes); System.arraycopy(dcid, 0, pkt, 6, 8)
            pkt[14] = 8; val scid = ByteArray(8).also(rnd::nextBytes); System.arraycopy(scid, 0, pkt, 15, 8)
            val addr = InetAddress.getByName(ip)
            val t0 = System.nanoTime()
            s.send(DatagramPacket(pkt, pkt.size, addr, port))
            val buf = ByteArray(1500)
            val resp = DatagramPacket(buf, buf.size)
            s.receive(resp)
            // Version Negotiation: long header with version 0
            if (resp.length >= 5 && buf[1].toInt() == 0 && buf[2].toInt() == 0 && buf[3].toInt() == 0 && buf[4].toInt() == 0)
                (System.nanoTime() - t0) / 1_000_000 else null
        }
    } catch (_: Exception) { null }

    private fun tcpProbe(ip: String, port: Int, timeoutMs: Int = 1500): Long? = try {
        Socket().use { s ->
            val t0 = System.nanoTime()
            s.connect(InetSocketAddress(ip, port), timeoutMs)
            (System.nanoTime() - t0) / 1_000_000
        }
    } catch (_: Exception) { null }

    /** Start Xray's MASQUE outbound on a free port with this endpoint and fetch a page through it. */
    fun verify(context: Context, node: V2rayNode, ip: String, port: Int, timeoutMs: Int = 9000): Long? {
        val core = app.slipnet.tunnel.XrayCore("masque-test-${ip.replace(':', '_')}-$port")
        return try {
            val lp = ServerSocket(0).use { it.localPort }
            if (core.start(context, node.copy(address = ip, port = port), lp, "127.0.0.1").isFailure) return null
            val t0 = System.nanoTime()
            if (socksHttp("127.0.0.1", lp, timeoutMs)) (System.nanoTime() - t0) / 1_000_000 else null
        } catch (e: Exception) {
            Log.d(TAG, "verify $ip:$port failed: ${e.message}")
            null
        } finally {
            core.stop()
        }
    }

    /** SOCKS5 CONNECT to 1.1.1.1:80 and expect an HTTP reply. */
    fun socksHttp(host: String, port: Int, timeoutMs: Int): Boolean = Socket().use { s ->
        s.soTimeout = timeoutMs
        s.connect(InetSocketAddress(host, port), 2000)
        val out = s.getOutputStream(); val inp = s.getInputStream()
        out.write(byteArrayOf(5, 1, 0)); out.flush()
        val g = ByteArray(2); readFully(inp, g); if (g[1].toInt() != 0) return false
        out.write(byteArrayOf(5, 1, 0, 1, 1, 1, 1, 1, 0, 80)); out.flush()
        val r = ByteArray(10); readFully(inp, r); if (r[1].toInt() != 0) return false
        out.write("GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n".toByteArray()); out.flush()
        val buf = ByteArray(64)
        val n = inp.read(buf)
        n > 4 && String(buf, 0, n).startsWith("HTTP/")
    }

    private fun readFully(inp: java.io.InputStream, b: ByteArray) {
        var off = 0
        while (off < b.size) {
            val n = inp.read(b, off, b.size - off)
            if (n < 0) throw java.io.EOFException()
            off += n
        }
    }
}
