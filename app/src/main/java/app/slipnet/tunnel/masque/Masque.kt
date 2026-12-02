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
 * MASQUE (Cloudflare WARP over HTTP/3 CONNECT-IP, or HTTP/2 fallback) through
 * the bundled usque binary (MIT, github.com/Diniboy1123/usque), shipped as
 * libusque.so. usque exposes a local SOCKS5 proxy (TCP + UDP).
 *
 * The WARP account (usque's config.json: keys, endpoint, tunnel IPs) lives in
 * [V2rayNode.customJson]; [V2rayNode.address]/[V2rayNode.port] pick the
 * endpoint, [V2rayNode.mode] is "h3" (QUIC) or "h2" (TCP+TLS), [V2rayNode.sni]
 * the SNI.
 */
object Masque {
    private const val TAG = "Masque"
    private const val BINARY = "libusque.so"
    const val DEFAULT_SNI = "consumer-masque.cloudflareclient.com"
    const val MODE_H3 = "h3"
    const val MODE_H2 = "h2"
    val PORTS = listOf(443, 500, 1701, 4500, 4443, 8443, 8095)
    /** Cloudflare WARP MASQUE ranges (162.159.197.x is WireGuard-WARP, not MASQUE). */
    val RANGES = listOf("162.159.198", "162.159.199")

    fun binaryPath(context: Context) = context.applicationInfo.nativeLibraryDir + "/" + BINARY
    fun isAvailable(context: Context) = File(binaryPath(context)).exists()

    fun isAccount(json: String): Boolean = try {
        val o = JsonParser.parseString(json).asJsonObject
        o.has("private_key") && o.has("endpoint_pub_key")
    } catch (_: Exception) { false }

    /** Register a new free WARP device. Returns usque's config JSON. */
    fun register(context: Context): Result<String> {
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
            Result.success(f.readText())
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            f.delete()
        }
    }

    /** New MASQUE node from a usque account JSON. */
    fun nodeFromAccount(account: String, remark: String = ""): V2rayNode {
        val o = JsonParser.parseString(account).asJsonObject
        val ep = o.get("endpoint_v4")?.asString?.takeIf { it.isNotBlank() } ?: "162.159.198.1"
        return V2rayNode(
            remark = remark, protocol = V2rayNode.PROTOCOL_MASQUE, address = ep, port = 443,
            sni = DEFAULT_SNI, mode = MODE_H3, customJson = account
        )
    }

    /** usque config with the endpoint from the node. */
    fun runConfig(node: V2rayNode, endpoint: String = node.address.trim()): String {
        val o: JsonObject = JsonParser.parseString(node.customJson).asJsonObject
        if (endpoint.contains(':')) {
            o.addProperty("endpoint_v6", endpoint)
            o.addProperty("endpoint_h2_v6", endpoint)
        } else if (endpoint.isNotBlank()) {
            o.addProperty("endpoint_v4", endpoint)
            o.addProperty("endpoint_h2_v4", endpoint)
        }
        return o.toString()
    }

    fun command(context: Context, cfg: File, node: V2rayNode, host: String, port: Int,
                endpoint: String = node.address.trim(), epPort: Int = node.port): List<String> {
        val args = mutableListOf(
            binaryPath(context), "-c", cfg.absolutePath, "socks",
            "-b", host, "-p", port.toString(), "-P", epPort.toString(),
            "-s", node.sni.ifBlank { DEFAULT_SNI },
            "-d", "1.1.1.1", "-d", "8.8.8.8", "--always-reconnect"
        )
        if (node.mode == MODE_H2) args += "--http2"
        if (endpoint.contains(':')) args += "-6"
        return args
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
        val ports = if (h2) listOf(443) else PORTS
        val rnd = SecureRandom()
        val candidates = LinkedHashSet<Pair<String, Int>>()
        // Always include the known defaults
        for (r in RANGES) for (h in listOf(1, 2)) candidates += "$r.$h" to 443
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

    /** Start usque on a free port with this endpoint and fetch a page through it. */
    fun verify(context: Context, node: V2rayNode, ip: String, port: Int, timeoutMs: Int = 9000): Long? {
        val bin = binaryPath(context)
        if (!File(bin).exists()) return null
        val dir = File(context.filesDir, "masque").apply { mkdirs() }
        val cfg = File(dir, "scan-$ip-$port.json")
        var proc: Process? = null
        return try {
            cfg.writeText(runConfig(node, ip))
            val lp = ServerSocket(0).use { it.localPort }
            proc = ProcessBuilder(command(context, cfg, node, "127.0.0.1", lp, ip, port))
                .directory(dir).redirectErrorStream(true).redirectOutput(File(dir, "scan.log")).start()
            // wait for SOCKS listener
            val until = System.currentTimeMillis() + 3000
            while (System.currentTimeMillis() < until) {
                try { Socket().use { it.connect(InetSocketAddress("127.0.0.1", lp), 200) }; break } catch (_: Exception) { Thread.sleep(100) }
            }
            val t0 = System.nanoTime()
            if (socksHttp("127.0.0.1", lp, timeoutMs)) (System.nanoTime() - t0) / 1_000_000 else null
        } catch (e: Exception) {
            Log.d(TAG, "verify $ip:$port failed: ${e.message}")
            null
        } finally {
            proc?.destroy()
            cfg.delete()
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
