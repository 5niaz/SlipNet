package app.slipnet.tunnel

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Tor bridge finder + health scanner.
 *
 * 1. Collects bridge lines (obfs4 / webtunnel / vanilla) from the Tor Project
 *    Moat "builtin" endpoint (with domain fronting) and from public bridge
 *    collectors (with several CDN mirrors so it still works when GitHub raw is
 *    filtered).
 * 2. Tests every bridge from the user's own network:
 *    - obfs4    : TCP connect latency (obfs4 has no unauthenticated probe)
 *    - vanilla  : TCP connect + TLS handshake to the ORPort
 *    - webtunnel: DNS + TCP + TLS (real SNI) + HTTP Upgrade, expects 101
 *                 Switching Protocols from the WebTunnel endpoint
 * 3. Emits results as they finish so the UI can show healthy bridges live.
 *
 * Pure JVM (no android.* imports) so it can be unit tested off-device.
 */
class TorBridgeScanner(
    private val http: OkHttpClient = defaultClient()
) {

    enum class Transport(val label: String) { OBFS4("obfs4"), WEBTUNNEL("webtunnel"), VANILLA("vanilla") }

    enum class Source(val label: String, val urls: List<String>) {
        TOR_BUILTIN("Tor Project (built-in)", emptyList()),
        COLLECTOR_OBFS4("Public obfs4 list", collectorMirrors("bridges-obfs4")),
        COLLECTOR_WEBTUNNEL("Public WebTunnel list", collectorMirrors("bridges-webtunnel")),
        COLLECTOR_VANILLA("Public vanilla list", collectorMirrors("bridges-vanilla")),
    }

    data class BridgeEntry(
        val line: String,
        val transport: Transport,
        /** Host/port actually probed (for webtunnel: the URL host, not the dummy IP). */
        val host: String,
        val port: Int,
        val fingerprint: String?,
        val webTunnelUrl: String? = null,
        val source: Source? = null,
    ) {
        val key: String get() = webTunnelUrl?.let { "wt|$it" } ?: "${transport.label}|$host:$port"
    }

    data class TestResult(
        val entry: BridgeEntry,
        val ok: Boolean,
        /** Best of [Config.attempts] probes, in milliseconds. */
        val latencyMs: Long,
        val error: String? = null,
    )

    data class Config(
        val connectTimeoutMs: Int = 4000,
        val attempts: Int = 2,
        val concurrency: Int = 48,
        /** Max bridges sampled per source (lists can hold thousands). 0 = no limit. */
        val maxPerSource: Int = 300,
        /** Webtunnel: also send the HTTP Upgrade and require 101. */
        val deepWebTunnelCheck: Boolean = true,
    )

    // ---------------------------------------------------------------- fetch

    /**
     * Download and parse bridges. [customUrls] may point to any plain-text file of
     * bridge lines. [log] receives short human readable status messages.
     */
    suspend fun fetchBridges(
        sources: Set<Source>,
        customUrls: List<String> = emptyList(),
        maxPerSource: Int = Config().maxPerSource,
        log: (String) -> Unit = {},
    ): List<BridgeEntry> = withContext(Dispatchers.IO) {
        val jobs = sources.map { src ->
            async {
                val text = try {
                    if (src == Source.TOR_BUILTIN) fetchBuiltin() else fetchFirst(src.urls)
                } catch (e: Exception) {
                    log("${src.label}: ${e.message ?: "failed"}"); null
                }
                val parsed = text?.let { parseBridgeLines(it, src) }.orEmpty()
                val picked = sample(parsed, maxPerSource)
                if (text != null) log("${src.label}: ${parsed.size} found, ${picked.size} selected")
                picked
            }
        } + customUrls.filter { it.isNotBlank() }.map { url ->
            async {
                try {
                    val parsed = parseBridgeLines(fetchFirst(listOf(url.trim())), null)
                    log("$url: ${parsed.size} found"); sample(parsed, maxPerSource)
                } catch (e: Exception) {
                    log("$url: ${e.message ?: "failed"}"); emptyList()
                }
            }
        }
        jobs.awaitAll().flatten().distinctBy { it.key }
    }

    private fun sample(list: List<BridgeEntry>, max: Int): List<BridgeEntry> {
        val unique = list.distinctBy { it.key }
        return if (max <= 0 || unique.size <= max) unique else unique.shuffled().take(max)
    }

    private fun fetchFirst(urls: List<String>): String {
        var last: Exception? = null
        for (url in urls) {
            try {
                http.newCall(Request.Builder().url(url).get().build()).execute().use { r ->
                    if (!r.isSuccessful) throw Exception("HTTP ${r.code}")
                    val body = r.body?.string().orEmpty()
                    if (body.isNotBlank()) return body
                }
            } catch (e: Exception) { last = e }
        }
        throw last ?: Exception("no mirror reachable")
    }

    /** Moat builtin JSON -> plain bridge lines (direct first, then domain fronting). */
    private fun fetchBuiltin(): String {
        val attempts = buildList {
            add(Request.Builder().url("https://$MOAT_HOST/moat/circumvention/builtin").get().build())
            for (front in MOAT_FRONTS) add(
                Request.Builder().url("https://$front/moat/circumvention/builtin").header("Host", MOAT_HOST).get().build()
            )
        }
        var last: Exception? = null
        for (req in attempts) {
            try {
                http.newCall(req).execute().use { r ->
                    if (!r.isSuccessful) throw Exception("HTTP ${r.code}")
                    val json = JSONObject(r.body?.string().orEmpty())
                    val out = StringBuilder()
                    for (k in json.keys()) {
                        val arr = json.optJSONArray(k) ?: continue
                        for (i in 0 until arr.length()) out.appendLine(arr.getString(i))
                    }
                    if (out.isNotBlank()) return out.toString()
                }
            } catch (e: Exception) { last = e }
        }
        throw last ?: Exception("Moat unreachable")
    }

    // ---------------------------------------------------------------- test

    /** Test bridges concurrently; results are emitted as each finishes. */
    fun test(entries: List<BridgeEntry>, config: Config = Config()): Flow<TestResult> = channelFlow {
        val sem = Semaphore(config.concurrency.coerceIn(1, 256))
        coroutineScope {
            for (e in entries) launch {
                sem.withPermit { send(testOne(e, config)) }
            }
        }
    }.flowOn(Dispatchers.IO)

    fun testOne(entry: BridgeEntry, config: Config = Config()): TestResult {
        var best = Long.MAX_VALUE
        var err: String? = null
        repeat(config.attempts.coerceAtLeast(1)) {
            try {
                val t = when (entry.transport) {
                    Transport.OBFS4 -> probeTcp(entry.host, entry.port, config.connectTimeoutMs)
                    Transport.VANILLA -> probeTls(entry.host, entry.port, null, config.connectTimeoutMs, null)
                    Transport.WEBTUNNEL -> {
                        val u = URI(entry.webTunnelUrl!!)
                        val path = (u.rawPath ?: "/").ifEmpty { "/" }
                        probeTls(
                            entry.host, entry.port, entry.host, config.connectTimeoutMs,
                            if (config.deepWebTunnelCheck) path else null
                        )
                    }
                }
                if (t < best) best = t
            } catch (e: Exception) {
                err = e.message ?: e.javaClass.simpleName
            }
        }
        return if (best != Long.MAX_VALUE) TestResult(entry, true, best)
        else TestResult(entry, false, -1, err)
    }

    private fun probeTcp(host: String, port: Int, timeout: Int): Long {
        val addr = InetSocketAddress(InetAddress.getByName(host), port)
        Socket().use { s ->
            val t0 = System.nanoTime()
            s.connect(addr, timeout)
            return (System.nanoTime() - t0) / 1_000_000
        }
    }

    /**
     * TCP + TLS handshake. Latency reported is the TCP connect time (the "ping");
     * the handshake / upgrade only decide whether the bridge counts as healthy.
     */
    private fun probeTls(host: String, port: Int, sni: String?, timeout: Int, upgradePath: String?): Long {
        val addr = InetSocketAddress(InetAddress.getByName(host), port)
        val raw = Socket()
        try {
            val t0 = System.nanoTime()
            raw.connect(addr, timeout)
            val connectMs = (System.nanoTime() - t0) / 1_000_000
            raw.soTimeout = timeout + 2000
            val ssl = trustAll.socketFactory.createSocket(raw, sni ?: host, port, true) as SSLSocket
            ssl.use { s ->
                if (sni != null) {
                    val p: SSLParameters = s.sslParameters
                    p.serverNames = listOf(SNIHostName(sni))
                    s.sslParameters = p
                }
                s.startHandshake()
                if (upgradePath != null) {
                    // Fixed RFC 6455 sample key (java.util.Base64 needs API 26; minSdk is 24)
                    val key = "dGhlIHNhbXBsZSBub25jZQ=="
                    val req = "GET $upgradePath HTTP/1.1\r\nHost: $sni\r\nConnection: Upgrade\r\n" +
                        "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: $key\r\n\r\n"
                    s.outputStream.write(req.toByteArray()); s.outputStream.flush()
                    val status = readLine(s)
                    if (!status.contains(" 101")) throw Exception("not WebTunnel (${status.take(40)})")
                }
            }
            return connectMs
        } finally {
            try { raw.close() } catch (_: Exception) {}
        }
    }

    private fun readLine(s: SSLSocket): String {
        val sb = StringBuilder()
        val inp = s.inputStream
        while (sb.length < 256) {
            val c = inp.read(); if (c < 0 || c == '\n'.code) break
            if (c != '\r'.code) sb.append(c.toChar())
        }
        return sb.toString()
    }

    companion object {
        private const val MOAT_HOST = "bridges.torproject.org"
        private val MOAT_FRONTS = listOf("ajax.aspnetcdn.com", "cdn.jsdelivr.net")
        private const val COLLECTOR_REPO = "scriptzteam/Tor-Bridges-Collector"

        private fun collectorMirrors(file: String) = listOf(
            "https://raw.githubusercontent.com/$COLLECTOR_REPO/main/$file",
            "https://cdn.jsdelivr.net/gh/$COLLECTOR_REPO@main/$file",
            "https://fastly.jsdelivr.net/gh/$COLLECTOR_REPO@main/$file",
            "https://gcore.jsdelivr.net/gh/$COLLECTOR_REPO@main/$file",
        )

        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .build()

        private val trustAll: SSLContext by lazy {
            // Tor ORPorts and many WebTunnel hosts use self-signed / random certs.
            // We only measure reachability here, never send user data.
            val tm = object : X509TrustManager {
                override fun checkClientTrusted(c: Array<X509Certificate>?, a: String?) {}
                override fun checkServerTrusted(c: Array<X509Certificate>?, a: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(tm), SecureRandom()) }
        }

        private val HOSTPORT = Regex("""^\[?([0-9A-Za-z.:\-]+?)]?:(\d{1,5})$""")
        private val FP = Regex("^[0-9A-Fa-f]{40}$")
        /** Placeholder addresses that collectors publish but are not real bridges. */
        private val BOGUS = setOf("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "0.0.0.0")

        /** Parse one bridge per line; ignores comments, snowflake, meek and junk. */
        fun parseBridgeLines(text: String, source: Source? = null): List<BridgeEntry> =
            text.lineSequence().mapNotNull { parseLine(it, source) }.toList()

        fun parseLine(rawLine: String, source: Source? = null): BridgeEntry? {
            var line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) return null
            if (line.lowercase().startsWith("bridge ")) line = line.substring(7).trim()
            val parts = line.split(Regex("\\s+"))
            val first = parts[0].lowercase()
            return when {
                first == "obfs4" && parts.size >= 3 -> {
                    val hp = HOSTPORT.matchEntire(parts[1]) ?: return null
                    val host = hp.groupValues[1]; val port = hp.groupValues[2].toInt()
                    if (!parts.any { it.startsWith("cert=") } || !isPublicAddress(host) || port !in 1..65535) return null
                    BridgeEntry(line, Transport.OBFS4, host, port, parts.getOrNull(2)?.takeIf { FP.matches(it) }, source = source)
                }
                first == "webtunnel" -> {
                    val url = parts.firstOrNull { it.startsWith("url=") }?.substring(4) ?: return null
                    val u = try { URI(url) } catch (_: Exception) { return null }
                    val host = u.host ?: return null
                    if (u.scheme != "https") return null
                    BridgeEntry(line, Transport.WEBTUNNEL, host, if (u.port > 0) u.port else 443,
                        parts.firstOrNull { FP.matches(it) }, webTunnelUrl = url, source = source)
                }
                HOSTPORT.matches(parts[0]) -> {
                    // Vanilla: IP:PORT [FINGERPRINT]
                    val hp = HOSTPORT.matchEntire(parts[0])!!
                    val host = hp.groupValues[1]; val port = hp.groupValues[2].toInt()
                    if (!isPublicAddress(host) || port !in 1..65535) return null
                    if (host.contains(':')) return null // IPv6 vanilla: skip, rarely reachable from mobile
                    BridgeEntry(line, Transport.VANILLA, host, port, parts.getOrNull(1)?.takeIf { FP.matches(it) }, source = source)
                }
                else -> null
            }
        }

        /** True for routable unicast IP literals (hostnames are accepted as-is). */
        fun isPublicAddress(host: String): Boolean {
            if (host in BOGUS) return false
            val isLiteral = host.contains(':') || host.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))
            if (!isLiteral) return true
            val a = try { InetAddress.getByName(host) } catch (_: Exception) { return false }
            if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isLinkLocalAddress ||
                a.isSiteLocalAddress || a.isMulticastAddress) return false
            val b = a.address
            if (a is Inet4Address) {
                val o0 = b[0].toInt() and 0xff; val o1 = b[1].toInt() and 0xff; val o2 = b[2].toInt() and 0xff
                if (o0 == 100 && o1 in 64..127) return false          // CGNAT
                if (o0 == 192 && o1 == 0 && o2 == 2) return false      // TEST-NET-1
                if (o0 == 198 && o1 == 51 && o2 == 100) return false   // TEST-NET-2
                if (o0 == 203 && o1 == 0 && o2 == 113) return false    // TEST-NET-3
                if (o0 >= 224) return false
            }
            if (a is Inet6Address) {
                if ((b[0].toInt() and 0xff) == 0x20 && (b[1].toInt() and 0xff) == 0x01 &&
                    (b[2].toInt() and 0xff) == 0x0d && (b[3].toInt() and 0xff) == 0xb8) return false // 2001:db8::/32
                if ((b[0].toInt() and 0xfe) == 0xfc) return false // ULA
            }
            return true
        }
    }
}
