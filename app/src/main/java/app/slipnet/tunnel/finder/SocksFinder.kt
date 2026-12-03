package app.slipnet.tunnel.finder

import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** One SOCKS5 candidate found in a public list. */
data class SocksCandidate(val host: String, val port: Int, val hits: Int = 1) {
    val key: String get() = "$host:$port"
}

/** Result of a real end-to-end test through a SOCKS5 proxy. */
data class SocksTestResult(
    val host: String,
    val port: Int,
    val ok: Boolean,
    val latencyMs: Long = 0,
    val exitIp: String? = null,
    val country: String? = null,
    val error: String? = null
)

/**
 * Online SOCKS5 finder: downloads public proxy lists and tests each proxy
 * with a real TLS request (https://www.cloudflare.com/cdn-cgi/trace) through it.
 * The TLS certificate and hostname are verified, so a proxy that tampers with
 * traffic fails the test.
 */
object SocksFinder {

    val SOURCES = listOf(
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
        "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt"
    )

    private const val TEST_HOST = "www.cloudflare.com"

    private val LINE = Regex("""(?:socks5h?://)?(?:[^@\s/]+@)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})""")

    /** Parse "ip:port" / "socks5://ip:port" lines. */
    fun parseList(text: String): List<SocksCandidate> {
        val out = ArrayList<SocksCandidate>()
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val m = LINE.find(line) ?: continue
            val host = m.groupValues[1]
            val port = m.groupValues[2].toIntOrNull() ?: continue
            if (port !in 1..65535) continue
            if (host.split('.').any { (it.toIntOrNull() ?: 999) > 255 }) continue
            if (isPrivate(host)) continue
            out.add(SocksCandidate(host, port))
        }
        return out
    }

    /**
     * Merge lists; a proxy listed by several sources is ranked first
     * (it is more likely to be alive). Within a rank the order is shuffled.
     */
    fun merge(lists: List<List<SocksCandidate>>): List<SocksCandidate> {
        val counts = LinkedHashMap<String, SocksCandidate>()
        for (list in lists) {
            for (c in list.distinctBy { it.key }) {
                val prev = counts[c.key]
                counts[c.key] = if (prev == null) c else prev.copy(hits = prev.hits + 1)
            }
        }
        return counts.values.shuffled().sortedByDescending { it.hits }
    }

    /** Fetch and merge all sources. [onSource] reports (url, count or -1 on failure). */
    fun fetchCandidates(onSource: (String, Int) -> Unit = { _, _ -> }): List<SocksCandidate> {
        val lists = SOURCES.map { url ->
            val text = FinderNet.fetchText(url)
            val parsed = if (text == null) emptyList() else parseList(text)
            onSource(url, if (text == null) -1 else parsed.size)
            parsed
        }
        return merge(lists)
    }

    fun isPrivate(ip: String): Boolean {
        val p = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (p.size != 4) return true
        return p[0] == 10 || p[0] == 127 || p[0] == 0 ||
            (p[0] == 172 && p[1] in 16..31) ||
            (p[0] == 192 && p[1] == 168) ||
            (p[0] == 169 && p[1] == 254) ||
            (p[0] == 100 && p[1] in 64..127) ||
            p[0] >= 224
    }

    /**
     * Real test: SOCKS5 handshake, CONNECT to www.cloudflare.com:443,
     * verified TLS, GET /cdn-cgi/trace, parse exit ip + country.
     */
    fun test(
        host: String,
        port: Int,
        timeoutMs: Int = 7_000,
        username: String? = null,
        password: String? = null
    ): SocksTestResult {
        val start = System.currentTimeMillis()
        var sock: Socket? = null
        var tls: SSLSocket? = null
        try {
            sock = Socket()
            sock.soTimeout = timeoutMs
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(host, port), timeoutMs)
            val out = sock.getOutputStream()
            val inp = sock.getInputStream()
            socks5Connect(inp, out, TEST_HOST, 443, username, password)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            tls = factory.createSocket(sock, TEST_HOST, 443, true) as SSLSocket
            val params = tls.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            tls.sslParameters = params
            tls.soTimeout = timeoutMs
            tls.startHandshake()
            val req = "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $TEST_HOST\r\n" +
                "User-Agent: curl/8.5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            tls.outputStream.write(req.toByteArray())
            tls.outputStream.flush()
            val body = readUpTo(tls.inputStream, 16 * 1024)
            val latency = System.currentTimeMillis() - start
            if (!body.startsWith("HTTP/1.1 200") && !body.startsWith("HTTP/1.0 200")) {
                return SocksTestResult(host, port, false, latency, error = "Bad response")
            }
            val ip = Regex("""(?m)^ip=(\S+)""").find(body)?.groupValues?.get(1)
            val loc = Regex("""(?m)^loc=(\S+)""").find(body)?.groupValues?.get(1)
            if (ip == null) return SocksTestResult(host, port, false, latency, error = "No trace")
            return SocksTestResult(host, port, true, latency, ip, loc)
        } catch (e: javax.net.ssl.SSLException) {
            return SocksTestResult(host, port, false, error = "TLS failed (tampering?)")
        } catch (e: java.net.SocketTimeoutException) {
            return SocksTestResult(host, port, false, error = "Timeout")
        } catch (e: java.net.ConnectException) {
            return SocksTestResult(host, port, false, error = "Refused")
        } catch (e: SocksException) {
            return SocksTestResult(host, port, false, error = e.message)
        } catch (e: Exception) {
            return SocksTestResult(host, port, false, error = e.javaClass.simpleName)
        } finally {
            try { tls?.close() } catch (_: Exception) {}
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    class SocksException(msg: String) : Exception(msg)

    private fun socks5Connect(
        inp: InputStream, out: OutputStream,
        host: String, port: Int, user: String?, pass: String?
    ) {
        val withAuth = !user.isNullOrEmpty()
        out.write(if (withAuth) byteArrayOf(5, 2, 0, 2) else byteArrayOf(5, 1, 0))
        out.flush()
        val greet = readN(inp, 2)
        if (greet[0].toInt() != 5) throw SocksException("Not SOCKS5")
        when (greet[1].toInt() and 0xff) {
            0 -> {}
            2 -> {
                if (!withAuth) throw SocksException("Needs auth")
                val u = user!!.toByteArray(); val p = (pass ?: "").toByteArray()
                out.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p)
                out.flush()
                val r = readN(inp, 2)
                if (r[1].toInt() != 0) throw SocksException("Auth rejected")
            }
            else -> throw SocksException("No method")
        }
        val h = host.toByteArray()
        out.write(
            byteArrayOf(5, 1, 0, 3, h.size.toByte()) + h +
                byteArrayOf((port shr 8).toByte(), (port and 0xff).toByte())
        )
        out.flush()
        val head = readN(inp, 4)
        if (head[1].toInt() != 0) throw SocksException("CONNECT failed (${head[1].toInt() and 0xff})")
        when (head[3].toInt()) {
            1 -> readN(inp, 4 + 2)
            4 -> readN(inp, 16 + 2)
            3 -> { val l = readN(inp, 1)[0].toInt() and 0xff; readN(inp, l + 2) }
            else -> throw SocksException("Bad reply")
        }
    }

    private fun readN(inp: InputStream, n: Int): ByteArray {
        val b = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = inp.read(b, off, n - off)
            if (r < 0) throw SocksException("Closed")
            off += r
        }
        return b
    }

    private fun readUpTo(inp: InputStream, max: Int): String {
        val buf = ByteArray(max)
        var off = 0
        try {
            while (off < max) {
                val r = inp.read(buf, off, max - off)
                if (r < 0) break
                off += r
                val s = String(buf, 0, off)
                if (s.contains("\nloc=") && s.contains("\nip=") && s.contains("\nwarp=")) break
            }
        } catch (_: java.net.SocketTimeoutException) {
        }
        return String(buf, 0, off)
    }

    /** "IR, CN" -> setOf("IR","CN") */
    fun parseCountries(text: String): Set<String> =
        text.split(',', ' ', ';').map { it.trim().uppercase() }.filter { it.length == 2 }.toSet()
}
