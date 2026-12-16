package app.slipnet.tunnel

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * DNS resolution helper for SOCKS-style bridges (Tor, remote SOCKS5).
 *
 * Many proxies (free SOCKS5 servers, some Tor exits) refuse port 53, so plain
 * DNS-over-TCP fails while TCP 443 works. Then IP-based apps (Telegram) work
 * but browsers don't. This class tries DNS-over-TCP first and falls back to
 * DNS-over-HTTPS (RFC 8484, POST) on port 443 through the same proxy. Once
 * DoH has worked and TCP/53 hasn't, DoH is tried first.
 *
 * [connect] opens a socket that is already tunneled (SOCKS CONNECT done) to
 * the given IPv4 address and port, or returns null.
 */
class DnsFallback(
    private val tag: String,
    private val log: (String) -> Unit,
    private val connect: (ip: ByteArray, port: Int, timeoutMs: Int) -> Socket?
) {
    companion object {
        /** (IP, TLS host name). Both certificates carry the IP as a SAN too. */
        val DOH_SERVERS = listOf(
            byteArrayOf(1, 1, 1, 1) to "cloudflare-dns.com",
            byteArrayOf(8, 8, 8, 8) to "dns.google",
            byteArrayOf(9, 9, 9, 9) to "dns.quad9.net"
        )

        fun parseIpv4(host: String): ByteArray? {
            val p = host.trim().split(".")
            if (p.size != 4) return null
            val out = ByteArray(4)
            for (i in 0 until 4) {
                val v = p[i].toIntOrNull() ?: return null
                if (v !in 0..255) return null
                out[i] = v.toByte()
            }
            return out
        }
    }

    private val preferDoh = AtomicBoolean(false)
    @Volatile private var dohIndex = 0

    fun reset() { preferDoh.set(false); dohIndex = 0 }

    /** Resolve [query] (raw DNS message). [dnsHost] is the IPv4 used for TCP/53. */
    fun resolve(query: ByteArray, dnsHost: String, tcpTimeoutMs: Int): ByteArray? {
        if (preferDoh.get()) {
            doh(query)?.let { return it }
            val r = tcp53(query, dnsHost, tcpTimeoutMs)
            if (r != null) { preferDoh.set(false); log("DNS: TCP/53 works again") }
            return r
        }
        tcp53(query, dnsHost, tcpTimeoutMs)?.let { return it }
        val r = doh(query)
        if (r != null && preferDoh.compareAndSet(false, true)) {
            log("DNS: port 53 blocked through proxy, using DNS-over-HTTPS (443)")
        }
        return r
    }

    private fun tcp53(query: ByteArray, dnsHost: String, timeoutMs: Int): ByteArray? {
        val ip = parseIpv4(dnsHost) ?: byteArrayOf(8, 8, 8, 8)
        var s: Socket? = null
        return try {
            s = connect(ip, 53, timeoutMs) ?: return null
            s.soTimeout = timeoutMs
            val out = s.getOutputStream()
            out.write(byteArrayOf(((query.size shr 8) and 0xFF).toByte(), (query.size and 0xFF).toByte()))
            out.write(query)
            out.flush()
            val inp = s.getInputStream()
            val lb = ByteArray(2); readFully(inp, lb)
            val len = ((lb[0].toInt() and 0xFF) shl 8) or (lb[1].toInt() and 0xFF)
            if (len <= 0) return null
            val resp = ByteArray(len); readFully(inp, resp)
            resp
        } catch (e: Exception) {
            log("DNS TCP/53 failed: ${e.message}")
            null
        } finally {
            try { s?.close() } catch (_: Exception) {}
        }
    }

    private fun doh(query: ByteArray): ByteArray? {
        val start = dohIndex
        for (k in DOH_SERVERS.indices) {
            val idx = (start + k) % DOH_SERVERS.size
            val (ip, name) = DOH_SERVERS[idx]
            val r = dohOnce(query, ip, name)
            if (r != null) { dohIndex = idx; return r }
        }
        return null
    }

    private fun dohOnce(query: ByteArray, ip: ByteArray, name: String): ByteArray? {
        var raw: Socket? = null
        var tls: SSLSocket? = null
        return try {
            raw = connect(ip, 443, 20000) ?: return null
            raw.soTimeout = 20000
            val f = SSLSocketFactory.getDefault() as SSLSocketFactory
            tls = f.createSocket(raw, name, 443, true) as SSLSocket
            tls.soTimeout = 20000
            // Verify the certificate against the host name (SNI + hostname check)
            val params = tls.sslParameters
            params.endpointIdentificationAlgorithm = "HTTPS"
            tls.sslParameters = params
            tls.startHandshake()
            val head = "POST /dns-query HTTP/1.1\r\n" +
                "Host: $name\r\n" +
                "Content-Type: application/dns-message\r\n" +
                "Accept: application/dns-message\r\n" +
                "Content-Length: ${query.size}\r\n" +
                "Connection: close\r\n\r\n"
            val out = tls.outputStream
            out.write(head.toByteArray(Charsets.US_ASCII))
            out.write(query)
            out.flush()
            readHttpBody(tls.inputStream)
        } catch (e: Exception) {
            log("DoH via $name failed: ${e.message}")
            null
        } finally {
            try { tls?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun readHttpBody(inp: InputStream): ByteArray? {
        val headers = StringBuilder()
        var last4 = 0
        while (true) {
            val b = inp.read()
            if (b < 0) return null
            headers.append(b.toChar())
            last4 = (last4 shl 8) or b
            if (last4 == 0x0D0A0D0A) break
            if (headers.length > 16384) return null
        }
        val lines = headers.split("\r\n")
        val status = lines.firstOrNull()?.split(" ")?.getOrNull(1)?.toIntOrNull() ?: return null
        if (status != 200) return null
        var contentLength = -1
        var chunked = false
        for (l in lines) {
            val i = l.indexOf(':'); if (i <= 0) continue
            val k = l.substring(0, i).trim().lowercase(); val v = l.substring(i + 1).trim()
            if (k == "content-length") contentLength = v.toIntOrNull() ?: -1
            if (k == "transfer-encoding" && v.lowercase().contains("chunked")) chunked = true
        }
        if (chunked) {
            val body = ByteArrayOutputStream()
            while (true) {
                val sizeLine = readLine(inp) ?: return null
                val size = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: return null
                if (size == 0) break
                val chunk = ByteArray(size); readFully(inp, chunk); body.write(chunk)
                readLine(inp)
            }
            return body.toByteArray().takeIf { it.size >= 12 }
        }
        if (contentLength > 0) {
            val body = ByteArray(contentLength); readFully(inp, body); return body
        }
        return inp.readBytes().takeIf { it.size >= 12 }
    }

    private fun readLine(inp: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = inp.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(b.toChar())
        }
    }

    private fun readFully(inp: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = inp.read(buf, off, buf.size - off)
            if (n < 0) throw java.io.EOFException("EOF")
            off += n
        }
    }
}
