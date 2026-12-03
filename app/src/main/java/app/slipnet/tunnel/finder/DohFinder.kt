package app.slipnet.tunnel.finder

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

/** A DoH server discovered online. */
data class DohCandidate(val name: String, val url: String, val ips: List<String> = emptyList())

/** Result of testing one DoH server. */
data class DohFindResult(
    val name: String,
    val url: String,
    val ok: Boolean,
    val latencyMs: Long = 0,
    /** true = answered a blocked domain with a fake/private IP (filtered resolver). */
    val filtered: Boolean = false,
    val error: String? = null
)

/**
 * Online DoH finder: collects public DoH endpoints from the DNSCrypt resolver
 * list (sdns:// stamps) and curl's DoH wiki, then tests each with a real
 * RFC 8484 query plus a censorship check (a blocked domain must not resolve
 * to a fake or private address such as 10.10.34.x).
 */
object DohFinder {

    val SOURCES = listOf(
        "https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md",
        "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md",
        "https://raw.githubusercontent.com/wiki/curl/curl/DNS-over-HTTPS.md"
    )

    const val PROBE_DOMAIN = "example.com"
    const val BLOCKED_DOMAIN = "twitter.com"

    /** Parse a DNSCrypt public-resolvers.md file: "## name" + sdns:// DoH stamps. */
    fun parseDnscryptMd(text: String): List<DohCandidate> {
        val out = ArrayList<DohCandidate>()
        var name = ""
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.startsWith("## ")) { name = line.removePrefix("## ").trim(); continue }
            if (!line.startsWith("sdns://")) continue
            val c = decodeDohStamp(line) ?: continue
            out.add(c.copy(name = name.ifBlank { c.name }))
        }
        return out
    }

    /** Decode an sdns:// stamp of protocol 0x02 (DoH) into its https URL. */
    fun decodeDohStamp(stamp: String): DohCandidate? {
        return try {
            val b64 = stamp.removePrefix("sdns://").trim()
            val bytes = base64UrlDecode(b64.trimEnd('='))
            if (bytes.isEmpty() || bytes[0].toInt() != 0x02) return null
            var i = 1 + 8 // protocol + props
            fun lp(): String {
                val len = bytes[i].toInt() and 0xff; i++
                val s = String(bytes, i, len, Charsets.UTF_8); i += len
                return s
            }
            val addr = lp()
            // VLP hash set: each length byte has 0x80 set when more follow
            while (true) {
                val l = bytes[i].toInt() and 0xff; i++
                i += l and 0x7f
                if (l and 0x80 == 0) break
            }
            val host = lp()
            val path = lp()
            if (host.isBlank()) return null
            val ip = addr.substringBefore(":").removePrefix("[").removeSuffix("]").let {
                if (addr.startsWith("[")) addr.substringAfter("[").substringBefore("]") else it
            }
            val url = "https://$host${if (path.startsWith("/")) path else "/$path"}"
            DohCandidate(host, url, if (ip.isNotBlank()) listOf(ip) else emptyList())
        } catch (_: Exception) {
            null
        }
    }

    /** base64url decoder (java.util.Base64 needs API 26; minSdk is 24). */
    fun base64UrlDecode(s: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        val out = ByteArrayOutputStream()
        var buf = 0
        var bits = 0
        for (ch in s) {
            val v = when (ch) { '+' -> 62; '/' -> 63; else -> alphabet.indexOf(ch) }
            if (v < 0) continue
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((buf shr bits) and 0xff)
            }
        }
        return out.toByteArray()
    }

    private val URL_RE = Regex("""https://[A-Za-z0-9.\-]+(?::\d+)?/[A-Za-z0-9_\-./%]*""")

    /** Extract DoH-looking URLs from curl's wiki markdown table. */
    fun parseCurlWiki(text: String): List<DohCandidate> {
        val out = ArrayList<DohCandidate>()
        for (line in text.lineSequence()) {
            if (!line.trimStart().startsWith("|")) continue
            val name = line.trim().trim('|').split('|').firstOrNull()?.trim()
                ?.replace(Regex("""\[([^\]]*)]\([^)]*\)"""), "$1")?.trim().orEmpty()
            for (m in URL_RE.findAll(line)) {
                val u = m.value.trimEnd('.', ')')
                val path = u.substringAfter("://").substringAfter('/', "")
                if (!(path.contains("dns-query") || path.contains("resolve") ||
                        path.startsWith("dns") || path.contains("/dns"))) continue
                if (u.contains("github.com") || u.contains("wikipedia")) continue
                out.add(DohCandidate(name.ifBlank { u.substringAfter("://").substringBefore('/') }, u))
            }
        }
        return out
    }

    fun fetchCandidates(onSource: (String, Int) -> Unit = { _, _ -> }): List<DohCandidate> {
        val all = LinkedHashMap<String, DohCandidate>()
        var dnscryptDone = false
        for (src in SOURCES) {
            val isDnscrypt = src.endsWith("public-resolvers.md")
            if (isDnscrypt && dnscryptDone) { onSource(src, 0); continue }
            val text = FinderNet.fetchText(src)
            if (text == null) { onSource(src, -1); continue }
            val list = if (isDnscrypt) parseDnscryptMd(text) else parseCurlWiki(text)
            if (isDnscrypt && list.isNotEmpty()) dnscryptDone = true
            onSource(src, list.size)
            for (c in list) all.putIfAbsent(normalize(c.url), c)
        }
        return all.values.toList()
    }

    fun normalize(url: String): String = url.trim().trimEnd('/').lowercase()

    /** Build an A-record query in DNS wire format. */
    fun buildQuery(domain: String, id: Int = 0): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(id shr 8 and 0xff); out.write(id and 0xff)
        out.write(0x01); out.write(0x00)
        out.write(0); out.write(1)
        repeat(6) { out.write(0) }
        for (label in domain.split('.')) {
            out.write(label.length); out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        out.write(0); out.write(1)
        out.write(0); out.write(1)
        return out.toByteArray()
    }

    /** Parse A answers from a DNS response; null if malformed. */
    fun parseA(resp: ByteArray): List<String>? {
        try {
            if (resp.size < 12) return null
            val rcode = resp[3].toInt() and 0x0f
            if (rcode != 0) return emptyList()
            val qd = ((resp[4].toInt() and 0xff) shl 8) or (resp[5].toInt() and 0xff)
            val an = ((resp[6].toInt() and 0xff) shl 8) or (resp[7].toInt() and 0xff)
            var i = 12
            fun skipName() {
                while (true) {
                    val l = resp[i].toInt() and 0xff
                    if (l == 0) { i++; return }
                    if (l and 0xc0 == 0xc0) { i += 2; return }
                    i += l + 1
                }
            }
            repeat(qd) { skipName(); i += 4 }
            val ips = ArrayList<String>()
            repeat(an) {
                skipName()
                val type = ((resp[i].toInt() and 0xff) shl 8) or (resp[i + 1].toInt() and 0xff)
                val rdlen = ((resp[i + 8].toInt() and 0xff) shl 8) or (resp[i + 9].toInt() and 0xff)
                i += 10
                if (type == 1 && rdlen == 4) {
                    ips.add((0 until 4).joinToString(".") { k -> (resp[i + k].toInt() and 0xff).toString() })
                }
                i += rdlen
            }
            return ips
        } catch (_: Exception) {
            return null
        }
    }

    private fun query(url: String, domain: String, timeoutMs: Int): ByteArray {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = timeoutMs
        c.readTimeout = timeoutMs
        c.requestMethod = "POST"
        c.doOutput = true
        c.setRequestProperty("Content-Type", "application/dns-message")
        c.setRequestProperty("Accept", "application/dns-message")
        try {
            c.outputStream.use { it.write(buildQuery(domain)) }
            val code = c.responseCode
            if (code !in 200..299) throw java.io.IOException("HTTP $code")
            return c.inputStream.use { it.readBytes() }
        } finally {
            c.disconnect()
        }
    }

    fun isFakeAnswer(ip: String): Boolean =
        ip.startsWith("10.10.34.") || SocksFinder.isPrivate(ip)

    fun test(c: DohCandidate, timeoutMs: Int = 6_000): DohFindResult {
        return try {
            val start = System.currentTimeMillis()
            val a = parseA(query(c.url, PROBE_DOMAIN, timeoutMs))
                ?: return DohFindResult(c.name, c.url, false, error = "Bad DNS reply")
            val latency = System.currentTimeMillis() - start
            if (a.isEmpty()) return DohFindResult(c.name, c.url, false, latency, error = "No answer")
            val blocked = try { parseA(query(c.url, BLOCKED_DOMAIN, timeoutMs)) } catch (_: Exception) { null }
            val filtered = blocked == null || blocked.isEmpty() || blocked.any { isFakeAnswer(it) }
            DohFindResult(c.name, c.url, true, latency, filtered = filtered)
        } catch (e: java.net.SocketTimeoutException) {
            DohFindResult(c.name, c.url, false, error = "Timeout")
        } catch (e: javax.net.ssl.SSLException) {
            DohFindResult(c.name, c.url, false, error = "TLS error")
        } catch (e: java.net.UnknownHostException) {
            DohFindResult(c.name, c.url, false, error = "DNS lookup failed")
        } catch (e: Exception) {
            DohFindResult(c.name, c.url, false, error = e.message?.take(40) ?: "Failed")
        }
    }
}
