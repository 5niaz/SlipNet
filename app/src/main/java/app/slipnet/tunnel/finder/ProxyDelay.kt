package app.slipnet.tunnel.finder

import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Socket

/** Delay of one plain HTTP request through a SOCKS5 proxy (connect + request + first response line). */
object ProxyDelay {
    fun httpViaSocks(
        proxyHost: String, proxyPort: Int, auth: Pair<String, String>?,
        host: String, path: String, timeoutMs: Int
    ): Long {
        Socket().use { s ->
            s.soTimeout = timeoutMs
            s.connect(InetSocketAddress(proxyHost, proxyPort), 3000)
            val out = s.getOutputStream(); val inp = DataInputStream(s.getInputStream())
            val useAuth = auth != null && auth.first.isNotEmpty()
            out.write(if (useAuth) byteArrayOf(5, 1, 2) else byteArrayOf(5, 1, 0)); out.flush()
            val greet = ByteArray(2); inp.readFully(greet)
            if (greet[0].toInt() != 5) throw RuntimeException("not a SOCKS5 proxy")
            if (greet[1].toInt() == 2) {
                val u = auth!!.first.toByteArray(); val p = auth.second.toByteArray()
                out.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p); out.flush()
                val r = ByteArray(2); inp.readFully(r)
                if (r[1].toInt() != 0) throw RuntimeException("proxy authentication failed")
            } else if (greet[1].toInt() != 0) throw RuntimeException("proxy refused the auth method")
            val t0 = System.nanoTime()
            val h = host.toByteArray()
            out.write(byteArrayOf(5, 1, 0, 3, h.size.toByte()) + h + byteArrayOf(0, 80)); out.flush()
            val head = ByteArray(4); inp.readFully(head)
            if (head[1].toInt() != 0) throw RuntimeException("proxy could not reach $host (code ${head[1]})")
            when (head[3].toInt()) {
                1 -> inp.readFully(ByteArray(6))
                4 -> inp.readFully(ByteArray(18))
                3 -> inp.readFully(ByteArray(inp.readUnsignedByte() + 2))
            }
            out.write("GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: NilmahNet\r\nConnection: close\r\n\r\n".toByteArray()); out.flush()
            val line = StringBuilder()
            while (true) { val c = inp.read(); if (c < 0 || c == '\n'.code) break; line.append(c.toChar()) }
            if (!line.startsWith("HTTP/")) throw RuntimeException("no HTTP answer")
            return (System.nanoTime() - t0) / 1_000_000
        }
    }

    /** Country code to flag emoji ("DE" -> 🇩🇪); empty for unknown codes. */
    fun flag(cc: String?): String {
        val c = cc?.trim()?.uppercase() ?: return ""
        if (c.length != 2 || !c.all { it in 'A'..'Z' }) return ""
        return String(Character.toChars(0x1F1E6 + (c[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (c[1] - 'A')))
    }

    /** "🇩🇪 DE · 1.2.3.4" for an exit, or null. */
    fun exitLabel(ip: String?, cc: String?): String? {
        if (ip.isNullOrBlank() && cc.isNullOrBlank()) return null
        val f = flag(cc)
        return listOfNotNull(
            listOf(f, cc?.uppercase() ?: "").filter { it.isNotBlank() }.joinToString(" ").ifBlank { null },
            ip?.ifBlank { null }
        ).joinToString(" · ")
    }

    /** Exit IP and country through a SOCKS5 proxy (Cloudflare trace). */
    fun exitViaSocks(proxyHost: String, proxyPort: Int, auth: Pair<String, String>?, timeoutMs: Int): Pair<String?, String?> {
        Socket().use { s ->
            s.soTimeout = timeoutMs
            s.connect(InetSocketAddress(proxyHost, proxyPort), 3000)
            val out = s.getOutputStream(); val inp = DataInputStream(s.getInputStream())
            val useAuth = auth != null && auth.first.isNotEmpty()
            out.write(if (useAuth) byteArrayOf(5, 1, 2) else byteArrayOf(5, 1, 0)); out.flush()
            val greet = ByteArray(2); inp.readFully(greet)
            if (greet[1].toInt() == 2) {
                val u = auth!!.first.toByteArray(); val p = auth.second.toByteArray()
                out.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p); out.flush()
                val r = ByteArray(2); inp.readFully(r)
                if (r[1].toInt() != 0) throw RuntimeException("proxy authentication failed")
            } else if (greet[1].toInt() != 0) throw RuntimeException("proxy refused the auth method")
            val host = "www.cloudflare.com"; val h = host.toByteArray()
            out.write(byteArrayOf(5, 1, 0, 3, h.size.toByte()) + h + byteArrayOf(0, 80)); out.flush()
            val head = ByteArray(4); inp.readFully(head)
            if (head[1].toInt() != 0) throw RuntimeException("proxy could not reach $host")
            when (head[3].toInt()) {
                1 -> inp.readFully(ByteArray(6))
                4 -> inp.readFully(ByteArray(18))
                3 -> inp.readFully(ByteArray(inp.readUnsignedByte() + 2))
            }
            out.write("GET /cdn-cgi/trace HTTP/1.1\r\nHost: $host\r\nUser-Agent: NilmahNet\r\nConnection: close\r\n\r\n".toByteArray()); out.flush()
            val body = inp.readBytes().toString(Charsets.UTF_8)
            val ip = Regex("(?m)^ip=(.+)$").find(body)?.groupValues?.get(1)?.trim()
            val loc = Regex("(?m)^loc=(.+)$").find(body)?.groupValues?.get(1)?.trim()
            return ip to loc
        }
    }
}
