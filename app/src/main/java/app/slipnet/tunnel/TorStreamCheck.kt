package app.slipnet.tunnel

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Post-bootstrap data check for Tor, through the same SOCKS5 port tun2socks
 * uses (TorSocksBridge): a TCP stream by hostname and a DNS lookup over the
 * FWD_UDP path hev uses for the TUN's DNS. No Android deps (JVM-testable).
 */
object TorStreamCheck {
    /** HTTP GET by hostname through SOCKS5 [host]:[port]; returns ms or throws. */
    fun http(host: String, port: Int, auth: Pair<String, String>?, timeoutMs: Int = 25_000): Long =
        app.slipnet.tunnel.finder.ProxyDelay.httpViaSocks(host, port, auth, "cp.cloudflare.com", "/generate_204", timeoutMs)

    /**
     * One A lookup for [name] over FWD_UDP (cmd 0x05) to 10.255.255.2:53, as hev
     * sends the TUN's DNS. Returns the number of A records; throws on no answer.
     */
    fun dns(host: String, port: Int, auth: Pair<String, String>?, name: String = "example.com", timeoutMs: Int = 25_000): Int {
        Socket().use { s ->
            s.soTimeout = timeoutMs
            s.connect(InetSocketAddress(host, port), 3000)
            val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
            socksGreet(o, i, auth)
            o.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0)); o.flush()
            val rep = ByteArray(10); i.readFully(rep)
            if (rep[1].toInt() != 0) throw RuntimeException("FWD_UDP refused (rep=${rep[1]})")
            val q = query(name, 0x5a5a, 1)
            val addr = byteArrayOf(1, 10, 255.toByte(), 255.toByte(), 2, 0, 53)
            o.write(byteArrayOf(((q.size shr 8) and 0xff).toByte(), (q.size and 0xff).toByte(), (3 + addr.size).toByte()) + addr + q)
            o.flush()
            val h = ByteArray(3); i.readFully(h)
            val len = ((h[0].toInt() and 0xff) shl 8) or (h[1].toInt() and 0xff)
            i.readFully(ByteArray((h[2].toInt() and 0xff) - 3))
            val resp = ByteArray(len); i.readFully(resp)
            val rcode = resp[3].toInt() and 0x0f
            val an = ((resp[6].toInt() and 0xff) shl 8) or (resp[7].toInt() and 0xff)
            if (rcode != 0 || an == 0) throw RuntimeException("DNS answer for $name empty (rcode=$rcode)")
            return an
        }
    }

    internal fun socksGreet(o: java.io.OutputStream, i: DataInputStream, auth: Pair<String, String>?) {
        val useAuth = auth != null && auth.first.isNotEmpty()
        o.write(if (useAuth) byteArrayOf(5, 1, 2) else byteArrayOf(5, 1, 0)); o.flush()
        val g = ByteArray(2); i.readFully(g)
        if (g[0].toInt() != 5) throw RuntimeException("not a SOCKS5 proxy")
        if (g[1].toInt() == 2 && auth != null) {
            val u = auth.first.toByteArray(); val p = auth.second.toByteArray()
            o.write(byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p); o.flush()
            val r = ByteArray(2); i.readFully(r)
            if (r[1].toInt() != 0) throw RuntimeException("local proxy auth rejected")
        } else if (g[1].toInt() != 0) throw RuntimeException("SOCKS5 method rejected")
    }

    /** DNS query bytes ([qtype] 1 = A, 28 = AAAA). */
    fun query(name: String, id: Int, qtype: Int): ByteArray {
        val b = ByteArrayOutputStream(); val d = DataOutputStream(b)
        d.writeShort(id); d.writeShort(0x0100); d.writeShort(1); d.writeShort(0); d.writeShort(0); d.writeShort(0)
        for (l in name.split('.')) { d.writeByte(l.length); d.write(l.toByteArray()) }
        d.writeByte(0); d.writeShort(qtype); d.writeShort(1)
        return b.toByteArray()
    }
}
