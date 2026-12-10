package app.slipnet.tunnel.govpn

import app.slipnet.tunnel.v2ray.V2rayNode
import com.google.gson.Gson
import java.util.Base64

/**
 * OpenVPN and L2TP/IPsec profiles (no Android deps; see [GoVpn] for the runtime).
 *
 * A profile is a [V2rayNode] with protocol [V2rayNode.PROTOCOL_OPENVPN] or
 * [V2rayNode.PROTOCOL_L2TP]; its [Options] live in customJson. address/port mirror
 * the server so lists and pings show it.
 */
object GoVpnConfig {
    data class Options(
        /** Full .ovpn text (OpenVPN only). */
        var ovpn: String = "",
        /** L2TP server host (OpenVPN reads its remotes from the .ovpn). */
        var server: String = "",
        /** IPsec pre-shared key (L2TP). VPN Gate uses "vpn". */
        var psk: String = "vpn",
        var username: String = "",
        var password: String = "",
        /** DNS servers used inside the tunnel, comma-separated. */
        var dns: String = "1.1.1.1,8.8.8.8",
        /** Country code from the scanner, for the label. */
        var country: String = "",
        /** Where it came from (e.g. VPN Gate host name). */
        var source: String = ""
    )

    private val gson = Gson()

    fun isGoVpn(node: V2rayNode) = node.protocol == V2rayNode.PROTOCOL_OPENVPN || node.protocol == V2rayNode.PROTOCOL_L2TP
    fun isOpenVpn(node: V2rayNode) = node.protocol == V2rayNode.PROTOCOL_OPENVPN

    fun options(node: V2rayNode): Options =
        try { gson.fromJson(node.customJson, Options::class.java) ?: Options() } catch (_: Exception) { Options() }

    fun toJson(o: Options): String = gson.toJson(o)

    /** Store [o] and keep address/port in step with the server. */
    fun withOptions(node: V2rayNode, o: Options): V2rayNode {
        val n = node.copy(customJson = toJson(o))
        if (node.protocol == V2rayNode.PROTOCOL_OPENVPN) {
            val r = firstRemote(o.ovpn)
            n.address = r?.first ?: ""; n.port = r?.second ?: 0
        } else {
            n.address = o.server.trim(); n.port = 500
        }
        return n
    }

    fun newOpenVpn(ovpn: String = "", remark: String = "OpenVPN", country: String = "", source: String = ""): V2rayNode =
        withOptions(V2rayNode(remark = remark, protocol = V2rayNode.PROTOCOL_OPENVPN, address = "", port = 0),
            Options(ovpn = ovpn, psk = "", country = country, source = source))

    fun newL2tp(server: String = "", remark: String = "L2TP/IPsec", psk: String = "vpn", user: String = "vpn", pass: String = "vpn",
                country: String = "", source: String = ""): V2rayNode =
        withOptions(V2rayNode(remark = remark, protocol = V2rayNode.PROTOCOL_L2TP, address = "", port = 0),
            Options(server = server, psk = psk, username = user, password = pass, country = country, source = source))

    /** True when [text] looks like an OpenVPN client config. */
    fun isOvpn(text: String): Boolean {
        val t = text.lowercase()
        return Regex("(?m)^\\s*remote\\s+\\S+").containsMatchIn(t) &&
            (t.contains("<ca>") || Regex("(?m)^\\s*ca\\s+\\S+").containsMatchIn(t)) &&
            (Regex("(?m)^\\s*client\\s*$").containsMatchIn(t) || t.contains("dev tun"))
    }

    /** (host, port, proto) of the first `remote` line. */
    fun firstRemote(ovpn: String): Pair<String, Int>? {
        var defPort = 1194
        Regex("(?m)^\\s*port\\s+(\\d+)").find(ovpn)?.let { defPort = it.groupValues[1].toInt() }
        val m = Regex("(?m)^\\s*remote\\s+(\\S+)(?:\\s+(\\d+))?").find(ovpn) ?: return null
        return m.groupValues[1] to (m.groupValues[2].toIntOrNull() ?: defPort)
    }

    fun transport(ovpn: String): String {
        Regex("(?m)^\\s*remote\\s+\\S+\\s+\\d+\\s+(udp|tcp)").find(ovpn.lowercase())?.let { return it.groupValues[1] }
        Regex("(?m)^\\s*proto\\s+(\\S+)").find(ovpn.lowercase())?.let { return if (it.groupValues[1].startsWith("tcp")) "tcp" else "udp" }
        return "udp"
    }

    fun needsUserPass(ovpn: String) = Regex("(?m)^\\s*auth-user-pass").containsMatchIn(ovpn)

    fun flag(cc: String): String {
        if (cc.length != 2 || !cc.all { it in 'A'..'Z' }) return ""
        return String(Character.toChars(0x1F1E6 + (cc[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (cc[1] - 'A')))
    }

    fun summary(node: V2rayNode): String {
        val o = options(node)
        val f = flag(o.country).let { if (it.isBlank()) "" else " · $it ${o.country}" }
        return if (isOpenVpn(node)) "OpenVPN · ${transport(o.ovpn)}$f" else "L2TP/IPsec$f"
    }

    fun validate(node: V2rayNode): String? {
        val o = options(node)
        return if (isOpenVpn(node)) {
            when {
                o.ovpn.isBlank() -> "Paste an OpenVPN (.ovpn) config or use the scanner"
                firstRemote(o.ovpn) == null -> "The .ovpn config has no 'remote' line"
                !o.ovpn.contains("<ca>") && !Regex("(?m)^\\s*ca\\s+").containsMatchIn(o.ovpn) -> "The .ovpn config has no CA certificate"
                Regex("(?m)^\\s*(ca|cert|key|tls-auth|tls-crypt)\\s+\\S+\\.(crt|pem|key)").containsMatchIn(o.ovpn) ->
                    "This .ovpn points to separate files; use a single-file config with inline <ca>/<cert>/<key>"
                else -> null
            }
        } else {
            when {
                o.server.isBlank() -> "Server address is required"
                o.psk.isBlank() -> "IPsec pre-shared key is required"
                o.username.isBlank() -> "Username is required"
                else -> null
            }
        }
    }

    /** One server row from a VPN Gate CSV list. */
    data class VpnGateServer(
        val hostName: String, val ip: String, val score: Long, val pingMs: Int, val speedBps: Long,
        val country: String, val countryCode: String, val sessions: Int, val ovpn: String
    )

    /** Parse VPN Gate's iphone API CSV (http://www.vpngate.net/api/iphone/). */
    fun parseVpnGate(csv: String): List<VpnGateServer> {
        val out = ArrayList<VpnGateServer>()
        for (raw in csv.lineSequence()) {
            val line = raw.trimEnd('\r')
            if (line.isBlank() || line.startsWith("*") || line.startsWith("#")) continue
            val f = line.split(',')
            if (f.size < 15) continue
            val ovpn = try { String(Base64.getMimeDecoder().decode(f.last().trim())) } catch (_: Exception) { "" }
            out += VpnGateServer(
                hostName = f[0], ip = f[1], score = f[2].toLongOrNull() ?: 0, pingMs = f[3].toIntOrNull() ?: 0,
                speedBps = f[4].toLongOrNull() ?: 0, country = f[5], countryCode = f[6],
                sessions = f[7].toIntOrNull() ?: 0, ovpn = ovpn
            )
        }
        return out.sortedByDescending { it.score }
    }

    const val VPNGATE_URL = "http://www.vpngate.net/api/iphone/"
}
