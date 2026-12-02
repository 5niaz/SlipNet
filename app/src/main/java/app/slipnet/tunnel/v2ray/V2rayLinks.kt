package app.slipnet.tunnel.v2ray

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.net.URLDecoder
import java.net.URLEncoder

/**
 * Share-link import/export in the formats v2rayNG and most panels use:
 * vmess://, vless://, trojan://, ss://, socks://, http://-style socks,
 * hysteria2:// (hy2://), wireguard://, plus base64 subscription bodies.
 */
object V2rayLinks {

    val SCHEMES = listOf(
        "vmess://", "vless://", "trojan://", "ss://", "socks://", "socks5://",
        "hysteria2://", "hy2://", "wireguard://", "wg://"
    , "aether://", "masque://")

    fun isShareLink(s: String): Boolean {
        val t = s.trim()
        return SCHEMES.any { t.startsWith(it, ignoreCase = true) }
    }

    /**
     * Extract share links from text: plain lines, or a base64 subscription body.
     */
    fun extractLinks(text: String): List<String> {
        val trimmed = text.trim()
        val direct = trimmed.lines().map { it.trim() }.filter { isShareLink(it) }
        if (direct.isNotEmpty()) return direct
        // Subscription bodies are base64 of newline-separated links.
        val decoded = B64.decodeToStringOrNull(trimmed.replace("\n", "").replace("\r", "")) ?: return emptyList()
        return decoded.lines().map { it.trim() }.filter { isShareLink(it) }
    }

    fun parse(link: String): V2rayNode? {
        val l = link.trim()
        return try {
            when {
                l.startsWith("vmess://", true) -> parseVmess(l)
                l.startsWith("vless://", true) -> parseStd(l, V2rayNode.PROTOCOL_VLESS)
                l.startsWith("trojan://", true) -> parseStd(l, V2rayNode.PROTOCOL_TROJAN)
                l.startsWith("ss://", true) -> parseSs(l)
                l.startsWith("socks://", true) || l.startsWith("socks5://", true) -> parseSocks(l)
                l.startsWith("hysteria2://", true) || l.startsWith("hy2://", true) -> parseHy2(l)
                l.startsWith("wireguard://", true) || l.startsWith("wg://", true) -> parseWg(l)
                l.startsWith("aether://", true) -> app.slipnet.tunnel.aether.AetherConfig.parseLink(l)
                l.startsWith("masque://", true) -> parseMasque(l)
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    // ---- helpers -------------------------------------------------------

    private fun dec(s: String): String = try { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") } catch (_: Exception) { s }
    private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    private class Parts(val user: String, val host: String, val port: Int, val q: Map<String, String>, val remark: String)

    private fun split(link: String): Parts {
        var rest = link.substringAfter("://")
        var remark = ""
        val hashIdx = rest.indexOf('#')
        if (hashIdx >= 0) {
            remark = dec(rest.substring(hashIdx + 1))
            rest = rest.substring(0, hashIdx)
        }
        var query = ""
        val qIdx = rest.indexOf('?')
        if (qIdx >= 0) {
            query = rest.substring(qIdx + 1)
            rest = rest.substring(0, qIdx)
        }
        rest = rest.trimEnd('/')
        val at = rest.lastIndexOf('@')
        val user = if (at >= 0) dec(rest.substring(0, at)) else ""
        val hp = if (at >= 0) rest.substring(at + 1) else rest
        val host: String
        val port: Int
        if (hp.startsWith("[")) {
            val close = hp.indexOf(']')
            host = hp.substring(1, close)
            port = hp.substring(close + 1).removePrefix(":").toIntOrNull() ?: 443
        } else {
            val c = hp.lastIndexOf(':')
            if (c > 0) {
                host = hp.substring(0, c)
                port = hp.substring(c + 1).toIntOrNull() ?: 443
            } else {
                host = hp
                port = 443
            }
        }
        val q = mutableMapOf<String, String>()
        if (query.isNotEmpty()) {
            query.split('&').forEach {
                val eq = it.indexOf('=')
                if (eq > 0) q[it.substring(0, eq)] = dec(it.substring(eq + 1))
                else if (it.isNotEmpty()) q[it] = ""
            }
        }
        return Parts(user, host, port, q, remark)
    }

    private fun normalizeNetwork(t: String?): String = when (t?.lowercase()) {
        null, "", "tcp", "raw" -> V2rayNode.NET_TCP
        "ws", "websocket" -> V2rayNode.NET_WS
        "grpc", "gun" -> V2rayNode.NET_GRPC
        "httpupgrade" -> V2rayNode.NET_HTTPUPGRADE
        "xhttp", "splithttp", "h2", "http" -> V2rayNode.NET_XHTTP
        "kcp", "mkcp" -> V2rayNode.NET_KCP
        else -> V2rayNode.NET_TCP
    }

    private fun applyStreamParams(n: V2rayNode, q: Map<String, String>) {
        n.network = normalizeNetwork(q["type"])
        n.headerType = q["headerType"] ?: "none"
        n.host = q["host"] ?: ""
        n.path = when (n.network) {
            V2rayNode.NET_GRPC -> q["serviceName"] ?: q["path"] ?: ""
            V2rayNode.NET_KCP -> q["seed"] ?: q["path"] ?: ""
            else -> q["path"] ?: ""
        }
        n.mode = when (n.network) {
            V2rayNode.NET_GRPC -> q["mode"] ?: "gun"
            V2rayNode.NET_XHTTP -> q["mode"] ?: "auto"
            else -> ""
        }
        if (n.network == V2rayNode.NET_GRPC && q["authority"] != null) n.host = q["authority"]!!
        n.extra = q["extra"] ?: ""
        n.security = when (q["security"]?.lowercase()) {
            "tls", "xtls" -> V2rayNode.SEC_TLS
            "reality" -> V2rayNode.SEC_REALITY
            else -> V2rayNode.SEC_NONE
        }
        n.sni = q["sni"] ?: q["peer"] ?: ""
        n.alpn = q["alpn"] ?: ""
        n.fingerprint = q["fp"] ?: n.fingerprint
        n.allowInsecure = q["allowInsecure"] == "1" || q["allowInsecure"] == "true" || q["insecure"] == "1"
        n.pinnedCertSha256 = q["pcs"] ?: ""
        n.verifyCertByName = q["vcn"] ?: ""
        n.publicKey = q["pbk"] ?: ""
        n.shortId = q["sid"] ?: ""
        n.spiderX = q["spx"] ?: ""
        n.flow = q["flow"] ?: ""
    }

    private fun parseStd(link: String, protocol: String): V2rayNode {
        val p = split(link)
        val n = V2rayNode(protocol = protocol, address = p.host, port = p.port, id = p.user, remark = p.remark)
        if (protocol == V2rayNode.PROTOCOL_TROJAN) n.security = V2rayNode.SEC_TLS
        applyStreamParams(n, p.q)
        if (protocol == V2rayNode.PROTOCOL_TROJAN && p.q["security"] == null) n.security = V2rayNode.SEC_TLS
        if (protocol == V2rayNode.PROTOCOL_VLESS) n.encryption = p.q["encryption"] ?: "none"
        return n
    }

    private fun parseVmess(link: String): V2rayNode? {
        val body = link.substringAfter("://").substringBefore('#')
        val json = B64.decodeToStringOrNull(body) ?: return null
        val o = JsonParser.parseString(json).asJsonObject
        fun s(k: String) = if (o.has(k) && !o.get(k).isJsonNull) o.get(k).asString else ""
        val n = V2rayNode(
            protocol = V2rayNode.PROTOCOL_VMESS,
            remark = s("ps"),
            address = s("add"),
            port = s("port").toIntOrNull() ?: 443,
            id = s("id"),
            alterId = s("aid").toIntOrNull() ?: 0,
            method = s("scy").ifBlank { "auto" }
        )
        n.network = normalizeNetwork(s("net"))
        n.headerType = s("type").ifBlank { "none" }
        n.host = s("host")
        n.path = s("path")
        if (n.network == V2rayNode.NET_GRPC) n.mode = if (s("type") == "multi") "multi" else "gun"
        if (n.network == V2rayNode.NET_GRPC) n.headerType = "none"
        if (n.network == V2rayNode.NET_XHTTP) n.mode = s("mode").ifBlank { "auto" }
        n.security = if (s("tls").equals("tls", true)) V2rayNode.SEC_TLS else V2rayNode.SEC_NONE
        n.sni = s("sni")
        n.alpn = s("alpn")
        n.fingerprint = s("fp")
        n.allowInsecure = s("allowInsecure") == "1" || s("allowInsecure") == "true"
        return n
    }

    private fun parseSs(link: String): V2rayNode? {
        var rest = link.substringAfter("://")
        var remark = ""
        if ('#' in rest) {
            remark = dec(rest.substringAfter('#'))
            rest = rest.substringBefore('#')
        }
        rest = rest.substringBefore('?').substringBefore("/?").trimEnd('/')
        val method: String
        val password: String
        val hostPort: String
        if ('@' in rest) {
            val userInfo = rest.substringBeforeLast('@')
            hostPort = rest.substringAfterLast('@')
            val decodedUser = if (':' in dec(userInfo)) dec(userInfo) else (B64.decodeToStringOrNull(dec(userInfo)) ?: return null)
            method = decodedUser.substringBefore(':')
            password = decodedUser.substringAfter(':')
        } else {
            val decoded = B64.decodeToStringOrNull(rest) ?: return null
            val ui = decoded.substringBeforeLast('@')
            hostPort = decoded.substringAfterLast('@')
            method = ui.substringBefore(':')
            password = ui.substringAfter(':')
        }
        val p = split("x://$hostPort")
        return V2rayNode(
            protocol = V2rayNode.PROTOCOL_SHADOWSOCKS, remark = remark,
            address = p.host, port = p.port, id = password, method = method
        )
    }

    private fun parseSocks(link: String): V2rayNode {
        val p = split(link)
        var user = ""
        var pass = ""
        if (p.user.isNotEmpty()) {
            val ui = if (':' in p.user) p.user else (B64.decodeToStringOrNull(p.user) ?: p.user)
            user = ui.substringBefore(':')
            pass = ui.substringAfter(':', "")
        }
        return V2rayNode(
            protocol = V2rayNode.PROTOCOL_SOCKS, remark = p.remark,
            address = p.host, port = p.port, username = user, password = pass
        )
    }

    private fun parseHy2(link: String): V2rayNode {
        val p = split(link)
        return V2rayNode(
            protocol = V2rayNode.PROTOCOL_HYSTERIA2, remark = p.remark,
            address = p.host, port = p.port, id = p.user,
            security = V2rayNode.SEC_TLS,
            sni = p.q["sni"] ?: "",
            alpn = p.q["alpn"] ?: "",
            fingerprint = "",
            allowInsecure = p.q["insecure"] == "1" || p.q["allowInsecure"] == "1",
            hyObfsPassword = if (p.q["obfs"] == "salamander") p.q["obfs-password"] ?: "" else "",
            pinnedCertSha256 = (p.q["pcs"] ?: p.q["pinSHA256"] ?: "").replace(":", ""),
            verifyCertByName = p.q["vcn"] ?: ""
        )
    }

    private fun parseWg(link: String): V2rayNode {
        val p = split(link)
        return V2rayNode(
            protocol = V2rayNode.PROTOCOL_WIREGUARD, remark = p.remark,
            address = p.host, port = p.port, id = p.user,
            wgPeerPublicKey = p.q["publickey"] ?: p.q["publicKey"] ?: "",
            wgPreSharedKey = p.q["presharedkey"] ?: p.q["preSharedKey"] ?: "",
            wgLocalAddress = p.q["address"] ?: "172.16.0.2/32",
            wgReserved = p.q["reserved"] ?: "",
            wgMtu = p.q["mtu"]?.toIntOrNull() ?: 1420
        )
    }

    /** Cloudflare's MASQUE endpoint key (the same for every WARP account). */
    const val CF_MASQUE_PUB = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w=="

    /**
     * masque:// links as V2Box / MahsaNG / the Masque-Generator write them:
     * masque://<private key>@host:port?publickey=..&alpn|transport=h2&sni=..&address=v4/32,v6/128#name
     */
    private fun parseMasque(l: String): V2rayNode? {
        val p = split(l)
        val priv = p.user.replace(Regex("-----(BEGIN|END)[^-]*-----|\\s"), "")
        if (priv.isBlank()) return null
        val addrs = (p.q["address"] ?: p.q["ip"] ?: "172.16.0.2/32").split(',').map { it.trim() }.filter { it.isNotBlank() }
        val v4 = addrs.firstOrNull { !it.contains(':') }?.substringBefore('/') ?: "172.16.0.2"
        val v6 = addrs.firstOrNull { it.contains(':') }?.substringBefore('/') ?: ""
        val acc = JsonObject().apply {
            addProperty("private_key", priv)
            addProperty("endpoint_pub_key", (p.q["publickey"] ?: p.q["publicKey"]).orEmpty().ifBlank { CF_MASQUE_PUB })
            addProperty("ipv4", v4); addProperty("ipv6", v6)
        }
        val mode = (p.q["transport"] ?: p.q["alpn"] ?: (if (p.q["h2"] == "1") "h2" else "h2")).lowercase()
        return V2rayNode(
            remark = p.remark.ifBlank { "MASQUE WARP" }, protocol = V2rayNode.PROTOCOL_MASQUE,
            address = p.host, port = if (p.port > 0) p.port else 443,
            mode = if (mode.contains("h3")) "h3" else "h2",
            sni = p.q["sni"].orEmpty().ifBlank { "consumer-masque.cloudflareclient.com" },
            fragmentEnabled = p.q["fragment"] == "1" || !p.q["wnoise"].isNullOrBlank(),
            customJson = acc.toString()
        )
    }

    // ---- export --------------------------------------------------------

    fun toLink(n: V2rayNode): String? {
        val hostPart = (if (n.address.contains(':')) "[${n.address}]" else n.address) + ":" + n.port
        val tag = if (n.remark.isNotBlank()) "#" + enc(n.remark) else ""
        fun stdQuery(): String {
            val q = linkedMapOf<String, String>()
            if (n.protocol == V2rayNode.PROTOCOL_VLESS) q["encryption"] = n.encryption.ifBlank { "none" }
            if (n.flow.isNotBlank()) q["flow"] = n.flow
            q["security"] = n.security
            if (n.sni.isNotBlank()) q["sni"] = n.sni
            if (n.alpn.isNotBlank()) q["alpn"] = n.alpn
            if (n.fingerprint.isNotBlank()) q["fp"] = n.fingerprint
            if (n.allowInsecure) q["allowInsecure"] = "1"
            if (n.pinnedCertSha256.isNotBlank()) q["pcs"] = n.pinnedCertSha256
            if (n.verifyCertByName.isNotBlank()) q["vcn"] = n.verifyCertByName
            if (n.security == V2rayNode.SEC_REALITY) {
                q["pbk"] = n.publicKey
                if (n.shortId.isNotBlank()) q["sid"] = n.shortId
                if (n.spiderX.isNotBlank()) q["spx"] = n.spiderX
            }
            q["type"] = n.network
            if (n.headerType.isNotBlank() && n.headerType != "none") q["headerType"] = n.headerType
            if (n.host.isNotBlank()) q["host"] = n.host
            when (n.network) {
                V2rayNode.NET_GRPC -> { q["serviceName"] = n.path; q["mode"] = n.mode.ifBlank { "gun" } }
                V2rayNode.NET_KCP -> if (n.path.isNotBlank()) q["seed"] = n.path
                else -> if (n.path.isNotBlank()) q["path"] = n.path
            }
            if (n.network == V2rayNode.NET_XHTTP) {
                q["mode"] = n.mode.ifBlank { "auto" }
                if (n.extra.isNotBlank()) q["extra"] = n.extra
            }
            return q.entries.joinToString("&") { "${it.key}=${enc(it.value)}" }
        }
        return when (n.protocol) {
            V2rayNode.PROTOCOL_VLESS -> "vless://${enc(n.id)}@$hostPart?${stdQuery()}$tag"
            V2rayNode.PROTOCOL_TROJAN -> "trojan://${enc(n.id)}@$hostPart?${stdQuery()}$tag"
            V2rayNode.PROTOCOL_VMESS -> {
                val o = JsonObject().apply {
                    addProperty("v", "2"); addProperty("ps", n.remark); addProperty("add", n.address)
                    addProperty("port", n.port.toString()); addProperty("id", n.id); addProperty("aid", n.alterId.toString())
                    addProperty("scy", n.method); addProperty("net", n.network)
                    addProperty("type", if (n.network == V2rayNode.NET_GRPC) n.mode.ifBlank { "gun" } else n.headerType)
                    addProperty("host", n.host); addProperty("path", n.path)
                    addProperty("tls", if (n.security == V2rayNode.SEC_TLS) "tls" else "")
                    addProperty("sni", n.sni); addProperty("alpn", n.alpn); addProperty("fp", n.fingerprint)
                }
                "vmess://" + B64.encode(o.toString().toByteArray(Charsets.UTF_8))
            }
            V2rayNode.PROTOCOL_SHADOWSOCKS ->
                "ss://" + B64.encode("${n.method}:${n.id}".toByteArray(Charsets.UTF_8), urlSafe = true, pad = false) + "@$hostPart$tag"
            V2rayNode.PROTOCOL_SOCKS -> {
                val ui = if (n.username.isNotBlank()) B64.encode("${n.username}:${n.password}".toByteArray(Charsets.UTF_8)) + "@" else ""
                "socks://$ui$hostPart$tag"
            }
            V2rayNode.PROTOCOL_HYSTERIA2 -> {
                val q = mutableListOf<String>()
                if (n.sni.isNotBlank()) q += "sni=${enc(n.sni)}"
                if (n.allowInsecure) q += "insecure=1"
                if (n.pinnedCertSha256.isNotBlank()) q += "pinSHA256=${enc(n.pinnedCertSha256)}"
                if (n.hyObfsPassword.isNotBlank()) { q += "obfs=salamander"; q += "obfs-password=${enc(n.hyObfsPassword)}" }
                "hysteria2://${enc(n.id)}@$hostPart" + (if (q.isEmpty()) "" else "?" + q.joinToString("&")) + tag
            }
            V2rayNode.PROTOCOL_AETHER -> app.slipnet.tunnel.aether.AetherConfig.toLink(n)
            V2rayNode.PROTOCOL_MASQUE -> {
                val acc = try { com.google.gson.JsonParser.parseString(n.customJson).asJsonObject } catch (_: Exception) { return null }
                fun f(k: String) = acc.get(k)?.takeIf { !it.isJsonNull }?.asString.orEmpty()
                val strip = { v: String -> v.replace(Regex("-----(BEGIN|END)[^-]*-----|\\s"), "") }
                val addr = listOfNotNull(f("ipv4").takeIf { it.isNotBlank() }?.let { if (it.contains('/')) it else "$it/32" },
                    f("ipv6").takeIf { it.isNotBlank() }?.let { if (it.contains('/')) it else "$it/128" }).joinToString(",")
                val q = listOf("publickey" to strip(f("endpoint_pub_key")), "security" to "tls", "alpn" to n.mode.ifBlank { "h2" },
                    "type" to "masque", "sni" to n.sni, "address" to addr) + (if (n.fragmentEnabled) listOf("fragment" to "1") else emptyList())
                "masque://${enc(strip(f("private_key")))}@$hostPart?" + q.joinToString("&") { "${it.first}=${enc(it.second)}" } + tag
            }
            V2rayNode.PROTOCOL_WIREGUARD -> {
                val q = mutableListOf("publickey=${enc(n.wgPeerPublicKey)}", "address=${enc(n.wgLocalAddress)}", "mtu=${n.wgMtu}")
                if (n.wgPreSharedKey.isNotBlank()) q += "presharedkey=${enc(n.wgPreSharedKey)}"
                if (n.wgReserved.isNotBlank()) q += "reserved=${enc(n.wgReserved)}"
                "wireguard://${enc(n.id)}@$hostPart?" + q.joinToString("&") + tag
            }
            else -> null
        }
    }
}

/** Tiny base64 (std + url-safe, padding optional) usable on API 24 and plain JVM. */
object B64 {
    private const val STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    fun encode(data: ByteArray, urlSafe: Boolean = false, pad: Boolean = true): String {
        val tbl = if (urlSafe) URL else STD
        val sb = StringBuilder()
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xff
            val b1 = if (i + 1 < data.size) data[i + 1].toInt() and 0xff else -1
            val b2 = if (i + 2 < data.size) data[i + 2].toInt() and 0xff else -1
            sb.append(tbl[b0 shr 2])
            sb.append(tbl[((b0 and 3) shl 4) or (if (b1 >= 0) b1 shr 4 else 0)])
            if (b1 >= 0) sb.append(tbl[((b1 and 15) shl 2) or (if (b2 >= 0) b2 shr 6 else 0)]) else if (pad) sb.append('=')
            if (b2 >= 0) sb.append(tbl[b2 and 63]) else if (pad) sb.append('=')
            i += 3
        }
        return sb.toString()
    }

    fun decode(s: String): ByteArray? {
        val clean = s.trim().trimEnd('=').filterNot { it.isWhitespace() }
        val out = java.io.ByteArrayOutputStream()
        var buf = 0
        var bits = 0
        for (c in clean) {
            val v = when (c) {
                in 'A'..'Z' -> c - 'A'
                in 'a'..'z' -> c - 'a' + 26
                in '0'..'9' -> c - '0' + 52
                '+', '-' -> 62
                '/', '_' -> 63
                else -> return null
            }
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write((buf shr bits) and 0xff)
            }
        }
        return out.toByteArray()
    }

    fun decodeToStringOrNull(s: String): String? {
        val bytes = decode(s) ?: return null
        val str = String(bytes, Charsets.UTF_8)
        return if (str.contains('\uFFFD')) null else str
    }
}
