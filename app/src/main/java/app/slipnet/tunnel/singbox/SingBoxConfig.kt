package app.slipnet.tunnel.singbox

import app.slipnet.tunnel.v2ray.V2rayNode
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

/**
 * sing-box core profiles (SagerNet/sing-box, GPL-3.0). No Android deps; see [SingBox] for the runtime.
 *
 * A sing-box profile is a [V2rayNode] with protocol [V2rayNode.PROTOCOL_SINGBOX] whose
 * [V2rayNode.customJson] holds [Options]: the source (a sing-box JSON config or
 * outbound list, share links, a base64 subscription, or a subscription URL) and
 * how to pick an outbound (fastest by URL test, or one fixed tag).
 *
 * At connect the outbounds (and WireGuard endpoints) of the source are wrapped in a
 * small generated config: a local mixed SOCKS/HTTP inbound, an optional urltest
 * group, and an optional SOCKS "chain-upstream" outbound as the detour of every
 * proxy when the profile runs behind another chain layer.
 */
object SingBoxConfig {

    const val MODE_AUTO = "urltest"
    const val MODE_SELECT = "select"
    val MODES = listOf(MODE_AUTO, MODE_SELECT)
    const val AUTO_TAG = "auto"
    const val UPSTREAM_TAG = "chain-upstream"
    const val TEST_URL = "https://cp.cloudflare.com/generate_204"

    fun modeLabel(m: String) = if (m == MODE_SELECT) "One outbound (by name)" else "Auto (fastest)"

    /** Outbound types that carry traffic to a server (groups, direct, block, dns excluded). */
    val PROXY_TYPES = setOf(
        "socks", "http", "shadowsocks", "vmess", "trojan", "naive", "wireguard", "hysteria", "shadowtls",
        "vless", "tuic", "hysteria2", "anytls", "tor", "ssh", "openvpn", "openconnect"
    )
    /** Link schemes this parser turns into sing-box outbounds. */
    val SCHEMES = listOf(
        "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "hysteria", "tuic", "anytls", "socks", "socks5", "http", "https"
    )

    data class Options(
        var url: String = "",
        var content: String = "",
        var updatedAt: Long = 0,
        var mode: String = MODE_AUTO,
        var select: String = "",
        var userAgent: String = "sing-box"
    )

    data class Upstream(val host: String, val port: Int, val username: String? = null, val password: String? = null)

    data class Entry(val tag: String, val type: String, val server: String)

    fun options(node: V2rayNode): Options =
        try { JSONObject(node.customJson).let { j ->
            Options(
                url = j.optString("url"), content = j.optString("content"), updatedAt = j.optLong("updatedAt"),
                mode = j.optString("mode", MODE_AUTO).ifBlank { MODE_AUTO }, select = j.optString("select"),
                userAgent = j.optString("userAgent").ifBlank { "sing-box" }
            )
        } } catch (_: Exception) { Options() }

    fun toJson(o: Options): String = JSONObject()
        .put("url", o.url).put("content", o.content).put("updatedAt", o.updatedAt)
        .put("mode", o.mode).put("select", o.select).put("userAgent", o.userAgent).toString()

    fun withOptions(node: V2rayNode, o: Options): V2rayNode = node.copy(customJson = toJson(o))

    fun newNode(remark: String = "sing-box", o: Options = Options()): V2rayNode =
        V2rayNode(remark = remark, protocol = V2rayNode.PROTOCOL_SINGBOX, address = "", port = 0, customJson = toJson(o))

    fun summary(node: V2rayNode): String {
        val o = options(node)
        val list = try { parse(o.content).first } catch (_: Exception) { emptyList() }
        val src = if (o.url.isNotBlank()) "subscription"
            else if (list.size == 1) list[0].optString("type") else "${list.size} outbounds"
        val pick = if (o.mode == MODE_SELECT && o.select.isNotBlank()) o.select else if (list.size > 1) "Auto" else ""
        return listOf("sing-box", src, pick).filter { it.isNotBlank() }.joinToString(" · ")
    }

    fun validate(node: V2rayNode): String? {
        val o = options(node)
        if (o.url.isBlank() && o.content.isBlank()) return "Paste a sing-box config or share links, or set a subscription URL"
        if (o.url.isNotBlank() && !(o.url.startsWith("http://") || o.url.startsWith("https://"))) return "Subscription URL must start with http:// or https://"
        if (o.url.isBlank()) {
            val (list, errors) = try { parse(o.content) } catch (e: Exception) { return "Invalid config: ${e.message}" }
            if (list.isEmpty()) return "No usable outbounds" + (errors.firstOrNull()?.let { ": $it" } ?: "")
            if (o.mode == MODE_SELECT && o.select.isNotBlank() && list.none { it.optString("tag") == o.select }) return "\"${o.select}\" is not in this config"
        }
        return null
    }

    /** True when [text] is a sing-box JSON (outbounds with "type", or a single outbound). */
    fun isSingBoxJson(text: String): Boolean {
        val t = text.trim()
        if (!t.startsWith("{") && !t.startsWith("[")) return false
        return try {
            if (t.startsWith("[")) {
                val a = JSONArray(t); a.length() > 0 && a.optJSONObject(0)?.has("type") == true
            } else {
                val j = JSONObject(t)
                if (j.has("type") && j.has("server")) true
                else {
                    val outs = j.optJSONArray("outbounds") ?: j.optJSONArray("endpoints") ?: return false
                    (0 until outs.length()).any { outs.optJSONObject(it)?.has("type") == true } &&
                        (0 until outs.length()).none { outs.optJSONObject(it)?.has("protocol") == true }
                }
            }
        } catch (_: Exception) { false }
    }

    /** True for share links only sing-box (not Xray) can run here. */
    fun isSingBoxOnlyLink(line: String): Boolean {
        val s = line.trim().substringBefore("://").lowercase()
        return s == "tuic" || s == "anytls" || s == "hysteria"
    }

    fun entries(content: String): List<Entry> = try {
        parse(content).first.map { Entry(it.optString("tag"), it.optString("type"), it.optString("server")) }
    } catch (_: Exception) { emptyList() }

    /**
     * Outbounds (and WireGuard endpoints) from a source, with unique tags, plus
     * per-item errors for links that could not be read.
     */
    fun parse(content: String): Pair<List<JSONObject>, List<String>> {
        val text = content.trim()
        val out = mutableListOf<JSONObject>()
        val errors = mutableListOf<String>()
        if (text.startsWith("{") || text.startsWith("[")) {
            val items = mutableListOf<JSONObject>()
            if (text.startsWith("[")) {
                val a = JSONArray(text); for (i in 0 until a.length()) a.optJSONObject(i)?.let { items += it }
            } else {
                val j = JSONObject(text)
                if (j.has("type") && !j.has("outbounds")) items += j
                else {
                    j.optJSONArray("outbounds")?.let { a -> for (i in 0 until a.length()) a.optJSONObject(i)?.let { items += it } }
                    j.optJSONArray("endpoints")?.let { a -> for (i in 0 until a.length()) a.optJSONObject(i)?.let { items += it.put("_endpoint", true) } }
                }
            }
            for (o in items) if (o.optString("type") in PROXY_TYPES) out += o
        } else {
            val lines = expandLines(text)
            for (l in lines) {
                try { fromLink(l)?.let { out += it } ?: errors.add("unsupported: ${l.take(30)}") }
                catch (e: Exception) { errors.add("${l.substringBefore("://")}: ${e.message}") }
            }
        }
        // unique, non-empty tags
        val used = mutableSetOf<String>()
        for ((i, o) in out.withIndex()) {
            var tag = o.optString("tag").ifBlank { "${o.optString("type")}-${i + 1}" }
            if (tag in setOf(AUTO_TAG, UPSTREAM_TAG, "direct", "in")) tag = "$tag-$i"
            var t = tag; var n = 2
            while (t in used) { t = "$tag ($n)"; n++ }
            used += t; o.put("tag", t)
        }
        return out to errors
    }

    private fun expandLines(text: String): List<String> {
        if (text.contains("://")) return text.lines().map { it.trim() }.filter { it.contains("://") }
        val dec = b64(text.replace("\\s".toRegex(), "")) ?: return emptyList()
        return dec.lines().map { it.trim() }.filter { it.contains("://") }
    }

    private fun b64(s: String): String? = try {
        val t = s.trim().replace('-', '+').replace('_', '/')
        val p = t + "=".repeat((4 - t.length % 4) % 4)
        String(java.util.Base64.getDecoder().decode(p), Charsets.UTF_8)
    } catch (_: Exception) { null }

    private fun dec(s: String?): String = try { URLDecoder.decode(s ?: "", "UTF-8") } catch (_: Exception) { s ?: "" }

    private fun query(q: String?): Map<String, String> =
        (q ?: "").split('&').filter { it.contains('=') || it.isNotBlank() }.associate {
            dec(it.substringBefore('=')).lowercase() to dec(it.substringAfter('=', ""))
        }

    private class Parts(val user: String, val host: String, val port: Int, val q: Map<String, String>, val name: String)

    private fun parts(link: String, defPort: Int = 443): Parts {
        val noFrag = link.substringBefore('#')
        val name = dec(link.substringAfter('#', ""))
        val rest = noFrag.substringAfter("://")
        val authority = rest.substringBefore('?').substringBefore('/')
        val q = query(rest.substringAfter('?', ""))
        val user = if (authority.contains('@')) dec(authority.substringBeforeLast('@')) else ""
        val hp = authority.substringAfterLast('@')
        val (host, port) = if (hp.startsWith("[")) {
            hp.substringAfter('[').substringBefore(']') to (hp.substringAfter("]:", "").toIntOrNull() ?: defPort)
        } else if (hp.count { it == ':' } == 1) {
            hp.substringBefore(':') to (hp.substringAfter(':').substringBefore(',').toIntOrNull() ?: defPort)
        } else hp to defPort
        if (host.isBlank()) throw IllegalArgumentException("no server")
        return Parts(user, host, port, q, name)
    }

    private fun bool(v: String?) = v == "1" || v.equals("true", true)

    private fun alpn(v: String?): JSONArray? = v?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
        ?.takeIf { it.isNotEmpty() }?.let { JSONArray(it) }

    private fun tls(q: Map<String, String>, host: String, forced: Boolean): JSONObject? {
        val sec = q["security"] ?: ""
        val on = forced || sec == "tls" || sec == "reality" || sec == "xtls"
        if (!on) return null
        val t = JSONObject().put("enabled", true)
        val sni = q["sni"] ?: q["peer"] ?: q["servername"] ?: ""
        t.put("server_name", sni.ifBlank { host })
        if (bool(q["allowinsecure"]) || bool(q["insecure"]) || bool(q["allow_insecure"]) || bool(q["skip-cert-verify"])) t.put("insecure", true)
        alpn(q["alpn"])?.let { t.put("alpn", it) }
        val fp = q["fp"] ?: ""
        if (fp.isNotBlank() && fp != "none") t.put("utls", JSONObject().put("enabled", true).put("fingerprint", if (fp == "random" || fp == "randomized") "randomized" else fp))
        if (sec == "reality") {
            t.put("reality", JSONObject().put("enabled", true).put("public_key", q["pbk"] ?: "").put("short_id", q["sid"] ?: ""))
            if (!t.has("utls")) t.put("utls", JSONObject().put("enabled", true).put("fingerprint", "chrome"))
        }
        return t
    }

    private fun transport(net: String, q: Map<String, String>, path: String?, host: String?): JSONObject? {
        return when (net) {
            "", "tcp", "raw" -> {
                if (q["headertype"] == "http") JSONObject().put("type", "http").apply {
                    if (!host.isNullOrBlank()) put("host", JSONArray(host.split(',').map { it.trim() }))
                    if (!path.isNullOrBlank()) put("path", path)
                    put("method", "GET")
                } else null
            }
            "ws", "websocket" -> JSONObject().put("type", "ws").apply {
                var p = path ?: "/"
                val ed = Regex("[?&]ed=(\\d+)").find(p)
                // Xray "?ed=" early data: dropped (plain WebSocket works with every server;
                // sing-box early data stalled against servers in tests)
                if (ed != null) p = p.replace(Regex("[?&]ed=\\d+"), "")
                put("path", p.ifBlank { "/" })
                if (!host.isNullOrBlank()) put("headers", JSONObject().put("Host", host))
            }
            "grpc" -> JSONObject().put("type", "grpc").put("service_name", q["servicename"] ?: path?.trim('/') ?: "")
            "httpupgrade" -> JSONObject().put("type", "httpupgrade").put("path", path ?: "/").apply { if (!host.isNullOrBlank()) put("host", host) }
            "h2", "http" -> JSONObject().put("type", "http").put("path", path ?: "/").apply {
                if (!host.isNullOrBlank()) put("host", JSONArray(host.split(',').map { it.trim() }))
            }
            "quic" -> JSONObject().put("type", "quic")
            "xhttp", "splithttp" -> throw IllegalArgumentException("XHTTP is Xray-only; use a V2Ray profile")
            "kcp", "mkcp" -> throw IllegalArgumentException("mKCP is Xray-only; use a V2Ray profile")
            else -> throw IllegalArgumentException("transport $net not supported by sing-box")
        }
    }

    /** One share link as a sing-box outbound, or null for an unknown scheme. */
    fun fromLink(link: String): JSONObject? {
        val scheme = link.substringBefore("://").lowercase()
        return when (scheme) {
            "vless" -> { val p = parts(link)
                JSONObject().put("type", "vless").put("tag", p.name).put("server", p.host).put("server_port", p.port)
                    .put("uuid", p.user).apply {
                        p.q["flow"]?.takeIf { it.isNotBlank() }?.let { put("flow", it.removeSuffix("-udp443")) }
                        tls(p.q, p.host, false)?.let { put("tls", it) }
                        transport(p.q["type"] ?: "tcp", p.q, p.q["path"], p.q["host"])?.let { put("transport", it) }
                        put("packet_encoding", p.q["packetencoding"]?.takeIf { it.isNotBlank() && it != "none" } ?: "xudp")
                    }
            }
            "vmess" -> {
                val body = link.substringAfter("://").substringBefore('#')
                val js = b64(body)?.takeIf { it.trim().startsWith("{") }
                if (js != null) {
                    val j = JSONObject(js)
                    val q = mutableMapOf<String, String>()
                    q["security"] = if (j.optString("tls") == "tls") "tls" else ""
                    j.optString("sni").takeIf { it.isNotBlank() }?.let { q["sni"] = it }
                    j.optString("alpn").takeIf { it.isNotBlank() }?.let { q["alpn"] = it }
                    j.optString("fp").takeIf { it.isNotBlank() }?.let { q["fp"] = it }
                    if (j.optString("type") == "http") q["headertype"] = "http"
                    j.optString("allowInsecure").let { if (bool(it)) q["allowinsecure"] = "1" }
                    val host = j.optString("add")
                    val net = j.optString("net").ifBlank { "tcp" }
                    if (net == "grpc") q["servicename"] = j.optString("path")
                    JSONObject().put("type", "vmess").put("tag", j.optString("ps")).put("server", host)
                        .put("server_port", j.optString("port").toIntOrNull() ?: j.optInt("port", 443))
                        .put("uuid", j.optString("id")).put("alter_id", j.optString("aid").toIntOrNull() ?: 0)
                        .put("security", j.optString("scy").ifBlank { "auto" }).put("packet_encoding", "xudp").apply {
                            tls(q, j.optString("host").ifBlank { host }.let { h -> if (q["sni"] == null && j.optString("host").isNotBlank() && net in setOf("ws", "h2", "http", "httpupgrade")) h else host }, false)?.let { put("tls", it) }
                            transport(net, q, j.optString("path"), j.optString("host"))?.let { put("transport", it) }
                        }
                } else {
                    val p = parts(link)
                    JSONObject().put("type", "vmess").put("tag", p.name).put("server", p.host).put("server_port", p.port)
                        .put("uuid", p.user).put("security", p.q["encryption"] ?: "auto").apply {
                            tls(p.q, p.host, false)?.let { put("tls", it) }
                            transport(p.q["type"] ?: "tcp", p.q, p.q["path"], p.q["host"])?.let { put("transport", it) }
                        }
                }
            }
            "trojan" -> { val p = parts(link)
                JSONObject().put("type", "trojan").put("tag", p.name).put("server", p.host).put("server_port", p.port)
                    .put("password", p.user).apply {
                        tls(p.q, p.host, p.q["security"] != "none")?.let { put("tls", it) }
                        transport(p.q["type"] ?: "tcp", p.q, p.q["path"], p.q["host"])?.let { put("transport", it) }
                    }
            }
            "ss" -> {
                val raw = link.substringAfter("://")
                val name = dec(raw.substringAfter('#', ""))
                var body = raw.substringBefore('#')
                val plugin = query(body.substringAfter('?', ""))["plugin"]
                body = body.substringBefore('?').trimEnd('/')
                val (userinfo, hostport) = if (body.contains('@')) body.substringBeforeLast('@') to body.substringAfterLast('@')
                    else (b64(body) ?: throw IllegalArgumentException("bad ss link")).let { it.substringBeforeLast('@') to it.substringAfterLast('@') }
                val ui = if (userinfo.contains(':')) dec(userinfo) else (b64(dec(userinfo)) ?: dec(userinfo))
                val method = ui.substringBefore(':'); val pw = ui.substringAfter(':')
                val p = parts("x://u@$hostport", 8388)
                JSONObject().put("type", "shadowsocks").put("tag", name).put("server", p.host).put("server_port", p.port)
                    .put("method", method).put("password", pw).apply {
                        if (!plugin.isNullOrBlank()) {
                            put("plugin", plugin.substringBefore(';').let { if (it == "simple-obfs") "obfs-local" else it })
                            put("plugin_opts", plugin.substringAfter(';', ""))
                        }
                    }
            }
            "hysteria2", "hy2" -> { val p = parts(link)
                JSONObject().put("type", "hysteria2").put("tag", p.name).put("server", p.host).put("server_port", p.port)
                    .put("password", p.user).apply {
                        p.q["mport"]?.takeIf { it.isNotBlank() }?.let { put("server_ports", JSONArray(it.split(',').map { r -> r.replace('-', ':') })) }
                        if (p.q["obfs"] == "salamander") put("obfs", JSONObject().put("type", "salamander").put("password", p.q["obfs-password"] ?: ""))
                        put("tls", tls(p.q, p.host, true)!!.apply { if (!has("alpn")) put("alpn", JSONArray(listOf("h3"))) })
                    }
            }
            "hysteria" -> { val p = parts(link)
                JSONObject().put("type", "hysteria").put("tag", p.name).put("server", p.host).put("server_port", p.port).apply {
                    p.q["auth"]?.let { put("auth_str", it) }
                    put("up_mbps", p.q["upmbps"]?.toIntOrNull() ?: 50); put("down_mbps", p.q["downmbps"]?.toIntOrNull() ?: 100)
                    p.q["obfsparam"]?.takeIf { it.isNotBlank() }?.let { put("obfs", it) }
                    val q = p.q.toMutableMap(); if (q["alpn"].isNullOrBlank()) q["alpn"] = "hysteria"
                    put("tls", tls(q, p.host, true))
                }
            }
            "tuic" -> { val p = parts(link)
                JSONObject().put("type", "tuic").put("tag", p.name).put("server", p.host).put("server_port", p.port)
                    .put("uuid", p.user.substringBefore(':')).put("password", p.user.substringAfter(':', "")).apply {
                        p.q["congestion_control"]?.let { put("congestion_control", it) }
                        p.q["udp_relay_mode"]?.let { put("udp_relay_mode", it) }
                        val q = p.q.toMutableMap(); if (q["alpn"].isNullOrBlank()) q["alpn"] = "h3"
                        put("tls", tls(q, p.host, true)!!.apply { if (bool(p.q["disable_sni"])) put("disable_sni", true) })
                    }
            }
            "anytls" -> { val p = parts(link)
                JSONObject().put("type", "anytls").put("tag", p.name).put("server", p.host).put("server_port", p.port)
                    .put("password", p.user).put("tls", tls(p.q, p.host, true))
            }
            "socks", "socks5" -> { val p = parts(link, 1080)
                JSONObject().put("type", "socks").put("tag", p.name).put("server", p.host).put("server_port", p.port).apply {
                    val ui = if (p.user.contains(':')) p.user else b64(p.user) ?: p.user
                    if (ui.isNotBlank()) { put("username", ui.substringBefore(':')); put("password", ui.substringAfter(':', "")) }
                }
            }
            "http", "https" -> { val p = parts(link, if (scheme == "https") 443 else 8080)
                JSONObject().put("type", "http").put("tag", p.name).put("server", p.host).put("server_port", p.port).apply {
                    if (p.user.isNotBlank()) { put("username", p.user.substringBefore(':')); put("password", p.user.substringAfter(':', "")) }
                    if (scheme == "https") put("tls", JSONObject().put("enabled", true).put("server_name", p.q["sni"] ?: p.host))
                }
            }
            else -> null
        }?.also { if (it.optString("server").isBlank()) throw IllegalArgumentException("no server") }
    }

    /**
     * Full runtime config: a mixed inbound on [listenHost]:[listenPort], the
     * source's outbounds, an urltest group when there are several, and the
     * chain upstream as every proxy's detour.
     */
    /**
     * Settings → Routing & DNS for sing-box: sniff, fake IP, and route rules in
     * the Xray order (custom block, custom proxy, custom direct, predefined
     * direct). sing-box 1.12+ has no geosite/geoip database: geoip:private maps
     * to ip_is_private, geosite:category-ir / geoip:ir to the bundled Iran lists,
     * other geo codes and "Block ads" are skipped with a log line.
     */
    private fun applyRouting(
        cfg: JSONObject, r: app.slipnet.domain.model.RoutingOptions, proxyTag: String,
        iran: Pair<List<String>, List<String>>?, warn: (String) -> Unit
    ) {
        val route = cfg.getJSONObject("route")
        val rules = route.getJSONArray("rules")
        val added = JSONArray()
        fun emit(list: List<app.slipnet.domain.model.RouteRule>, action: JSONObject.() -> Unit) {
            val m = linkedMapOf<String, JSONArray>()
            var private = false; var ir = false
            for (x in list) when (x.type) {
                app.slipnet.domain.model.RouteRule.Type.DOMAIN -> m.getOrPut("domain_suffix") { JSONArray() }.put(x.value)
                app.slipnet.domain.model.RouteRule.Type.FULL -> m.getOrPut("domain") { JSONArray() }.put(x.value)
                app.slipnet.domain.model.RouteRule.Type.KEYWORD -> m.getOrPut("domain_keyword") { JSONArray() }.put(x.value)
                app.slipnet.domain.model.RouteRule.Type.REGEXP -> m.getOrPut("domain_regex") { JSONArray() }.put(x.value)
                app.slipnet.domain.model.RouteRule.Type.CIDR -> m.getOrPut("ip_cidr") { JSONArray() }.put(x.value)
                app.slipnet.domain.model.RouteRule.Type.GEOIP -> when (x.value) {
                    "private" -> private = true
                    "ir" -> if (iran != null) ir = true else warn("Rule \"$x\" skipped: Iran list not loaded")
                    else -> warn("Rule \"$x\" skipped: sing-box has no geoip database")
                }
                app.slipnet.domain.model.RouteRule.Type.GEOSITE -> when (x.value) {
                    "private" -> private = true
                    "category-ir" -> if (iran != null) ir = true else warn("Rule \"$x\" skipped: Iran list not loaded")
                    else -> warn("Rule \"$x\" skipped: sing-box has no geosite database")
                }
            }
            // domain and IP matchers in separate rules, so they never AND together
            val dm = m.filterKeys { it != "ip_cidr" }
            if (dm.isNotEmpty()) added.put(JSONObject().apply { dm.forEach { (k, v) -> put(k, v) }; action() })
            m["ip_cidr"]?.let { added.put(JSONObject().put("ip_cidr", it).apply { action() }) }
            if (private) added.put(JSONObject().put("ip_is_private", true).apply { action() })
            if (ir && iran != null) {
                if (iran.first.isNotEmpty()) added.put(JSONObject().put("domain_suffix", JSONArray(iran.first)).apply { action() })
                if (iran.second.isNotEmpty()) added.put(JSONObject().put("ip_cidr", JSONArray(iran.second)).apply { action() })
            }
        }
        fun parse(lines: List<String>): List<app.slipnet.domain.model.RouteRule> {
            val (good, bad) = app.slipnet.domain.model.RouteRules.parseAll(lines)
            bad.forEach { warn("Rule skipped: $it") }
            return good
        }
        val direct: JSONObject.() -> Unit = { put("action", "route"); put("outbound", "direct") }
        emit(parse(r.customBlock)) { put("action", "reject") }
        emit(parse(r.customProxy)) { put("action", "route"); put("outbound", proxyTag) }
        emit(parse(r.customDirect), direct)
        if (r.blockAds) warn("Block ads skipped: sing-box has no geosite database")
        val pre = mutableListOf<app.slipnet.domain.model.RouteRule>()
        if (r.bypassLan) pre += app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.GEOIP, "private")
        if (r.bypassIran) {
            pre += app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.DOMAIN, "ir")
            pre += app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.GEOSITE, "category-ir")
        }
        emit(pre, direct)

        val needSniff = r.effectiveSniffing && (added.length() > 0 || r.fakeDns)
        val newRules = JSONArray()
        // sniff first so domain rules see the sniffed name; DNS hijack stays next.
        if (needSniff) newRules.put(JSONObject().put("inbound", JSONArray().put("in")).put("action", "sniff"))
        for (i in 0 until rules.length()) newRules.put(rules.get(i))
        for (i in 0 until added.length()) newRules.put(added.get(i))
        route.put("rules", newRules)

        if (r.fakeDns) {
            val dns = cfg.getJSONObject("dns")
            dns.getJSONArray("servers").put(JSONObject().put("type", "fakeip").put("tag", "fakeip")
                .put("inet4_range", app.slipnet.domain.model.RoutingOptions.FAKE_POOL_V4).apply {
                    if (r.ipv6Enabled) put("inet6_range", app.slipnet.domain.model.RoutingOptions.FAKE_POOL_V6)
                })
            dns.put("rules", JSONArray().put(JSONObject()
                .put("query_type", JSONArray(if (r.ipv6Enabled) listOf("A", "AAAA") else listOf("A")))
                .put("server", "fakeip")))
        }
    }

    fun buildRuntime(
        o: Options, content: String, listenHost: String, listenPort: Int,
        controllerPort: Int, secret: String, upstream: Upstream?, dns: List<String>,
        logLevel: String = "warn", only: String? = null,
        /** Settings → Routing & DNS (null = everything to the proxy, as before). */
        routing: app.slipnet.domain.model.RoutingOptions? = null,
        /** Iran lists (domains, CIDRs) from assets/geo for the "Bypass Iran" preset and geosite:category-ir / geoip:ir. */
        iran: Pair<List<String>, List<String>>? = null,
        warn: (String) -> Unit = {}
    ): String {
        val (items, errors) = parse(content)
        val list = if (only != null) items.filter { it.optString("tag") == only } else items
        if (list.isEmpty()) throw IllegalArgumentException("No usable outbounds" + (errors.firstOrNull()?.let { ": $it" } ?: ""))
        val tags = list.map { it.optString("tag") }
        val outbounds = JSONArray(); val endpoints = JSONArray()
        for (src in list) {
            val ob = JSONObject(src.toString())
            val isEp = ob.optBoolean("_endpoint"); ob.remove("_endpoint")
            // references to the source's own DNS servers / groups do not exist here
            ob.remove("domain_resolver")
            if (ob.has("detour") && ob.optString("detour") !in tags) ob.remove("detour")
            if (upstream != null && !ob.has("detour")) ob.put("detour", UPSTREAM_TAG)
            if (isEp) endpoints.put(ob) else outbounds.put(ob)
        }
        val final = if (list.size == 1) tags[0]
            else if (o.mode == MODE_SELECT && o.select in tags) o.select
            else AUTO_TAG
        if (list.size > 1) outbounds.put(JSONObject().put("type", "urltest").put("tag", AUTO_TAG)
            .put("outbounds", JSONArray(tags)).put("url", TEST_URL).put("interval", "3m").put("tolerance", 80))
        if (upstream != null) outbounds.put(JSONObject().put("type", "socks").put("tag", UPSTREAM_TAG)
            .put("server", upstream.host).put("server_port", upstream.port).put("version", "5").apply {
                if (!upstream.username.isNullOrBlank()) { put("username", upstream.username); put("password", upstream.password ?: "") }
            })
        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
        val dnsServer = dns.firstOrNull { it.isNotBlank() } ?: "1.1.1.1"
        val dnsObj = if (upstream != null)
            // behind another layer: resolve server names over TCP through it
            JSONObject().put("type", "tcp").put("tag", "resolver").put("server", "1.1.1.1").put("detour", UPSTREAM_TAG)
        else JSONObject().put("type", "udp").put("tag", "resolver").put("server", dnsServer)
        // DNS from tun2socks (UDP/53 to the VPN's DNS IP) is answered by sing-box's own DNS
        // over TCP through the selected outbound, so it works when the server has UDP off
        // and never goes to a local/ISP resolver.
        val tunnelDnsServer = routing?.vpnDns?.firstOrNull { !it.contains(':') } ?: "1.1.1.1"
        val tunnelDns = JSONObject().put("type", "tcp").put("tag", "tunnel-dns").put("server", tunnelDnsServer).put("detour", final)
        val cfg = JSONObject()
            .put("log", JSONObject().put("level", logLevel).put("timestamp", false))
            .put("dns", JSONObject().put("servers", JSONArray().put(dnsObj).put(tunnelDns)).put("final", "tunnel-dns"))
            .put("inbounds", JSONArray().put(JSONObject().put("type", "mixed").put("tag", "in")
                .put("listen", listenHost).put("listen_port", listenPort)))
            .put("outbounds", outbounds)
            .put("route", JSONObject().put("final", final).put("default_domain_resolver", "resolver").put("auto_detect_interface", false)
                .put("rules", JSONArray().put(JSONObject().put("inbound", JSONArray().put("in")).put("port", 53).put("action", "hijack-dns"))))
        if (routing != null) applyRouting(cfg, routing, final, iran, warn)
        if (endpoints.length() > 0) cfg.put("endpoints", endpoints)
        if (controllerPort > 0) cfg.put("experimental", JSONObject().put("clash_api",
            JSONObject().put("external_controller", "127.0.0.1:$controllerPort").put("secret", secret)))
        return cfg.toString(2)
    }
}
