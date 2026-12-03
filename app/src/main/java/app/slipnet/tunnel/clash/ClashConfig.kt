package app.slipnet.tunnel.clash

import app.slipnet.tunnel.v2ray.V2rayNode
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder

/**
 * Clash (mihomo / Clash.Meta core) profiles. No Android deps; see [Clash] for the runtime.
 *
 * A Clash profile is a [V2rayNode] with protocol [V2rayNode.PROTOCOL_CLASH] whose
 * [V2rayNode.customJson] holds [Options]: the source (pasted Clash YAML, share
 * links, base64 subscription, a WireGuard / AmneziaWG .conf, or a subscription
 * URL) and how to pick a proxy (auto by speed, fallback, load balance, or one
 * fixed proxy by name).
 *
 * At connect the source is written as a mihomo proxy-provider file and wrapped in
 * a small generated config (local mixed SOCKS/HTTP port, one group, MATCH rule),
 * so every protocol mihomo knows works: ss, ssr, vmess, vless (reality/xhttp),
 * trojan, hysteria, hysteria2, tuic, wireguard + AmneziaWG, snell, socks5, http,
 * ssh, mieru, anytls, ...
 */
object ClashConfig {

    const val MODE_AUTO = "url-test"
    const val MODE_FALLBACK = "fallback"
    const val MODE_BALANCE = "load-balance"
    const val MODE_SELECT = "select"
    val MODES = listOf(MODE_AUTO, MODE_FALLBACK, MODE_BALANCE, MODE_SELECT)

    fun modeLabel(m: String) = when (m) {
        MODE_FALLBACK -> "Fallback (first working)"
        MODE_BALANCE -> "Load balance"
        MODE_SELECT -> "One proxy (by name)"
        else -> "Auto (fastest)"
    }

    data class Options(
        /** Subscription URL (http/https). Blank = use [content]. */
        var url: String = "",
        /** Pasted Clash YAML / links / base64 / WireGuard conf. For URL sources the last download. */
        var content: String = "",
        var updatedAt: Long = 0,
        var mode: String = MODE_AUTO,
        /** Proxy name for [MODE_SELECT]. */
        var select: String = "",
        /** Regex filter on proxy names (optional), e.g. "DE|NL". */
        var filter: String = "",
        var testUrl: String = "https://www.gstatic.com/generate_204",
        var interval: Int = 300,
        var userAgent: String = "clash.meta",
        /** Where the profile came from: "clash", "wireguard". Only for labels. */
        var kind: String = "clash"
    )

    fun options(node: V2rayNode): Options =
        try { JSONObject(node.customJson).let { j ->
            Options(
                url = j.optString("url"), content = j.optString("content"), updatedAt = j.optLong("updatedAt"),
                mode = j.optString("mode", MODE_AUTO).ifBlank { MODE_AUTO }, select = j.optString("select"),
                filter = j.optString("filter"),
                testUrl = j.optString("testUrl").ifBlank { "https://www.gstatic.com/generate_204" },
                interval = j.optInt("interval", 300).takeIf { it > 0 } ?: 300,
                userAgent = j.optString("userAgent").ifBlank { "clash.meta" },
                kind = j.optString("kind").ifBlank { "clash" }
            )
        } } catch (_: Exception) { Options() }

    fun toJson(o: Options): String = JSONObject()
        .put("url", o.url).put("content", o.content).put("updatedAt", o.updatedAt)
        .put("mode", o.mode).put("select", o.select).put("filter", o.filter)
        .put("testUrl", o.testUrl).put("interval", o.interval).put("userAgent", o.userAgent)
        .put("kind", o.kind).toString()

    fun withOptions(node: V2rayNode, o: Options): V2rayNode = node.copy(customJson = toJson(o))

    fun newNode(remark: String = "Clash", o: Options = Options()): V2rayNode =
        V2rayNode(remark = remark, protocol = V2rayNode.PROTOCOL_CLASH, address = "", port = 0, customJson = toJson(o))

    fun newWireGuardNode(): V2rayNode = newNode("WireGuard", Options(kind = "wireguard", mode = MODE_AUTO))

    fun summary(node: V2rayNode): String {
        val o = options(node)
        val src = when {
            o.kind == "wireguard" -> if (isAmnezia(o.content)) "AmneziaWG" else "WireGuard"
            o.url.isNotBlank() -> "subscription"
            else -> "${proxyCount(o.content)} proxies"
        }
        val pick = if (o.mode == MODE_SELECT && o.select.isNotBlank()) o.select else modeLabel(o.mode).substringBefore(" (")
        return "Clash · $src · $pick"
    }

    fun validate(node: V2rayNode): String? {
        val o = options(node)
        if (o.url.isBlank() && o.content.isBlank()) return "Paste a Clash config, links or a WireGuard config, or set a subscription URL"
        if (o.url.isNotBlank() && !(o.url.startsWith("http://") || o.url.startsWith("https://"))) return "Subscription URL must start with http:// or https://"
        if (o.mode == MODE_SELECT && o.select.isBlank()) return "Choose a proxy name, or use Auto"
        if (o.filter.isNotBlank()) try { Regex(o.filter) } catch (e: Exception) { return "Invalid filter: ${e.message}" }
        return null
    }

    // ── Source helpers ──────────────────────────────────────────────────

    fun isWireGuardConf(text: String): Boolean =
        text.contains("[Interface]", true) && text.contains("PrivateKey", true)

    fun isAmnezia(text: String): Boolean =
        Regex("(?im)^\\s*(jc|jmin|jmax|s1|s2|h1|amnezia-wg-option)\\s*[=:]").containsMatchIn(text)

    fun isClashYaml(text: String): Boolean =
        Regex("(?m)^proxies:\\s*$").containsMatchIn(text) || Regex("(?m)^proxies:\\s*\\[").containsMatchIn(text)

    /** Rough proxy count for labels (YAML "- name:" items or link lines). */
    fun proxyCount(text: String): Int {
        if (isWireGuardConf(text)) return 1
        val yaml = Regex("(?m)^\\s*-\\s*(\\{\\s*)?\"?name\"?\\s*:").findAll(text).count()
        if (yaml > 0) return yaml
        return text.lines().count { it.trim().contains("://") }
    }

    /**
     * Turn a source into a mihomo provider file. Clash YAML, share links and
     * base64 subscriptions are read by mihomo itself; WireGuard confs are
     * converted here.
     */
    fun providerContent(text: String, remark: String = "WireGuard"): String {
        val t = text.trim()
        if (isWireGuardConf(t)) {
            val proxies = JSONArray()
            for ((i, block) in splitWgConfs(t).withIndex()) {
                proxies.put(wireGuardToClash(block, if (i == 0) remark.ifBlank { "WireGuard" } else "${remark.ifBlank { "WireGuard" }} ${i + 1}"))
            }
            return JSONObject().put("proxies", proxies).toString(2)
        }
        return t
    }

    private fun splitWgConfs(t: String): List<String> {
        val parts = t.split(Regex("(?im)(?=^\\s*\\[Interface\\])")).map { it.trim() }.filter { it.isNotBlank() }
        return parts.ifEmpty { listOf(t) }
    }

    /** WireGuard / AmneziaWG .conf → mihomo "wireguard" proxy. */
    fun wireGuardToClash(conf: String, name: String): JSONObject {
        val iface = LinkedHashMap<String, String>()
        val peers = ArrayList<LinkedHashMap<String, String>>()
        var section = ""
        for (raw in conf.lines()) {
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty()) continue
            if (line.startsWith("[")) {
                section = line.trim('[', ']').lowercase()
                if (section == "peer") peers.add(LinkedHashMap())
                continue
            }
            val k = line.substringBefore('=').trim().lowercase()
            val v = line.substringAfter('=', "").trim()
            when (section) {
                "interface" -> iface[k] = v
                "peer" -> peers.lastOrNull()?.put(k, v)
            }
        }
        val p = JSONObject().put("name", name).put("type", "wireguard").put("udp", true)
        p.put("private-key", iface["privatekey"].orEmpty())
        val addrs = iface["address"].orEmpty().split(',').map { it.trim() }.filter { it.isNotBlank() }
        addrs.firstOrNull { !it.contains(':') }?.let { p.put("ip", it.substringBefore('/')) }
        addrs.firstOrNull { it.contains(':') }?.let { p.put("ipv6", it.substringBefore('/')) }
        iface["mtu"]?.toIntOrNull()?.let { p.put("mtu", it) }
        val dns = iface["dns"].orEmpty().split(',').map { it.trim() }.filter { it.isNotBlank() && (it[0].isDigit() || it.contains(':')) }
        if (dns.isNotEmpty()) { p.put("dns", JSONArray(dns)); p.put("remote-dns-resolve", true) }

        // AmneziaWG
        val awg = JSONObject()
        for (k in listOf("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "itime")) iface[k]?.toLongOrNull()?.let { awg.put(k, it) }
        for (k in listOf("h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5", "j1", "j2", "j3")) iface[k]?.takeIf { it.isNotBlank() }?.let { awg.put(k, it) }
        if (awg.length() > 0) p.put("amnezia-wg-option", awg)

        fun peerJson(m: Map<String, String>, into: JSONObject) {
            val ep = m["endpoint"].orEmpty()
            val (host, port) = splitHostPort(ep)
            if (host.isNotBlank()) into.put("server", host)
            if (port > 0) into.put("port", port)
            m["publickey"]?.let { into.put("public-key", it) }
            m["presharedkey"]?.takeIf { it.isNotBlank() }?.let { into.put("pre-shared-key", it) }
            m["allowedips"]?.let { a -> into.put("allowed-ips", JSONArray(a.split(',').map { it.trim() }.filter { it.isNotBlank() })) }
            m["reserved"]?.let { r ->
                val nums = r.split(',', ' ').mapNotNull { it.trim().toIntOrNull() }
                if (nums.size == 3) into.put("reserved", JSONArray(nums))
            }
        }
        if (peers.size <= 1) {
            peers.firstOrNull()?.let { m ->
                peerJson(m, p)
                m["persistentkeepalive"]?.toIntOrNull()?.let { p.put("persistent-keepalive", it) }
            }
        } else {
            val arr = JSONArray()
            for (m in peers) arr.put(JSONObject().also { peerJson(m, it) })
            p.put("peers", arr)
            // mihomo needs a top-level server for multi-peer configs too
            arr.optJSONObject(0)?.let { f -> p.put("server", f.optString("server")); p.put("port", f.optInt("port")) }
        }
        return p
    }

    private fun splitHostPort(ep: String): Pair<String, Int> {
        val e = ep.trim()
        if (e.isEmpty()) return "" to 0
        if (e.startsWith("[")) return e.substringAfter('[').substringBefore(']') to (e.substringAfterLast("]:", "").toIntOrNull() ?: 0)
        if (e.count { it == ':' } > 1) return e to 0
        return e.substringBeforeLast(':') to (e.substringAfterLast(':', "").toIntOrNull() ?: 0)
    }

    // ── Runtime config ──────────────────────────────────────────────────

    data class Upstream(val host: String, val port: Int, val username: String? = null, val password: String? = null)

    private fun escapeRegex(s: String) = s.replace(Regex("[\\\\^$.|?*+()\\[\\]{}]")) { "\\" + it.value }

    /**
     * Generated mihomo config (JSON is valid YAML). [providerFile] is the path of
     * the file from [providerContent].
     */
    fun buildRuntime(
        o: Options,
        providerFile: String,
        listenHost: String,
        listenPort: Int,
        controllerPort: Int,
        secret: String,
        upstream: Upstream? = null,
        dnsServers: List<String> = emptyList(),
        logLevel: String = "warning",
        auth: Pair<String, String>? = null
    ): String {
        val root = JSONObject()
        root.put("mixed-port", listenPort)
        root.put("bind-address", if (listenHost == "0.0.0.0") "*" else listenHost)
        root.put("allow-lan", listenHost == "0.0.0.0")
        if (listenHost == "0.0.0.0" || auth != null) root.put("lan-allowed-ips", JSONArray(listOf("0.0.0.0/0", "::/0")))
        if (auth != null) root.put("authentication", JSONArray(listOf("${auth.first}:${auth.second}")))
        root.put("skip-auth-prefixes", JSONArray(listOf("127.0.0.1/32", "::1/128")))
        root.put("mode", "rule")
        root.put("log-level", logLevel)
        root.put("ipv6", true)
        root.put("unified-delay", true)
        root.put("tcp-concurrent", true)
        root.put("external-controller", "127.0.0.1:$controllerPort")
        root.put("secret", secret)
        root.put("geodata-mode", false)
        root.put("geo-auto-update", false)
        root.put("profile", JSONObject().put("store-selected", false).put("store-fake-ip", false))

        val plain = (dnsServers.filter { it.isNotBlank() } + listOf("8.8.8.8", "1.1.1.1", "9.9.9.9")).distinct()
        root.put("dns", JSONObject()
            .put("enable", true)
            .put("ipv6", true)
            .put("enhanced-mode", "redir-host")
            .put("default-nameserver", JSONArray(plain))
            .put("nameserver", JSONArray(plain))
            .put("proxy-server-nameserver", JSONArray(plain)))

        val provider = JSONObject()
            .put("type", "file")
            .put("path", providerFile)
            .put("health-check", JSONObject()
                .put("enable", true).put("url", o.testUrl).put("interval", o.interval)
                .put("lazy", false).put("timeout", 5000))
        val proxies = JSONArray()
        if (upstream != null) {
            val up = JSONObject().put("name", "chain-upstream").put("type", "socks5")
                .put("server", upstream.host).put("port", upstream.port).put("udp", true)
            if (!upstream.username.isNullOrBlank()) { up.put("username", upstream.username); up.put("password", upstream.password ?: "") }
            proxies.put(up)
            provider.put("override", JSONObject().put("dialer-proxy", "chain-upstream"))
        }
        root.put("proxies", proxies)
        root.put("proxy-providers", JSONObject().put("sub", provider))

        val group = JSONObject().put("name", "PROXY").put("use", JSONArray(listOf("sub")))
        when (o.mode) {
            MODE_SELECT -> {
                group.put("type", "select")
                if (o.select.isNotBlank()) group.put("filter", "^" + escapeRegex(o.select) + "$")
            }
            MODE_FALLBACK, MODE_BALANCE -> {
                group.put("type", o.mode).put("url", o.testUrl).put("interval", o.interval)
                if (o.mode == MODE_BALANCE) group.put("strategy", "consistent-hashing")
            }
            else -> group.put("type", "url-test").put("url", o.testUrl).put("interval", o.interval).put("tolerance", 50)
        }
        if (o.mode != MODE_SELECT && o.filter.isNotBlank()) group.put("filter", o.filter)
        root.put("proxy-groups", JSONArray().put(group))
        root.put("rules", JSONArray(listOf("MATCH,PROXY")))
        return root.toString(2)
    }

    /** A config that only loads the provider (for listing / testing proxies). */
    fun buildInspect(o: Options, providerFile: String, listenPort: Int, controllerPort: Int, secret: String,
                     upstream: Upstream? = null, dnsServers: List<String> = emptyList()): String =
        buildRuntime(o.copy(mode = MODE_SELECT, select = "", filter = ""), providerFile, "127.0.0.1", listenPort,
            controllerPort, secret, upstream, dnsServers)

    fun decodeName(s: String): String = try { URLDecoder.decode(s, "UTF-8") } catch (_: Exception) { s }
}
