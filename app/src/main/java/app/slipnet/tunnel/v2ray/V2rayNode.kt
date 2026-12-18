package app.slipnet.tunnel.v2ray

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/**
 * One V2Ray/Xray server ("node"), modelled after v2rayNG's profile editor.
 *
 * Stored on [app.slipnet.domain.model.ServerProfile.v2rayConfig] as JSON and
 * turned into a full Xray config by [XrayConfigBuilder]. When [protocol] is
 * [PROTOCOL_CUSTOM] the user's own Xray JSON in [customJson] is used and only
 * the local SOCKS inbound is replaced.
 */
data class V2rayNode(
    var remark: String = "",
    var protocol: String = PROTOCOL_VLESS,
    var address: String = "",
    var port: Int = 443,
    /** UUID (vless/vmess), password (trojan/shadowsocks/hysteria2), private key (wireguard). */
    var id: String = "",
    var alterId: Int = 0,
    /** vmess cipher (auto, aes-128-gcm, chacha20-poly1305, none, zero) or shadowsocks method. */
    var method: String = "auto",
    var flow: String = "",
    var encryption: String = "none",
    /** socks/http username. */
    var username: String = "",
    /** socks/http password. */
    var password: String = "",

    // Transport
    var network: String = NET_TCP,
    /** tcp: none/http, kcp: none/srtp/utp/wechat-video/dtls/wireguard/dns. */
    var headerType: String = "none",
    var host: String = "",
    /** ws/httpupgrade/xhttp/tcp-http path, grpc serviceName, kcp seed. */
    var path: String = "",
    /** grpc: gun/multi; xhttp: auto/packet-up/stream-up/stream-one. */
    var mode: String = "",
    /** xhttp "extra" JSON. */
    var extra: String = "",

    // Security
    var security: String = SEC_NONE,
    var sni: String = "",
    var alpn: String = "",
    var fingerprint: String = "chrome",
    /** "Allow insecure": Xray 26 removed allowInsecure, so the app pins the
     *  server's current leaf certificate (pinnedPeerCertSha256) at connect. */
    var allowInsecure: Boolean = false,
    /** pcs: comma-separated SHA-256 of the peer cert (leaf or CA), hex. */
    var pinnedCertSha256: String = "",
    /** vcn: accept the cert if it is valid for one of these names. */
    var verifyCertByName: String = "",
    var publicKey: String = "",
    var shortId: String = "",
    var spiderX: String = "",

    // WireGuard
    var wgPeerPublicKey: String = "",
    var wgPreSharedKey: String = "",
    var wgLocalAddress: String = "172.16.0.2/32",
    var wgReserved: String = "",
    var wgMtu: Int = 1420,

    // Hysteria2
    var hyObfsPassword: String = "",

    // Extras
    var muxEnabled: Boolean = false,
    var muxConcurrency: Int = 8,
    var fragmentEnabled: Boolean = false,
    var fragmentPackets: String = "tlshello",
    var fragmentLength: String = "100-200",
    var fragmentInterval: String = "10-20",

    /** Full Xray JSON config for [PROTOCOL_CUSTOM]. */
    var customJson: String = ""
) {
    val isCustom: Boolean get() = protocol == PROTOCOL_CUSTOM

    fun toJson(): String = gson.toJson(this)

    /** Short label for lists: "VLESS · ws · tls". */
    val isMasque: Boolean get() = protocol == PROTOCOL_MASQUE
    val isAether: Boolean get() = protocol == PROTOCOL_AETHER
    val isClash: Boolean get() = protocol == PROTOCOL_CLASH
    /** sing-box core profile (see tunnel/singbox). */
    val isSingBox: Boolean get() = protocol == PROTOCOL_SINGBOX
    /** OpenVPN or L2TP/IPsec run by the nilvpn core (see tunnel/govpn). */
    val isGoVpn: Boolean get() = protocol == PROTOCOL_OPENVPN || protocol == PROTOCOL_L2TP

    fun summary(): String = if (isSingBox) app.slipnet.tunnel.singbox.SingBoxConfig.summary(this) else if (isGoVpn) app.slipnet.tunnel.govpn.GoVpnConfig.summary(this) else if (isClash) app.slipnet.tunnel.clash.ClashConfig.summary(this) else if (isAether) app.slipnet.tunnel.aether.AetherConfig.summary(this) else if (isCustom) "Custom JSON" else if (isMasque) "MASQUE · ${if (mode == "h2") "HTTP/2" else "HTTP/3"}" else buildString {
        append(protocolDisplayName(protocol))
        if (protocol in STREAM_PROTOCOLS) {
            append(" · ").append(network)
            if (security != SEC_NONE) append(" · ").append(security)
        }
    }

    /** Validation error for the editor, or null when the node can be started. */
    fun validate(): String? {
        if (isClash) return app.slipnet.tunnel.clash.ClashConfig.validate(this)
        if (isSingBox) return app.slipnet.tunnel.singbox.SingBoxConfig.validate(this)
        if (isGoVpn) return app.slipnet.tunnel.govpn.GoVpnConfig.validate(this)
        if (isCustom) {
            if (customJson.isBlank()) return "Paste an Xray JSON config"
            return try {
                val obj = JsonParser.parseString(customJson).asJsonObject
                if (!obj.has("outbounds")) "JSON config has no \"outbounds\"" else null
            } catch (e: Exception) {
                "Invalid JSON: ${e.message}"
            }
        }
        if (isAether) {
            if (address.isNotBlank() && port !in 1..65535) return "Fixed endpoint needs a port (or leave the endpoint empty to scan)"
            return null
        }
        if (isMasque) {
            if (customJson.isBlank()) return "Get a free WARP config first (or paste a usque config.json)"
            if (!customJson.contains("private_key")) return "Invalid MASQUE account config"
            if (address.isBlank()) return "Endpoint IP is required"
            if (port !in 1..65535) return "Port must be 1–65535"
            return null
        }
        if (address.isBlank()) return "Server address is required"
        if (port !in 1..65535) return "Port must be 1–65535"
        when (protocol) {
            PROTOCOL_VLESS, PROTOCOL_VMESS -> {
                if (id.isBlank()) return "UUID is required"
            }
            PROTOCOL_TROJAN, PROTOCOL_SHADOWSOCKS, PROTOCOL_HYSTERIA2 -> {
                if (id.isBlank()) return "Password is required"
            }
            PROTOCOL_WIREGUARD -> {
                if (id.isBlank()) return "Private key is required"
                if (wgPeerPublicKey.isBlank()) return "Peer public key is required"
            }
        }
        if (security == SEC_REALITY && publicKey.isBlank()) return "REALITY public key is required"
        if (security == SEC_REALITY && sni.isBlank()) return "REALITY needs an SNI (serverName)"
        return null
    }

    companion object {
        const val PROTOCOL_VLESS = "vless"
        const val PROTOCOL_VMESS = "vmess"
        const val PROTOCOL_TROJAN = "trojan"
        const val PROTOCOL_SHADOWSOCKS = "shadowsocks"
        const val PROTOCOL_SOCKS = "socks"
        const val PROTOCOL_HTTP = "http"
        const val PROTOCOL_WIREGUARD = "wireguard"
        const val PROTOCOL_HYSTERIA2 = "hysteria2"
        const val PROTOCOL_CUSTOM = "custom"
        const val PROTOCOL_MASQUE = "masque"
        const val PROTOCOL_AETHER = "aether"
        /** Clash / mihomo core: Clash YAML, subscriptions, WireGuard/AmneziaWG (see tunnel/clash). */
        const val PROTOCOL_CLASH = "clash"
        /** OpenVPN (.ovpn) through the nilvpn core. */
        const val PROTOCOL_OPENVPN = "openvpn"
        /** L2TP/IPsec (PSK) through the nilvpn core. */
        const val PROTOCOL_L2TP = "l2tp"
        /** sing-box core: sing-box JSON, share links (tuic, anytls, hysteria, ...), subscriptions. */
        const val PROTOCOL_SINGBOX = "singbox"

        const val NET_TCP = "tcp"
        const val NET_WS = "ws"
        const val NET_GRPC = "grpc"
        const val NET_HTTPUPGRADE = "httpupgrade"
        const val NET_XHTTP = "xhttp"
        const val NET_KCP = "kcp"

        const val SEC_NONE = "none"
        const val SEC_TLS = "tls"
        const val SEC_REALITY = "reality"

        val PROTOCOLS = listOf(
            PROTOCOL_VLESS, PROTOCOL_VMESS, PROTOCOL_TROJAN, PROTOCOL_SHADOWSOCKS,
            PROTOCOL_SOCKS, PROTOCOL_HTTP, PROTOCOL_WIREGUARD, PROTOCOL_HYSTERIA2, PROTOCOL_MASQUE, PROTOCOL_AETHER, PROTOCOL_CLASH, PROTOCOL_SINGBOX,
            PROTOCOL_OPENVPN, PROTOCOL_L2TP, PROTOCOL_CUSTOM
        )
        /** Protocols that ride on Xray streamSettings (transport + TLS/REALITY). */
        val STREAM_PROTOCOLS = setOf(
            PROTOCOL_VLESS, PROTOCOL_VMESS, PROTOCOL_TROJAN, PROTOCOL_SHADOWSOCKS,
            PROTOCOL_SOCKS, PROTOCOL_HTTP
        )
        val NETWORKS = listOf(NET_TCP, NET_WS, NET_GRPC, NET_HTTPUPGRADE, NET_XHTTP, NET_KCP)
        val SECURITIES = listOf(SEC_NONE, SEC_TLS, SEC_REALITY)
        val FINGERPRINTS = listOf("", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized")
        val VMESS_CIPHERS = listOf("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero")
        val SS_METHODS = listOf(
            "aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "none"
        )
        val VLESS_FLOWS = listOf("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")
        val TCP_HEADERS = listOf("none", "http")
        val KCP_HEADERS = listOf("none", "srtp", "utp", "wechat-video", "dtls", "wireguard", "dns")
        val GRPC_MODES = listOf("gun", "multi")
        val XHTTP_MODES = listOf("auto", "packet-up", "stream-up", "stream-one")

        fun protocolDisplayName(p: String): String = when (p) {
            PROTOCOL_VLESS -> "VLESS"
            PROTOCOL_VMESS -> "VMess"
            PROTOCOL_TROJAN -> "Trojan"
            PROTOCOL_SHADOWSOCKS -> "Shadowsocks"
            PROTOCOL_SOCKS -> "SOCKS"
            PROTOCOL_HTTP -> "HTTP"
            PROTOCOL_WIREGUARD -> "WireGuard"
            PROTOCOL_HYSTERIA2 -> "Hysteria2"
            PROTOCOL_CUSTOM -> "Custom JSON"
            PROTOCOL_MASQUE -> "MASQUE (WARP)"
            PROTOCOL_AETHER -> "Aether core (WARP)"
            PROTOCOL_CLASH -> "Clash (mihomo)"
            PROTOCOL_OPENVPN -> "OpenVPN"
            PROTOCOL_L2TP -> "L2TP/IPsec"
            PROTOCOL_SINGBOX -> "sing-box"
            else -> p
        }

        private val gson: Gson = GsonBuilder().disableHtmlEscaping().create()

        fun fromJson(json: String): V2rayNode? {
            if (json.isBlank()) return null
            return try {
                gson.fromJson(json, V2rayNode::class.java)
            } catch (_: Exception) {
                null
            }
        }
    }
}

/** Builds a complete Xray JSON config from a [V2rayNode]. */
object XrayConfigBuilder {
    private val gson: Gson = GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create()

    /**
     * @param resolvedAddress pre-resolved IP for [V2rayNode.address] (keeps the
     *   hostname as SNI/Host), or null to let Xray resolve it.
     */
    /** A previous chain layer's SOCKS5 port that Xray must dial through. */
    data class Upstream(val host: String, val port: Int, val username: String? = null, val password: String? = null)

    fun build(
        node: V2rayNode,
        listenHost: String,
        listenPort: Int,
        resolvedAddress: String? = null,
        logLevel: String = "warning",
        forwardPort: Int = listenPort + 2,
        upstream: Upstream? = null,
        /** Local proxy auth (Settings → proxy auth): the SOCKS inbound then requires user/pass. */
        auth: Pair<String, String>? = null,
        /** Settings → Routing & DNS; null = built-in behaviour (same as [RoutingOptions.DEFAULT]). */
        routing: app.slipnet.domain.model.RoutingOptions? = null,
        /** Codes present in geoip.dat / geosite.dat; rules naming others are dropped. Null = not checked. */
        geoCodes: Pair<Set<String>, Set<String>>? = null,
        /** Receives skipped-rule messages. */
        warn: (String) -> Unit = {}
    ): String {
        // Xray 26 refuses VLESS/Trojan without TLS towards public addresses.
        // Many CDN configs (port 80, security=none) still rely on it, so dial
        // them through a local dokodemo-door forward on 127.0.0.1 instead.
        val useForward = needsLocalForward(node)
        val inboundsExtra = JsonArray()
        val root: JsonObject = if (node.isCustom) {
            JsonParser.parseString(node.customJson).asJsonObject.also { stripRemovedTlsOptions(it) }
        } else {
            JsonObject().also { cfg ->
                val outbounds = JsonArray()
                if (useForward) {
                    outbounds.add(buildOutbound(node, "127.0.0.1", forwardPort))
                    inboundsExtra.add(JsonObject().apply {
                        addProperty("tag", "fwd-in")
                        addProperty("listen", "127.0.0.1")
                        addProperty("port", forwardPort)
                        addProperty("protocol", "dokodemo-door")
                        add("settings", JsonObject().apply {
                            addProperty("address", resolvedAddress?.takeIf { it.isNotBlank() } ?: node.address.trim())
                            addProperty("port", node.port)
                            addProperty("network", "tcp")
                        })
                    })
                    cfg.add("routing", JsonObject().apply {
                        add("rules", JsonArray().apply {
                            add(JsonObject().apply {
                                addProperty("type", "field")
                                add("inboundTag", JsonArray().apply { add("fwd-in") })
                                addProperty("outboundTag", "direct")
                            })
                        })
                    })
                } else {
                    outbounds.add(buildOutbound(node, resolvedAddress))
                }
                outbounds.add(JsonObject().apply { addProperty("tag", "direct"); addProperty("protocol", "freedom") })
                outbounds.add(JsonObject().apply { addProperty("tag", "block"); addProperty("protocol", "blackhole") })
                cfg.add("outbounds", outbounds)
                cfg.add("dns", JsonObject().apply {
                    add("servers", JsonArray().apply { add("1.1.1.1"); add("8.8.8.8") })
                })
            }
        }

        if (upstream != null) applyUpstream(root, upstream, useForward && !node.isCustom)
        // Single mode: answer tun2socks DNS (UDP/53) over TCP through the server too,
        // so lookups work on servers that have UDP relay disabled.
        else if (!node.isCustom) addDnsOverTcp(root)

        root.add("log", JsonObject().apply { addProperty("loglevel", logLevel) })
        // Our SOCKS inbound replaces whatever inbounds a custom config carried:
        // tun2socks / proxy-only clients connect here.
        root.add("inbounds", JsonArray().apply {
            add(JsonObject().apply {
                addProperty("tag", "socks-in")
                addProperty("listen", listenHost)
                addProperty("port", listenPort)
                addProperty("protocol", "socks")
                add("settings", JsonObject().apply {
                    if (auth != null && auth.first.isNotEmpty() && auth.second.isNotEmpty()) {
                        addProperty("auth", "password")
                        add("accounts", JsonArray().apply {
                            add(JsonObject().apply {
                                addProperty("user", auth.first)
                                addProperty("pass", auth.second)
                            })
                        })
                    } else {
                        addProperty("auth", "noauth")
                    }
                    addProperty("udp", true)
                })
                val r = routing ?: app.slipnet.domain.model.RoutingOptions.DEFAULT
                add("sniffing", JsonObject().apply {
                    addProperty("enabled", r.effectiveSniffing)
                    add("destOverride", JsonArray().apply {
                        add("http"); add("tls"); add("quic")
                        if (r.fakeDns) add("fakedns")
                    })
                    // Fake DNS needs the real domain as destination (the fake IP leads nowhere).
                    addProperty("routeOnly", !r.fakeDns)
                })
            })
            addAll(inboundsExtra)
        })
        if (routing != null) applyRouting(root, routing, listenHost, node.isCustom, geoCodes, warn)
        return gson.toJson(root)
    }

    /**
     * Settings → Routing & DNS: DNS servers, fake DNS, local DNS inbound,
     * domainStrategy and rules (custom block > custom proxy > custom direct >
     * block ads > predefined direct), placed after the built-in rules (tun DNS
     * to dns-out, dokodemo forward), so those keep working. A custom JSON
     * config keeps its own routing and DNS: only sniffing applies there.
     */
    private fun applyRouting(
        root: JsonObject, r: app.slipnet.domain.model.RoutingOptions, listenHost: String,
        isCustom: Boolean, geo: Pair<Set<String>, Set<String>>?, warn: (String) -> Unit
    ) {
        if (isCustom) {
            if (r.hasRules || r.fakeDns || r.localDns || r.domainStrategy != "AsIs") warn("Custom Xray config: its own routing/DNS is kept; only sniffing applies")
            return
        }
        val outbounds = root.getAsJsonArray("outbounds") ?: return
        fun hasTag(t: String) = outbounds.any { (it as? JsonObject)?.get("tag")?.asString == t }
        if (!hasTag("direct")) outbounds.add(JsonObject().apply { addProperty("tag", "direct"); addProperty("protocol", "freedom") })
        if (!hasTag("block")) outbounds.add(JsonObject().apply { addProperty("tag", "block"); addProperty("protocol", "blackhole") })
        val direct = outbounds.first { (it as JsonObject).get("tag")?.asString == "direct" } as JsonObject
        // Direct traffic leaves from the Xray process, which is excluded from the VPN
        // (addDisallowedApplication), so it uses the underlying network and cannot loop.
        val freedomStrategy = when {
            r.preferIpv6 -> "UseIPv6v4"
            // with fake DNS a direct connection carries a domain: resolve it with Xray's DNS
            // (internal lookups never get fake answers), not Go's resolver (no resolv.conf on Android).
            r.fakeDns -> if (r.ipv6Enabled) "UseIP" else "UseIPv4"
            else -> null
        }
        if (freedomStrategy != null) {
            val st = direct.getAsJsonObject("settings") ?: JsonObject().also { direct.add("settings", it) }
            st.addProperty("domainStrategy", freedomStrategy)
        }

        // DNS module: VPN DNS servers, fake DNS first when on.
        val dns = root.getAsJsonObject("dns") ?: JsonObject().also { root.add("dns", it) }
        if (r.vpnDns.isNotEmpty() || r.fakeDns) {
            val old = dns.getAsJsonArray("servers")
            dns.add("servers", JsonArray().apply {
                if (r.fakeDns) add("fakedns")
                if (r.vpnDns.isNotEmpty()) r.vpnDns.forEach { add(it) }
                else if (old != null) old.forEach { if (!(it.isJsonPrimitive && it.asString == "fakedns")) add(it) }
                else { add("1.1.1.1"); add("8.8.8.8") }
            })
        }
        if (r.preferIpv6) dns.addProperty("queryStrategy", "UseIP")
        if (r.fakeDns) {
            root.add("fakedns", JsonArray().apply {
                add(JsonObject().apply { addProperty("ipPool", app.slipnet.domain.model.RoutingOptions.FAKE_POOL_V4); addProperty("poolSize", 65535) })
                if (r.ipv6Enabled) add(JsonObject().apply { addProperty("ipPool", app.slipnet.domain.model.RoutingOptions.FAKE_POOL_V6); addProperty("poolSize", 65535) })
            })
        }
        if (r.vpnDns.isNotEmpty()) {
            // non-A/AAAA queries forwarded by dns-out go to the first VPN DNS server
            for (o in outbounds) {
                val ob = o as JsonObject
                if (ob.get("tag")?.asString == "dns-out") ob.getAsJsonObject("settings")?.addProperty("address", r.vpnDns.first())
            }
        }

        val routing = root.getAsJsonObject("routing") ?: JsonObject().also { root.add("routing", it) }
        val rules = routing.getAsJsonArray("rules") ?: JsonArray().also { routing.add("rules", it) }
        if (r.domainStrategy in app.slipnet.domain.model.RoutingOptions.DOMAIN_STRATEGIES && r.domainStrategy != "AsIs") {
            routing.addProperty("domainStrategy", r.domainStrategy)
        }

        // Local DNS: the core's DNS module on a fixed port (also on the LAN when the
        // proxy listens on 0.0.0.0). Queries go to dns-out like the VPN's own DNS.
        if (r.localDns) {
            if (!hasTag("dns-out")) outbounds.add(JsonObject().apply { addProperty("tag", "dns-out"); addProperty("protocol", "dns") })
            val inbounds = root.getAsJsonArray("inbounds")
            val first = r.vpnDns.firstOrNull() ?: "1.1.1.1"
            inbounds?.add(JsonObject().apply {
                addProperty("tag", "dns-in")
                addProperty("listen", listenHost)
                addProperty("port", r.localDnsPort)
                addProperty("protocol", "dokodemo-door")
                add("settings", JsonObject().apply {
                    addProperty("address", first)
                    addProperty("port", 53)
                    addProperty("network", "tcp,udp")
                })
            })
            rules.add(JsonObject().apply {
                addProperty("type", "field")
                add("inboundTag", JsonArray().apply { add("dns-in") })
                addProperty("outboundTag", "dns-out")
            })
        }

        fun ok(rule: app.slipnet.domain.model.RouteRule): Boolean {
            if (geo == null) return true
            val known = when (rule.type) {
                app.slipnet.domain.model.RouteRule.Type.GEOIP -> geo.first
                app.slipnet.domain.model.RouteRule.Type.GEOSITE -> geo.second
                else -> return true
            }
            if (known.isEmpty() || rule.value.removePrefix("!") in known) return true
            warn("Rule \"$rule\" skipped: not in the bundled geo files"); return false
        }
        fun addRules(list: List<app.slipnet.domain.model.RouteRule>, out: String) {
            val good = list.filter { ok(it) }
            val domains = good.filter { !it.isIp }.map { it.toXray() }
            val ips = good.filter { it.isIp }.map { it.toXray() }
            // tun DNS (UDP/53) is never routed by these rules: it was matched above.
            if (domains.isNotEmpty()) rules.add(JsonObject().apply {
                addProperty("type", "field")
                add("domain", JsonArray().apply { domains.forEach { add(it) } })
                addProperty("outboundTag", out)
            })
            if (ips.isNotEmpty()) rules.add(JsonObject().apply {
                addProperty("type", "field")
                add("ip", JsonArray().apply { ips.forEach { add(it) } })
                addProperty("outboundTag", out)
            })
        }
        fun parse(lines: List<String>): List<app.slipnet.domain.model.RouteRule> {
            val (good, bad) = app.slipnet.domain.model.RouteRules.parseAll(lines)
            bad.forEach { warn("Rule skipped: $it") }
            return good
        }
        val proxyTag = (outbounds.firstOrNull() as? JsonObject)?.get("tag")?.asString ?: "proxy"
        addRules(parse(r.customBlock), "block")
        addRules(parse(r.customProxy), proxyTag)
        addRules(parse(r.customDirect), "direct")
        if (r.blockAds) addRules(listOf(app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.GEOSITE, "category-ads-all")), "block")
        val pre = mutableListOf<app.slipnet.domain.model.RouteRule>()
        if (r.bypassLan) {
            pre += app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.GEOSITE, "private")
            pre += app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.GEOIP, "private")
        }
        if (r.bypassIran) {
            pre += app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.DOMAIN, "ir")
            pre += app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.GEOSITE, "category-ir")
            pre += app.slipnet.domain.model.RouteRule(app.slipnet.domain.model.RouteRule.Type.GEOIP, "ir")
        }
        addRules(pre, "direct")
        if (rules.size() == 0) root.remove("routing")
    }

    /**
     * Chain mode: the proxy outbound dials through the previous layer's SOCKS5
     * (dialerProxy), and DNS from tun2socks (UDP/53) is answered over TCP
     * through the proxy, since layers like Tor cannot carry UDP.
     */
    private fun applyUpstream(root: JsonObject, up: Upstream, forwardMode: Boolean) {
        val outbounds = root.getAsJsonArray("outbounds") ?: JsonArray().also { root.add("outbounds", it) }
        outbounds.add(JsonObject().apply {
            addProperty("tag", "chain-upstream")
            addProperty("protocol", "socks")
            add("settings", JsonObject().apply {
                add("servers", JsonArray().apply {
                    add(JsonObject().apply {
                        addProperty("address", up.host)
                        addProperty("port", up.port)
                        if (!up.username.isNullOrBlank()) {
                            add("users", JsonArray().apply {
                                add(JsonObject().apply {
                                    addProperty("user", up.username)
                                    addProperty("pass", up.password ?: "")
                                })
                            })
                        }
                    })
                })
            })
        })
        val routing = root.getAsJsonObject("routing") ?: JsonObject().also { root.add("routing", it) }
        val rules = routing.getAsJsonArray("rules") ?: JsonArray().also { routing.add("rules", it) }
        if (forwardMode) {
            // dokodemo forward → server goes out through the previous layer
            for (r in rules) {
                val o = r as JsonObject
                if (o.getAsJsonArray("inboundTag")?.any { it.asString == "fwd-in" } == true) {
                    o.addProperty("outboundTag", "chain-upstream")
                }
            }
        } else {
            val first = outbounds.firstOrNull() as? JsonObject
            if (first != null) {
                val ss = first.getAsJsonObject("streamSettings") ?: JsonObject().also { first.add("streamSettings", it) }
                val sock = ss.getAsJsonObject("sockopt") ?: JsonObject().also { ss.add("sockopt", it) }
                sock.addProperty("dialerProxy", "chain-upstream")
            }
        }
        addDnsOverTcp(root)
    }

    /**
     * DNS from tun2socks (UDP/53 on the SOCKS inbound) is answered over TCP
     * through the proxy outbound (first outbound), not relayed as UDP.
     */
    private fun addDnsOverTcp(root: JsonObject) {
        val outbounds = root.getAsJsonArray("outbounds") ?: return
        val proxyTag = (outbounds.firstOrNull() as? JsonObject)?.get("tag")?.asString ?: "proxy"
        val routing = root.getAsJsonObject("routing") ?: JsonObject().also { root.add("routing", it) }
        val rules = routing.getAsJsonArray("rules") ?: JsonArray().also { routing.add("rules", it) }
        outbounds.add(JsonObject().apply {
            addProperty("tag", "dns-out")
            addProperty("protocol", "dns")
            add("settings", JsonObject().apply {
                addProperty("network", "tcp")
                addProperty("address", "1.1.1.1")
                addProperty("port", 53)
            })
            add("streamSettings", JsonObject().apply {
                add("sockopt", JsonObject().apply { addProperty("dialerProxy", proxyTag) })
            })
        })
        val dnsRule = JsonObject().apply {
            addProperty("type", "field")
            add("inboundTag", JsonArray().apply { add("socks-in") })
            addProperty("network", "udp")
            addProperty("port", "53")
            addProperty("outboundTag", "dns-out")
        }
        val newRules = JsonArray().apply { add(dnsRule); addAll(rules) }
        routing.add("rules", newRules)
    }

    /**
     * Native Xray MASQUE (WARP) outbound, the same shape the Masque-Generator
     * (github.com/DarknessShade/Masque-Generator, MIT) writes for Xray clients:
     * WARP keys in streamSettings.masqueSettings.warp, TLS SNI masking, ALPN
     * h2 (TCP) / h3 (QUIC), optional finalmask fragment (h2) / noise (h3).
     */
    fun buildMasqueOutbound(node: V2rayNode, addr: String): JsonObject {
        val acc = JsonParser.parseString(node.customJson).asJsonObject
        fun str(k: String) = acc.get(k)?.takeIf { !it.isJsonNull }?.asString.orEmpty()
        val priv = str("private_key").replace(Regex("-----(BEGIN|END)[^-]*-----|\\s"), "")
        val pub = str("endpoint_pub_key").replace(Regex("-----(BEGIN|END)[^-]*-----|\\s"), "")
        val v4 = str("ipv4"); val v6 = str("ipv6")
        val alpn = if (node.mode == "h3") "h3" else "h2"
        return JsonObject().apply {
            addProperty("tag", "proxy")
            addProperty("protocol", "masque")
            add("settings", JsonObject().apply {
                addProperty("address", addr)
                addProperty("port", node.port)
                add("remoteDNS", JsonArray().apply { add("1.1.1.1"); add("8.8.8.8") })
            })
            add("streamSettings", JsonObject().apply {
                addProperty("method", "masque")
                add("masqueSettings", JsonObject().apply {
                    add("warp", JsonObject().apply {
                        addProperty("privateKey", priv)
                        addProperty("publicKey", pub)
                        add("address", JsonArray().apply {
                            if (v4.isNotBlank()) add(if (v4.contains('/')) v4 else "$v4/32")
                            if (v6.isNotBlank()) add(if (v6.contains('/')) v6 else "$v6/128")
                        })
                    })
                })
                addProperty("security", "tls")
                add("tlsSettings", JsonObject().apply {
                    addProperty("serverName", node.sni.ifBlank { "consumer-masque.cloudflareclient.com" })
                    add("alpn", JsonArray().apply { add(alpn) })
                })
                if (node.fragmentEnabled) {
                    add("finalmask", JsonObject().apply {
                        if (alpn == "h2") add("tcp", JsonArray().apply {
                            add(JsonObject().apply {
                                addProperty("type", "fragment")
                                add("settings", JsonObject().apply {
                                    addProperty("packets", "tlshello")
                                    add("lengths", JsonArray().apply { add(node.fragmentLength.ifBlank { "100-200" }) })
                                    add("delays", JsonArray().apply { add(node.fragmentInterval.ifBlank { "10-20" }) })
                                })
                            })
                        }) else add("udp", JsonArray().apply {
                            add(JsonObject().apply {
                                addProperty("type", "noise")
                                add("settings", JsonObject().apply {
                                    addProperty("reset", "10-30")
                                    addProperty("type", "exp")
                                    addProperty("packet", "<b 0d0a0d0a><t><r 24>")
                                })
                            })
                        })
                    })
                }
            })
        }
    }

    /** Xray 26 rejects "allowInsecure"; drop it from pasted configs. */
    private fun stripRemovedTlsOptions(root: JsonObject) {
        val outs = root.getAsJsonArray("outbounds") ?: return
        for (o in outs) {
            val ss = (o as? JsonObject)?.getAsJsonObject("streamSettings") ?: continue
            ss.getAsJsonObject("tlsSettings")?.remove("allowInsecure")
        }
    }

    private fun splitCsv(s: String): JsonArray = JsonArray().apply {
        s.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { add(it) }
    }

    fun needsLocalForward(node: V2rayNode): Boolean =
        (node.protocol == V2rayNode.PROTOCOL_VLESS || node.protocol == V2rayNode.PROTOCOL_TROJAN) &&
            node.security == V2rayNode.SEC_NONE &&
            node.encryption.ifBlank { "none" } == "none" &&
            !isPrivateAddress(node.address.trim())

    private fun isPrivateAddress(a: String): Boolean {
        if (a == "localhost") return true
        if (!isIpLiteral(a) || a.contains(':')) return false
        val p = a.split('.').map { it.toInt() }
        return p[0] == 10 || p[0] == 127 || (p[0] == 172 && p[1] in 16..31) || (p[0] == 192 && p[1] == 168)
    }

    fun buildOutbound(node: V2rayNode, resolvedAddress: String? = null, portOverride: Int? = null): JsonObject {
        if (node.isMasque) return buildMasqueOutbound(node, resolvedAddress?.takeIf { it.isNotBlank() } ?: node.address.trim())
        val addr = resolvedAddress?.takeIf { it.isNotBlank() } ?: node.address.trim()
        val dialPort = portOverride ?: node.port
        // Hostname the user typed: default SNI / Host when we dial a pre-resolved IP.
        val origHost = node.address.trim()
        val out = JsonObject()
        out.addProperty("tag", "proxy")
        out.addProperty("protocol", if (node.protocol == V2rayNode.PROTOCOL_HYSTERIA2) "hysteria" else node.protocol)

        val settings = JsonObject()
        when (node.protocol) {
            V2rayNode.PROTOCOL_VLESS -> settings.add("vnext", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", addr)
                    addProperty("port", dialPort)
                    add("users", JsonArray().apply {
                        add(JsonObject().apply {
                            addProperty("id", node.id.trim())
                            addProperty("encryption", node.encryption.ifBlank { "none" })
                            if (node.flow.isNotBlank()) addProperty("flow", node.flow)
                        })
                    })
                })
            })
            V2rayNode.PROTOCOL_VMESS -> settings.add("vnext", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", addr)
                    addProperty("port", dialPort)
                    add("users", JsonArray().apply {
                        add(JsonObject().apply {
                            addProperty("id", node.id.trim())
                            addProperty("alterId", node.alterId)
                            addProperty("security", node.method.ifBlank { "auto" })
                        })
                    })
                })
            })
            V2rayNode.PROTOCOL_TROJAN -> settings.add("servers", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", addr)
                    addProperty("port", dialPort)
                    addProperty("password", node.id)
                    if (node.flow.isNotBlank()) addProperty("flow", node.flow)
                })
            })
            V2rayNode.PROTOCOL_SHADOWSOCKS -> settings.add("servers", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", addr)
                    addProperty("port", dialPort)
                    addProperty("method", node.method.ifBlank { "aes-256-gcm" })
                    addProperty("password", node.id)
                })
            })
            V2rayNode.PROTOCOL_SOCKS, V2rayNode.PROTOCOL_HTTP -> settings.add("servers", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", addr)
                    addProperty("port", dialPort)
                    if (node.username.isNotBlank()) {
                        add("users", JsonArray().apply {
                            add(JsonObject().apply {
                                addProperty("user", node.username)
                                addProperty("pass", node.password)
                            })
                        })
                    }
                })
            })
            V2rayNode.PROTOCOL_WIREGUARD -> {
                settings.addProperty("secretKey", node.id.trim())
                settings.add("address", splitCsv(node.wgLocalAddress.ifBlank { "172.16.0.2/32" }))
                settings.add("peers", JsonArray().apply {
                    add(JsonObject().apply {
                        addProperty("publicKey", node.wgPeerPublicKey.trim())
                        if (node.wgPreSharedKey.isNotBlank()) addProperty("preSharedKey", node.wgPreSharedKey.trim())
                        val ep = if (addr.contains(':') && !addr.startsWith("[")) "[$addr]" else addr
                        addProperty("endpoint", "$ep:${node.port}")
                    })
                })
                settings.addProperty("mtu", node.wgMtu)
                val reserved = node.wgReserved.split(',').mapNotNull { it.trim().toIntOrNull() }
                if (reserved.size == 3) settings.add("reserved", JsonArray().apply { reserved.forEach { add(it) } })
            }
            V2rayNode.PROTOCOL_HYSTERIA2 -> {
                settings.addProperty("version", 2)
                settings.addProperty("address", addr)
                settings.addProperty("port", dialPort)
            }
        }
        out.add("settings", settings)

        val stream = buildStream(node, origHost, addr != origHost)
        if (stream != null) out.add("streamSettings", stream)

        if (node.muxEnabled && node.protocol in V2rayNode.STREAM_PROTOCOLS && node.flow.isBlank()) {
            out.add("mux", JsonObject().apply {
                addProperty("enabled", true)
                addProperty("concurrency", node.muxConcurrency.coerceIn(1, 1024))
            })
        }
        return out
    }

    private fun buildStream(node: V2rayNode, origHost: String, dialingIp: Boolean): JsonObject? {
        val stream = JsonObject()
        val fallbackName = if (dialingIp || !isIpLiteral(origHost)) origHost else ""

        if (node.protocol == V2rayNode.PROTOCOL_HYSTERIA2) {
            stream.addProperty("network", "hysteria")
            stream.add("hysteriaSettings", JsonObject().apply {
                addProperty("version", 2)
                addProperty("auth", node.id)
            })
            stream.addProperty("security", "tls")
            stream.add("tlsSettings", tlsSettings(node, fallbackName, defaultAlpn = "h3"))
            if (node.hyObfsPassword.isNotBlank()) {
                stream.add("finalmask", JsonObject().apply {
                    add("udp", JsonArray().apply {
                        add(JsonObject().apply {
                            addProperty("type", "salamander")
                            add("settings", JsonObject().apply { addProperty("password", node.hyObfsPassword) })
                        })
                    })
                })
            }
            return stream
        }
        if (node.protocol == V2rayNode.PROTOCOL_WIREGUARD) return null

        val host = node.host.trim().ifBlank { fallbackName }
        val path = node.path.trim()
        stream.addProperty("network", node.network.ifBlank { V2rayNode.NET_TCP })
        when (node.network) {
            V2rayNode.NET_TCP -> if (node.headerType == "http") {
                stream.add("tcpSettings", JsonObject().apply {
                    add("header", JsonObject().apply {
                        addProperty("type", "http")
                        add("request", JsonObject().apply {
                            add("path", splitCsv(path.ifBlank { "/" }))
                            add("headers", JsonObject().apply {
                                if (host.isNotBlank()) add("Host", splitCsv(host))
                            })
                        })
                    })
                })
            }
            V2rayNode.NET_WS -> stream.add("wsSettings", JsonObject().apply {
                addProperty("path", path.ifBlank { "/" })
                if (host.isNotBlank()) addProperty("host", host)
            })
            V2rayNode.NET_HTTPUPGRADE -> stream.add("httpupgradeSettings", JsonObject().apply {
                addProperty("path", path.ifBlank { "/" })
                if (host.isNotBlank()) addProperty("host", host)
            })
            V2rayNode.NET_XHTTP -> stream.add("xhttpSettings", JsonObject().apply {
                addProperty("path", path.ifBlank { "/" })
                if (host.isNotBlank()) addProperty("host", host)
                addProperty("mode", node.mode.ifBlank { "auto" })
                if (node.extra.isNotBlank()) {
                    try {
                        add("extra", JsonParser.parseString(node.extra).asJsonObject)
                    } catch (_: Exception) { }
                }
            })
            V2rayNode.NET_GRPC -> stream.add("grpcSettings", JsonObject().apply {
                addProperty("serviceName", path)
                addProperty("multiMode", node.mode == "multi")
                if (node.host.isNotBlank()) addProperty("authority", node.host.trim())
            })
            V2rayNode.NET_KCP -> stream.add("kcpSettings", JsonObject().apply {
                add("header", JsonObject().apply { addProperty("type", node.headerType.ifBlank { "none" }) })
                if (path.isNotBlank()) addProperty("seed", path)
            })
        }

        when (node.security) {
            V2rayNode.SEC_TLS -> {
                stream.addProperty("security", "tls")
                stream.add("tlsSettings", tlsSettings(node, node.host.trim().ifBlank { fallbackName }))
            }
            V2rayNode.SEC_REALITY -> {
                stream.addProperty("security", "reality")
                stream.add("realitySettings", JsonObject().apply {
                    addProperty("serverName", node.sni.trim())
                    addProperty("fingerprint", node.fingerprint.ifBlank { "chrome" })
                    addProperty("publicKey", node.publicKey.trim())
                    addProperty("shortId", node.shortId.trim())
                    if (node.spiderX.isNotBlank()) addProperty("spiderX", node.spiderX.trim())
                })
            }
            else -> stream.addProperty("security", "none")
        }

        if (node.fragmentEnabled && node.security != V2rayNode.SEC_NONE) {
            // TLS ClientHello fragmentation (Xray finalmask; replaces freedom "fragment").
            stream.add("finalmask", JsonObject().apply {
                add("tcp", JsonArray().apply {
                    add(JsonObject().apply {
                        addProperty("type", "fragment")
                        add("settings", JsonObject().apply {
                            addProperty("packets", node.fragmentPackets.ifBlank { "tlshello" })
                            addProperty("length", node.fragmentLength.ifBlank { "100-200" })
                            addProperty("delay", node.fragmentInterval.ifBlank { "10-20" })
                        })
                    })
                })
            })
        }
        return stream
    }

    private fun tlsSettings(node: V2rayNode, fallbackSni: String, defaultAlpn: String = "") = JsonObject().apply {
        val sni = node.sni.trim().ifBlank { fallbackSni }
        if (sni.isNotBlank()) addProperty("serverName", sni)
        if (node.pinnedCertSha256.isNotBlank()) addProperty("pinnedPeerCertSha256", node.pinnedCertSha256.trim())
        if (node.verifyCertByName.isNotBlank()) addProperty("verifyPeerCertByName", node.verifyCertByName.trim())
        val alpn = node.alpn.ifBlank { defaultAlpn }
        if (alpn.isNotBlank()) add("alpn", splitCsv(alpn))
        if (node.fingerprint.isNotBlank()) addProperty("fingerprint", node.fingerprint)
    }

    fun isIpLiteral(s: String): Boolean {
        if (s.isEmpty()) return false
        if (s.contains(':')) return true // IPv6
        val parts = s.split('.')
        return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
    }
}
