package app.slipnet.tunnel.aether

import app.slipnet.tunnel.v2ray.V2rayNode
import com.google.gson.Gson
import java.net.URLDecoder
import java.net.URLEncoder

/** Aether profile options, summary and share link (no Android deps; see [Aether] for the runtime). */
object AetherConfig {
    val PROTOCOLS = listOf("masque", "wg", "gool", "mim")
    val SCAN_MODES = listOf("turbo", "balanced", "thorough", "verified", "ironclad")
    val NOIZE = listOf("firewall", "off", "light", "balanced", "gfw", "aggressive")
    val IPS = listOf("4", "6", "dual")

    /** Psiphon runs through the same engine (--psiphon-only). */
    const val PSIPHON = "psiphon"
    val PSIPHON_MODES = listOf("auto", "cdn", "direct")
    /** Exit countries Psiphon offered (AvailableEgressRegions, 2026-12-05); "" = best/any. */
    val PSIPHON_REGIONS = linkedMapOf(
        "" to "Best available", "AT" to "Austria", "AU" to "Australia", "BE" to "Belgium", "CA" to "Canada",
        "CH" to "Switzerland", "CZ" to "Czechia", "DE" to "Germany", "DK" to "Denmark", "ES" to "Spain",
        "FI" to "Finland", "FR" to "France", "GB" to "United Kingdom", "ID" to "Indonesia", "IE" to "Ireland",
        "IN" to "India", "IT" to "Italy", "JP" to "Japan", "LT" to "Lithuania", "NL" to "Netherlands",
        "NO" to "Norway", "PL" to "Poland", "RO" to "Romania", "RS" to "Serbia", "SE" to "Sweden",
        "SG" to "Singapore", "US" to "United States"
    )
    fun regionLabel(cc: String): String {
        val name = PSIPHON_REGIONS[cc] ?: cc
        if (cc.length != 2) return name
        val flag = String(Character.toChars(0x1F1E6 + (cc[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (cc[1] - 'A')))
        return "$flag $name ($cc)"
    }
    val SNIS = listOf(
        "www.cloudflare.com", "consumer-masque.cloudflareclient.com", "tgju.org",
        "speed.cloudflare.com", "cdnjs.cloudflare.com", "www.speedtest.net"
    )

    data class Options(
        var protocol: String = "masque",
        /** MASQUE carrier: false = HTTP/3 (QUIC), true = HTTP/2 (TCP). */
        var h2: Boolean = false,
        var scan: String = "balanced",
        /** "" = Aether's default for the protocol (firewall for MASQUE, balanced for WG/gool). */
        var noize: String = "",
        var ip: String = "4",
        var sni: String = "",
        var fragment: Boolean = false,
        var quicV2: Boolean = true,
        var quickReconnect: Boolean = true,
        /** e.g. "!IR" or "DE,NL"; blank = off. */
        var exitLoc: String = "",
        var dns: String = "",
        /** Psiphon exit country (ISO code), "" = any. */
        var region: String = "",
        /** Psiphon shape: auto, cdn (fronted meek only) or direct. */
        var psiphonMode: String = "auto"
    )

    fun isPsiphon(node: V2rayNode) = node.protocol == V2rayNode.PROTOCOL_AETHER && options(node).protocol == PSIPHON

    fun newPsiphonNode(region: String = ""): V2rayNode =
        V2rayNode(remark = "Psiphon" + (if (region.isNotBlank()) " $region" else ""), protocol = V2rayNode.PROTOCOL_AETHER,
            address = "", port = 0, customJson = gson.toJson(Options(protocol = PSIPHON, region = region)))


    fun options(node: V2rayNode): Options =
        try { gson.fromJson(node.customJson, Options::class.java) ?: Options() } catch (_: Exception) { Options() }

    fun withOptions(node: V2rayNode, o: Options): V2rayNode = node.copy(customJson = gson.toJson(o))

    fun newNode(remark: String = "Aether WARP"): V2rayNode =
        V2rayNode(remark = remark, protocol = V2rayNode.PROTOCOL_AETHER, address = "", port = 0, customJson = gson.toJson(Options()))

    private val gson = Gson()

    fun peerOf(node: V2rayNode): String? {
        val a = node.address.trim()
        if (a.isBlank() || node.port !in 1..65535) return null
        return (if (a.contains(':') && !a.startsWith("[")) "[$a]" else a) + ":" + node.port
    }

    fun summary(node: V2rayNode): String {
        val o = options(node)
        if (o.protocol == PSIPHON) return "Psiphon · " + (if (o.region.isBlank()) "best country" else regionLabel(o.region)) +
            (if (o.psiphonMode != "auto") " · ${o.psiphonMode}" else "")
        val p = when (o.protocol) { "wg" -> "WireGuard"; "gool" -> "gool (WG in MASQUE)"; "mim" -> "MASQUE in MASQUE"; else -> "MASQUE" }
        val t = if (o.protocol == "masque" || o.protocol == "mim") (if (o.h2) " · H2" else " · H3") else ""
        return "Aether · $p$t · " + (peerOf(node) ?: "scan ${o.scan}")
    }

    // ---- share link ----------------------------------------------------
    // aether://<protocol>@<peer|auto>?transport=h3&scan=balanced&noize=..&ip=4&sni=..&fragment=1&quicv2=0&exit=..#remark

    fun toLink(node: V2rayNode): String {
        val o = options(node)
        if (o.protocol == PSIPHON) {
            val q = linkedMapOf<String, String>()
            if (o.region.isNotBlank()) q["region"] = o.region
            if (o.psiphonMode != "auto") q["pmode"] = o.psiphonMode
            return "aether://psiphon@auto" + (if (q.isEmpty()) "" else "?" + q.entries.joinToString("&") { it.key + "=" + enc(it.value) }) +
                (if (node.remark.isNotBlank()) "#" + enc(node.remark) else "")
        }
        val q = linkedMapOf<String, String>()
        if (o.protocol == "masque" || o.protocol == "mim" || o.protocol == "gool") q["transport"] = if (o.h2) "h2" else "h3"
        q["scan"] = o.scan
        if (o.noize.isNotBlank()) q["noize"] = o.noize
        q["ip"] = o.ip
        if (o.sni.isNotBlank()) q["sni"] = o.sni
        if (o.fragment) q["fragment"] = "1"
        if (!o.quicV2) q["quicv2"] = "0"
        if (o.exitLoc.isNotBlank()) q["exit"] = o.exitLoc
        if (o.dns.isNotBlank()) q["dns"] = o.dns
        val peer = peerOf(node) ?: "auto"
        return "aether://${o.protocol}@$peer?" + q.entries.joinToString("&") { it.key + "=" + enc(it.value) } +
            (if (node.remark.isNotBlank()) "#" + enc(node.remark) else "")
    }

    fun parseLink(link: String): V2rayNode? {
        if (!link.startsWith("aether://", true)) return null
        var rest = link.substringAfter("://")
        val remark = rest.substringAfter('#', "").let { dec(it) }
        rest = rest.substringBefore('#')
        val query = rest.substringAfter('?', "")
        val head = rest.substringBefore('?')
        val q = query.split('&').filter { it.contains('=') }.associate { dec(it.substringBefore('=')) to dec(it.substringAfter('=')) }
        val proto = head.substringBefore('@', "masque").ifBlank { "masque" }
        val peer = head.substringAfter('@', "auto")
        var addr = ""; var port = 0
        if (peer != "auto" && peer.isNotBlank()) {
            if (peer.startsWith("[")) { addr = peer.substringAfter('[').substringBefore(']'); port = peer.substringAfterLast("]:", "").toIntOrNull() ?: 0 }
            else { addr = peer.substringBeforeLast(':'); port = peer.substringAfterLast(':').toIntOrNull() ?: 0 }
        }
        val o = Options(
            protocol = proto.takeIf { it in PROTOCOLS || it == PSIPHON } ?: "masque",
            h2 = q["transport"] == "h2",
            scan = q["scan"]?.takeIf { it in SCAN_MODES } ?: "balanced",
            noize = q["noize"]?.takeIf { it in NOIZE } ?: "",
            ip = q["ip"]?.takeIf { it in IPS } ?: "4",
            sni = q["sni"].orEmpty(),
            fragment = q["fragment"] == "1",
            quicV2 = q["quicv2"] != "0",
            exitLoc = q["exit"].orEmpty(),
            dns = q["dns"].orEmpty(),
            region = q["region"].orEmpty().uppercase().take(2),
            psiphonMode = q["pmode"]?.takeIf { it in PSIPHON_MODES } ?: "auto"
        )
        return V2rayNode(remark = remark.ifBlank { if (o.protocol == PSIPHON) "Psiphon" else "Aether WARP" }, protocol = V2rayNode.PROTOCOL_AETHER, address = addr, port = port, customJson = gson.toJson(o))
    }

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8").replace("+", "%20")
    private fun dec(s: String) = try { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") } catch (_: Exception) { s }
}
