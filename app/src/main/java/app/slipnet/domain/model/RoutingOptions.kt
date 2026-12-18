package app.slipnet.domain.model

import java.io.DataInputStream
import java.io.File
import java.io.InputStream

/**
 * Routing / sniffing / DNS options for the V2Ray-family cores (Xray, sing-box,
 * mihomo). No Android deps, so it can be checked on the JVM.
 *
 * Defaults reproduce the behaviour before these settings existed: sniffing on
 * (http/tls/quic, route only), no fake DNS, no local DNS port, AsIs, global proxy.
 */
data class RoutingOptions(
    val sniffing: Boolean = true,
    val fakeDns: Boolean = false,
    val localDns: Boolean = false,
    val localDnsPort: Int = DEFAULT_LOCAL_DNS_PORT,
    /** Xray routing.domainStrategy: AsIs / IPIfNonMatch / IPOnDemand. */
    val domainStrategy: String = "AsIs",
    val preset: RoutingPreset = RoutingPreset.GLOBAL,
    val blockAds: Boolean = false,
    val customProxy: List<String> = emptyList(),
    val customDirect: List<String> = emptyList(),
    val customBlock: List<String> = emptyList(),
    /** VPN DNS servers (IP literals) for the core's DNS module; empty = built-in 1.1.1.1, 8.8.8.8. */
    val vpnDns: List<String> = emptyList(),
    /** IPv6 setting: true when IPv6 is not blocked (Through tunnel / Prefer IPv6). */
    val ipv6Enabled: Boolean = false,
    /** IPv6 setting = Prefer IPv6. */
    val preferIpv6: Boolean = false
) {
    /** Sniffing is required by fake DNS. */
    val effectiveSniffing: Boolean get() = sniffing || fakeDns

    val bypassLan: Boolean get() = preset == RoutingPreset.BYPASS_LAN || preset == RoutingPreset.BYPASS_LAN_IR
    val bypassIran: Boolean get() = preset == RoutingPreset.BYPASS_IR || preset == RoutingPreset.BYPASS_LAN_IR

    /** True when any routing rule (custom or predefined) is set. */
    val hasRules: Boolean get() = preset != RoutingPreset.GLOBAL || blockAds ||
        customProxy.isNotEmpty() || customDirect.isNotEmpty() || customBlock.isNotEmpty()

    companion object {
        const val DEFAULT_LOCAL_DNS_PORT = 10853
        val DEFAULT = RoutingOptions()
        val DOMAIN_STRATEGIES = listOf("AsIs", "IPIfNonMatch", "IPOnDemand")
        /** Fake DNS pools (same as v2rayNG). */
        const val FAKE_POOL_V4 = "198.18.0.0/15"
        const val FAKE_POOL_V6 = "fc00::/18"
        val PRIVATE_CIDRS = listOf(
            "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
            "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
            "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"
        )
    }
}

enum class RoutingPreset(val value: String, val displayName: String, val description: String) {
    GLOBAL("global", "Global proxy (default)", "Everything goes through the proxy."),
    BYPASS_LAN("bypass_lan", "Bypass LAN", "Local network addresses go direct."),
    BYPASS_IR("bypass_ir", "Bypass Iran", "Iranian sites and IPs go direct (geosite:category-ir, geoip:ir)."),
    BYPASS_LAN_IR("bypass_lan_ir", "Bypass LAN & Iran", "Local network and Iranian sites/IPs go direct.");

    companion object {
        fun fromValue(v: String?): RoutingPreset = entries.find { it.value == v } ?: GLOBAL
    }
}

/**
 * One routing rule line, in Xray syntax:
 * `domain:x` (x and subdomains), `full:x`, `keyword:x` (or a bare word without
 * a dot), `regexp:x`, `geosite:x`, `geoip:x`, an IP or CIDR (v4/v6). A bare
 * host name like `example.com` means `domain:example.com`.
 */
data class RouteRule(val type: Type, val value: String) {
    enum class Type { DOMAIN, FULL, KEYWORD, REGEXP, GEOSITE, GEOIP, CIDR }

    val isIp: Boolean get() = type == Type.GEOIP || type == Type.CIDR

    /** Xray routing syntax. */
    fun toXray(): String = when (type) {
        Type.DOMAIN -> "domain:$value"
        Type.FULL -> "full:$value"
        Type.KEYWORD -> value // plain string = substring match in Xray
        Type.REGEXP -> "regexp:$value"
        Type.GEOSITE -> "geosite:$value"
        Type.GEOIP -> "geoip:$value"
        Type.CIDR -> value
    }

    override fun toString(): String = when (type) {
        Type.KEYWORD -> "keyword:$value"
        Type.CIDR -> value
        else -> toXray()
    }
}

object RouteRules {
    private val GEO_CODE = Regex("^[a-z0-9][a-z0-9_!@.-]*$")
    private val HOST = Regex("^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*\\.?$")

    /** Parses one line. Returns the rule, or an error message. Blank and `#` lines give (null, null). */
    fun parse(raw: String): Pair<RouteRule?, String?> {
        val line = raw.trim()
        if (line.isEmpty() || line.startsWith("#")) return null to null
        val i = line.indexOf(':')
        val prefix = if (i > 0) line.substring(0, i).lowercase() else ""
        val rest = if (i > 0) line.substring(i + 1).trim() else line
        fun host(t: RouteRule.Type): Pair<RouteRule?, String?> {
            val h = rest.lowercase().trimEnd('.')
            return if (h.isNotEmpty() && HOST.matches(h)) RouteRule(t, h) to null
            else null to "\"$line\": not a valid domain"
        }
        return when (prefix) {
            "domain" -> host(RouteRule.Type.DOMAIN)
            "full" -> host(RouteRule.Type.FULL)
            "keyword" -> if (rest.isNotEmpty() && rest.none { it.isWhitespace() || it == ',' })
                RouteRule(RouteRule.Type.KEYWORD, rest.lowercase()) to null else null to "\"$line\": empty or invalid keyword"
            "regexp" -> try {
                if (rest.isEmpty()) null to "\"$line\": empty regexp"
                else { Regex(rest); RouteRule(RouteRule.Type.REGEXP, rest) to null }
            } catch (e: Exception) { null to "\"$line\": invalid regexp" }
            "geosite", "geoip" -> {
                val c = rest.lowercase()
                if (!GEO_CODE.matches(c)) null to "\"$line\": invalid $prefix code"
                else RouteRule(if (prefix == "geosite") RouteRule.Type.GEOSITE else RouteRule.Type.GEOIP, c) to null
            }
            else -> {
                cidr(line)?.let { return RouteRule(RouteRule.Type.CIDR, it) to null }
                if (line.contains(':')) return null to "\"$line\": unknown prefix (use domain:, full:, keyword:, regexp:, geosite:, geoip: or an IP/CIDR)"
                val h = line.lowercase().trimEnd('.')
                when {
                    h.contains('.') && HOST.matches(h) -> RouteRule(RouteRule.Type.DOMAIN, h) to null
                    HOST.matches(h) -> RouteRule(RouteRule.Type.KEYWORD, h) to null
                    else -> null to "\"$line\": not a domain, IP or rule"
                }
            }
        }
    }

    /** Parses a list (one rule per line; regexps may contain commas). Bad lines are skipped and reported. */
    fun parseAll(lines: List<String>): Pair<List<RouteRule>, List<String>> {
        val ok = mutableListOf<RouteRule>(); val err = mutableListOf<String>()
        for (l in lines.flatMap { it.split('\n') }) {
            val (r, e) = parse(l)
            if (r != null && r !in ok) ok += r
            if (e != null) err += e
        }
        return ok to err
    }

    fun splitText(text: String): List<String> = text.split('\n').map { it.trim() }.filter { it.isNotEmpty() }

    /** First error in [text], or null. */
    fun firstError(text: String): String? = parseAll(splitText(text)).second.firstOrNull()

    /** Normalised CIDR (an IP gets /32 or /128), or null if [s] is not an IP/CIDR. */
    fun cidr(s: String): String? {
        val slash = s.indexOf('/')
        val ip = if (slash >= 0) s.substring(0, slash) else s
        val bits = if (slash >= 0) s.substring(slash + 1).toIntOrNull() ?: return null else -1
        val v4 = ip.split('.')
        if (v4.size == 4 && v4.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && p.toInt() <= 255 }) {
            if (slash >= 0 && bits !in 0..32) return null
            return if (bits < 0) "$ip/32" else "$ip/$bits"
        }
        if (ip.contains(':') && ip.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' } &&
            ip.count { it == ':' } in 2..7 && ip.split("::").size <= 2) {
            if (slash >= 0 && bits !in 0..128) return null
            return if (bits < 0) "${ip.lowercase()}/128" else "${ip.lowercase()}/$bits"
        }
        return null
    }
}

/**
 * Reads the list codes in a v2ray geoip.dat / geosite.dat (protobuf
 * GeoIPList / GeoSiteList: repeated entry = 1 { string code = 1; ... }), so a
 * rule naming a code the file lacks is dropped instead of making Xray fail.
 */
object GeoCodes {
    fun read(file: File): Set<String> = try { file.inputStream().buffered().use { read(it) } } catch (_: Exception) { emptySet() }

    fun read(input: InputStream): Set<String> {
        val inp = DataInputStream(input)
        val out = HashSet<String>()
        while (true) {
            val tag = varint(inp) ?: break
            val wire = (tag and 7).toInt()
            if (wire != 2) return out // unexpected layout: stop
            val len = varint(inp) ?: break
            val entry = ByteArray(len.toInt())
            inp.readFully(entry)
            if ((tag ushr 3).toInt() == 1) code(entry)?.let { out += it.lowercase() }
        }
        return out
    }

    private fun code(b: ByteArray): String? {
        var p = 0
        fun vi(): Long { var r = 0L; var s = 0; while (true) { val x = b[p++].toInt() and 0xff; r = r or ((x and 0x7f).toLong() shl s); if (x < 0x80) return r; s += 7 } }
        while (p < b.size) {
            val tag = vi(); val wire = (tag and 7).toInt(); val field = (tag ushr 3).toInt()
            when (wire) {
                0 -> vi()
                2 -> { val l = vi().toInt(); if (field == 1) return String(b, p, l, Charsets.UTF_8); p += l }
                1 -> p += 8
                5 -> p += 4
                else -> return null
            }
        }
        return null
    }

    private fun varint(inp: DataInputStream): Long? {
        var r = 0L; var s = 0
        while (true) {
            val x = inp.read()
            if (x < 0) return if (s == 0) null else throw java.io.EOFException()
            r = r or ((x and 0x7f).toLong() shl s)
            if (x < 0x80) return r
            s += 7
        }
    }
}
