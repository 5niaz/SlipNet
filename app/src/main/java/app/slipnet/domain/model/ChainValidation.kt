package app.slipnet.domain.model

import app.slipnet.tunnel.v2ray.relaysUdp
import app.slipnet.tunnel.v2ray.toV2rayNode
import app.slipnet.tunnel.v2ray.udpOnlyTransport

/**
 * What a tunnel type provides when used as an intermediate layer in a chain.
 */
enum class LayerOutput {
    /** Raw TCP port forwarding (no SOCKS5 handshake needed). */
    RAW_TCP,
    /** SOCKS5 proxy (caller must send SOCKS5 CONNECT). */
    SOCKS5
}

/**
 * Validate and describe chain compatibility for tunnel types.
 *
 * Bridges are Kotlin object singletons, so a chain cannot contain two profiles
 * that use the same underlying bridge. The bridge groups are:
 * - DnsttBridge: DNSTT, NOIZDNS
 * - SlipstreamBridge: SLIPSTREAM
 * - SshTunnelBridge: SSH (and the SSH layer in combo types)
 * - NaiveBridge: NAIVE
 * - SnowflakeBridge/TorSocksBridge: SNOWFLAKE
 * - SoarBridge: SOAR
 *
 * In a chain, combo types (DNSTT_SSH, SLIPSTREAM_SSH, etc.) are NOT used.
 * Each profile contributes exactly one layer using its single-layer tunnel type.
 * Valid single-layer types for chaining: DNSTT, NOIZDNS, VAYDNS, SOAR, SLIPSTREAM, SSH, NAIVE,
 * SNOWFLAKE, DOH, SOCKS5.
 */
object ChainValidation {

    /** Tunnel types that can be used in a chain (single-layer types only). */
    val CHAINABLE_TYPES = setOf(
        TunnelType.DNSTT, TunnelType.NOIZDNS, TunnelType.VAYDNS, TunnelType.SOAR, TunnelType.SLIPSTREAM,
        TunnelType.SSH, TunnelType.NAIVE, TunnelType.SNOWFLAKE, TunnelType.DOH,
        TunnelType.SOCKS5, TunnelType.VLESS
    )

    /** Tunnel types that can serve as an intermediate (non-final) layer. */
    val CAN_BE_INTERMEDIATE = setOf(
        TunnelType.DNSTT, TunnelType.NOIZDNS, TunnelType.VAYDNS, TunnelType.SOAR, TunnelType.SLIPSTREAM,
        TunnelType.NAIVE, TunnelType.SNOWFLAKE, TunnelType.SOCKS5,
        TunnelType.SSH, TunnelType.DOH, TunnelType.VLESS
    )

    /** Tunnel types that can serve as the final (innermost) layer. */
    val CAN_BE_FINAL = setOf(
        TunnelType.SSH, TunnelType.DNSTT, TunnelType.NOIZDNS, TunnelType.VAYDNS, TunnelType.SOAR,
        TunnelType.SLIPSTREAM, TunnelType.NAIVE, TunnelType.SNOWFLAKE, TunnelType.DOH,
        TunnelType.SOCKS5, TunnelType.VLESS
    )

    /** What a tunnel type provides to the next layer in the chain. */
    fun outputType(type: TunnelType): LayerOutput? = when (type) {
        // Standalone DNSTT/NoizDNS/Slipstream tunnel to a remote Dante SOCKS5 proxy,
        // so the next layer must perform a SOCKS5 handshake (with auth) to connect.
        TunnelType.DNSTT, TunnelType.NOIZDNS, TunnelType.VAYDNS -> LayerOutput.SOCKS5
        TunnelType.SLIPSTREAM -> LayerOutput.SOCKS5
        // Soar's client is itself a SOCKS5 server; its server dials each destination.
        TunnelType.SOAR -> LayerOutput.SOCKS5
        TunnelType.SSH -> LayerOutput.SOCKS5
        TunnelType.NAIVE -> LayerOutput.SOCKS5
        TunnelType.SNOWFLAKE -> LayerOutput.SOCKS5
        TunnelType.SOCKS5 -> LayerOutput.SOCKS5
        // DohBridge is itself a SOCKS5 server: CONNECTs are TCP-forwarded
        // with DoH name resolution, so the next layer (e.g. Tor) can CONNECT
        // through it to reach bridges/CDN endpoints that local DNS can't resolve.
        TunnelType.DOH -> LayerOutput.SOCKS5
        // Xray exposes a local SOCKS5 inbound
        TunnelType.VLESS -> LayerOutput.SOCKS5
        else -> null
    }

    /** What transport the tunnel type can consume from a previous layer. */
    fun canConsumeInput(type: TunnelType, input: LayerOutput): Boolean = when (type) {
        TunnelType.SSH -> true  // SSH can connect over raw TCP or SOCKS5
        // Socks5ProxyInstance dials its remote server through the previous SOCKS5 layer
        TunnelType.SOCKS5 -> input == LayerOutput.SOCKS5
        TunnelType.DNSTT, TunnelType.NOIZDNS, TunnelType.VAYDNS -> input == LayerOutput.SOCKS5  // needs SOCKS5 for resolver bypass
        // NaiveProxy has no upstream option and the app is excluded from its own VPN,
        // so behind another layer it would silently connect direct: first layer only.
        TunnelType.NAIVE -> false
        // Soar sends its resolver queries as DNS over TCP through the previous layer's SOCKS5
        TunnelType.SOAR -> input == LayerOutput.SOCKS5
        TunnelType.SLIPSTREAM -> false  // Slipstream connects to its own server directly
        // DoH can route its upstream HTTPS through a previous SOCKS5 layer
        // (e.g. Snowflake/Tor), giving DoH-over-Tor.
        TunnelType.DOH -> input == LayerOutput.SOCKS5
        // Tor can route its own connections (and PTs: meek/obfs4/webtunnel)
        // through a previous SOCKS5 layer via torrc Socks5Proxy and
        // TOR_PT_PROXY, giving Tor-over-DoH for regions where direct access
        // to bridge endpoints is blocked but a DoH resolver is still reachable.
        TunnelType.SNOWFLAKE -> input == LayerOutput.SOCKS5
        // Xray dials its server through the previous SOCKS5 (dialerProxy)
        TunnelType.VLESS -> input == LayerOutput.SOCKS5
        else -> false
    }

    /**
     * Map tunnel type to its singleton bridge group name.
     * Two profiles with the same bridge group cannot coexist in a chain.
     */
    fun bridgeGroup(type: TunnelType): String = when (type) {
        TunnelType.DNSTT, TunnelType.NOIZDNS -> "dnstt"
        TunnelType.VAYDNS -> "vaydns"
        TunnelType.SOAR -> "soar"
        TunnelType.SLIPSTREAM -> "slipstream"
        TunnelType.SSH -> "ssh"
        TunnelType.NAIVE -> "naive"
        TunnelType.SNOWFLAKE -> "snowflake"
        TunnelType.DOH -> "doh"
        TunnelType.SOCKS5 -> "socks5"
        TunnelType.VLESS -> "xray"
        else -> type.value
    }

    /**
     * Whether the tunnel type needs the VPN interface established before starting.
     * Types that use addDisallowedApplication need VPN first.
     * Slipstream uses JNI protect_socket so it can start before VPN.
     */
    fun needsVpnFirst(type: TunnelType): Boolean = when (type) {
        TunnelType.SLIPSTREAM -> false
        TunnelType.SNOWFLAKE -> false
        else -> true
    }

    /** UDP-only transport of a V2Ray profile (see V2rayNode.udpOnlyTransport), or null. */
    private fun udpOnlyTransportOf(profile: ServerProfile): String? = try {
        if (profile.tunnelType == TunnelType.VLESS) profile.toV2rayNode().udpOnlyTransport() else null
    } catch (_: Exception) {
        null
    }

    /**
     * Whether [profile], as an intermediate layer, relays UDP (SOCKS5 UDP ASSOCIATE)
     * for the next layer. Only the V2Ray-family cores do (not Psiphon); Tor, SSH,
     * SOCKS5, DoH, Naive, Soar and the DNS tunnels carry TCP CONNECT only.
     */
    fun relaysUdp(profile: ServerProfile): Boolean = profile.tunnelType == TunnelType.VLESS && try {
        profile.toV2rayNode().relaysUdp()
    } catch (_: Exception) { true }

    private fun isL2tp(profile: ServerProfile): Boolean = profile.tunnelType == TunnelType.VLESS && try {
        profile.toV2rayNode().protocol == app.slipnet.tunnel.v2ray.V2rayNode.PROTOCOL_L2TP
    } catch (_: Exception) { false }

    /** Built-in Snowflake / Smart Connect: its broker contact ignores an upstream proxy. */
    private fun isBuiltInSnowflake(profile: ServerProfile): Boolean {
        if (profile.tunnelType != TunnelType.SNOWFLAKE) return false
        val lines = profile.torBridgeLines.trim()
        return lines.isBlank() || lines == "SNOWFLAKE_AMP" || lines == "SMART"
    }

    /**
     * Validate a chain of profiles. Returns null if valid, or an error message.
     */
    fun validate(profiles: List<ServerProfile>): String? {
        if (profiles.size < 2) return "Chain must have at least 2 profiles"
        if (profiles.size > 4) return "Chain cannot have more than 4 layers"

        // Check all types are single-layer chainable
        for ((i, p) in profiles.withIndex()) {
            if (p.tunnelType !in CHAINABLE_TYPES) {
                return "${p.name}: ${p.tunnelType.displayName} cannot be used in a chain (use single-layer types)"
            }
        }

        // Check no duplicate bridge groups (SSH supports multi-instance)
        val groups = mutableSetOf<String>()
        for (p in profiles) {
            val group = bridgeGroup(p.tunnelType)
            if (group == "ssh" || group == "socks5" || group == "xray") continue  // multi-instance  // SSH and SOCKS5 support multiple instances
            if (!groups.add(group)) {
                return "Cannot have two profiles using the same tunnel type (${p.tunnelType.displayName})"
            }
        }

        // Check intermediate layers can provide output
        for (i in 0 until profiles.size - 1) {
            val p = profiles[i]
            if (p.tunnelType !in CAN_BE_INTERMEDIATE) {
                return "${p.name}: ${p.tunnelType.displayName} cannot be used as intermediate layer"
            }
            val output = outputType(p.tunnelType)
                ?: return "${p.name}: ${p.tunnelType.displayName} cannot provide output to next layer"

            // Check next layer can consume this output
            val next = profiles[i + 1]
            when {
                next.tunnelType == TunnelType.SLIPSTREAM || next.tunnelType == TunnelType.NAIVE ->
                    return "${next.name}: ${next.tunnelType.displayName} connects to its server directly and " +
                        "can't go through another layer. Put it first in the chain"
                next.tunnelType in setOf(TunnelType.DNSTT, TunnelType.NOIZDNS, TunnelType.VAYDNS) &&
                    p.tunnelType == TunnelType.SSH ->
                    return "${next.name}: ${next.tunnelType.displayName} can't send its DNS queries through " +
                        "SSH (${p.name}), so that layer would be skipped. Put ${next.tunnelType.displayName} first"
                // VayDNS has no upstream option; it would query its resolvers directly
                next.tunnelType == TunnelType.VAYDNS ->
                    return "${next.name}: VayDNS can't go through another layer. Put it first in the chain"
                !canConsumeInput(next.tunnelType, output) ->
                    return "${next.name} (${next.tunnelType.displayName}) cannot connect through ${p.name} (${p.tunnelType.displayName})"
            }

            if (isL2tp(next)) {
                return "${next.name}: L2TP/IPsec needs direct UDP 500/4500 and must be the first layer. " +
                    "Put it first, or use OpenVPN"
            }
            if (isBuiltInSnowflake(next)) {
                return "${next.name}: built-in Snowflake/Smart Connect can't go through another layer " +
                    "(its broker contact goes direct). Use an obfs4/meek_lite/webtunnel bridge line, or put it first"
            }

            // A node whose transport is UDP-only needs UDP ASSOCIATE from the previous
            // layer; only a V2Ray-family layer (not Psiphon) provides it.
            val udp = udpOnlyTransportOf(next)
            if (udp != null && !relaysUdp(p)) {
                return "${next.name}: $udp needs UDP, but ${p.name} (${p.tunnelType.displayName}) " +
                    "only carries TCP. Use a TCP transport (e.g. TCP/WS/gRPC/xhttp, MASQUE HTTP/2, OpenVPN TCP) " +
                    "or put it first in the chain"
            }
        }

        // Check final layer
        val last = profiles.last()
        if (last.tunnelType !in CAN_BE_FINAL) {
            return "${last.name}: ${last.tunnelType.displayName} cannot be used as final layer"
        }

        return null
    }
}
