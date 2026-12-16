package app.slipnet.tunnel.v2ray

import app.slipnet.domain.model.ServerProfile
import app.slipnet.domain.model.TunnelType

/**
 * The V2Ray node for a VLESS/V2Ray profile. Profiles saved before the Xray
 * editor existed only have the legacy VLESS-over-WS fields; convert those.
 */
fun ServerProfile.toV2rayNode(): V2rayNode {
    V2rayNode.fromJson(v2rayConfig)?.let { return it }
    val viaCdn = cdnIp.isNotBlank()
    return V2rayNode(
        remark = name,
        protocol = V2rayNode.PROTOCOL_VLESS,
        address = if (viaCdn) cdnIp else domain,
        port = if (cdnPort > 0) cdnPort else 443,
        id = vlessUuid,
        network = if (vlessTransport == "tcp") V2rayNode.NET_TCP else V2rayNode.NET_WS,
        host = domain,
        path = vlessWsPath.ifBlank { "/" },
        security = if (vlessSecurity == "none") V2rayNode.SEC_NONE else V2rayNode.SEC_TLS,
        sni = vlessSni.ifBlank { domain },
        fingerprint = "chrome",
        allowInsecure = true,
        fragmentEnabled = sniFragmentEnabled && vlessSecurity != "none"
    )
}

/**
 * Copy a node onto a profile: stores its JSON and mirrors address/port/host
 * into the legacy fields that ping, export and the profile list still read.
 */
fun ServerProfile.withV2rayNode(node: V2rayNode): ServerProfile = copy(
    tunnelType = TunnelType.VLESS,
    v2rayConfig = node.toJson(),
    domain = if (node.isCustom) "" else node.host.ifBlank { node.address },
    cdnIp = if (node.isCustom) "" else node.address,
    cdnPort = if (node.isCustom) 443 else node.port,
    vlessUuid = if (node.protocol == V2rayNode.PROTOCOL_VLESS) node.id else "",
    vlessSecurity = if (node.security == V2rayNode.SEC_NONE) "none" else "tls",
    vlessTransport = node.network,
    vlessWsPath = node.path.ifBlank { "/" },
    vlessSni = node.sni,
    sniFragmentEnabled = node.fragmentEnabled
)

fun V2rayNode.toProfile(): ServerProfile =
    ServerProfile(name = remark.ifBlank { V2rayNode.protocolDisplayName(protocol) }).withV2rayNode(this)

/**
 * Name of the UDP-only transport this node's core dials its server with, or
 * null when it can run over TCP. Such a node cannot sit behind a chain layer
 * that only relays TCP (Tor, SSH, SOCKS5 bridge, DoH, Naive, DNS tunnels):
 * those answer UDP ASSOCIATE with "command not supported".
 * Clash / sing-box count only when all their proxies are UDP-based; custom JSON is not inspected.
 */
fun V2rayNode.udpOnlyTransport(): String? = when {
    isAether -> {
        val o = app.slipnet.tunnel.aether.AetherConfig.options(this)
        when {
            o.protocol == app.slipnet.tunnel.aether.AetherConfig.PSIPHON -> null
            o.protocol == "wg" -> "Aether WireGuard"
            o.protocol in setOf("masque", "mim", "gool") && !o.h2 -> "Aether MASQUE over HTTP/3"
            else -> null
        }
    }
    // OpenVPN dials its server through the upstream (UDP ASSOCIATE for proto udp);
    // L2TP never runs behind a layer (see ChainValidation).
    isGoVpn -> {
        val o = app.slipnet.tunnel.govpn.GoVpnConfig.options(this)
        when {
            protocol == V2rayNode.PROTOCOL_L2TP -> "L2TP/IPsec"
            app.slipnet.tunnel.govpn.GoVpnConfig.transport(o.ovpn) == "udp" -> "OpenVPN over UDP"
            else -> null
        }
    }
    // Clash / sing-box: only when every proxy it may pick is UDP-based.
    isClash -> try {
        val o = app.slipnet.tunnel.clash.ClashConfig.options(this)
        var es = app.slipnet.tunnel.clash.ClashConfig.entries(o.content)
        if (o.mode == app.slipnet.tunnel.clash.ClashConfig.MODE_SELECT && es.any { it.name == o.select })
            es = es.filter { it.name == o.select }
        if (es.isNotEmpty() && es.all { it.type.lowercase() in UDP_PROXY_TYPES })
            "Clash ${es.map { it.type.lowercase() }.distinct().joinToString("/")}" else null
    } catch (_: Exception) { null }
    isSingBox -> try {
        val o = app.slipnet.tunnel.singbox.SingBoxConfig.options(this)
        var es = app.slipnet.tunnel.singbox.SingBoxConfig.entries(o.content)
        if (o.mode == app.slipnet.tunnel.singbox.SingBoxConfig.MODE_SELECT && es.any { it.tag == o.select })
            es = es.filter { it.tag == o.select }
        if (es.isNotEmpty() && es.all { it.type.lowercase() in UDP_PROXY_TYPES })
            "sing-box ${es.map { it.type.lowercase() }.distinct().joinToString("/")}" else null
    } catch (_: Exception) { null }
    isCustom -> null
    isMasque -> if (mode == "h2") null else "MASQUE over HTTP/3 (QUIC)"
    protocol == V2rayNode.PROTOCOL_HYSTERIA2 -> "Hysteria2 (QUIC)"
    protocol == V2rayNode.PROTOCOL_WIREGUARD -> "WireGuard"
    protocol in V2rayNode.STREAM_PROTOCOLS && network == V2rayNode.NET_KCP -> "mKCP"
    protocol in V2rayNode.STREAM_PROTOCOLS && network == "quic" -> "QUIC"
    else -> null
}

/** Clash / sing-box proxy types whose transport is UDP only (QUIC / WireGuard). */
private val UDP_PROXY_TYPES = setOf("hysteria", "hysteria2", "hy2", "tuic", "wireguard", "amneziawg", "awg")

/**
 * Whether this node, as an intermediate chain layer, relays UDP (SOCKS5 UDP ASSOCIATE)
 * for the next layer. Xray / mihomo / sing-box / Aether / nilvpn do; Psiphon's
 * SOCKS (Aether --psiphon-only) is CONNECT only.
 */
fun V2rayNode.relaysUdp(): Boolean = !(isAether && app.slipnet.tunnel.aether.AetherConfig.isPsiphon(this))
