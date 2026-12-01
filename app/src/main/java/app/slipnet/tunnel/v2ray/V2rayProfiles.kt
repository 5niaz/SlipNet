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
