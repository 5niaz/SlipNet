package app.slipnet.presentation.profiles

import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import app.slipnet.tunnel.v2ray.V2rayNode
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import androidx.compose.ui.unit.sp

/**
 * v2rayNG-style editor for one V2Ray/Xray server: protocol, server, transport,
 * security (TLS/REALITY) and extras, plus paste/copy of share links.
 */
@Composable
fun V2rayNodeEditor(
    node: V2rayNode,
    error: String?,
    testResult: String?,
    onChange: (V2rayNode) -> Unit,
    onImport: (String) -> String?,
    shareLink: () -> String?,
    onTest: () -> Unit,
    masque: MasqueUi = MasqueUi(),
) {
    val clipboard = LocalClipboardManager.current
    var importMessage by remember { mutableStateOf<String?>(null) }
    fun upd(block: V2rayNode.() -> Unit) = onChange(node.copy().apply(block))

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = {
                val text = clipboard.getText()?.text.orEmpty()
                importMessage = if (text.isBlank()) "Clipboard is empty" else (onImport(text) ?: "Imported from clipboard")
            }, modifier = Modifier.weight(1f)) {
                Icon(Icons.Default.ContentPaste, null, Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Paste link")
            }
            OutlinedButton(onClick = {
                val link = shareLink()
                if (link != null) {
                    clipboard.setText(AnnotatedString(link))
                    importMessage = "Share link copied"
                } else importMessage = "No share link for this protocol"
            }, modifier = Modifier.weight(1f)) {
                Icon(Icons.Default.ContentCopy, null, Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text("Copy link")
            }
        }
        importMessage?.let { Hint(it) }

        Section("Server") {
            Dropdown(
                label = "Protocol",
                value = if (node.isClash && app.slipnet.tunnel.clash.ClashConfig.options(node).kind == "wireguard") PROTO_WG_CLASH
                    else if (app.slipnet.tunnel.aether.AetherConfig.isPsiphon(node)) PROTO_PSIPHON else node.protocol,
                options = V2rayNode.PROTOCOLS.flatMap {
                    if (it == V2rayNode.PROTOCOL_AETHER) listOf(it, PROTO_PSIPHON)
                    else if (it == V2rayNode.PROTOCOL_WIREGUARD) {
                        if (node.protocol == V2rayNode.PROTOCOL_WIREGUARD) listOf(PROTO_WG_CLASH, it) else listOf(PROTO_WG_CLASH)
                    } else listOf(it)
                },
                display = {
                    when (it) {
                        PROTO_WG_CLASH -> "WireGuard / AmneziaWG"
                        PROTO_PSIPHON -> "Psiphon"
                        V2rayNode.PROTOCOL_WIREGUARD -> "WireGuard (Xray, old)"
                        else -> V2rayNode.protocolDisplayName(it)
                    }
                },
                onSelect = { sel ->
                    val toWg = sel == PROTO_WG_CLASH
                    val toPsiphon = sel == PROTO_PSIPHON
                    val p = if (toWg) V2rayNode.PROTOCOL_CLASH else if (toPsiphon) V2rayNode.PROTOCOL_AETHER else sel
                    upd {
                        val wasPsiphon = protocol == V2rayNode.PROTOCOL_AETHER && customJson.contains("\"protocol\":\"psiphon\"")
                        if (p == V2rayNode.PROTOCOL_AETHER && toPsiphon != wasPsiphon) {
                            customJson = (if (toPsiphon) app.slipnet.tunnel.aether.AetherConfig.newPsiphonNode() else app.slipnet.tunnel.aether.AetherConfig.newNode()).customJson
                            address = ""; port = 0
                        }
                        val wasWg = protocol == V2rayNode.PROTOCOL_CLASH && customJson.contains("\"kind\":\"wireguard\"")
                        if (p == V2rayNode.PROTOCOL_CLASH && (toWg != wasWg || protocol != V2rayNode.PROTOCOL_CLASH)) {
                            customJson = (if (toWg) app.slipnet.tunnel.clash.ClashConfig.newWireGuardNode() else app.slipnet.tunnel.clash.ClashConfig.newNode()).customJson
                            address = ""; port = 0
                        }
                        protocol = p
                        if (p == V2rayNode.PROTOCOL_SHADOWSOCKS && method !in V2rayNode.SS_METHODS) method = "aes-256-gcm"
                        if (p == V2rayNode.PROTOCOL_VMESS && method !in V2rayNode.VMESS_CIPHERS) method = "auto"
                        if (p == V2rayNode.PROTOCOL_TROJAN && security == V2rayNode.SEC_NONE) security = V2rayNode.SEC_TLS
                        if (p == V2rayNode.PROTOCOL_HYSTERIA2) security = V2rayNode.SEC_TLS
                        if (p == V2rayNode.PROTOCOL_MASQUE) {
                            security = V2rayNode.SEC_NONE
                            if (sni.isBlank()) sni = app.slipnet.tunnel.masque.Masque.DEFAULT_SNI
                            if (mode != "h3") mode = "h2"
                            if (address.isBlank()) address = app.slipnet.tunnel.masque.Masque.DEFAULT_ENDPOINT
                            if (customJson.isNotBlank() && !customJson.contains("private_key")) customJson = ""
                        }
                        if (p == V2rayNode.PROTOCOL_CLASH) {
                            security = V2rayNode.SEC_NONE
                            if (!customJson.contains("\"mode\"") || !customJson.contains("\"kind\"")) {
                                customJson = app.slipnet.tunnel.clash.ClashConfig.newNode().customJson
                                address = ""; port = 0
                            }
                        }
                        if ((p == V2rayNode.PROTOCOL_OPENVPN || p == V2rayNode.PROTOCOL_L2TP) && (node.protocol != p || !customJson.contains("\"psk\""))) {
                            security = V2rayNode.SEC_NONE
                            customJson = (if (p == V2rayNode.PROTOCOL_OPENVPN) app.slipnet.tunnel.govpn.GoVpnConfig.newOpenVpn()
                                else app.slipnet.tunnel.govpn.GoVpnConfig.newL2tp()).customJson
                            address = ""; port = 0
                            if (remark.isBlank()) remark = V2rayNode.protocolDisplayName(p)
                        }
                        if (p == V2rayNode.PROTOCOL_SINGBOX && !customJson.contains("\"userAgent\":\"sing")) {
                            // keep what was in the form as a share link, when there is one
                            val link = if (node.protocol in V2rayNode.STREAM_PROTOCOLS || node.protocol == V2rayNode.PROTOCOL_HYSTERIA2)
                                app.slipnet.tunnel.v2ray.V2rayLinks.toLink(node) else null
                            security = V2rayNode.SEC_NONE
                            customJson = app.slipnet.tunnel.singbox.SingBoxConfig.toJson(app.slipnet.tunnel.singbox.SingBoxConfig.Options(content = link ?: ""))
                            address = ""; port = 0
                            if (remark.isBlank()) remark = "sing-box"
                        }
                        if (p == V2rayNode.PROTOCOL_AETHER) {
                            security = V2rayNode.SEC_NONE
                            if (customJson.isBlank() || !customJson.contains("\"scan\"")) {
                                customJson = app.slipnet.tunnel.aether.AetherConfig.newNode().customJson
                                address = ""; port = 0
                            }
                        }
                    }
                }
            )

            if (node.isMasque) {
                MasqueSection(node, masque, ::upd)
                return@Section
            }
            if (app.slipnet.tunnel.aether.AetherConfig.isPsiphon(node)) {
                PsiphonSection(node, ::upd)
                return@Section
            }
            if (node.isAether) {
                AetherSection(node, masque, ::upd)
                return@Section
            }
            if (node.isClash) {
                ClashSection(node, ::upd)
                return@Section
            }
            if (node.isGoVpn) {
                GoVpnSection(node, ::upd)
                return@Section
            }
            if (node.isSingBox) {
                SingBoxSection(node, ::upd)
                return@Section
            }

            if (node.isCustom) {
                OutlinedTextField(
                    value = node.customJson,
                    onValueChange = { v -> upd { customJson = v } },
                    label = { Text("Xray JSON config") },
                    supportingText = { Text("Full client config. Inbounds are replaced by the app's local SOCKS port.") },
                    textStyle = TextStyle(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 200.dp)
                )
                return@Section
            }

            Field("Address", node.address, "server.example.com or IP") { v -> upd { address = v.trim() } }
            Field("Port", node.port.toString(), "443", number = true) { v -> upd { port = v.filter(Char::isDigit).take(5).toIntOrNull() ?: 0 } }

            when (node.protocol) {
                V2rayNode.PROTOCOL_VLESS -> {
                    Field("UUID (id)", node.id, "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx") { v -> upd { id = v.trim() } }
                    Dropdown("Flow", node.flow, V2rayNode.VLESS_FLOWS, { it.ifBlank { "none" } }) { v -> upd { flow = v } }
                    Field("Encryption", node.encryption, "none") { v -> upd { encryption = v.trim() } }
                }
                V2rayNode.PROTOCOL_VMESS -> {
                    Field("UUID (id)", node.id, "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx") { v -> upd { id = v.trim() } }
                    Field("alterId", node.alterId.toString(), "0", number = true) { v -> upd { alterId = v.toIntOrNull() ?: 0 } }
                    Dropdown("Security (cipher)", node.method, V2rayNode.VMESS_CIPHERS) { v -> upd { method = v } }
                }
                V2rayNode.PROTOCOL_TROJAN -> {
                    Field("Password", node.id, "") { v -> upd { id = v } }
                }
                V2rayNode.PROTOCOL_SHADOWSOCKS -> {
                    Field("Password", node.id, "") { v -> upd { id = v } }
                    Dropdown("Method", node.method, V2rayNode.SS_METHODS) { v -> upd { method = v } }
                }
                V2rayNode.PROTOCOL_SOCKS, V2rayNode.PROTOCOL_HTTP -> {
                    Field("Username (optional)", node.username, "") { v -> upd { username = v } }
                    Field("Password (optional)", node.password, "") { v -> upd { password = v } }
                }
                V2rayNode.PROTOCOL_WIREGUARD -> {
                    Field("Private key", node.id, "base64") { v -> upd { id = v.trim() } }
                    Field("Peer public key", node.wgPeerPublicKey, "base64") { v -> upd { wgPeerPublicKey = v.trim() } }
                    Field("Pre-shared key (optional)", node.wgPreSharedKey, "") { v -> upd { wgPreSharedKey = v.trim() } }
                    Field("Local address", node.wgLocalAddress, "172.16.0.2/32, fd01::2/128") { v -> upd { wgLocalAddress = v } }
                    Field("Reserved (optional)", node.wgReserved, "0,0,0") { v -> upd { wgReserved = v } }
                    Field("MTU", node.wgMtu.toString(), "1420", number = true) { v -> upd { wgMtu = v.toIntOrNull() ?: 1420 } }
                }
                V2rayNode.PROTOCOL_HYSTERIA2 -> {
                    Field("Password (auth)", node.id, "") { v -> upd { id = v } }
                    Field("Obfs password (salamander, optional)", node.hyObfsPassword, "") { v -> upd { hyObfsPassword = v } }
                }
            }
        }

        if (!node.isCustom && node.protocol in V2rayNode.STREAM_PROTOCOLS) {
            Section("Transport") {
                Dropdown("Network", node.network, V2rayNode.NETWORKS) { v ->
                    upd {
                        network = v
                        headerType = "none"
                        mode = when (v) {
                            V2rayNode.NET_GRPC -> "gun"
                            V2rayNode.NET_XHTTP -> "auto"
                            else -> ""
                        }
                    }
                }
                when (node.network) {
                    V2rayNode.NET_TCP -> {
                        Dropdown("Header type", node.headerType, V2rayNode.TCP_HEADERS) { v -> upd { headerType = v } }
                        if (node.headerType == "http") {
                            Field("Host (HTTP header)", node.host, "") { v -> upd { host = v.trim() } }
                            Field("Path", node.path, "/") { v -> upd { path = v.trim() } }
                        }
                    }
                    V2rayNode.NET_WS, V2rayNode.NET_HTTPUPGRADE -> {
                        Field("Host", node.host, "cdn host (empty = address)") { v -> upd { host = v.trim() } }
                        Field("Path", node.path, "/") { v -> upd { path = v.trim() } }
                    }
                    V2rayNode.NET_XHTTP -> {
                        Field("Host", node.host, "") { v -> upd { host = v.trim() } }
                        Field("Path", node.path, "/") { v -> upd { path = v.trim() } }
                        Dropdown("Mode", node.mode.ifBlank { "auto" }, V2rayNode.XHTTP_MODES) { v -> upd { mode = v } }
                        Field("Extra (JSON, optional)", node.extra, "{}") { v -> upd { extra = v } }
                    }
                    V2rayNode.NET_GRPC -> {
                        Field("Service name", node.path, "") { v -> upd { path = v.trim() } }
                        Field("Authority (optional)", node.host, "") { v -> upd { host = v.trim() } }
                        Dropdown("Mode", node.mode.ifBlank { "gun" }, V2rayNode.GRPC_MODES) { v -> upd { mode = v } }
                    }
                    V2rayNode.NET_KCP -> {
                        Dropdown("Header type", node.headerType, V2rayNode.KCP_HEADERS) { v -> upd { headerType = v } }
                        Field("Seed (optional)", node.path, "") { v -> upd { path = v } }
                    }
                }
            }
        }

        if (!node.isCustom && !node.isMasque && !node.isAether && !node.isClash && !node.isGoVpn && !node.isSingBox && node.protocol != V2rayNode.PROTOCOL_WIREGUARD) {
            Section("Security") {
                if (node.protocol != V2rayNode.PROTOCOL_HYSTERIA2) {
                    Dropdown("TLS", node.security, V2rayNode.SECURITIES) { v -> upd { security = v } }
                }
                if (node.security != V2rayNode.SEC_NONE) {
                    Field("SNI", node.sni, if (node.security == V2rayNode.SEC_REALITY) "www.microsoft.com" else "empty = host / address") { v -> upd { sni = v.trim() } }
                    if (node.protocol != V2rayNode.PROTOCOL_HYSTERIA2) {
                        Dropdown("Fingerprint (uTLS)", node.fingerprint, V2rayNode.FINGERPRINTS, { it.ifBlank { "none" } }) { v -> upd { fingerprint = v } }
                    }
                }
                if (node.security == V2rayNode.SEC_TLS) {
                    Field("ALPN", node.alpn, "h2,http/1.1") { v -> upd { alpn = v.trim() } }
                    SwitchRow("Allow insecure", "Self-signed / mismatched cert: the app pins the server's current certificate on connect", node.allowInsecure) { v -> upd { allowInsecure = v } }
                    Field("Pinned cert SHA256 (pcs, optional)", node.pinnedCertSha256, "hex, comma-separated") { v -> upd { pinnedCertSha256 = v.trim() } }
                    Field("Verify cert by name (vcn, optional)", node.verifyCertByName, "real.domain.com") { v -> upd { verifyCertByName = v.trim() } }
                }
                if (node.security == V2rayNode.SEC_REALITY) {
                    Field("Public key (pbk)", node.publicKey, "") { v -> upd { publicKey = v.trim() } }
                    Field("Short ID (sid)", node.shortId, "") { v -> upd { shortId = v.trim() } }
                    Field("SpiderX (spx)", node.spiderX, "/") { v -> upd { spiderX = v.trim() } }
                }
            }
        }

        if (!node.isCustom && node.protocol in V2rayNode.STREAM_PROTOCOLS) {
            Section("Advanced") {
                SwitchRow("Fragment", "Split the TLS ClientHello to get past SNI filtering", node.fragmentEnabled) { v -> upd { fragmentEnabled = v } }
                if (node.fragmentEnabled) {
                    if (node.security == V2rayNode.SEC_NONE) Hint("Fragment only applies to TLS / REALITY connections.")
                    Field("Packets", node.fragmentPackets, "tlshello or 1-3") { v -> upd { fragmentPackets = v.trim() } }
                    Field("Length", node.fragmentLength, "100-200") { v -> upd { fragmentLength = v.trim() } }
                    Field("Interval (ms)", node.fragmentInterval, "10-20") { v -> upd { fragmentInterval = v.trim() } }
                }
                SwitchRow("Mux", "Multiplex connections (not with flow/vision)", node.muxEnabled) { v -> upd { muxEnabled = v } }
                if (node.muxEnabled) {
                    Field("Mux concurrency", node.muxConcurrency.toString(), "8", number = true) { v -> upd { muxConcurrency = v.toIntOrNull() ?: 8 } }
                }
            }
        }

        OutlinedButton(onClick = onTest, modifier = Modifier.fillMaxWidth()) {
            Icon(Icons.Default.NetworkCheck, null, Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(if (node.isClash || node.isGoVpn || node.isSingBox) "Test connection" else if (node.isMasque) "Test MASQUE connection" else if (node.isAether) "Test Aether connection" else "Test config with Xray core")
        }
        testResult?.let { Hint(it) }
        error?.let {
            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun Section(title: String, content: @Composable () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f))
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
            content()
        }
    }
}

@Composable
private fun Hint(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun Field(label: String, value: String, placeholder: String, number: Boolean = false, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = { if (placeholder.isNotEmpty()) Text(placeholder) },
        singleLine = true,
        keyboardOptions = if (number) KeyboardOptions(keyboardType = KeyboardType.Number) else KeyboardOptions.Default,
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun SwitchRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun Dropdown(
    label: String,
    value: String,
    options: List<String>,
    display: (String) -> String = { it },
    onSelect: (String) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxWidth()) {
        OutlinedTextField(
            value = display(value),
            onValueChange = {},
            readOnly = true,
            label = { Text(label) },
            trailingIcon = { Icon(Icons.Default.ArrowDropDown, null) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        // Transparent overlay so the whole field opens the menu
        Box(Modifier.matchParentSize().clickable { expanded = true })
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            options.forEach { opt ->
                DropdownMenuItem(text = { Text(display(opt)) }, onClick = {
                    expanded = false
                    onSelect(opt)
                })
            }
        }
    }
}

/** State and actions for the MASQUE (WARP) part of the editor. */
data class MasqueUi(
    val busy: Boolean = false,
    val message: String? = null,
    val results: List<app.slipnet.tunnel.masque.Masque.ScanResult> = emptyList(),
    val onRegister: () -> Unit = {},
    val onImportAccount: (String) -> String? = { null },
    val onScan: () -> Unit = {},
    val onUse: (app.slipnet.tunnel.masque.Masque.ScanResult) -> Unit = {},
)

@Composable
private fun MasqueSection(node: V2rayNode, ui: MasqueUi, upd: (V2rayNode.() -> Unit) -> Unit) {
    val clipboard = LocalClipboardManager.current
    var pasteMsg by remember { mutableStateOf<String?>(null) }
    val hasAccount = node.customJson.contains("private_key")

    Hint(
        if (hasAccount) "WARP key: ready" else "No WARP key yet. Get one from the key API pool, or paste the key JSON."
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        androidx.compose.material3.Button(onClick = ui.onRegister, enabled = !ui.busy, modifier = Modifier.weight(1f)) {
            Text(if (hasAccount) "New WARP key" else "Get WARP key")
        }
        OutlinedButton(onClick = {
            val t = clipboard.getText()?.text.orEmpty()
            pasteMsg = if (t.isBlank()) "Clipboard is empty" else (ui.onImportAccount(t) ?: "Imported")
        }, enabled = !ui.busy, modifier = Modifier.weight(1f)) {
            Text("Paste key JSON")
        }
    }
    pasteMsg?.let { Hint(it) }

    Dropdown("Endpoint preset", node.address, app.slipnet.tunnel.masque.Masque.ENDPOINTS) { v -> upd { address = v } }
    Field("Endpoint", node.address, "162.159.198.2") { v -> upd { address = v.trim() } }
    Dropdown("Port", node.port.toString(), app.slipnet.tunnel.masque.Masque.PORTS.map { it.toString() }) { v ->
        upd { port = v.toInt() }
    }
    Field("Custom port", node.port.toString(), "443", number = true) { v -> upd { port = v.filter(Char::isDigit).take(5).toIntOrNull() ?: 0 } }
    Dropdown("Transport", node.mode.ifBlank { "h2" }, listOf("h2", "h3"), {
        if (it == "h3") "[H3] QUIC + TLS1.3 (needs UDP)" else "[H2] TCP + TLS1.2 (default)"
    }) { v -> upd { mode = v } }
    Dropdown("SNI masking", node.sni, app.slipnet.tunnel.masque.Masque.SNIS) { v -> upd { sni = v } }
    Field("Custom SNI", node.sni, app.slipnet.tunnel.masque.Masque.DEFAULT_SNI) { v -> upd { sni = v.trim() } }
    SwitchRow(
        "Fragment masking",
        if (node.mode == "h3") "QUIC noise packets. Turn off if requests fail" else "Split the TLS ClientHello. Turn off if requests fail",
        node.fragmentEnabled
    ) { v -> upd { fragmentEnabled = v } }

    OutlinedButton(onClick = ui.onScan, enabled = !ui.busy && hasAccount, modifier = Modifier.fillMaxWidth()) {
        Icon(Icons.Default.NetworkCheck, null, Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(if (ui.busy) "Working…" else "Scan for working endpoints")
    }
    if (ui.busy) androidx.compose.material3.LinearProgressIndicator(Modifier.fillMaxWidth())
    ui.message?.let { Hint(it) }
    Hint("Disconnect the VPN before scanning, so results reflect your real network.")
    ui.results.take(10).forEach { r ->
        val selected = r.ip == node.address && r.port == node.port
        Card(
            modifier = Modifier.fillMaxWidth().clickable { ui.onUse(r) },
            colors = CardDefaults.cardColors(
                containerColor = if (selected) MaterialTheme.colorScheme.primaryContainer
                else MaterialTheme.colorScheme.surface
            )
        ) {
            Row(Modifier.padding(10.dp).fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("${r.ip}:${r.port}", Modifier.weight(1f), fontFamily = FontFamily.Monospace)
                Text("${r.rttMs} ms · ${r.verifiedMs ?: "-"} ms", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun AetherSection(node: V2rayNode, ui: MasqueUi, upd: (V2rayNode.() -> Unit) -> Unit) {
    val cfg = app.slipnet.tunnel.aether.AetherConfig
    val o = cfg.options(node)
    fun set(f: app.slipnet.tunnel.aether.AetherConfig.Options.() -> Unit) {
        val n = o.copy().apply(f)
        upd { customJson = cfg.withOptions(this, n).customJson }
    }
    Hint("Aether core ${app.slipnet.tunnel.aether.Aether.VERSION} (CluvexStudio, AGPL-3.0). It registers its own WARP identity on first connect and scans for a working Cloudflare edge with a real data check. Not affiliated with the Aether project.")
    Dropdown("Protocol", o.protocol, cfg.PROTOCOLS, {
        when (it) { "wg" -> "WireGuard (UDP)"; "gool" -> "gool: WireGuard inside MASQUE (other exit IP)"; "mim" -> "MASQUE inside MASQUE (experimental)"; else -> "MASQUE (default)" }
    }) { v -> set { protocol = v } }
    if (o.protocol != "wg") {
        Dropdown("Transport", if (o.h2) "h2" else "h3", listOf("h3", "h2"), {
            if (it == "h2") "HTTP/2 (TCP 443, when UDP is blocked)" else "HTTP/3 (QUIC, default)"
        }) { v -> set { h2 = v == "h2" } }
    }
    Dropdown("Scan mode", o.scan, cfg.SCAN_MODES, {
        when (it) {
            "turbo" -> "turbo: first edge that works"
            "thorough" -> "thorough: whole ranges, when everything looks blocked"
            "verified" -> "verified: only edges measured to answer"
            "ironclad" -> "ironclad: real tunnel + HTTP request per candidate"
            else -> "balanced: a few, keep the fastest (default)"
        }
    }) { v -> set { scan = v } }
    Dropdown("Obfuscation (noize)", o.noize, listOf("") + cfg.NOIZE, {
        if (it.isBlank()) "default (firewall for MASQUE, balanced for WG)" else it
    }) { v -> set { noize = v } }
    Dropdown("IP version", o.ip, cfg.IPS, { when (it) { "6" -> "IPv6"; "dual" -> "IPv4 + IPv6"; else -> "IPv4 (default)" } }) { v -> set { ip = v } }
    if (o.protocol != "wg") {
        Dropdown("MASQUE SNI", o.sni, listOf("") + cfg.SNIS, { it.ifBlank { "default (www.cloudflare.com)" } }) { v -> set { sni = v } }
        Field("Custom SNI", o.sni, "www.cloudflare.com") { v -> set { sni = v.trim() } }
        SwitchRow("Fragment ClientHello", "Splits TLS on HTTP/2 and on WARP API calls (helps in Iran)", o.fragment) { v -> set { fragment = v } }
        SwitchRow("QUIC v2 opener", "Opens HTTP/3 where QUIC v1 is blocked", o.quicV2) { v -> set { quicV2 = v } }
    }
    SwitchRow("Quick reconnect", "Reuse the last working edge instead of scanning every time", o.quickReconnect) { v -> set { quickReconnect = v } }
    Field("Exit country filter (optional)", o.exitLoc, "!IR  or  DE,NL") { v -> set { exitLoc = v.trim() } }
    Field("DNS inside tunnel (optional)", o.dns, "1.1.1.1,1.0.0.1") { v -> set { dns = v.trim() } }
    Field("Fixed endpoint (optional)", node.address, "empty = scan") { v -> upd { address = v.trim() } }
    Field("Endpoint port", if (node.port > 0) node.port.toString() else "", "443", number = true) { v -> upd { port = v.filter(Char::isDigit).take(5).toIntOrNull() ?: 0 } }

    OutlinedButton(onClick = ui.onScan, enabled = !ui.busy, modifier = Modifier.fillMaxWidth()) {
        Icon(Icons.Default.NetworkCheck, null, Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(if (ui.busy) "Scanning…" else "Scan with Aether (${o.scan})")
    }
    if (ui.busy) androidx.compose.material3.LinearProgressIndicator(Modifier.fillMaxWidth())
    ui.message?.let { Hint(it) }
    Hint("Disconnect the VPN before scanning, so results reflect your real network.")
    ui.results.forEach { r ->
        val selected = r.ip == node.address && r.port == node.port
        Card(
            modifier = Modifier.fillMaxWidth().clickable { ui.onUse(r) },
            colors = CardDefaults.cardColors(
                containerColor = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface
            )
        ) {
            Row(Modifier.padding(10.dp).fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("${r.ip}:${r.port}", Modifier.weight(1f), fontFamily = FontFamily.Monospace)
                Text(if (selected) "pinned" else "tap to pin", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}


/** Psiphon profile: exit country, shape, and a real test that reports the exit. */
@Composable
private fun PsiphonSection(node: V2rayNode, upd: (V2rayNode.() -> Unit) -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val cfg = app.slipnet.tunnel.aether.AetherConfig
    val latest by androidx.compose.runtime.rememberUpdatedState(node)
    val o = cfg.options(node)
    fun set(f: app.slipnet.tunnel.aether.AetherConfig.Options.() -> Unit) {
        val n = cfg.options(latest).copy().apply(f)
        upd { customJson = cfg.withOptions(this, n).customJson }
    }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    Hint("Psiphon (psiphon-tunnel-core, GPL-3.0) run by the Aether engine. The first connect can take up to a minute while it finds a server. Not affiliated with Psiphon Inc.")
    Dropdown("Exit country", o.region, cfg.PSIPHON_REGIONS.keys.toList(), { cfg.regionLabel(it) }) { v ->
        // One update: upd() copies the node of this composition, so a second upd()
        // in the same click (the auto remark) used to overwrite the region with
        // the old one — the name said "Psiphon DE" but the region stayed "best".
        val n = cfg.options(latest).copy().apply { region = v }
        val auto = latest.remark.isBlank() || latest.remark == "Psiphon" || Regex("^Psiphon [A-Z]{2}$").matches(latest.remark)
        upd {
            customJson = cfg.withOptions(this, n).customJson
            if (auto) remark = "Psiphon" + (if (v.isNotBlank()) " $v" else "")
        }
    }
    Dropdown("Connection shape", o.psiphonMode, cfg.PSIPHON_MODES, {
        when (it) { "cdn" -> "CDN only (fronted meek, for heavy blocking)"; "direct" -> "Direct (no fronting)"; else -> "Auto (default)" }
    }) { v -> set { psiphonMode = v } }
    OutlinedButton(enabled = !busy, onClick = {
        busy = true; status = "Starting Psiphon…"
        scope.launch {
            val msg = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                val inst = app.slipnet.tunnel.aether.Aether.Instance("psiphon-test")
                val lp = java.net.ServerSocket(0).use { it.localPort }
                val t0 = System.currentTimeMillis()
                val r = inst.start(context, latest, "127.0.0.1", lp, null) { line ->
                    if (line.contains("psiphon reached") || line.contains("can leave from")) status = line.substringAfter("] ").trim()
                }
                try {
                    if (r.isFailure) "✗ ${r.exceptionOrNull()?.message}"
                    else {
                        val until = System.currentTimeMillis() + 8000
                        while (inst.exitInfo == null && System.currentTimeMillis() < until) Thread.sleep(150)
                        "✓ Connected in ${(System.currentTimeMillis() - t0) / 1000} s" + (inst.exitInfo?.let { " · exit $it" } ?: "")
                    }
                } finally { inst.stop() }
            }
            status = msg; busy = false
        }
    }, modifier = Modifier.fillMaxWidth()) {
        Icon(Icons.Default.NetworkCheck, null, Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(if (busy) "Testing…" else "Test Psiphon")
    }
    if (busy) androidx.compose.material3.LinearProgressIndicator(Modifier.fillMaxWidth())
    status?.let { Hint(it) }
    Hint("Disconnect the VPN before testing, so the result reflects your real network.")
}

/** Clash (mihomo) profile: source, the proxy list (read locally), choice and real tests. */
@Composable
private fun ClashSection(node: V2rayNode, upd: (V2rayNode.() -> Unit) -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val cc = app.slipnet.tunnel.clash.ClashConfig
    val latest by androidx.compose.runtime.rememberUpdatedState(node)
    val o = cc.options(node)
    fun set(change: app.slipnet.tunnel.clash.ClashConfig.Options.() -> Unit) {
        val n = cc.options(latest).copy().apply(change)
        upd { customJson = cc.toJson(n) }
    }
    var useUrl by remember { mutableStateOf(o.url.isNotBlank()) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    var subInfo by remember { mutableStateOf<String?>(null) }
    var delays by remember { mutableStateOf<Map<String, Int?>>(emptyMap()) }
    var tested by remember { mutableStateOf(false) }
    var skipped by remember { mutableStateOf<List<String>>(emptyList()) }
    var speeds by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var query by remember { mutableStateOf("") }
    val wg = o.kind == "wireguard" || cc.isWireGuardConf(o.content)
    val entries = remember(o.content, node.remark) { try { cc.entries(o.content, node.remark) } catch (_: Exception) { emptyList() } }
    val format = remember(o.content) { cc.sourceFormat(o.content) }

    /** Download the subscription; if the panel's answer has no proxies, try a v2ray user agent. */
    suspend fun downloadSub(url: String, ua: String): String {
        busy = true; status = "Downloading subscription…"
        try {
            val agents = listOf(ua.ifBlank { "clash.meta" }, "v2rayNG/1.10", "ClashForAndroid/2.5.12").distinct()
            var lastText = ""; var lastErr: Exception? = null
            for (agent in agents) {
                try {
                    val text = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { app.slipnet.tunnel.clash.Clash.download(url, agent) }
                    lastText = text
                    val n = cc.entries(text).size
                    if (n > 0) {
                        set { content = text; updatedAt = System.currentTimeMillis() }
                        delays = emptyMap(); tested = false; skipped = emptyList()
                        subInfo = "${text.length / 1024 + 1} KB · ${cc.sourceFormat(text)} · $n proxies (User-Agent $agent)"
                        return "Subscription updated: $n proxies"
                    }
                } catch (e: Exception) { lastErr = e }
            }
            if (lastText.isNotBlank()) {
                subInfo = "Answer had no proxies (${cc.sourceFormat(lastText)}): " + lastText.take(120).replace('\n', ' ')
                return "✗ The subscription answered but no proxies were found in it"
            }
            return "✗ Download failed: ${lastErr?.message ?: "unknown error"}"
        } finally { busy = false }
    }

    val fileLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val text = try { context.contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } } catch (_: Exception) { null }
            if (text.isNullOrBlank()) status = "Cannot read the file"
            else {
                set { content = text; url = ""; if (cc.isWireGuardConf(text)) kind = "wireguard" }
                useUrl = false; delays = emptyMap(); tested = false
                status = "Loaded ${cc.entries(text, node.remark).size} proxies from file"
            }
        }
    }

    // A new subscription URL is downloaded right away
    androidx.compose.runtime.LaunchedEffect(o.url) {
        if (wg || !(o.url.startsWith("http://") || o.url.startsWith("https://"))) return@LaunchedEffect
        if (o.content.isNotBlank() && o.updatedAt > 0) return@LaunchedEffect
        kotlinx.coroutines.delay(1200)
        status = downloadSub(o.url, o.userAgent)
    }

    Hint(if (wg) "WireGuard / AmneziaWG: paste or open a .conf file (Jc, Jmin, Jmax, S1-S4, H1-H4, I1-I5 are supported)."
        else "Clash (mihomo) core: paste a Clash YAML config, share links (vless, vmess, trojan, ss, ssr, hysteria, hysteria2, tuic, anytls, ...), a base64 subscription, or use a subscription URL.")

    if (!wg) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            androidx.compose.material3.FilterChip(selected = !useUrl, onClick = { useUrl = false; set { url = "" } }, label = { Text("Paste / file") })
            androidx.compose.material3.FilterChip(selected = useUrl, onClick = { useUrl = true }, label = { Text("Subscription URL") })
        }
    }
    if (useUrl && !wg) {
        Field("Subscription URL", o.url, "https://...") { v -> set { url = v.trim(); updatedAt = 0 } }
        Field("User-Agent", o.userAgent, "clash.meta") { v -> set { userAgent = v } }
        OutlinedButton(enabled = !busy && o.url.isNotBlank(), onClick = {
            scope.launch { status = downloadSub(o.url, o.userAgent) }
        }, modifier = Modifier.fillMaxWidth()) { Text("Update subscription now") }
        subInfo?.let { Hint(it) }
        if (subInfo == null && o.updatedAt > 0) Hint("Last update: " + java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(java.util.Date(o.updatedAt)) +
            ". The app refreshes it on every connect.")
    } else {
        OutlinedTextField(
            value = o.content,
            onValueChange = { v -> set { content = v; if (cc.isWireGuardConf(v)) kind = "wireguard" } },
            label = { Text(if (wg) "WireGuard config (.conf)" else "Clash config / links") },
            textStyle = TextStyle(fontFamily = FontFamily.Monospace),
            modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 260.dp)
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = {
                val t = clipboard.getText()?.text.orEmpty()
                if (t.isBlank()) status = "Clipboard is empty"
                else { set { content = t; if (cc.isWireGuardConf(t)) kind = "wireguard" }; delays = emptyMap(); tested = false; status = "Pasted" }
            }, modifier = Modifier.weight(1f)) { Text("Paste") }
            OutlinedButton(onClick = { fileLauncher.launch(arrayOf("*/*")) }, modifier = Modifier.weight(1f)) { Text("Open file") }
        }
    }

    // ── Proxy list, read straight from the source (no core needed) ──
    if (!wg) {
        Section("Proxies (${entries.size})") {
            if (entries.isEmpty()) {
                Hint(when {
                    o.content.isBlank() && useUrl -> if (busy) "Downloading…" else "Enter the subscription URL; it is downloaded automatically."
                    o.content.isBlank() -> "Paste links / YAML or open a file."
                    else -> "No proxies found in this source ($format)."
                })
            } else {
                Hint("Source: $format. Tap a proxy to use only that one, or Auto to pick the fastest.")
                if (entries.size > 10) Field("Search", query, "name, type or server") { query = it }
                val autoOn = o.mode != cc.MODE_SELECT || o.select.isBlank()
                ProxyRow("⚡ Auto (fastest)", "picks the fastest working proxy", null, autoOn) {
                    set { mode = cc.MODE_AUTO; select = "" }
                }
                val q = query.trim().lowercase()
                var shown = entries.filter { q.isEmpty() || it.name.lowercase().contains(q) || it.type.contains(q) || it.server.lowercase().contains(q) }
                if (tested) shown = shown.sortedWith(compareBy({ delays[it.name] == null }, { delays[it.name] ?: Int.MAX_VALUE }))
                Column(Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                    for (e in shown.take(300)) {
                        val d = delays[e.name]
                        val right = when {
                            speeds[e.name] != null -> speeds[e.name]!! + (d?.let { " · $it ms" } ?: "")
                            d != null -> "$d ms"
                            tested -> "✗"
                            else -> ""
                        }
                        ProxyRow(e.name.ifBlank { "(no name)" }, e.type + (if (e.server.isNotBlank()) " · ${e.server}:${e.port}" else ""),
                            right.ifBlank { null }, !autoOn && o.select == e.name, failed = tested && d == null) {
                            set { mode = cc.MODE_SELECT; select = e.name }
                        }
                    }
                }
                if (shown.size > 300) Hint("Showing 300 of ${shown.size}; use Search.")
            }
        }
    }

    Dropdown("Proxy choice", o.mode, cc.MODES, { cc.modeLabel(it) }) { v -> set { mode = v } }
    if (o.mode != cc.MODE_SELECT) Field("Name filter (regex, optional)", o.filter, "e.g. DE|NL|Germany") { v -> set { filter = v } }
    Field("Test URL", o.testUrl, "https://www.gstatic.com/generate_204") { v -> set { testUrl = v.trim() } }

    OutlinedButton(enabled = !busy && (o.content.isNotBlank() || o.url.isNotBlank()), onClick = {
        busy = true; status = "Starting core…"
        scope.launch {
            val r = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                app.slipnet.tunnel.clash.Clash.testAll(context, latest, contentOverride = o.content.ifBlank { null },
                    onProgress = { d, t -> status = "Testing $d / $t…" },
                    onSkipped = { skipped = it })
            }
            r.fold(
                onSuccess = { list ->
                    delays = list.associate { it.name to it.delayMs }; tested = true
                    val ok = list.count { it.delayMs != null }
                    status = "$ok of ${list.size} proxies work" + (list.firstOrNull { it.delayMs != null }?.let { " · fastest ${it.name} (${it.delayMs} ms)" } ?: "")
                },
                onFailure = { status = "✗ ${it.message}" }
            )
            busy = false
        }
    }, modifier = Modifier.fillMaxWidth()) {
        Icon(Icons.Default.NetworkCheck, null, Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(if (wg) "Test" else "Test all proxies")
    }
    status?.let { Hint(it) }
    if (skipped.isNotEmpty()) Hint("Skipped ${skipped.size} invalid: " + skipped.take(5).joinToString("; ") + if (skipped.size > 5) " …" else "")
    val working = delays.filterValues { it != null }.entries.sortedBy { it.value }.map { it.key }
    if (working.isNotEmpty() && !busy) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = {
                busy = true; status = "Speed test…"
                val names = working.take(5)
                scope.launch {
                    val r = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        app.slipnet.tunnel.clash.Clash.speedTest(context, latest, names, contentOverride = o.content.ifBlank { null }) { sr ->
                            speeds = speeds + (sr.name to (sr.mbps?.let { "$it Mbps" } ?: "✗"))
                        }
                    }
                    status = r.fold(
                        onSuccess = { l -> l.filter { it.mbps != null }.maxByOrNull { it.mbps!! }?.let { "Fastest download: ${it.name} (${it.mbps} Mbps)" } ?: "No proxy finished the download" },
                        onFailure = { "✗ ${it.message}" }
                    )
                    busy = false
                }
            }, modifier = Modifier.weight(1f)) { Text("Speed test top 5") }
            if (!wg && working.size < delays.size) {
                OutlinedButton(onClick = {
                    set {
                        filter = cc.exactNamesFilter(working)
                        if (mode == cc.MODE_SELECT) mode = cc.MODE_AUTO
                    }
                    status = "Using only the ${working.size} working proxies (name filter set)"
                }, modifier = Modifier.weight(1f)) { Text("Keep working only") }
            }
        }
    }
    if (wg) WireGuardScanner(node, o, ::set)
}

@Composable
private fun ProxyRow(title: String, sub: String, right: String?, selected: Boolean, failed: Boolean = false, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        androidx.compose.material3.RadioButton(selected = selected, onClick = onClick)
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, maxLines = 1)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
        if (right != null) Text(right, style = MaterialTheme.typography.bodySmall,
            color = if (failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 6.dp))
    }
}

/** Endpoint scanner for WireGuard / AmneziaWG: real handshake + HTTP through each endpoint. */
@Composable
private fun WireGuardScanner(
    node: V2rayNode,
    o: app.slipnet.tunnel.clash.ClashConfig.Options,
    set: (app.slipnet.tunnel.clash.ClashConfig.Options.() -> Unit) -> Unit
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val cc = app.slipnet.tunnel.clash.ClashConfig
    var ips by remember { mutableStateOf("") }
    var ports by remember { mutableStateOf("") }
    var count by remember { mutableStateOf("100") }
    var running by remember { mutableStateOf(false) }
    var stop by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf<String?>(null) }
    var found by remember { mutableStateOf<List<app.slipnet.tunnel.clash.Clash.EndpointResult>>(emptyList()) }
    val warp = cc.isWarp(o.content)

    Section("Endpoint scanner") {
        Hint(if (warp) "WARP config: blank fields scan Cloudflare WARP ranges and ports. Each endpoint is a real WireGuard handshake plus a web request."
            else "Scans endpoints with a real WireGuard handshake plus a web request. Blank IPs = the config's own server.")
        Field("IPs / ranges (optional)", ips, "162.159.192.0/24, 188.114.97.1-50") { ips = it }
        Field("Ports (optional)", ports, if (warp) "2408, 500, 4500, 854-1000" else "51820") { ports = it }
        Dropdown("How many to try", count, listOf("50", "100", "200", "500", "1000")) { count = it }
        Hint("Current endpoint: " + (cc.wgEndpoint(o.content) ?: "none"))
        OutlinedButton(enabled = o.content.isNotBlank(), onClick = {
            if (running) { stop = true; return@OutlinedButton }
            val cands = cc.wgCandidates(o.content, ips, ports, count.toIntOrNull() ?: 100)
            if (cands.isEmpty()) { msg = "No endpoints to try"; return@OutlinedButton }
            running = true; stop = false; found = emptyList(); msg = "Scanning ${cands.size} endpoints…"
            scope.launch {
                val r = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    app.slipnet.tunnel.clash.Clash.scanWireGuard(context, node, o.content, cands, cancel = { stop },
                        onProgress = { d, t, ok -> msg = "Tested $d / $t · $ok working" },
                        onResult = { e -> found = (found + e).sortedBy { it.delayMs } })
                }
                r.fold(
                    onSuccess = { l -> found = l; msg = if (l.isEmpty()) "No working endpoint found" else "${l.size} confirmed · best ${l[0].host}:${l[0].port} (${l[0].delayMs} ms). Tap one to use it." },
                    onFailure = { msg = "✗ ${it.message}" }
                )
                running = false
            }
        }, modifier = Modifier.fillMaxWidth()) { Text(if (running) "Stop" else "Scan endpoints") }
        msg?.let { Hint(it) }
        for (e in found.take(30)) {
            Row(
                Modifier.fillMaxWidth().clickable {
                    set { content = cc.withWgEndpoint(content, e.host, e.port) }
                    msg = "Endpoint set to ${e.host}:${e.port}. Save the profile to keep it."
                }.padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("${e.host}:${e.port}", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                Text("${e.delayMs} ms", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

private const val PROTO_WG_CLASH = "wireguard-mihomo"
private const val PROTO_PSIPHON = "psiphon-aether"

/** OpenVPN (.ovpn) or L2TP/IPsec profile, with a VPN Gate scanner that really connects to each server. */
@Composable
private fun GoVpnSection(node: V2rayNode, upd: (V2rayNode.() -> Unit) -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val gc = app.slipnet.tunnel.govpn.GoVpnConfig
    val latest by androidx.compose.runtime.rememberUpdatedState(node)
    val o = gc.options(node)
    val ovpnMode = gc.isOpenVpn(node)
    fun set(f: app.slipnet.tunnel.govpn.GoVpnConfig.Options.() -> Unit) {
        val n = gc.options(latest).copy().apply(f)
        val w = gc.withOptions(latest, n)
        upd { customJson = w.customJson; address = w.address; port = w.port }
    }
    var fileMsg by remember { mutableStateOf<String?>(null) }
    val picker = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        try {
            val text = context.contentResolver.openInputStream(uri)?.use { it.bufferedReader().readText() }.orEmpty()
            if (!gc.isOvpn(text)) fileMsg = "This file is not an OpenVPN client config"
            else {
                // One update (a second upd() in the same handler would drop the first)
                val w = gc.withOptions(latest, gc.options(latest).copy().apply { ovpn = text })
                val name = uri.lastPathSegment?.substringAfterLast('/')?.substringBeforeLast('.')
                val rename = !name.isNullOrBlank() && (latest.remark.isBlank() || latest.remark == "OpenVPN")
                upd {
                    customJson = w.customJson; address = w.address; port = w.port
                    if (rename) remark = name!!
                }
                fileMsg = "Loaded ${text.lines().size} lines"
            }
        } catch (e: Exception) { fileMsg = "Could not read the file: ${e.message}" }
    }

    if (ovpnMode) {
        Hint("OpenVPN in user space (govpn core, MIT): no root, works next to the app's VPN. Single-file .ovpn configs with inline <ca> (and <cert>/<key>, <tls-auth>, <tls-crypt>).")
        OutlinedButton(onClick = { picker.launch(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) { Text("Import .ovpn file") }
        fileMsg?.let { Hint(it) }
        OutlinedTextField(
            value = o.ovpn, onValueChange = { v -> set { ovpn = v } },
            label = { Text(".ovpn config") },
            textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 11.sp),
            modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 260.dp)
        )
        gc.firstRemote(o.ovpn)?.let { Hint("Server ${it.first}:${it.second} · ${gc.transport(o.ovpn).uppercase()}" + if (gc.needsUserPass(o.ovpn)) " · needs username/password" else "") }
    } else {
        Hint("L2TP/IPsec (IKEv1 PSK) in user space (govpn core, MIT): no root, also on Android 12+ where the system L2TP was removed. Plain L2TP without IPsec is not supported.")
        Field("Server", o.server, "vpn.example.com or IP") { v -> set { server = v.trim() } }
        Field("IPsec pre-shared key", o.psk, "vpn") { v -> set { psk = v } }
    }
    Field(if (ovpnMode) "Username (if the config asks)" else "Username", o.username, if (ovpnMode) "" else "vpn") { v -> set { username = v } }
    Field(if (ovpnMode) "Password (if the config asks)" else "Password", o.password, if (ovpnMode) "" else "vpn") { v -> set { password = v } }
    Field("DNS inside the tunnel", o.dns, "1.1.1.1,8.8.8.8") { v -> set { dns = v.trim() } }

    // ---- VPN Gate scanner ----
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    var results by remember { mutableStateOf<List<app.slipnet.tunnel.govpn.GoVpn.Probe>>(emptyList()) }
    var countries by remember { mutableStateOf("") }
    var count by remember { mutableStateOf("30") }
    var listUrl by remember { mutableStateOf(gc.VPNGATE_URL) }
    var stop by remember { mutableStateOf(false) }
    Text("Config scanner (VPN Gate)", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
    Hint("Downloads the public VPN Gate server list (University of Tsukuba volunteer servers), then really connects to each one with ${if (ovpnMode) "OpenVPN" else "L2TP/IPsec"} and loads a page through it. If vpngate.net is blocked, connect another profile first: the list is then fetched through it.")
    Field("Countries (optional)", countries, "JP,KR,US") { v -> countries = v.uppercase().replace(" ", "") }
    Dropdown("Servers to test", count, listOf("15", "30", "60", "100"), { "$it servers" }) { v -> count = v }
    Field("List URL", listUrl, gc.VPNGATE_URL) { v -> listUrl = v.trim() }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        OutlinedButton(enabled = !busy, onClick = {
            busy = true; stop = false; results = emptyList(); status = "Downloading server list…"
            scope.launch {
                val msg = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    try {
                        val port = try {
                            app.slipnet.data.local.datastore.PreferencesDataStore(context.applicationContext).proxyListenPort.first()
                        } catch (_: Exception) { null }
                        val csv = app.slipnet.tunnel.govpn.GoVpn.downloadList(listUrl.ifBlank { gc.VPNGATE_URL }, port)
                        val all = gc.parseVpnGate(csv)
                        status = "${all.size} servers in the list. Testing…"
                        var tested = 0
                        val r = app.slipnet.tunnel.govpn.GoVpn.scan(
                            context, csv, ovpnMode, limit = count.toIntOrNull() ?: 30, concurrency = 5, countries = countries,
                            onResult = { p ->
                                tested++
                                if (p.ok) results = (results + p).sortedBy { it.ms }
                                status = "Tested $tested · working ${results.size}"
                            }, cancel = { stop }
                        )
                        r.fold({ "Done: ${results.size} working of $tested tested" }, { "Scan failed: ${it.message}" })
                    } catch (e: Exception) { "List download failed: ${e.message}" }
                }
                status = msg; busy = false
            }
        }, modifier = Modifier.weight(1f)) {
            Icon(Icons.Default.NetworkCheck, null, Modifier.size(16.dp)); Spacer(Modifier.width(6.dp))
            Text(if (busy) "Scanning…" else "Scan servers")
        }
        if (busy) OutlinedButton(onClick = { stop = true }) { Text("Stop") }
    }
    if (busy) androidx.compose.material3.LinearProgressIndicator(Modifier.fillMaxWidth())
    status?.let { Hint(it) }
    results.take(40).forEach { p ->
        val cc = p.country ?: p.loc ?: ""
        Row(
            Modifier.fillMaxWidth().clickable {
                val n = app.slipnet.tunnel.govpn.GoVpn.nodeFrom(p, ovpnMode)
                upd { protocol = n.protocol; customJson = n.customJson; address = n.address; port = n.port; remark = n.remark }
                status = "Using ${p.host} (${cc}). Save the profile to keep it."
            }.padding(vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text("${gc.flag(cc)} ${p.host ?: "?"}  ${p.proto?.removePrefix("openvpn-")?.uppercase() ?: ""}", style = MaterialTheme.typography.bodyMedium)
                Text("exit ${p.exitIp ?: "?"} · connect ${p.connectMs} ms", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text("${p.ms} ms", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
        }
    }
    if (results.isNotEmpty()) Hint("Tap a server to use it in this profile.")
}

@Composable
private fun SingBoxSection(node: V2rayNode, upd: (V2rayNode.() -> Unit) -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val sc = app.slipnet.tunnel.singbox.SingBoxConfig
    val latest by androidx.compose.runtime.rememberUpdatedState(node)
    val o = sc.options(node)
    fun set(change: app.slipnet.tunnel.singbox.SingBoxConfig.Options.() -> Unit) {
        val n = sc.options(latest).copy().apply(change)
        upd { customJson = sc.toJson(n) }
    }
    var useUrl by remember { mutableStateOf(o.url.isNotBlank()) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    var delays by remember { mutableStateOf<Map<String, Int?>>(emptyMap()) }
    var tested by remember { mutableStateOf(false) }
    val parsed = remember(o.content) { try { sc.parse(o.content) } catch (e: Exception) { emptyList<org.json.JSONObject>() to listOf(e.message ?: "invalid") } }
    val entries = remember(parsed) { parsed.first.map { app.slipnet.tunnel.singbox.SingBoxConfig.Entry(it.optString("tag"), it.optString("type"), it.optString("server")) } }

    suspend fun download(): String {
        busy = true; status = "Downloading subscription…"
        return try {
            val agents = listOf(o.userAgent.ifBlank { "sing-box" }, "v2rayNG/1.10").distinct()
            var last: Exception? = null
            for (a in agents) {
                try {
                    val text = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { app.slipnet.tunnel.clash.Clash.download(o.url, a) }
                    val n = sc.entries(text).size
                    if (n > 0) { set { content = text; updatedAt = System.currentTimeMillis() }; delays = emptyMap(); tested = false; return "Subscription updated: $n outbounds" }
                } catch (e: Exception) { last = e }
            }
            "✗ " + (last?.message ?: "No outbounds sing-box can use in this subscription")
        } finally { busy = false }
    }

    val fileLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val text = try { context.contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } } catch (_: Exception) { null }
            if (text.isNullOrBlank()) status = "Cannot read the file"
            else { set { content = text; url = "" }; useUrl = false; delays = emptyMap(); tested = false; status = "Loaded ${sc.entries(text).size} outbounds" }
        }
    }

    androidx.compose.runtime.LaunchedEffect(o.url) {
        if (!(o.url.startsWith("http://") || o.url.startsWith("https://"))) return@LaunchedEffect
        if (o.content.isNotBlank() && o.updatedAt > 0) return@LaunchedEffect
        kotlinx.coroutines.delay(1200)
        status = download()
    }

    Hint("sing-box ${app.slipnet.tunnel.singbox.SingBox.VERSION} core: paste a sing-box JSON config (or its outbounds), share links (vless, vmess, trojan, ss, hysteria2, hysteria, tuic, anytls, socks, http), a base64 subscription, or use a subscription URL. Not affiliated with SagerNet.")
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        androidx.compose.material3.FilterChip(selected = !useUrl, onClick = { useUrl = false; set { url = "" } }, label = { Text("Paste / file") })
        androidx.compose.material3.FilterChip(selected = useUrl, onClick = { useUrl = true }, label = { Text("Subscription URL") })
    }
    if (useUrl) {
        Field("Subscription URL", o.url, "https://...") { v -> set { url = v.trim(); updatedAt = 0 } }
        Field("User-Agent", o.userAgent, "sing-box") { v -> set { userAgent = v } }
        OutlinedButton(enabled = !busy && o.url.isNotBlank(), onClick = { scope.launch { status = download() } }, modifier = Modifier.fillMaxWidth()) { Text("Update subscription now") }
    } else {
        OutlinedTextField(
            value = o.content,
            onValueChange = { v -> set { content = v } },
            label = { Text("sing-box config / links") },
            textStyle = TextStyle(fontFamily = FontFamily.Monospace),
            modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 260.dp)
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = {
                val t = clipboard.getText()?.text.orEmpty()
                if (t.isBlank()) status = "Clipboard is empty" else { set { content = t }; delays = emptyMap(); tested = false; status = "Pasted" }
            }, modifier = Modifier.weight(1f)) { Text("Paste") }
            OutlinedButton(onClick = { fileLauncher.launch(arrayOf("*/*")) }, modifier = Modifier.weight(1f)) { Text("Open file") }
        }
    }
    if (parsed.second.isNotEmpty()) Hint("Skipped: " + parsed.second.take(4).joinToString("; ") + if (parsed.second.size > 4) " …" else "")

    Section("Outbounds (${entries.size})") {
        if (entries.isEmpty()) Hint(if (o.content.isBlank()) "Paste a config or links, or open a file." else "No outbounds sing-box can use in this source.")
        else {
            val autoOn = o.mode != sc.MODE_SELECT || o.select.isBlank()
            if (entries.size > 1) ProxyRow("⚡ Auto (fastest)", "URL test every 3 minutes", null, autoOn) { set { mode = sc.MODE_AUTO; select = "" } }
            val shown = if (tested) entries.sortedWith(compareBy({ delays[it.tag] == null }, { delays[it.tag] ?: Int.MAX_VALUE })) else entries
            Column(Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                for (e in shown.take(300)) {
                    val d = delays[e.tag]
                    ProxyRow(e.tag, e.type + (if (e.server.isNotBlank()) " · ${e.server}" else ""),
                        d?.let { "$it ms" } ?: if (tested) "✗" else null,
                        entries.size == 1 || (!autoOn && o.select == e.tag), failed = tested && d == null) {
                        if (entries.size > 1) set { mode = sc.MODE_SELECT; select = e.tag }
                    }
                }
            }
        }
    }

    OutlinedButton(enabled = !busy && (o.content.isNotBlank() || o.url.isNotBlank()), onClick = {
        busy = true; status = "Starting sing-box…"
        scope.launch {
            val r = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                app.slipnet.tunnel.singbox.SingBox.testAll(context, latest)
            }
            r.fold(
                onSuccess = { list ->
                    delays = list.associate { it.tag to it.delayMs }; tested = true
                    val ok = list.count { it.delayMs != null }
                    status = "$ok of ${list.size} outbounds work" + (list.firstOrNull { it.delayMs != null }?.let { " · fastest ${it.tag} (${it.delayMs} ms)" } ?: "")
                },
                onFailure = { status = "✗ ${it.message}" }
            )
            busy = false
        }
    }, modifier = Modifier.fillMaxWidth()) {
        Icon(Icons.Default.NetworkCheck, null, Modifier.size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text("Test all outbounds")
    }
    status?.let { Hint(it) }
}
