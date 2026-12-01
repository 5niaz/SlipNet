package app.slipnet.presentation.profiles

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.hilt.navigation.compose.hiltViewModel
import app.slipnet.tunnel.TorBridgeScanner.Source
import app.slipnet.tunnel.TorBridgeScanner.Transport

/**
 * Full-screen "Find & test bridges" dialog. [onApply] receives the chosen bridge
 * lines (one per line), ready for EditProfileViewModel.updateTorBridgeLines().
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TorBridgeScannerDialog(
    onDismiss: () -> Unit,
    onApply: (String) -> Unit,
    viewModel: TorBridgeScannerViewModel = hiltViewModel(),
) {
    val st by viewModel.state.collectAsState()
    val clipboard = LocalClipboardManager.current

    Dialog(
        onDismissRequest = { viewModel.stop(); onDismiss() },
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text("Find & test Tor bridges") },
                    navigationIcon = {
                        IconButton(onClick = { viewModel.stop(); onDismiss() }) {
                            Icon(Icons.Default.Close, contentDescription = "Close")
                        }
                    }
                )
            },
            bottomBar = {
                Surface(tonalElevation = 3.dp) {
                    Row(
                        Modifier.fillMaxWidth().padding(12.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { clipboard.setText(AnnotatedString(viewModel.allHealthyLines())) },
                            enabled = st.healthy.isNotEmpty(),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.ContentCopy, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp)); Text("Copy all")
                        }
                        Button(
                            onClick = {
                                val lines = viewModel.linesForProfile()
                                if (lines.isNotBlank()) { viewModel.stop(); onApply(lines) }
                            },
                            enabled = st.healthy.isNotEmpty(),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (st.selected.isEmpty()) "Use 10 fastest" else "Use ${st.selected.size} selected")
                        }
                    }
                }
            }
        ) { padding ->
            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding).padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                item {
                    Text("Sources", style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 8.dp))
                }
                items(Source.entries.toList()) { src ->
                    Row(
                        Modifier.fillMaxWidth().clickable(enabled = !st.isRunning) { viewModel.toggleSource(src) },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(checked = src in st.sources, enabled = !st.isRunning,
                            onCheckedChange = { viewModel.toggleSource(src) })
                        Text(src.label, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                item {
                    OutlinedTextField(
                        value = st.customUrls,
                        onValueChange = viewModel::setCustomUrls,
                        enabled = !st.isRunning,
                        label = { Text("Extra list URLs (optional, one per line)") },
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        minLines = 1, maxLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                item { Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Bridges per source", style = MaterialTheme.typography.labelMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(100, 300, 1000, 0).forEach { n ->
                            FilterChip(selected = st.maxPerSource == n, enabled = !st.isRunning,
                                onClick = { viewModel.setMaxPerSource(n) },
                                label = { Text(if (n == 0) "All" else "$n") })
                        }
                    }
                    Text("Timeout", style = MaterialTheme.typography.labelMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(2000, 4000, 8000).forEach { t ->
                            FilterChip(selected = st.timeoutMs == t, enabled = !st.isRunning,
                                onClick = { viewModel.setTimeout(t) },
                                label = { Text("${t / 1000}s") })
                        }
                    }
                } }
                item { Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(vertical = 4.dp)) {
                        if (st.isRunning) {
                            OutlinedButton(onClick = viewModel::stop, modifier = Modifier.weight(1f)) { Text("Stop") }
                        } else {
                            Button(onClick = viewModel::start, modifier = Modifier.weight(1f)) { Text("Fetch & scan") }
                            OutlinedButton(onClick = viewModel::retestHealthy, enabled = st.healthy.isNotEmpty(),
                                modifier = Modifier.weight(1f)) { Text("Re-test healthy") }
                        }
                    }
                    Text(
                        "Disconnect the VPN first so the test measures your real network. " +
                        "obfs4 is checked by TCP reachability, vanilla by TLS, WebTunnel by a full HTTPS upgrade.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } }
                if (st.phase != BridgeScanPhase.IDLE) item {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        when (st.phase) {
                            BridgeScanPhase.FETCHING -> LinearProgressIndicator(Modifier.fillMaxWidth())
                            BridgeScanPhase.TESTING -> LinearProgressIndicator(
                                progress = { if (st.total == 0) 0f else st.tested.toFloat() / st.total },
                                modifier = Modifier.fillMaxWidth()
                            )
                            else -> {}
                        }
                        Text(
                            "Tested ${st.tested}/${st.total} · healthy ${st.healthy.size} · failed ${st.failed}",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        st.log.takeLast(5).forEach {
                            Text(it, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                if (st.healthy.isNotEmpty()) item { Column {
                    HorizontalDivider(Modifier.padding(vertical = 4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(selected = st.filter == null, onClick = { viewModel.setFilter(null) },
                            label = { Text("All ${st.healthy.size}") })
                        Transport.entries.forEach { t ->
                            val n = st.healthy.count { it.entry.transport == t }
                            if (n > 0) FilterChip(selected = st.filter == t, onClick = { viewModel.setFilter(t) },
                                label = { Text("${t.label} $n") })
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        TextButton(onClick = { viewModel.selectFastest(5) }) { Text("Fastest 5") }
                        TextButton(onClick = { viewModel.selectFastest(10) }) { Text("Fastest 10") }
                        TextButton(onClick = viewModel::clearSelection, enabled = st.selected.isNotEmpty()) { Text("Clear") }
                    }
                } }
                items(st.visible, key = { it.entry.key }) { r ->
                    val e = r.entry
                    Surface(
                        onClick = { viewModel.toggleSelected(e.key) },
                        shape = MaterialTheme.shapes.small,
                        color = if (e.key in st.selected) MaterialTheme.colorScheme.secondaryContainer
                                else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(Modifier.padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(checked = e.key in st.selected, onCheckedChange = { viewModel.toggleSelected(e.key) })
                            Column(Modifier.weight(1f)) {
                                Text(
                                    "${e.transport.label} · ${e.host}:${e.port}",
                                    style = MaterialTheme.typography.bodyMedium,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    e.line, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis
                                )
                            }
                            Spacer(Modifier.width(8.dp))
                            Text("${r.latencyMs} ms", style = MaterialTheme.typography.labelLarge,
                                color = latencyColor(r.latencyMs))
                        }
                    }
                }
                item { Spacer(Modifier.size(24.dp)) }
            }
        }
    }
}

private fun latencyColor(ms: Long): Color = when {
    ms < 150 -> Color(0xFF2E7D32)
    ms < 400 -> Color(0xFFF9A825)
    else -> Color(0xFFC62828)
}
