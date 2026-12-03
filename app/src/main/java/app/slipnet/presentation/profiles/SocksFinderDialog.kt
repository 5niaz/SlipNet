package app.slipnet.presentation.profiles

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.slipnet.tunnel.finder.SocksFinder
import app.slipnet.tunnel.finder.SocksTestResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger

/**
 * SOCKS5 search engine: downloads public SOCKS5 lists, tests each proxy with a
 * real verified-TLS request through it, and lets the user pick a working one.
 */
@Composable
fun SocksFinderDialog(
    onDismiss: () -> Unit,
    onUse: (host: String, port: Int) -> Unit
) {
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    var maxTest by remember { mutableStateOf("1500") }
    var stopAfter by remember { mutableStateOf("30") }
    var excludeCountries by remember { mutableStateOf("IR") }
    var running by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("Searches public SOCKS5 lists and tests each one with a real HTTPS request.") }
    var tested by remember { mutableStateOf(0) }
    var total by remember { mutableStateOf(0) }
    val results = remember { mutableStateListOf<SocksTestResult>() }
    var job by remember { mutableStateOf<Job?>(null) }

    DisposableEffect(Unit) { onDispose { job?.cancel() } }

    fun start() {
        job?.cancel()
        results.clear()
        tested = 0; total = 0
        running = true
        val limit = maxTest.toIntOrNull()?.coerceIn(10, 10_000) ?: 1500
        val want = stopAfter.toIntOrNull()?.coerceIn(1, 500) ?: 30
        val excluded = SocksFinder.parseCountries(excludeCountries)
        job = scope.launch {
            status = "Downloading proxy lists…"
            var okSources = 0
            val candidates = withContext(Dispatchers.IO) {
                SocksFinder.fetchCandidates { _, n -> if (n >= 0) okSources++ }
            }
            if (candidates.isEmpty()) {
                status = "Could not download any list. Connect a tunnel first, or check your network."
                running = false
                return@launch
            }
            val batch = candidates.take(limit)
            total = batch.size
            status = "Testing ${batch.size} of ${candidates.size} proxies from $okSources lists…"
            val sem = Semaphore(64)
            val found = AtomicInteger(0)
            val counter = AtomicInteger(0)
            val jobs = batch.map { c ->
                launch(Dispatchers.IO) {
                    if (found.get() >= want) return@launch
                    sem.withPermit {
                        if (!isActive || found.get() >= want) return@withPermit
                        val r = SocksFinder.test(c.host, c.port)
                        tested = counter.incrementAndGet()
                        if (r.ok && (r.country == null || r.country.uppercase() !in excluded)) {
                            found.incrementAndGet()
                            withContext(Dispatchers.Main) {
                                results.add(r)
                                results.sortBy { it.latencyMs }
                            }
                        }
                    }
                }
            }
            jobs.forEach { it.join() }
            status = "Done: ${results.size} working of $tested tested."
            running = false
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Find SOCKS5 proxies") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = maxTest, onValueChange = { maxTest = it.filter(Char::isDigit) },
                        label = { Text("Max to test") }, singleLine = true, enabled = !running,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = stopAfter, onValueChange = { stopAfter = it.filter(Char::isDigit) },
                        label = { Text("Stop after") }, singleLine = true, enabled = !running,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f)
                    )
                }
                OutlinedTextField(
                    value = excludeCountries, onValueChange = { excludeCountries = it },
                    label = { Text("Exclude exit countries") },
                    supportingText = { Text("Comma separated, e.g. IR, CN") },
                    singleLine = true, enabled = !running, modifier = Modifier.fillMaxWidth()
                )
                Text(status, style = MaterialTheme.typography.bodySmall)
                if (running && total > 0) {
                    LinearProgressIndicator(
                        progress = { tested.toFloat() / total },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                LazyColumn(Modifier.heightIn(max = 300.dp)) {
                    items(results, key = { "${it.host}:${it.port}" }) { r ->
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clickable { onUse(r.host, r.port) }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text("${r.host}:${r.port}", style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium)
                                Text("Exit ${r.country ?: "?"} · ${r.exitIp ?: ""}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                            }
                            Text("${r.latencyMs} ms", style = MaterialTheme.typography.labelMedium)
                            TextButton(onClick = { onUse(r.host, r.port) }) { Text("Use") }
                        }
                    }
                }
                Text(
                    "Public proxies are run by strangers. Only use them for HTTPS sites and never for logins or banking.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        },
        confirmButton = {
            if (running) {
                Button(onClick = { job?.cancel(); running = false; status = "Stopped: ${results.size} working of $tested tested." }) { Text("Stop") }
            } else {
                Button(onClick = { start() }) { Text(if (results.isEmpty()) "Search" else "Search again") }
            }
        },
        dismissButton = {
            Row {
                if (results.isNotEmpty()) {
                    OutlinedButton(onClick = {
                        clipboard.setText(AnnotatedString(results.joinToString("\n") { "socks5://${it.host}:${it.port}" }))
                    }) { Text("Copy all") }
                }
                TextButton(onClick = onDismiss) { Text("Close") }
            }
        }
    )
}
