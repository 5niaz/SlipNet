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
import app.slipnet.tunnel.finder.DohFinder
import app.slipnet.tunnel.finder.DohFindResult
import androidx.compose.material3.Checkbox
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger

/**
 * DoH search engine: collects public DNS-over-HTTPS servers (DNSCrypt list +
 * curl wiki), tests each with a real RFC 8484 query and a censorship check.
 */
@Composable
fun DohFinderDialog(
    onDismiss: () -> Unit,
    onUse: (url: String) -> Unit,
    onAddAll: (urls: List<String>) -> Unit
) {
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    var stopAfter by remember { mutableStateOf("40") }
    var hideFiltered by remember { mutableStateOf(true) }
    var running by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("Searches public DoH lists and tests each server (speed + filtering check).") }
    var tested by remember { mutableStateOf(0) }
    var total by remember { mutableStateOf(0) }
    val results = remember { mutableStateListOf<DohFindResult>() }
    var job by remember { mutableStateOf<Job?>(null) }

    DisposableEffect(Unit) { onDispose { job?.cancel() } }

    fun start() {
        job?.cancel()
        results.clear()
        tested = 0; total = 0
        running = true
        val want = stopAfter.toIntOrNull()?.coerceIn(1, 1000) ?: 40
        val skipFiltered = hideFiltered
        job = scope.launch {
            status = "Downloading DoH lists…"
            val candidates = withContext(Dispatchers.IO) { DohFinder.fetchCandidates() }
            if (candidates.isEmpty()) {
                status = "Could not download any list. Connect a tunnel first, or check your network."
                running = false
                return@launch
            }
            total = candidates.size
            status = "Testing ${candidates.size} DoH servers…"
            val sem = Semaphore(32)
            val found = AtomicInteger(0)
            val counter = AtomicInteger(0)
            val jobs = candidates.shuffled().map { c ->
                launch(Dispatchers.IO) {
                    sem.withPermit {
                        if (!isActive || found.get() >= want) return@withPermit
                        val r = DohFinder.test(c)
                        tested = counter.incrementAndGet()
                        if (r.ok && !(skipFiltered && r.filtered)) {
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
        title = { Text("Find DoH servers") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = stopAfter, onValueChange = { stopAfter = it.filter(Char::isDigit) },
                    label = { Text("Stop after (working)") }, singleLine = true, enabled = !running,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = hideFiltered, onCheckedChange = { hideFiltered = it }, enabled = !running)
                    Text("Hide filtered servers (fake answers for blocked sites)",
                        style = MaterialTheme.typography.bodySmall)
                }
                Text(status, style = MaterialTheme.typography.bodySmall)
                if (running && total > 0) {
                    LinearProgressIndicator(
                        progress = { tested.toFloat() / total },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                LazyColumn(Modifier.heightIn(max = 320.dp)) {
                    items(results, key = { it.url }) { r ->
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clickable { onUse(r.url) }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(r.name, style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium, maxLines = 1)
                                Text(r.url + if (r.filtered) "  · filtered" else "",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (r.filtered) MaterialTheme.colorScheme.error
                                    else MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                            }
                            Text("${r.latencyMs} ms", style = MaterialTheme.typography.labelMedium)
                            TextButton(onClick = { onUse(r.url) }) { Text("Use") }
                        }
                    }
                }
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
                if (results.isNotEmpty() && !running) {
                    OutlinedButton(onClick = { onAddAll(results.map { it.url }) }) { Text("Add all to list") }
                }
                TextButton(onClick = onDismiss) { Text("Close") }
            }
        }
    )
}
