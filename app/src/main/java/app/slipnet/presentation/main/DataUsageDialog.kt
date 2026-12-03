package app.slipnet.presentation.main

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.slipnet.data.usage.DataUsageSnapshot
import app.slipnet.data.usage.DataUsageStore
import app.slipnet.data.usage.UsagePair
import app.slipnet.domain.model.TrafficStats
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Data usage screen: live session upload/download plus persistent totals
 * (today, this month, all time, last 7 days, per profile/chain).
 */
@Composable
fun DataUsageDialog(
    sessionUp: Long,
    sessionDown: Long,
    uploadSpeed: Long,
    downloadSpeed: Long,
    isConnected: Boolean,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val store = remember { DataUsageStore.get(context) }
    var snap by remember { mutableStateOf(DataUsageSnapshot()) }
    var confirmReset by remember { mutableStateOf(false) }
    var refreshKey by remember { mutableStateOf(0) }

    LaunchedEffect(refreshKey) {
        while (true) {
            snap = withContext(Dispatchers.IO) { store.snapshot() }
            delay(3_000)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Data usage") },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 520.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                SectionTitle(if (isConnected) "This session (live)" else "Last session")
                UsageRow("Upload ↑ / Download ↓", UsagePair(sessionUp, sessionDown))
                if (isConnected) {
                    Text(
                        "Speed: ↑ ${TrafficStats.formatSpeed(uploadSpeed)}   ↓ ${TrafficStats.formatSpeed(downloadSpeed)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                SectionTitle("Totals")
                UsageRow("Today", snap.today)
                UsageRow("This month", snap.month)
                UsageRow("All time", snap.allTime)
                if (snap.since > 0) {
                    Text(
                        "Since " + SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date(snap.since)),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                SectionTitle("Last 7 days")
                snap.days.forEach { (day, u) -> UsageRow(day, u) }
                if (snap.perProfile.isNotEmpty()) {
                    HorizontalDivider(Modifier.padding(vertical = 4.dp))
                    SectionTitle("Per profile / chain")
                    snap.perProfile.take(30).forEach { (name, u) -> UsageRow(name, u) }
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    "Counts traffic through the tunnel. In proxy-only mode for V2Ray, MASQUE, Aether and Tor it counts the app's own network traffic (includes protocol overhead).",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } },
        dismissButton = {
            TextButton(onClick = { confirmReset = true }) {
                Text("Reset", color = MaterialTheme.colorScheme.error)
            }
        }
    )

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Reset data usage?") },
            text = { Text("All saved totals (today, month, all time, per profile) will be cleared.") },
            confirmButton = {
                TextButton(onClick = {
                    store.reset()
                    confirmReset = false
                    refreshKey++
                }) { Text("Reset", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("Cancel") } }
        )
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(text, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.primary)
}

@Composable
private fun UsageRow(label: String, u: UsagePair) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f), maxLines = 1)
        Column(horizontalAlignment = Alignment.End) {
            Text(
                "↑ ${TrafficStats.formatBytes(u.up)}  ↓ ${TrafficStats.formatBytes(u.down)}",
                style = MaterialTheme.typography.bodySmall
            )
            Text(
                "Σ ${TrafficStats.formatBytes(u.total)}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
