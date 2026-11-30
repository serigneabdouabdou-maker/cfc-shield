package sn.cfc.sunuguard.ui

import android.content.Intent
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.CompanyInfo
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ShieldEvent
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Journal complet : tout ce que CFC-Shield a vu sur le téléphone, filtrable et exportable. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun JournalScreen(tick: Int) {
    val ctx = LocalContext.current
    var local by remember { mutableIntStateOf(0) }
    val all = remember(tick, local) { EventLog.all(ctx) }
    var kind by remember { mutableStateOf<ShieldEvent.Kind?>(null) }
    var onlyAlerts by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var confirmClear by remember { mutableStateOf(false) }
    val guard = sn.cfc.sunuguard.LocalSensitiveGuard.current

    val kinds = listOf(
        null to "Tout", ShieldEvent.Kind.INTRUSION to "Intrusions", ShieldEvent.Kind.CALL to "Appels",
        ShieldEvent.Kind.PRIVACY to "Écoute/traque", ShieldEvent.Kind.APP to "Applis", ShieldEvent.Kind.FILE to "Fichiers",
        ShieldEvent.Kind.LINK to "Liens", ShieldEvent.Kind.NETWORK to "Réseau", ShieldEvent.Kind.SYSTEM to "Système"
    )
    val shown = all.filter { e ->
        (kind == null || e.kind == kind) &&
            (!onlyAlerts || e.severity != ShieldEvent.Severity.INFO) &&
            (query.isBlank() || e.title.contains(query, true) || e.detail.contains(query, true))
    }

    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = query, onValueChange = { query = it }, singleLine = true,
                leadingIcon = { Icon(Icons.Filled.Search, null) },
                placeholder = { Text("Rechercher dans le journal") }, modifier = Modifier.weight(1f)
            )
            IconButton(onClick = { share(ctx, shown) }) { Icon(Icons.Filled.Share, contentDescription = "Exporter le journal") }
            IconButton(onClick = { confirmClear = true }) { Icon(Icons.Filled.Delete, contentDescription = "Effacer le journal") }
        }
        Row(
            Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(selected = onlyAlerts, onClick = { onlyAlerts = !onlyAlerts }, label = { Text("Alertes seulement") })
            kinds.forEach { (k, label) -> FilterChip(selected = kind == k, onClick = { kind = k }, label = { Text(label) }) }
        }
        Text(
            "${shown.size} événement(s) · ${all.count { it.severity == ShieldEvent.Severity.DANGER }} danger(s) au total",
            style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 20.dp)
        )
        Spacer(Modifier.height(6.dp))
        if (shown.isEmpty()) {
            ShieldCard(Modifier.padding(16.dp)) { EmptyState("Aucun événement pour ce filtre.") }
        } else {
            LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
                itemsIndexed(shown, key = { i, e -> "${e.time}-$i" }) { i, e ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    EventRow(e.time, e.title, e.detail, e.severity.toLevel())
                }
                item { Spacer(Modifier.heightIn(min = 24.dp)) }
            }
        }
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Effacer le journal ?") },
            text = { Text("Les ${all.size} événements enregistrés seront supprimés de ce téléphone. Exportez-les avant si vous en avez besoin pour une enquête.") },
            confirmButton = { TextButton(onClick = {
                confirmClear = false
                guard.require("Effacer le journal") { EventLog.clear(ctx); local++ }
            }) { Text("Effacer") } },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Annuler") } }
        )
    }
}

private fun share(ctx: android.content.Context, events: List<ShieldEvent>) {
    val fmt = SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.FRENCH)
    val text = buildString {
        appendLine("Journal CFC-Shield — exporté le ${fmt.format(Date())}")
        appendLine("Appareil : ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} (Android ${android.os.Build.VERSION.RELEASE})")
        appendLine(CompanyInfo.COMPANY)
        appendLine()
        events.forEach { e -> appendLine("[${fmt.format(Date(e.time))}] ${e.severity} ${e.kind} — ${e.title}\n    ${e.detail}") }
    }
    ctx.safeStart(Intent.createChooser(
        Intent(Intent.ACTION_SEND).setType("text/plain")
            .putExtra(Intent.EXTRA_SUBJECT, "Journal CFC-Shield")
            .putExtra(Intent.EXTRA_TEXT, text), "Exporter le journal"))
}
