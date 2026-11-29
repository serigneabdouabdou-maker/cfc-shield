package sn.cfc.sunuguard.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent

@Composable
fun CallsScreen(status: Protection.Status, tick: Int, onOpenActivation: () -> Unit) {
    val ctx = LocalContext.current
    var local by remember { mutableIntStateOf(0) }
    val refresh = tick + local
    var number by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var blockHidden by remember(refresh) { mutableStateOf(Prefs.blockHidden(ctx)) }
    var warnIntl by remember(refresh) { mutableStateOf(Prefs.warnInternational(ctx)) }
    var blockIntl by remember(refresh) { mutableStateOf(Prefs.blockInternational(ctx)) }
    val userNumbers = remember(refresh) { ScamDatabase.userNumbers() }
    val events = remember(refresh) { EventLog.byKind(ctx, ShieldEvent.Kind.CALL) }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile("${Prefs.blockedCallsCount(ctx)}", "appels bloqués", Modifier.weight(1f))
            StatTile("${ScamDatabase.stats().numbers}", "numéros en liste noire", Modifier.weight(1f))
        }

        if (!status.callFilter) {
            Spacer(Modifier.height(12.dp))
            ShieldCard(borderColor = levelColor(Level.WARN).copy(alpha = 0.6f)) {
                Column(Modifier.padding(16.dp)) {
                    StatusChip("Filtre inactif", Level.WARN)
                    Spacer(Modifier.height(8.dp))
                    Text("CFC-Shield n'est pas encore votre appli anti-spam : les appels ne sont pas filtrés.",
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                    Spacer(Modifier.height(10.dp))
                    Button(onClick = onOpenActivation, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Text("Activer le filtre d'appels")
                    }
                }
            }
        }

        SectionTitle("Règles")
        ShieldCard {
            Column {
                ToggleRow("Bloquer les numéros masqués", "Rejette les appels sans numéro affiché.", blockHidden) {
                    blockHidden = it; Prefs.setBlockHidden(ctx, it)
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ToggleRow("Avertir pour les appels internationaux", "Notification de prudence pendant la sonnerie.", warnIntl) {
                    warnIntl = it; Prefs.setWarnInternational(ctx, it)
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ToggleRow("Bloquer les appels internationaux", "Rejette tout appel hors +221.", blockIntl) {
                    blockIntl = it; Prefs.setBlockInternational(ctx, it)
                }
            }
        }

        SectionTitle("Liste noire personnelle")
        ShieldCard {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = number, onValueChange = { number = it; error = null },
                        label = { Text("Numéro à bloquer") },
                        placeholder = { Text("77 123 45 67") },
                        singleLine = true,
                        isError = error != null,
                        supportingText = { Text(error ?: "Format local ou international accepté.") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    IconButton(onClick = {
                        if (ScamDatabase.normalizeNumber(number) == null) error = "Numéro invalide"
                        else {
                            ScamDatabase.reportNumberLocally(ctx, number)
                            EventLog.add(ctx, ShieldEvent.Kind.CALL, ShieldEvent.Severity.INFO, "Numéro ajouté à la liste noire", number)
                            number = ""; local++
                        }
                    }) { Icon(Icons.Filled.Add, contentDescription = "Ajouter le numéro") }
                }
                if (userNumbers.isEmpty()) {
                    Text("Aucun numéro ajouté.", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                userNumbers.forEach { n ->
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(n, fontFamily = Mono, style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                        IconButton(onClick = { ScamDatabase.removeUserNumber(ctx, n); local++ }) {
                            Icon(Icons.Filled.Delete, contentDescription = "Retirer $n",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        SectionTitle("Journal des appels filtrés")
        ShieldCard {
            Column {
                if (events.isEmpty()) EmptyState("Aucun appel filtré pour l'instant.")
                events.take(30).forEachIndexed { i, e ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    EventRow(e.time, e.title, e.detail, e.severity.toLevel())
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
fun ToggleRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
