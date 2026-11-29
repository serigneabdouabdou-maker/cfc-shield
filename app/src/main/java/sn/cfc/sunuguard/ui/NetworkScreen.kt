package sn.cfc.sunuguard.ui

import android.app.Activity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lock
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
fun NetworkScreen(status: Protection.Status, tick: Int, onChanged: () -> Unit) {
    val ctx = LocalContext.current
    var local by remember { mutableIntStateOf(0) }
    val refresh = tick + local
    var domain by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val userDomains = remember(refresh) { ScamDatabase.userDomains() }
    val events = remember(refresh) { EventLog.byKind(ctx, ShieldEvent.Kind.NETWORK) }

    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) Protection.startFirewall(ctx)
        onChanged()
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))
        ShieldCard(borderColor = if (status.firewall) levelColor(Level.SAFE).copy(alpha = 0.5f) else null) {
            Row(Modifier.padding(16.dp).heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Lock, null, tint = levelColor(if (status.firewall) Level.SAFE else Level.WARN),
                    modifier = Modifier.size(28.dp))
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("Pare-feu réseau", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                    Text(
                        if (status.firewall) "Actif : les sites piégés et serveurs espions sont coupés pour toutes les applis."
                        else "Inactif : activez-le pour couper les connexions dangereuses.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(checked = status.firewall, onCheckedChange = { on ->
                    if (on) {
                        val prep = Protection.vpnPrepareIntent(ctx)
                        if (prep != null) vpnLauncher.launch(prep) else { Protection.startFirewall(ctx); onChanged() }
                    } else {
                        Protection.stopFirewall(ctx); onChanged()
                    }
                })
            }
        }

        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile("${Prefs.blockedDnsCount(ctx)}", "connexions bloquées", Modifier.weight(1f))
            StatTile("${ScamDatabase.stats().domains}", "domaines dangereux", Modifier.weight(1f))
        }

        SectionTitle("Bloquer un site")
        ShieldCard {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = domain, onValueChange = { domain = it; error = null },
                        label = { Text("Domaine ou lien") },
                        placeholder = { Text("exemple-arnaque.com") },
                        singleLine = true,
                        isError = error != null,
                        supportingText = { Text(error ?: "Le site et tous ses sous-domaines seront bloqués.") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    IconButton(onClick = {
                        if (ScamDatabase.addUserDomain(ctx, domain)) {
                            EventLog.add(ctx, ShieldEvent.Kind.NETWORK, ShieldEvent.Severity.INFO, "Site ajouté au pare-feu", domain)
                            domain = ""; local++
                        } else error = "Domaine invalide ou déjà bloqué"
                    }) { Icon(Icons.Filled.Add, contentDescription = "Bloquer ce site") }
                }
                userDomains.forEach { d ->
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(d, fontFamily = Mono, style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                        IconButton(onClick = { ScamDatabase.removeUserDomain(ctx, d); local++ }) {
                            Icon(Icons.Filled.Delete, contentDescription = "Retirer $d", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        SectionTitle("Connexions bloquées")
        ShieldCard {
            Column {
                if (events.isEmpty()) EmptyState("Aucune connexion dangereuse pour l'instant.")
                events.take(40).forEachIndexed { i, e ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    EventRow(e.time, e.title, e.detail, e.severity.toLevel())
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        Text(
            "Astuce : si « DNS privé » est réglé sur un fournisseur précis dans les réglages Android, " +
                "mettez-le sur « Automatique » pour que le pare-feu voie toutes les connexions.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp)
        )
        Spacer(Modifier.height(24.dp))
    }
}
