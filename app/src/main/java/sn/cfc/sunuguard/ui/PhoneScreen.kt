package sn.cfc.sunuguard.ui

import android.provider.CallLog
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material3.Button
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.telecom.CallerIntelEngine
import sn.cfc.sunuguard.telecom.PhoneAccounts

/** Onglet Téléphone : clavier avec fiche appelant, journal d'appels analysé, filtre d'appels. */
@Composable
fun PhoneScreen(
    status: Protection.Status, tick: Int, prefill: String?, onPrefillUsed: () -> Unit, onChanged: () -> Unit,
    sub: Int, onSub: (Int) -> Unit
) {
    val ctx = LocalContext.current
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { onChanged() }
    val dialerLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { onChanged() }
    LaunchedEffect(prefill) { if (prefill != null) onSub(0) }

    Column(Modifier.fillMaxWidth()) {
        TabRow(selectedTabIndex = sub, containerColor = MaterialTheme.colorScheme.background) {
            listOf("Clavier", "Récents", "Filtre").forEachIndexed { i, t ->
                Tab(selected = sub == i, onClick = { onSub(i) }, text = { Text(t) })
            }
        }
        if (!status.dialer || !status.phonePerms) {
            ShieldCard(Modifier.padding(16.dp), borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.5f)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Faire de CFC-Shield votre appli Téléphone", style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface)
                    Text("La fiche de sécurité s'affichera en plein écran à chaque appel, avant que vous ne décrochiez.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (!status.phonePerms) Button(onClick = { permLauncher.launch(PhoneAccounts.phonePermissions) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Autoriser appels, contacts et journal") }
                    if (!status.dialer) OutlinedButton(onClick = {
                        PhoneAccounts.defaultDialerRequestIntent(ctx)?.let { dialerLauncher.launch(it) }
                    }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Définir comme appli Téléphone") }
                }
            }
        }
        when (sub) {
            0 -> DialPad(prefill, onPrefillUsed)
            1 -> RecentCalls(tick) { n -> PhoneAccounts.call(ctx, n) }
            else -> CallsScreen(status, tick) { onChanged() }
        }
    }
}

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
private fun DialPad(prefill: String?, onPrefillUsed: () -> Unit) {
    val ctx = LocalContext.current
    var number by remember { mutableStateOf("") }
    LaunchedEffect(prefill) { if (prefill != null) { number = prefill; onPrefillUsed() } }
    val sims = remember { PhoneAccounts.list(ctx) }
    var sim by remember { mutableIntStateOf(0) }
    val intel = remember(number) { if (number.filter { it.isDigit() }.length >= 7) CallerIntelEngine.lookup(ctx, number) else null }

    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(16.dp))
        Text(
            number.ifEmpty { "Composez un numéro" },
            style = MaterialTheme.typography.headlineMedium.copy(fontSize = if (number.length > 14) 24.sp else 30.sp),
            color = if (number.isEmpty()) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onBackground,
            textAlign = TextAlign.Center, maxLines = 1, modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(10.dp))
        intel?.let { CallerCard(it, compact = true); Spacer(Modifier.height(10.dp)) }
        if (sims.size > 1) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                sims.forEachIndexed { i, s -> FilterChip(selected = sim == i, onClick = { sim = i }, label = { Text(s.label) }) }
            }
            Spacer(Modifier.height(8.dp))
        }
        val keys = listOf(
            listOf("1" to "", "2" to "ABC", "3" to "DEF"),
            listOf("4" to "GHI", "5" to "JKL", "6" to "MNO"),
            listOf("7" to "PQRS", "8" to "TUV", "9" to "WXYZ"),
            listOf("*" to "", "0" to "+", "#" to "")
        )
        keys.forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                row.forEach { (k, sub) ->
                    Column(
                        Modifier.size(76.dp).padding(4.dp)
                            .clickable { number += k },
                        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center
                    ) {
                        Text(k, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onBackground)
                        if (sub.isNotEmpty()) Text(sub, style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(28.dp)) {
            TextButton(onClick = { if (number.isNotEmpty()) { number = ""; } }, modifier = Modifier.width(76.dp)) { Text("Effacer") }
            FilledIconButton(
                onClick = {
                    if (number.isBlank()) return@FilledIconButton
                    val ok = PhoneAccounts.call(ctx, number, sims.getOrNull(sim)?.handle)
                    if (!ok) Toast.makeText(ctx, "Autorisez les appels pour CFC-Shield", Toast.LENGTH_LONG).show()
                },
                modifier = Modifier.size(72.dp), shape = CircleShape,
                colors = IconButtonDefaults.filledIconButtonColors(
                    containerColor = LocalStatusColors.current.safe, contentColor = androidx.compose.ui.graphics.Color.White)
            ) { Icon(Icons.Filled.Call, contentDescription = "Appeler", modifier = Modifier.size(32.dp)) }
            IconButton(onClick = { if (number.isNotEmpty()) number = number.dropLast(1) }, modifier = Modifier.size(76.dp)) {
                Icon(ShieldIcons.Backspace, contentDescription = "Effacer un chiffre", tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.height(20.dp))
    }
}

@Composable
private fun RecentCalls(tick: Int, onCall: (String) -> Unit) {
    val ctx = LocalContext.current
    var local by remember { mutableIntStateOf(0) }
    val calls = remember(tick, local) { PhoneAccounts.recentCalls(ctx, 80) }
    var open by remember { mutableStateOf<Int?>(null) }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))
        if (calls.isEmpty()) {
            ShieldCard { EmptyState("Journal d'appels vide ou non autorisé. Autorisez l'accès au journal ci-dessus.") }
        }
        ShieldCard {
            Column {
                calls.forEachIndexed { i, c ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    val intel = remember(c.number) { CallerIntelEngine.lookup(ctx, c.number, light = true) }
                    val missed = c.type == CallLog.Calls.MISSED_TYPE || c.type == CallLog.Calls.REJECTED_TYPE || c.type == CallLog.Calls.BLOCKED_TYPE
                    Column(Modifier.fillMaxWidth().clickable { open = if (open == i) null else i }.padding(horizontal = 14.dp, vertical = 10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(c.name ?: intel.display, style = MaterialTheme.typography.titleSmall,
                                    color = if (missed) LocalStatusColors.current.danger else MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("${PhoneAccounts.typeLabel(c.type)} · ${formatTime(c.date)} · ${intel.summary}",
                                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            Spacer(Modifier.width(8.dp))
                            StatusChip(intel.risk.label(), intel.risk.toLevel())
                        }
                        if (open == i) {
                            Spacer(Modifier.height(10.dp))
                            CallerCard(intel, compact = true)
                            Spacer(Modifier.height(8.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = { onCall(c.number) }, modifier = Modifier.heightIn(min = 44.dp)) { Text("Appeler") }
                                OutlinedButton(onClick = {
                                    if (ScamDatabase.reportNumberLocally(ctx, c.number)) {
                                        EventLog.add(ctx, ShieldEvent.Kind.CALL, ShieldEvent.Severity.INFO, "Numéro bloqué depuis le journal", c.number)
                                    }
                                    local++
                                }, modifier = Modifier.heightIn(min = 44.dp)) { Text("Bloquer") }
                                TextButton(onClick = { ctx.safeStart(intel.webSearchIntent()) }, modifier = Modifier.heightIn(min = 44.dp)) {
                                    Text("Web")
                                }
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}
