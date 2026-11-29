package sn.cfc.sunuguard.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.audit.Finding
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.data.StalkerwareDb
import sn.cfc.sunuguard.net.ThreatFeeds
import sn.cfc.sunuguard.privacy.PrivacyApp
import sn.cfc.sunuguard.privacy.PrivacyAuditor
import sn.cfc.sunuguard.privacy.PrivacyReport

/** Onglet Vie privée : anti-traque (stalkerware, position) et anti-écoute (micro). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PrivacyScreen(tick: Int) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember { mutableStateOf<PrivacyReport?>(null) }
    var running by remember { mutableStateOf(false) }
    var local by remember { mutableIntStateOf(0) }
    var feedMsg by remember { mutableStateOf<String?>(null) }
    var updating by remember { mutableStateOf(false) }
    val micEvents = remember(tick, local) { EventLog.byKind(ctx, ShieldEvent.Kind.PRIVACY) }

    fun scan() {
        running = true
        scope.launch {
            report = withContext(Dispatchers.Default) { PrivacyAuditor(ctx).run() }
            running = false
        }
    }
    LaunchedEffect(Unit) { scan() }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))
        val r = report
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Anti-traque et anti-écoute", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                Text(
                    "Recherche des logiciels de traque connus (${StalkerwareDb.counts().first} applis, " +
                        "${StalkerwareDb.counts().second} certificats), même renommés, et des applis qui ont accès " +
                        "à votre micro ou à votre position.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    StatTile(if (r == null) "…" else "${r.trackers.size}", "traqueurs", Modifier.weight(1f))
                    StatTile(if (r == null) "…" else "${r.micApps.size}", "accès micro", Modifier.weight(1f))
                    StatTile(if (r == null) "…" else "${r.locationApps.size}", "accès position", Modifier.weight(1f))
                }
                Button(onClick = { scan() }, enabled = !running, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    if (running) { CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp); Spacer(Modifier.width(8.dp)); Text("Analyse…") }
                    else { Icon(Icons.Filled.Refresh, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Relancer l'analyse") }
                }
            }
        }

        r?.findings?.let { fs ->
            SectionTitle("Résultats")
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                fs.forEach { f -> PrivacyFinding(f) }
            }
        }

        SectionTitle("Écoute du micro (temps réel)")
        ShieldCard {
            Column {
                Text(
                    "CFC-Shield est prévenu dès qu'une appli enregistre le micro. Pendant un appel, c'est une alerte rouge.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(16.dp)
                )
                if (micEvents.isEmpty()) EmptyState("Aucune écoute suspecte détectée.")
                micEvents.take(15).forEachIndexed { i, e ->
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    EventRow(e.time, e.title, e.detail, e.severity.toLevel())
                }
            }
        }

        if (r != null) {
            SectionTitle("Applis avec micro ou position")
            ShieldCard {
                Column {
                    if (r.apps.isEmpty()) EmptyState("Aucune appli tierce n'a ces accès.")
                    r.apps.take(60).forEachIndexed { i, a ->
                        if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                        PrivacyAppRow(a)
                    }
                }
            }
        }

        SectionTitle("Menaces en ligne")
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val last = ThreatFeeds.lastUpdate(ctx)
                Text(
                    if (last == 0L) "Base en ligne pas encore téléchargée."
                    else "Dernière mise à jour : ${formatTime(last)} · ${ThreatFeeds.lastCount(ctx)} sites dangereux",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                feedMsg?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface) }
                OutlinedButton(onClick = {
                    updating = true
                    ThreatFeeds.updateAsync(ctx) { res -> feedMsg = res.message; updating = false; local++ }
                }, enabled = !updating, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text(if (updating) "Mise à jour en cours…" else "Mettre à jour depuis Internet")
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PrivacyFinding(f: Finding) {
    val ctx = LocalContext.current
    val level = when (f.level) { Finding.Level.DANGER -> Level.DANGER; Finding.Level.WARN -> Level.WARN; else -> Level.SAFE }
    ShieldCard(borderColor = if (level == Level.DANGER) levelColor(level).copy(alpha = 0.6f) else null) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(levelIcon(level), null, tint = levelColor(level), modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Text(f.title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
            }
            Spacer(Modifier.height(6.dp))
            Text(f.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val pkg = f.pkg
            if (pkg != null) {
                Spacer(Modifier.height(8.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { ctx.safeStart(Protection.uninstallIntent(pkg)) }, modifier = Modifier.heightIn(min = 44.dp)) { Text("Désinstaller") }
                    TextButton(onClick = { ctx.safeStart(Protection.appDetailsIntent(ctx, pkg)) }, modifier = Modifier.heightIn(min = 44.dp)) { Text("Infos") }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PrivacyAppRow(a: PrivacyApp) {
    val ctx = LocalContext.current
    val level = when {
        a.stalkerware != null -> Level.DANGER
        a.sideloaded && (a.backgroundLocation || a.mic) -> Level.WARN
        else -> Level.INFO
    }
    Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(a.label, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
            TextButton(onClick = { ctx.safeStart(Protection.appDetailsIntent(ctx, a.pkg)) }) { Text("Gérer") }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (a.stalkerware != null) StatusChip("Traqueur : ${a.stalkerware.name}", Level.DANGER)
            if (a.mic) StatusChip("Micro", level)
            if (a.backgroundLocation) StatusChip("Position permanente", if (a.sideloaded) Level.WARN else Level.INFO)
            else if (a.location) StatusChip("Position", Level.INFO)
            if (a.camera) StatusChip("Caméra", Level.INFO)
            if (a.sms) StatusChip("SMS", Level.INFO)
            if (a.callLog) StatusChip("Journal d'appels", Level.INFO)
            if (a.sideloaded) StatusChip("Hors magasin", Level.WARN)
            if (a.hiddenIcon) StatusChip("Icône cachée", Level.WARN)
        }
    }
}
