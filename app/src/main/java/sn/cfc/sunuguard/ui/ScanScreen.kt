package sn.cfc.sunuguard.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.audit.AuditReport
import sn.cfc.sunuguard.audit.Finding
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ScamDatabase

@Composable
fun ScanScreen(report: AuditReport?, scanning: Boolean, onScan: () -> Unit) {
    val ctx = LocalContext.current
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))
        ShieldCard {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                val score = report?.score ?: -1
                if (score >= 0) ScoreRing(score, if (score >= 80) Level.SAFE else if (score >= 50) Level.WARN else Level.DANGER, 88)
                Spacer(Modifier.width(16.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        when {
                            report == null -> "Pas encore analysé"
                            report.dangers > 0 -> "${report.dangers} menace(s)"
                            report.warnings > 0 -> "${report.warnings} point(s) à vérifier"
                            else -> "Aucune menace"
                        },
                        style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onSurface
                    )
                    val st = ScamDatabase.stats()
                    Text(
                        (if (report != null) "${report.appsScanned} applis analysées · " else "") +
                            "base : ${st.domains} domaines, ${st.numbers} numéros, ${st.hashes + st.packages} malwares",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Button(
                onClick = onScan, enabled = !scanning,
                modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 16.dp).heightIn(min = 48.dp),
                shape = RoundedCornerShape(14.dp)
            ) {
                if (scanning) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                    Spacer(Modifier.width(10.dp)); Text("Analyse en cours…")
                } else {
                    Icon(Icons.Filled.Refresh, null, Modifier.size(20.dp)); Spacer(Modifier.width(8.dp)); Text("Relancer l'analyse")
                }
            }
        }

        if (report == null) {
            SectionTitle("Résultats")
            ShieldCard { EmptyState("Lancez une analyse pour inspecter les applications, l'accessibilité, les SMS et le système.") }
        } else {
            val groups = listOf(
                Finding.Category.CONTROL to "Contrôle de l'écran",
                Finding.Category.MESSAGES to "SMS et notifications",
                Finding.Category.APPS to "Applications",
                Finding.Category.SYSTEM to "Système"
            )
            groups.forEach { (cat, name) ->
                val items = report.findings.filter { it.category == cat }
                if (items.isNotEmpty()) {
                    SectionTitle(name)
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        items.forEach { f -> FindingCard(f, onScan) { ctx.safeStart(it) } }
                    }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FindingCard(f: Finding, onRescan: () -> Unit, open: (android.content.Intent) -> Unit) {
    val ctx = LocalContext.current
    val guard = sn.cfc.sunuguard.LocalSensitiveGuard.current
    val level = when (f.level) {
        Finding.Level.DANGER -> Level.DANGER
        Finding.Level.WARN -> Level.WARN
        Finding.Level.INFO -> Level.SAFE
    }
    ShieldCard(borderColor = if (level == Level.DANGER) levelColor(level).copy(alpha = 0.6f) else null) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(levelIcon(level), null, tint = levelColor(level), modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Text(f.title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f))
                StatusChip(when (level) { Level.DANGER -> "Danger"; Level.WARN -> "Attention"; else -> "OK" }, level)
            }
            Spacer(Modifier.height(6.dp))
            Text(f.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val pkg = f.pkg
            if (pkg != null && f.level != Finding.Level.INFO) {
                Spacer(Modifier.height(10.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (f.category == Finding.Category.CONTROL) {
                        Button(onClick = { open(Protection.accessibilitySettingsIntent()) },
                            modifier = Modifier.heightIn(min = 44.dp)) { Text("Désactiver") }
                    } else {
                        Button(onClick = { open(Protection.uninstallIntent(pkg)) },
                            modifier = Modifier.heightIn(min = 44.dp)) { Text("Désinstaller") }
                    }
                    OutlinedButton(onClick = { open(Protection.appDetailsIntent(ctx, pkg)) },
                        modifier = Modifier.heightIn(min = 44.dp)) { Text("Infos") }
                    TextButton(onClick = { guard.require("Faire confiance à cette appli") { Prefs.trust(ctx, pkg); onRescan() } },
                        modifier = Modifier.heightIn(min = 44.dp)) { Text("C'est moi") }
                }
            }
        }
    }
}
