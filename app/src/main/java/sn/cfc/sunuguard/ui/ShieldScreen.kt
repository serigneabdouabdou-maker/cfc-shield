package sn.cfc.sunuguard.ui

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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.shield.ApkVerdict
import sn.cfc.sunuguard.shield.ApkWatcher
import sn.cfc.sunuguard.shield.DeepLinkScan
import sn.cfc.sunuguard.shield.DeepReport
import sn.cfc.sunuguard.shield.LinkAnalyzer
import sn.cfc.sunuguard.shield.LinkVerdict
import sn.cfc.sunuguard.shield.UriScan

/** Onglet « Liens & APK » : bouclier anti-APK et détecteur de liens piégés. */
@Composable
fun ShieldScreen(status: Protection.Status, tick: Int, onOpenActivation: () -> Unit, onChanged: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var apkVerdict by remember { mutableStateOf<ApkVerdict?>(null) }
    var analyzing by remember { mutableStateOf(false) }
    var link by remember { mutableStateOf("") }
    var linkVerdict by remember { mutableStateOf<LinkVerdict?>(null) }
    var linkChecked by remember { mutableStateOf(false) }
    var deep by remember { mutableStateOf<DeepReport?>(null) }
    var deepLoading by remember { mutableStateOf(false) }
    val events = remember(tick, apkVerdict) { EventLog.byKind(ctx, ShieldEvent.Kind.FILE, ShieldEvent.Kind.LINK) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            analyzing = true
            scope.launch {
                val v = withContext(Dispatchers.IO) { UriScan.analyze(ctx, uri) }
                ApkWatcher.report(ctx, v, silentIfSafe = false)
                apkVerdict = v
                analyzing = false
                onChanged()
            }
        }
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))

        // ---------------- Bouclier anti-APK
        ShieldCard(borderColor = if (status.apkShield) levelColor(Level.SAFE).copy(alpha = 0.5f) else null) {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Bouclier anti-APK", style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                    StatusChip(if (status.apkShield) "Actif" else "Inactif", if (status.apkShield) Level.SAFE else Level.WARN)
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    "Chaque application téléchargée (navigateur, WhatsApp, Telegram, Bluetooth) est analysée " +
                        "dès son arrivée, avant que vous ne l'installiez.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(12.dp))
                if (!status.apkShield) {
                    Button(onClick = onOpenActivation, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Text("Activer la surveillance des téléchargements")
                    }
                    Spacer(Modifier.height(8.dp))
                }
                OutlinedButton(
                    onClick = { picker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream", "*/*")) },
                    enabled = !analyzing,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    if (analyzing) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp)); Text("Analyse du fichier…")
                    } else Text("Analyser un fichier APK")
                }
                apkVerdict?.let { Spacer(Modifier.height(12.dp)); ApkVerdictCard(it) }
            }
        }

        // ---------------- Détecteur de liens
        Spacer(Modifier.height(12.dp))
        ShieldCard(borderColor = if (status.linkGuard) levelColor(Level.SAFE).copy(alpha = 0.5f) else null) {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Détecteur de liens piégés", style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                    StatusChip(if (status.linkGuard) "Actif" else "Inactif", if (status.linkGuard) Level.SAFE else Level.WARN)
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    "Vérifie les liens reçus par SMS, WhatsApp, Telegram, Messenger… Un lien dangereux déclenche " +
                        "une alerte et est bloqué par le pare-feu. Le texte de vos messages n'est jamais enregistré.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (!status.linkGuard) {
                    Spacer(Modifier.height(12.dp))
                    Button(onClick = onOpenActivation, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Text("Activer le détecteur de liens")
                    }
                }
                Spacer(Modifier.height(12.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = link, onValueChange = { link = it; linkChecked = false; deep = null },
                        label = { Text("Vérifier un lien") },
                        placeholder = { Text("collez un lien reçu") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    IconButton(onClick = {
                        linkVerdict = LinkAnalyzer.analyzeText(link).maxByOrNull { it.score }
                            ?: LinkAnalyzer.analyzeUrl(link.trim())
                        linkChecked = true
                        deep = null
                    }) { Icon(Icons.Filled.Search, contentDescription = "Vérifier le lien") }
                }
                if (linkChecked) {
                    Spacer(Modifier.height(10.dp))
                    val v = linkVerdict
                    if (v == null) Text("Aucun lien reconnu dans ce texte.", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    else LinkVerdictCard(v) {
                        if (ScamDatabase.addUserDomain(ctx, v.host)) {
                            EventLog.add(ctx, ShieldEvent.Kind.NETWORK, ShieldEvent.Severity.INFO, "Site ajouté au pare-feu", v.host)
                            sn.cfc.sunuguard.net.CfcCloud.reportAsync(ctx, "domain", v.host, "faux_lien")
                            onChanged()
                        }
                    }
                    if (v != null) {
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = {
                                deepLoading = true; deep = null
                                scope.launch {
                                    deep = withContext(Dispatchers.IO) { DeepLinkScan.scan(v.url) }
                                    deepLoading = false
                                }
                            },
                            enabled = !deepLoading,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        ) { Text(if (deepLoading) "Lecture en cours…" else "Analyse approfondie (lecture sûre)") }
                        if (deepLoading) {
                            Spacer(Modifier.height(8.dp))
                            CircularProgressIndicator(Modifier.size(24.dp))
                        }
                        deep?.let { Spacer(Modifier.height(10.dp)); DeepReportCard(it) }
                        if (deep == null && !deepLoading) Text(
                            "Le lien est lu sur ce téléphone comme un simple texte, sans l'ouvrir ni exécuter la page. Le site voit votre connexion : à utiliser seulement si besoin.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(top = 6.dp))
                    }
                }
            }
        }

        SectionTitle("Fichiers et liens détectés")
        ShieldCard {
            Column {
                if (events.isEmpty()) EmptyState("Rien de suspect pour l'instant.")
                events.take(40).forEachIndexed { i, e ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    EventRow(e.time, e.title, e.detail, e.severity.toLevel())
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
fun ApkVerdictCard(v: ApkVerdict) {
    val level = when (v.level) {
        ApkVerdict.Level.DANGER -> Level.DANGER
        ApkVerdict.Level.WARN -> Level.WARN
        ApkVerdict.Level.SAFE -> Level.SAFE
        ApkVerdict.Level.INVALID -> Level.INFO
    }
    VerdictBox(level, when (v.level) {
        ApkVerdict.Level.DANGER -> "Dangereux"
        ApkVerdict.Level.WARN -> "À risque"
        ApkVerdict.Level.SAFE -> "Sain"
        ApkVerdict.Level.INVALID -> "Illisible"
    }, v.label, buildString {
        append(v.summary)
        if (v.packageName != null) append("\nPaquet : ${v.packageName}")
        if (v.reasons.isNotEmpty()) append("\n• " + v.reasons.joinToString("\n• "))
        v.sha256?.let { append("\nSHA-256 : ${it.take(16)}…") }
    })
}

@Composable
private fun LinkVerdictCard(v: LinkVerdict, onBlock: () -> Unit) {
    val level = when (v.level) {
        LinkVerdict.Level.DANGER -> Level.DANGER
        LinkVerdict.Level.WARN -> Level.WARN
        LinkVerdict.Level.SAFE -> Level.SAFE
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        VerdictBox(level, when (v.level) {
            LinkVerdict.Level.DANGER -> "Dangereux"
            LinkVerdict.Level.WARN -> "Suspect"
            LinkVerdict.Level.SAFE -> "Aucun signal"
        }, v.host, if (v.reasons.isEmpty()) "Aucun signe d'arnaque connu. Restez prudent : ne donnez jamais vos codes."
        else "• " + v.reasons.joinToString("\n• "))
        if (v.level != LinkVerdict.Level.SAFE) {
            OutlinedButton(onClick = onBlock, modifier = Modifier.fillMaxWidth().heightIn(min = 44.dp)) {
                Text("Bloquer ce site au pare-feu")
            }
        }
    }
}

@Composable
internal fun VerdictBox(level: Level, chip: String, title: String, body: String) {
    androidx.compose.material3.Surface(shape = RoundedCornerShape(12.dp), color = levelContainer(level)) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(levelIcon(level), null, tint = levelColor(level), modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface,
                    fontFamily = Mono, modifier = Modifier.weight(1f))
                StatusChip(chip, level)
            }
            Spacer(Modifier.height(6.dp))
            Text(body, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
        }
    }
}
