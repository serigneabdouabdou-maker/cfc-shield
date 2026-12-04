package sn.cfc.sunuguard.ui

import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.forensic.BlackBox
import sn.cfc.sunuguard.forensic.ReportBuilder
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Partage un fichier généré par CFC-Shield (rapport PDF, fiche d'indicateurs). */
fun shareFile(ctx: Context, file: File, mime: String, subject: String) {
    val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", file)
    ctx.safeStart(Intent.createChooser(
        Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
            .putExtra(Intent.EXTRA_SUBJECT, subject).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
        subject
    ))
}

/** Onglet Journal : Événements · Boîte noire · Rapport PDF. */
@Composable
fun JournalHub(sub: Int, onSub: (Int) -> Unit, tick: Int, onOpenLicence: () -> Unit = {}) {
    val tabs = listOf("Événements", "Boîte noire", "Rapport PDF")
    Column(Modifier.fillMaxSize()) {
        androidx.compose.material3.ScrollableTabRow(selectedTabIndex = sub.coerceIn(0, 2), edgePadding = 12.dp,
            containerColor = MaterialTheme.colorScheme.background) {
            tabs.forEachIndexed { i, t -> androidx.compose.material3.Tab(selected = sub == i, onClick = { onSub(i) }, text = { Text(t) }) }
        }
        when (sub) {
            1 -> LicenceGate("Boîte noire", onOpenLicence) { BlackBoxScreen(tick) }
            2 -> LicenceGate("Rapport PDF", onOpenLicence) { ReportScreen() }
            else -> JournalScreen(tick)
        }
    }
}

// =============================================================================================== Boîte noire

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BlackBoxScreen(tick: Int) {
    val ctx = LocalContext.current
    var range by remember { mutableIntStateOf(0) }          // 0 = 24 h, 1 = 3 jours, 2 = 7 jours, 3 = 30 jours
    var onlyNotable by remember { mutableStateOf(true) }
    var entries by remember { mutableStateOf<List<BlackBox.Entry>?>(null) }
    val access = remember(tick) { BlackBox.hasAccess(ctx) }
    val hours = listOf(24, 72, 168, 720)[range]

    LaunchedEffect(range, tick, access) {
        entries = null
        if (access) {
            val now = System.currentTimeMillis()
            entries = withContext(Dispatchers.Default) {
                BlackBox.archive(ctx)
                BlackBox.timeline(ctx, now - hours * 3_600_000L, now)
            }
        }
    }

    Column(Modifier.fillMaxSize()) {
        if (!access) {
            Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp)) {
                ShieldCard {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Activer la boîte noire", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                        Text("La boîte noire enregistre quelle appli était à l'écran et à quelle heure, l'allumage, le verrouillage " +
                            "et les redémarrages. Après un vol, elle montre la séquence exacte (ex. « appli suspecte → Wave »). " +
                            "Tout reste sur le téléphone, archivé 30 jours.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text("Dans l'écran qui s'ouvre : choisissez CFC-Shield, puis activez « Autoriser l'accès aux données d'utilisation ».",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
                        Button(onClick = { ctx.safeStart(BlackBox.accessIntent()) },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Autoriser l'accès") }
                    }
                }
            }
            return@Column
        }
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("24 h", "3 jours", "7 jours", "30 jours").forEachIndexed { i, l ->
                FilterChip(selected = range == i, onClick = { range = i }, label = { Text(l) })
            }
            FilterChip(selected = onlyNotable, onClick = { onlyNotable = !onlyNotable }, label = { Text("Essentiel") })
        }
        val list = entries
        if (list == null) {
            Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
            return@Column
        }
        val shown = (if (onlyNotable) list.filter { it.tag != BlackBox.Tag.NONE || it.kind != BlackBox.Kind.APP } else list)
            .sortedByDescending { it.time }
        val risky = list.count { it.risky }
        if (risky > 0) {
            ShieldCard(Modifier.padding(horizontal = 16.dp), borderColor = levelColor(Level.DANGER)) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusChip("Séquence à risque", Level.DANGER)
                    Spacer(Modifier.width(8.dp))
                    Text("Une appli suspecte a précédé une appli d'argent ($risky événement(s) marqués).",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
                }
            }
            Spacer(Modifier.height(8.dp))
        }
        Text("${shown.size} événement(s) · ${if (onlyNotable) "écran, verrouillage, argent et applis suspectes" else "toutes les applis"}",
            style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 20.dp))
        if (shown.isEmpty()) {
            ShieldCard(Modifier.padding(16.dp)) { EmptyState("Rien à afficher sur cette période.") }
        } else {
            val dayFmt = SimpleDateFormat("EEEE d MMMM", Locale.FRENCH)
            val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.FRENCH)
            LazyColumn(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
                var lastDay = ""
                shown.forEach { e ->
                    val day = dayFmt.format(Date(e.time))
                    if (day != lastDay) {
                        lastDay = day
                        item {
                            Text(day.replaceFirstChar { it.titlecase(Locale.FRENCH) }, style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 14.dp, bottom = 6.dp))
                        }
                    }
                    item { TimelineRow(timeFmt.format(Date(e.time)), e) }
                }
                item { Spacer(Modifier.height(24.dp)) }
            }
        }
    }
}

@Composable
private fun TimelineRow(time: String, e: BlackBox.Entry) {
    val level = when {
        e.risky -> Level.DANGER
        e.tag == BlackBox.Tag.TRACKER -> Level.DANGER
        e.tag == BlackBox.Tag.SUSPECT -> Level.WARN
        e.tag == BlackBox.Tag.MONEY -> Level.INFO
        else -> Level.INFO
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(time, style = MaterialTheme.typography.labelMedium, fontFamily = Mono,
            color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.width(70.dp))
        Box(Modifier.size(10.dp).clip(CircleShape).background(
            if (e.tag == BlackBox.Tag.NONE && !e.risky) MaterialTheme.colorScheme.outline else levelColor(level)))
        Spacer(Modifier.width(10.dp))
        Text(BlackBox.describe(e), style = MaterialTheme.typography.bodyMedium,
            color = if (e.risky) levelColor(Level.DANGER) else MaterialTheme.colorScheme.onSurface,
            maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
        when {
            e.risky -> StatusChip("Risque", Level.DANGER)
            e.tag == BlackBox.Tag.MONEY -> StatusChip("Argent", Level.INFO)
            e.tag == BlackBox.Tag.SUSPECT -> StatusChip("Suspect", Level.WARN)
            e.tag == BlackBox.Tag.TRACKER -> StatusChip("Traqueur", Level.DANGER)
        }
    }
}

// =============================================================================================== Rapport PDF

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReportScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var client by remember { mutableStateOf(Prefs.reportClient(ctx)) }
    var ref by remember { mutableStateOf(Prefs.reportRef(ctx)) }
    var hours by remember { mutableIntStateOf(48) }
    var running by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf<ReportBuilder.Report?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp)) {
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Rapport forensique PDF", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                Text("Un PDF aux couleurs de CFC : état du téléphone, menaces, vie privée, intégrité, cartes SIM, boîte noire " +
                    "et alertes. Son empreinte SHA-256 prouve qu'il n'a pas été modifié après remise.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OutlinedTextField(value = client, onValueChange = { client = it }, singleLine = true,
                    label = { Text("Nom du client (facultatif)") }, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = ref, onValueChange = { ref = it }, singleLine = true,
                    label = { Text("Référence du dossier (facultatif)") }, placeholder = { Text("CFC-2026-12-001") },
                    modifier = Modifier.fillMaxWidth())
                Text("Période de la boîte noire", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(24 to "24 h", 48 to "48 h", 168 to "7 jours").forEach { (h, l) ->
                        FilterChip(selected = hours == h, onClick = { hours = h }, label = { Text(l) })
                    }
                }
                Button(onClick = {
                    running = true; error = null; report = null
                    Prefs.saveReportMeta(ctx, client, ref)
                    scope.launch {
                        val r = withContext(Dispatchers.Default) { runCatching { ReportBuilder.build(ctx, client, ref, hours) } }
                        r.onSuccess { report = it }.onFailure { error = it.message ?: "Erreur inconnue" }
                        running = false
                    }
                }, enabled = !running, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                    if (running) { CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary); Spacer(Modifier.width(8.dp)); Text("Analyse et rédaction…") }
                    else Text("Générer le rapport")
                }
                error?.let { Text("Échec : $it", color = levelColor(Level.DANGER), style = MaterialTheme.typography.bodySmall) }
            }
        }
        report?.let { r ->
            Spacer(Modifier.height(12.dp))
            ShieldCard(borderColor = levelColor(Level.SAFE).copy(alpha = 0.6f)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Rapport prêt", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f))
                        StatusChip("${r.pages} page(s)", Level.SAFE)
                    }
                    Text(r.file.name, style = MaterialTheme.typography.bodySmall, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurface)
                    Text("${r.dangers} danger(s) · ${r.warnings} point(s) à vérifier", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("SHA-256 : ${r.sha256}", style = MaterialTheme.typography.labelSmall, fontFamily = Mono,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Button(onClick = { shareFile(ctx, r.file, "application/pdf", "Rapport CFC-Shield") },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Partager ou imprimer") }
                    OutlinedButton(onClick = {
                        val saved = ReportBuilder.saveToDownloads(ctx, r.file)
                        Toast.makeText(ctx, saved?.let { "Enregistré : $it" } ?: "Utilisez « Partager » sur cette version d'Android",
                            Toast.LENGTH_LONG).show()
                    }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Enregistrer dans Téléchargements") }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}
