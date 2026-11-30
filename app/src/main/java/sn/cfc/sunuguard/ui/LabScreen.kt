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
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import sn.cfc.sunuguard.shield.ApkLab
import sn.cfc.sunuguard.shield.UriScan
import java.io.File

/** Laboratoire : analyse statique approfondie d'un APK et fiche d'indicateurs exportable. */
@Composable
fun LabScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var running by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<ApkLab.Result?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            running = true; error = null; result = null
            scope.launch {
                val r = withContext(Dispatchers.IO) {
                    runCatching {
                        val name = UriScan.displayName(ctx, uri) ?: "fichier.apk"
                        val dir = File(ctx.cacheDir, "lab").apply { mkdirs() }
                        val tmp = File(dir, "echantillon.bin")
                        try {
                            ctx.contentResolver.openInputStream(uri)?.use { i -> tmp.outputStream().use { i.copyTo(it) } }
                            ApkLab.analyze(ctx, tmp, name)
                        } finally { tmp.delete() }
                    }
                }
                r.onSuccess { result = it }.onFailure { error = it.message ?: "lecture impossible" }
                running = false
            }
        }
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp)) {
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Laboratoire d'analyse APK", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                Text("Analyse statique sans installer ni lancer le fichier : serveurs cachés, domaines, adresses IP, clés " +
                    "Firebase, jetons Telegram, capacités dangereuses et composants. Produit une fiche d'indicateurs à " +
                    "remettre à un opérateur ou à la police.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Ne transmettez jamais l'échantillon lui-même par WhatsApp : uniquement dans une archive protégée par mot de passe.",
                    style = MaterialTheme.typography.bodySmall, color = levelColor(Level.WARN))
                Button(onClick = { picker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream", "*/*")) },
                    enabled = !running, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                    if (running) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                        Spacer(Modifier.width(8.dp)); Text("Dissection en cours…")
                    } else Text("Choisir un APK à disséquer")
                }
                error?.let { Text("Échec : $it", color = levelColor(Level.DANGER), style = MaterialTheme.typography.bodySmall) }
            }
        }
        result?.let { r -> LabResult(r) }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun LabResult(r: ApkLab.Result) {
    val ctx = LocalContext.current
    Spacer(Modifier.height(12.dp))
    ApkVerdictCard(r.verdict)
    Spacer(Modifier.height(12.dp))
    ShieldCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Profil du fichier", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f))
                TextButton(onClick = {
                    val f = ApkLab.saveText(ctx, r)
                    shareFile(ctx, f, "text/plain", "Fiche d'analyse CFC-Shield")
                }) { Text("Exporter la fiche") }
            }
            SelectionContainer {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Kv("Paquet", r.packageName ?: "—")
                    Kv("Version", "${r.versionName ?: "—"} · min ${r.minSdk ?: "?"} · cible ${r.targetSdk ?: "?"}")
                    Kv("Taille", "%.1f Mo".format(r.size / 1_048_576.0))
                    Kv("SHA-256", r.sha256 ?: "—", mono = true)
                    Kv("Code", "${r.dexFiles.size} fichier(s) DEX" + if (r.nativeLibs.isNotEmpty()) " · ${r.nativeLibs.size} lib native" else "")
                    Kv("Composants", "${r.activities} écrans · ${r.services.size} services · ${r.receivers.size} récepteurs · ${r.providers} fournisseurs")
                    Kv("Permissions", "${r.permissions.size}")
                }
            }
            if (r.encryptedHint) {
                Text("Code chiffré détecté : les vrais serveurs sont souvent dans la partie cachée et n'apparaissent qu'à l'exécution.",
                    style = MaterialTheme.typography.bodySmall, color = levelColor(Level.WARN))
            }
        }
    }
    LabList("Capacités repérées", r.capabilities, Level.WARN)
    LabList("Serveurs et adresses (URL)", r.urls, Level.DANGER, mono = true)
    LabList("Domaines", r.domains, Level.WARN, mono = true)
    LabList("Adresses IP", r.ips, Level.WARN, mono = true)
    LabList("Firebase", r.firebase, Level.WARN, mono = true)
    LabList("Jetons de bot Telegram", r.telegram, Level.DANGER, mono = true)
    LabList("E-mails", r.emails, Level.INFO, mono = true)
    LabList("Familles de malware mentionnées (indice faible)", r.families, Level.WARN)
    LabList("Services déclarés", r.services, Level.INFO, mono = true)
    LabList("Gros fichiers cachés", r.bigAssets.map { "${it.first} · ${it.second / 1024} Ko" }, Level.INFO, mono = true)
    LabList("Permissions", r.permissions, Level.INFO, mono = true)
}

@Composable
private fun Kv(k: String, v: String, mono: Boolean = false) {
    Row {
        Text(k, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(100.dp))
        Text(v, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface,
            fontFamily = if (mono) Mono else null)
    }
}

@Composable
private fun LabList(title: String, items: List<String>, level: Level, mono: Boolean = false) {
    if (items.isEmpty()) return
    var expanded by remember { mutableStateOf(false) }
    Spacer(Modifier.height(10.dp))
    ShieldCard {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f))
                StatusChip("${items.size}", level)
            }
            Spacer(Modifier.height(6.dp))
            SelectionContainer {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    (if (expanded) items else items.take(8)).forEach {
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface,
                            fontFamily = if (mono) Mono else null)
                    }
                }
            }
            if (items.size > 8) {
                TextButton(onClick = { expanded = !expanded }) { Text(if (expanded) "Réduire" else "Tout voir (${items.size})") }
            }
        }
    }
}
