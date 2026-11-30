package sn.cfc.sunuguard.ui

import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.BuildConfig
import sn.cfc.sunuguard.update.UpdateManager
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Bouton « Mettre à jour » complet : téléchargement, vérifications, installation. */
@Composable
fun UpdateAction(release: UpdateManager.Release, modifier: Modifier = Modifier) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var progress by remember { mutableStateOf<Float?>(null) }
    var file by remember { mutableStateOf<File?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        progress?.let { p ->
            LinearProgressIndicator(progress = { p }, modifier = Modifier.fillMaxWidth())
            Text("Téléchargement… ${(p * 100).toInt()} %", style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        error?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = levelColor(Level.DANGER)) }
        val ready = file
        if (ready != null && !UpdateManager.canInstall(ctx)) {
            Text("Android demande, une seule fois, d'autoriser CFC-Shield à installer ses propres mises à jour. " +
                "Activez « Autoriser cette source », puis revenez.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
        }
        Button(
            enabled = progress == null,
            onClick = {
                val f = file
                if (f != null && f.exists()) {
                    if (!UpdateManager.canInstall(ctx)) ctx.safeStart(UpdateManager.allowInstallIntent(ctx))
                    else ctx.safeStart(UpdateManager.installIntent(ctx, f))
                } else {
                error = null; progress = 0f
                scope.launch {
                    val r = withContext(Dispatchers.IO) {
                        runCatching { UpdateManager.download(ctx, release) { p -> progress = p } }
                    }
                    progress = null
                    r.onSuccess { f2 ->
                        file = f2
                        if (UpdateManager.canInstall(ctx)) ctx.safeStart(UpdateManager.installIntent(ctx, f2))
                        else ctx.safeStart(UpdateManager.allowInstallIntent(ctx))
                    }.onFailure { error = it.message ?: "Téléchargement impossible" }
                }
                }
            },
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)
        ) {
            Text(when {
                progress != null -> "Téléchargement…"
                file != null -> "Installer la version ${release.name}"
                else -> "Mettre à jour"
            })
        }
    }
}

/** Carte d'accueil : annonce CFC et/ou mise à jour disponible. */
@Composable
fun UpdateHomeCard(tick: Int) {
    val ctx = LocalContext.current
    var state by remember { mutableStateOf(UpdateManager.cached(ctx)) }
    LaunchedEffect(tick) {
        if (System.currentTimeMillis() - state.checkedAt > 30 * 60_000L)
            state = withContext(Dispatchers.IO) { UpdateManager.check(ctx) }
    }
    if (state.announcement.isNotBlank()) {
        Spacer(Modifier.height(12.dp))
        ShieldCard(borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)) {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.Top) {
                Icon(ShieldIcons.Shield, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
                Spacer(Modifier.width(12.dp))
                Column {
                    Text("Message de CFC", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                    Text(state.announcement, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }
    }
    val r = state.release
    if (state.available && r != null) {
        Spacer(Modifier.height(12.dp))
        ShieldCard(borderColor = levelColor(Level.SAFE).copy(alpha = 0.6f)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Nouvelle version ${r.name}", style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                    StatusChip(if (r.test) "Test" else "Officielle", if (r.test) Level.WARN else Level.SAFE)
                }
                val notes = state.notes.ifBlank { r.notes }
                if (notes.isNotBlank()) Text(notes, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 6)
                UpdateAction(r)
            }
        }
    }
}

/** Section « Mises à jour » dans À propos. */
@Composable
fun UpdateSettingsCard() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var state by remember { mutableStateOf(UpdateManager.cached(ctx)) }
    var checking by remember { mutableStateOf(false) }
    var tester by remember { mutableStateOf(UpdateManager.testerMode(ctx)) }
    val fmt = SimpleDateFormat("dd/MM HH:mm", Locale.FRENCH)

    ShieldCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Version installée : ${BuildConfig.VERSION_NAME} (n° ${BuildConfig.VERSION_CODE})",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
            Text(
                when {
                    state.error != null -> "Vérification impossible : ${state.error}"
                    state.available -> "Nouvelle version disponible : ${state.release?.name}"
                    state.checkedAt > 0 -> "À jour · vérifié le ${fmt.format(Date(state.checkedAt))}"
                    else -> "Pas encore vérifié"
                },
                style = MaterialTheme.typography.bodySmall,
                color = if (state.available) levelColor(Level.SAFE) else MaterialTheme.colorScheme.onSurfaceVariant
            )
            val r = state.release
            if (state.available && r != null) UpdateAction(r)
            else OutlinedButton(enabled = !checking, onClick = {
                checking = true
                scope.launch { state = withContext(Dispatchers.IO) { UpdateManager.check(ctx) }; checking = false }
            }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(if (checking) "Vérification…" else "Rechercher une mise à jour") }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Mode testeur CFC", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
                    Text("Reçoit chaque nouvelle version de test avant les clients. Réservé aux téléphones de laboratoire.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = tester, onCheckedChange = {
                    tester = it; UpdateManager.setTesterMode(ctx, it)
                    checking = true
                    scope.launch { state = withContext(Dispatchers.IO) { UpdateManager.check(ctx) }; checking = false }
                })
            }
        }
    }
}

/** Écran bloquant quand la version installée est trop ancienne (min_build dans Supabase). */
@Composable
fun MandatoryUpdateScreen(state: UpdateManager.State) {
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(28.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
            Icon(ShieldIcons.ShieldAlert, null, tint = levelColor(Level.WARN), modifier = Modifier.size(80.dp))
            Spacer(Modifier.height(16.dp))
            Text("Mise à jour obligatoire", style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onBackground, textAlign = TextAlign.Center)
            Spacer(Modifier.height(8.dp))
            Text("Cette version de CFC-Shield n'est plus assez sûre. Installez la nouvelle version pour rester protégé." +
                if (state.notes.isNotBlank()) "\n\n${state.notes}" else "",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
            Spacer(Modifier.height(24.dp))
            val r = state.release
            if (r != null) UpdateAction(r, Modifier.fillMaxWidth())
            else Text("Connectez-vous à Internet ou passez à la boutique CFC.", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        }
    }
}
