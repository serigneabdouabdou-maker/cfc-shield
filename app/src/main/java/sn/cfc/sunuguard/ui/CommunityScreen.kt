package sn.cfc.sunuguard.ui

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.data.CommunityThreats
import sn.cfc.sunuguard.net.CfcCloud
import java.io.File
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/** Onglet Communauté : Fil · Vérifier · Signaler. */
@Composable
fun CommunityScreen(sub: Int, onSub: (Int) -> Unit, prefill: Pair<String, String>? = null) {
    var prefillState by remember(prefill) { mutableStateOf(prefill) }
    val tabs = listOf("Fil d'alertes", "Vérifier", "Signaler")
    Column(Modifier.fillMaxSize()) {
        ScrollableTabRow(selectedTabIndex = sub.coerceIn(0, 2), edgePadding = 12.dp,
            containerColor = MaterialTheme.colorScheme.background) {
            tabs.forEachIndexed { i, t -> Tab(selected = sub == i, onClick = { onSub(i) }, text = { Text(t) }) }
        }
        when (sub) {
            1 -> CheckTab(onReport = { k, v -> prefillState = k to v; onSub(2) })
            2 -> ReportTab(prefillState)
            else -> FeedTab()
        }
    }
}

// =============================================================================================== Fil

@Composable
private fun FeedTab() {
    val scope = rememberCoroutineScope()
    val items = remember { mutableStateListOf<CfcCloud.FeedItem>() }
    var alerts by remember { mutableStateOf<List<CfcCloud.Alert>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf<String?>(null) }
    var more by remember { mutableStateOf(true) }
    var reload by remember { mutableIntStateOf(0) }
    val player = remember { VoicePlayer() }
    DisposableEffect(Unit) { onDispose { player.release() } }

    LaunchedEffect(reload) {
        loading = true; error = null
        val r = withContext(Dispatchers.IO) { runCatching { CfcCloud.alerts() to CfcCloud.feed() } }
        r.onSuccess { (a, f) -> alerts = a; items.clear(); items.addAll(f); more = f.size >= 30 }
            .onFailure { error = it.message }
        loading = false
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Alertes de la communauté CFC, vérifiées avant publication.", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
            TextButton(onClick = { reload++ }, enabled = !loading) { Text("Actualiser") }
        }
        error?.let {
            ShieldCard(Modifier.padding(vertical = 8.dp)) { EmptyState(it) }
        }
        alerts.forEach { a ->
            val lvl = when (a.level) { "urgent" -> Level.DANGER; "attention" -> Level.WARN; else -> Level.INFO }
            Spacer(Modifier.height(10.dp))
            ShieldCard(borderColor = levelColor(lvl).copy(alpha = 0.6f)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        StatusChip("Alerte CFC", lvl)
                        Spacer(Modifier.width(8.dp))
                        Text(shortDate(a.createdAt), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text(a.title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                    if (a.body.isNotBlank()) Text(a.body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                    a.audioUrl?.let { VoiceButton(player, it) }
                }
            }
        }
        if (!loading && error == null && items.isEmpty() && alerts.isEmpty()) {
            Spacer(Modifier.height(10.dp))
            ShieldCard { EmptyState("Aucune alerte publiée pour l'instant. Soyez le premier à signaler une arnaque.") }
        }
        items.forEach { f ->
            Spacer(Modifier.height(10.dp))
            FeedCard(f, player)
        }
        if (loading) Box(Modifier.fillMaxWidth().padding(20.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        else if (more && items.isNotEmpty()) {
            TextButton(onClick = {
                scope.launch {
                    loading = true
                    val r = withContext(Dispatchers.IO) { runCatching { CfcCloud.feed(items.last().id) } }
                    r.onSuccess { items.addAll(it); more = it.size >= 30 }.onFailure { error = it.message }
                    loading = false
                }
            }, modifier = Modifier.fillMaxWidth()) { Text("Voir plus") }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun FeedCard(f: CfcCloud.FeedItem, player: VoicePlayer) {
    val lvl = if (f.threatStatus == "confirme") Level.DANGER else Level.WARN
    ShieldCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(f.display, style = MaterialTheme.typography.titleMedium, fontFamily = if (f.kind == "phone") Mono else null,
                    color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                StatusChip(if (f.threatStatus == "confirme") "Confirmé" else "${f.reporters} signalement(s)", lvl)
            }
            Text(CfcCloud.categories[f.category] ?: f.category, style = MaterialTheme.typography.labelMedium, color = levelColor(lvl))
            f.message?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface) }
            f.audioUrl?.let { VoiceButton(player, it) }
            Text("${f.author} · ${shortDate(f.createdAt)}", style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

// =============================================================================================== Vérifier

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun CheckTab(onReport: (String, String) -> Unit) {
    val scope = rememberCoroutineScope()
    var kind by remember { mutableStateOf("phone") }
    var value by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<CfcCloud.Lookup?>(null) }
    var searched by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var dispute by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp)) {
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Ce numéro ou ce lien est-il une arnaque ?", style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface)
                KindChips(kind) { kind = it; searched = false; result = null }
                OutlinedTextField(value = value, onValueChange = { value = it; searched = false }, singleLine = true,
                    label = { Text(placeholderFor(kind)) },
                    keyboardOptions = KeyboardOptions(keyboardType = if (kind == "phone") KeyboardType.Phone else KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth())
                Button(enabled = value.isNotBlank() && !busy, onClick = {
                    busy = true; error = null
                    scope.launch {
                        val r = withContext(Dispatchers.IO) { runCatching { CfcCloud.lookup(kind, value) } }
                        r.onSuccess { result = it; searched = true }.onFailure { error = it.message }
                        busy = false
                    }
                }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(if (busy) "Recherche…" else "Vérifier") }
                error?.let { Text(it, color = levelColor(Level.DANGER), style = MaterialTheme.typography.bodySmall) }
            }
        }
        if (searched) {
            Spacer(Modifier.height(12.dp))
            val r = result
            val lvl = when (r?.status) { "confirme" -> Level.DANGER; "suspect" -> Level.WARN; null -> Level.SAFE; else -> Level.INFO }
            ShieldCard(borderColor = levelColor(lvl).copy(alpha = 0.6f)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (r == null) {
                        StatusChip("Aucun signalement", Level.SAFE)
                        Text("Personne n'a signalé cela à CFC. Restez prudent : un escroc peut utiliser un nouveau numéro. " +
                            "Ne donnez jamais votre code.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                    } else {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(r.display, style = MaterialTheme.typography.titleMedium, fontFamily = if (r.kind == "phone") Mono else null,
                                color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                            StatusChip(when (r.status) { "confirme" -> "Arnaque"; "suspect" -> "Suspect"; else -> "En vérification" }, lvl)
                        }
                        Text(CfcCloud.statusLabel(r.status), style = MaterialTheme.typography.bodyMedium, color = levelColor(lvl))
                        Text("${r.reporters} personne(s) l'ont signalé · ${CfcCloud.categories[r.category] ?: r.category}",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    OutlinedButton(onClick = { onReport(kind, value) }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Text(if (r == null) "Signaler une arnaque" else "Moi aussi, j'ai été visé")
                    }
                    if (r != null) TextButton(onClick = { dispute = true }) { Text("C'est mon numéro, signalé à tort") }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
    if (dispute) DisputeDialog(kind, value) { dispute = false }
}

@Composable
private fun DisputeDialog(kind: String, value: String, onClose: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf("") }
    var contact by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var done by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text("Contester un signalement") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (done != null) Text(done!!, style = MaterialTheme.typography.bodyMedium)
                else {
                    Text("CFC examinera votre demande. Si le signalement est faux, il sera retiré de tous les téléphones.",
                        style = MaterialTheme.typography.bodySmall)
                    OutlinedTextField(value = message, onValueChange = { message = it.take(1000) }, minLines = 3,
                        label = { Text("Expliquez la situation") }, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = contact, onValueChange = { contact = it.take(100) }, singleLine = true,
                        label = { Text("Comment vous joindre (facultatif)") }, modifier = Modifier.fillMaxWidth())
                }
            }
        },
        confirmButton = {
            if (done != null) TextButton(onClick = onClose) { Text("Fermer") }
            else TextButton(enabled = message.trim().length >= 5 && !busy, onClick = {
                busy = true
                scope.launch {
                    val r = withContext(Dispatchers.IO) { runCatching { CfcCloud.dispute(ctx, kind, value, message, contact) } }
                    done = r.fold({ "Demande envoyée. Merci." }, { "Échec : ${it.message}" })
                    busy = false
                }
            }) { Text(if (busy) "Envoi…" else "Envoyer") }
        },
        dismissButton = { if (done == null) TextButton(onClick = onClose) { Text("Annuler") } }
    )
}

// =============================================================================================== Signaler

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ReportTab(prefill: Pair<String, String>?) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var kind by remember(prefill) { mutableStateOf(prefill?.first ?: "phone") }
    var value by remember(prefill) { mutableStateOf(prefill?.second ?: "") }
    var category by remember { mutableStateOf("arnaque_wave") }
    var message by remember { mutableStateOf("") }
    var showPseudo by remember { mutableStateOf(CfcCloud.pseudo(ctx).isNotBlank()) }
    var pseudo by remember { mutableStateOf(CfcCloud.pseudo(ctx)) }
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    var voice by remember { mutableStateOf<File?>(null) }
    var mine by remember { mutableStateOf<List<CfcCloud.MyReport>>(emptyList()) }
    var refreshMine by remember { mutableIntStateOf(0) }

    LaunchedEffect(refreshMine) {
        mine = withContext(Dispatchers.IO) { runCatching { CfcCloud.myReports(ctx) }.getOrDefault(emptyList()) }
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp)) {
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Signaler une arnaque", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                Text("Anonyme : CFC ne connaît ni votre numéro ni votre nom. Après 3 signalements de personnes différentes, " +
                    "tous les téléphones protégés sont prévenus. Votre message est publié après vérification par CFC.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                KindChips(kind) { kind = it }
                OutlinedTextField(value = value, onValueChange = { value = it }, singleLine = true,
                    label = { Text(placeholderFor(kind)) },
                    keyboardOptions = KeyboardOptions(keyboardType = if (kind == "phone") KeyboardType.Phone else KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth())
                Text("Type d'arnaque", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    CfcCloud.categories.forEach { (k, l) -> FilterChip(selected = category == k, onClick = { category = k }, label = { Text(l) }) }
                }
                OutlinedTextField(value = message, onValueChange = { message = it.take(500) }, minLines = 3,
                    label = { Text("Ce qui s'est passé (facultatif)") },
                    supportingText = { Text("${message.length}/500 · pas de nom ni d'insulte") },
                    modifier = Modifier.fillMaxWidth())
                VoiceRecorderRow(voice) { voice = it }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Signer avec un pseudo", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                        Text("Sinon votre message apparaît « Anonyme ».", style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = showPseudo, onCheckedChange = { showPseudo = it })
                }
                if (showPseudo) OutlinedTextField(value = pseudo, onValueChange = { pseudo = it.take(30) }, singleLine = true,
                    label = { Text("Pseudo") }, modifier = Modifier.fillMaxWidth())
                Text("Ne signalez que ce que vous avez vécu. Les faux signalements sont rejetés et peuvent bloquer votre compte.",
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Button(enabled = value.isNotBlank() && !busy, onClick = {
                    busy = true; result = null
                    scope.launch {
                        val r = withContext(Dispatchers.IO) {
                            runCatching {
                                if (showPseudo && pseudo.isNotBlank() && pseudo.trim() != CfcCloud.pseudo(ctx)) CfcCloud.setPseudo(ctx, pseudo)
                                CfcCloud.report(ctx, kind, value, category, message, voice, anonymous = !(showPseudo && pseudo.isNotBlank()))
                                runCatching { CommunityThreats.sync(ctx) }
                            }
                        }
                        r.onSuccess {
                            result = true to "Merci ! Signalement envoyé. Il protège déjà les autres utilisateurs."
                            value = ""; message = ""; voice?.delete(); voice = null; refreshMine++
                        }.onFailure { result = false to (it.message ?: "Échec de l'envoi") }
                        busy = false
                    }
                }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(if (busy) "Envoi…" else "Envoyer le signalement") }
                result?.let { (ok, msg) ->
                    Text(msg, style = MaterialTheme.typography.bodyMedium, color = levelColor(if (ok) Level.SAFE else Level.DANGER))
                }
            }
        }
        if (mine.isNotEmpty()) {
            SectionTitle("Mes signalements")
            ShieldCard {
                Column {
                    mine.forEachIndexed { i, m ->
                        if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                        Row(Modifier.padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(m.value, style = MaterialTheme.typography.bodyMedium, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurface)
                                Text("${CfcCloud.categories[m.category] ?: m.category} · ${shortDate(m.createdAt)}",
                                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            StatusChip(when (m.status) { "publie" -> "Publié"; "rejete" -> "Rejeté"; else -> "En vérification" },
                                when (m.status) { "publie" -> Level.SAFE; "rejete" -> Level.DANGER; else -> Level.INFO })
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

// =============================================================================================== vocal

@Composable
private fun VoiceRecorderRow(file: File?, onFile: (File?) -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val recorder = remember { VoiceRecorder(ctx) }
    val player = remember { VoicePlayer() }
    var recording by remember { mutableStateOf(false) }
    var seconds by remember { mutableIntStateOf(0) }
    var denied by remember { mutableStateOf(false) }
    DisposableEffect(Unit) { onDispose { recorder.cancel(); player.release() } }

    fun start() {
        val f = File(ctx.cacheDir, "voice_${System.currentTimeMillis()}.m4a")
        if (recorder.start(f) { onFile(recorder.stop()); recording = false }) {
            recording = true; seconds = 0
            scope.launch { while (recording && seconds < 30) { delay(1000); seconds++ } }
        }
    }
    val perm = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        if (ok) start() else denied = true
    }

    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        when {
            recording -> {
                Button(onClick = { onFile(recorder.stop()); recording = false }) { Text("Arrêter ($seconds s / 30)") }
            }
            file != null -> {
                VoiceButton(player, file.absolutePath)
                TextButton(onClick = { file.delete(); onFile(null) }) { Text("Supprimer le vocal") }
            }
            else -> OutlinedButton(onClick = {
                if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) start()
                else perm.launch(Manifest.permission.RECORD_AUDIO)
            }) { Icon(ShieldIcons.Mic, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Ajouter un vocal (30 s)") }
        }
    }
    if (denied) Text("Autorisez le micro pour enregistrer un vocal.", style = MaterialTheme.typography.labelSmall,
        color = levelColor(Level.WARN))
}

@Composable
private fun VoiceButton(player: VoicePlayer, source: String) {
    var playing by remember { mutableStateOf(false) }
    OutlinedButton(onClick = {
        if (playing) { player.stop(); playing = false }
        else { playing = true; player.play(source) { playing = false } }
    }) {
        Icon(if (playing) ShieldIcons.Pause else ShieldIcons.Speaker, null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(6.dp))
        Text(if (playing) "Arrêter" else "Écouter le vocal")
    }
}

private class VoiceRecorder(private val ctx: Context) {
    private var rec: MediaRecorder? = null
    private var out: File? = null

    fun start(f: File, onMax: () -> Unit): Boolean = runCatching {
        @Suppress("DEPRECATION")
        val r = if (Build.VERSION.SDK_INT >= 31) MediaRecorder(ctx) else MediaRecorder()
        r.setAudioSource(MediaRecorder.AudioSource.MIC)
        r.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
        r.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
        r.setAudioChannels(1)
        r.setAudioSamplingRate(16_000)
        r.setAudioEncodingBitRate(32_000)
        r.setMaxDuration(30_000)
        r.setOutputFile(f.absolutePath)
        r.setOnInfoListener { _, what, _ -> if (what == MediaRecorder.MEDIA_RECORDER_INFO_MAX_DURATION_REACHED) onMax() }
        r.prepare(); r.start()
        rec = r; out = f
        true
    }.getOrDefault(false)

    fun stop(): File? {
        val r = rec ?: return null
        rec = null
        val ok = runCatching { r.stop() }.isSuccess
        r.release()
        return out?.takeIf { ok && it.length() > 1000 } ?: run { out?.delete(); null }
    }

    fun cancel() { rec?.let { runCatching { it.stop() }; it.release() }; rec = null }
}

private class VoicePlayer {
    private var mp: MediaPlayer? = null
    fun play(source: String, onEnd: () -> Unit) {
        stop()
        runCatching {
            val p = MediaPlayer()
            p.setDataSource(source)
            p.setOnPreparedListener { it.start() }
            p.setOnCompletionListener { onEnd(); stop() }
            p.setOnErrorListener { _, _, _ -> onEnd(); stop(); true }
            p.prepareAsync()
            mp = p
        }.onFailure { onEnd() }
    }
    fun stop() { mp?.let { runCatching { it.stop() }; it.release() }; mp = null }
    fun release() = stop()
}

// =============================================================================================== utilitaires

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun KindChips(kind: String, onKind: (String) -> Unit) {
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf("phone" to "Numéro", "domain" to "Lien / site", "sms_sender" to "Expéditeur SMS", "app" to "Application")
            .forEach { (k, l) -> FilterChip(selected = kind == k, onClick = { onKind(k) }, label = { Text(l) }) }
    }
}

private fun placeholderFor(kind: String) = when (kind) {
    "phone" -> "Numéro (ex. 77 123 45 67)"
    "domain" -> "Lien ou site (ex. wave-bonus.xyz)"
    "app" -> "Nom du paquet (ex. com.exemple.tv)"
    else -> "Nom de l'expéditeur du SMS"
}

private fun shortDate(iso: String): String = runCatching {
    val inFmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
    SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.FRENCH).format(inFmt.parse(iso.take(19))!!)
}.getOrDefault(iso.take(10))
