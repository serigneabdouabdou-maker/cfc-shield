package sn.cfc.sunuguard.telecom

import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.telecom.Call
import android.telecom.CallAudioState
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.ui.CallerCard
import sn.cfc.sunuguard.ui.LocalStatusColors
import sn.cfc.sunuguard.ui.ShieldIcons
import sn.cfc.sunuguard.ui.ShieldTheme
import sn.cfc.sunuguard.ui.safeStart

/** Écran d'appel CFC-Shield : entrant, en cours, choix de la SIM ; fiche appelant en direct. */
class CallActivity : ComponentActivity() {

    private var proximity: PowerManager.WakeLock? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true); setTurnScreenOn(true)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON)
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val pm = getSystemService(PowerManager::class.java)
        if (pm.isWakeLockLevelSupported(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK)) {
            proximity = pm.newWakeLock(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK, "cfc:proximity")
        }
        setContent { ShieldTheme { CallScreen(onFinished = { finish() }, onActive = ::updateProximity) } }
    }

    private fun updateProximity(activeOnEarpiece: Boolean) {
        val wl = proximity ?: return
        runCatching {
            if (activeOnEarpiece && !wl.isHeld) wl.acquire(3 * 60 * 60 * 1000L)
            if (!activeOnEarpiece && wl.isHeld) wl.release()
        }
    }

    override fun onDestroy() {
        runCatching { if (proximity?.isHeld == true) proximity?.release() }
        super.onDestroy()
    }
}

@Composable
private fun CallScreen(onFinished: () -> Unit, onActive: (Boolean) -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val call = CallManager.current
    val state = CallManager.state
    val intel = CallManager.intel
    val audio = CallManager.audio
    var showPad by remember { mutableStateOf(false) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }

    LaunchedEffect(call) { if (call == null) { delay(600); onFinished() } }
    LaunchedEffect(Unit) { while (true) { now = System.currentTimeMillis(); delay(1000) } }

    @Suppress("DEPRECATION")
    val speakerOn = audio?.route == CallAudioState.ROUTE_SPEAKER
    @Suppress("DEPRECATION")
    val muted = audio?.isMuted == true
    LaunchedEffect(state, speakerOn) { onActive(state == Call.STATE_ACTIVE && !speakerOn) }

    val blue = MaterialTheme.colorScheme.primary
    val red = LocalStatusColors.current.danger
    val green = LocalStatusColors.current.safe

    Column(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).safeDrawingPadding()
            .verticalScroll(rememberScrollState()).padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(Modifier.height(12.dp))
        Text(
            when (state) {
                Call.STATE_RINGING -> "Appel entrant"
                Call.STATE_DIALING, Call.STATE_CONNECTING -> "Appel en cours…"
                Call.STATE_ACTIVE -> formatDuration(if (CallManager.connectedAt > 0) now - CallManager.connectedAt else 0)
                Call.STATE_HOLDING -> "En attente"
                Call.STATE_SELECT_PHONE_ACCOUNT -> "Choisissez la SIM"
                Call.STATE_DISCONNECTING, Call.STATE_DISCONNECTED -> "Appel terminé"
                else -> ""
            },
            style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(8.dp))
        Text(intel?.title ?: "…", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.onBackground,
            textAlign = TextAlign.Center)
        if (intel?.contactName != null) {
            Text(intel.display, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(16.dp))

        CallManager.micAlert?.let { msg ->
            Surface(color = LocalStatusColors.current.dangerContainer, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth()) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(ShieldIcons.Mic, null, tint = red, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.width(10.dp))
                    Text(msg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
                }
            }
            Spacer(Modifier.height(12.dp))
        }

        intel?.let { CallerCard(it) }
        Spacer(Modifier.height(10.dp))
        if (intel != null && !intel.hidden) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = { ctx.safeStart(intel.webSearchIntent()) }) {
                    Icon(ShieldIcons.Globe, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Rechercher sur le web")
                }
            }
        }
        Spacer(Modifier.height(20.dp))

        when (state) {
            Call.STATE_SELECT_PHONE_ACCOUNT -> {
                CallManager.accountsToChoose(ctx).forEachIndexed { i, h ->
                    val label = PhoneAccounts.list(ctx).firstOrNull { it.handle == h }?.label ?: "SIM ${i + 1}"
                    OutlinedButton(onClick = { CallManager.selectAccount(h) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Appeler avec $label") }
                    Spacer(Modifier.height(8.dp))
                }
                RoundAction(ShieldIcons.CallEnd, "Annuler", red, Color.White) { CallManager.hangup() }
            }
            Call.STATE_RINGING -> {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                    RoundAction(ShieldIcons.CallEnd, "Refuser", red, Color.White) { CallManager.reject() }
                    RoundAction(Icons.Filled.Call, "Répondre", green, Color.White) { CallManager.answer() }
                }
                Spacer(Modifier.height(12.dp))
                val raw = intel?.raw
                if (raw != null && raw.isNotBlank()) {
                    OutlinedButton(onClick = {
                        ScamDatabase.reportNumberLocally(ctx, raw)
                        EventLog.add(ctx, ShieldEvent.Kind.CALL, ShieldEvent.Severity.WARN, "Numéro bloqué pendant l'appel", raw)
                        sn.cfc.sunuguard.net.CfcCloud.reportAsync(ctx, "phone", raw, "autre")
                        CallManager.reject()
                    }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Icon(ShieldIcons.Block, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Bloquer et signaler")
                    }
                }
            }
            else -> {
                if (showPad) {
                    DtmfPad { CallManager.dtmf(it) }
                    Spacer(Modifier.height(12.dp))
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                    ToggleAction(if (muted) ShieldIcons.MicOff else ShieldIcons.Mic, "Muet", muted, blue) { CallManager.mute(!muted) }
                    ToggleAction(ShieldIcons.Dialpad, "Clavier", showPad, blue) { showPad = !showPad }
                    ToggleAction(ShieldIcons.Speaker, "Haut-parleur", speakerOn, blue) { CallManager.speaker(!speakerOn) }
                    ToggleAction(ShieldIcons.Pause, "Attente", state == Call.STATE_HOLDING, blue) {
                        CallManager.hold(state != Call.STATE_HOLDING)
                    }
                }
                Spacer(Modifier.height(24.dp))
                RoundAction(ShieldIcons.CallEnd, "Raccrocher", red, Color.White) { CallManager.hangup() }
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

@Composable
private fun RoundAction(icon: ImageVector, label: String, bg: Color, fg: Color, onClick: () -> Unit) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        FilledIconButton(
            onClick = onClick, modifier = Modifier.size(72.dp), shape = CircleShape,
            colors = IconButtonDefaults.filledIconButtonColors(containerColor = bg, contentColor = fg)
        ) { Icon(icon, contentDescription = label, modifier = Modifier.size(32.dp)) }
        Spacer(Modifier.height(6.dp))
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurface)
    }
}

@Composable
private fun ToggleAction(icon: ImageVector, label: String, on: Boolean, accent: Color, onClick: () -> Unit) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        FilledIconButton(
            onClick = onClick, modifier = Modifier.size(60.dp), shape = CircleShape,
            colors = IconButtonDefaults.filledIconButtonColors(
                containerColor = if (on) accent else MaterialTheme.colorScheme.surfaceContainerHigh,
                contentColor = if (on) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface
            )
        ) { Icon(icon, contentDescription = label, modifier = Modifier.size(26.dp)) }
        Spacer(Modifier.height(6.dp))
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun DtmfPad(onKey: (Char) -> Unit) {
    val rows = listOf("123", "456", "789", "*0#")
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        rows.forEach { r ->
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                r.forEach { c ->
                    Box(contentAlignment = Alignment.Center) {
                        FilledIconButton(
                            onClick = { onKey(c) }, modifier = Modifier.size(64.dp), shape = CircleShape,
                            colors = IconButtonDefaults.filledIconButtonColors(
                                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                contentColor = MaterialTheme.colorScheme.onSurface)
                        ) { Text(c.toString(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Medium) }
                    }
                }
            }
        }
    }
}

fun formatDuration(ms: Long): String {
    val s = ms / 1000
    val h = s / 3600; val m = (s % 3600) / 60; val sec = s % 60
    return if (h > 0) "%d:%02d:%02d".format(h, m, sec) else "%02d:%02d".format(m, sec)
}
