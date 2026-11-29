package sn.cfc.sunuguard.telecom

import android.content.Context
import android.telecom.Call
import android.telecom.CallAudioState
import android.telecom.PhoneAccountHandle
import android.telecom.VideoProfile
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ShieldEvent

/**
 * État des appels en cours, partagé entre le service d'appel (Telecom) et l'écran d'appel.
 * Tous les rappels Telecom arrivent sur le fil principal.
 */
object CallManager {
    private val calls = mutableListOf<Call>()

    var current by mutableStateOf<Call?>(null)
        private set
    var state by mutableIntStateOf(Call.STATE_NEW)
        private set
    var audio by mutableStateOf<CallAudioState?>(null)
    var connectedAt by mutableLongStateOf(0L)
        private set
    var intel by mutableStateOf<CallerIntel?>(null)
        private set
    /** Alerte anti-écoute : un micro est enregistré par une appli pendant l'appel. */
    var micAlert by mutableStateOf<String?>(null)
    var service: CfcInCallService? = null

    val hasCall: Boolean get() = current != null
    val isIncoming: Boolean get() = state == Call.STATE_RINGING
    val isActive: Boolean get() = state == Call.STATE_ACTIVE || state == Call.STATE_HOLDING

    private val cb = object : Call.Callback() {
        override fun onStateChanged(call: Call, newState: Int) {
            if (newState == Call.STATE_ACTIVE && connectedAt == 0L && call == current) connectedAt = System.currentTimeMillis()
            pickCurrent()
            service?.let { CallNotifier.update(it) }
        }
        override fun onDetailsChanged(call: Call, details: Call.Details) {
            if (call == current) refreshIntel(call)
        }
    }

    fun onAdded(ctx: Context, call: Call) {
        calls += call
        call.registerCallback(cb)
        pickCurrent()
        refreshIntel(call)
        val i = intel
        val incoming = call.state == Call.STATE_RINGING
        if (i != null) {
            EventLog.add(ctx, ShieldEvent.Kind.CALL,
                when (i.risk) {
                    CallerIntel.Risk.DANGER -> ShieldEvent.Severity.DANGER
                    CallerIntel.Risk.WARN -> ShieldEvent.Severity.WARN
                    else -> ShieldEvent.Severity.INFO
                },
                (if (incoming) "Appel entrant : " else "Appel sortant : ") + i.title,
                i.summary + " — " + i.reasons.joinToString(" · ")
            )
        }
    }

    fun onRemoved(call: Call) {
        call.unregisterCallback(cb)
        calls.remove(call)
        if (call == current) { connectedAt = 0L; micAlert = null }
        pickCurrent()
    }

    private fun pickCurrent() {
        val next = calls.firstOrNull { it.state == Call.STATE_RINGING }
            ?: calls.firstOrNull { it.state == Call.STATE_ACTIVE }
            ?: calls.firstOrNull { it.state == Call.STATE_DIALING || it.state == Call.STATE_CONNECTING }
            ?: calls.firstOrNull { it.state == Call.STATE_SELECT_PHONE_ACCOUNT }
            ?: calls.firstOrNull()
        val changed = next != current
        current = next
        state = next?.state ?: Call.STATE_DISCONNECTED
        if (changed && next != null) {
            connectedAt = if (next.state == Call.STATE_ACTIVE) System.currentTimeMillis() else 0L
            refreshIntel(next)
        }
        if (next == null) intel = null
    }

    private fun refreshIntel(call: Call) {
        val svc = service ?: return
        val number = call.details?.handle?.schemeSpecificPart
        val hidden = call.details?.handlePresentation?.let { it != android.telecom.TelecomManager.PRESENTATION_ALLOWED } ?: false
        intel = CallerIntelEngine.lookup(svc, number, hidden)
    }

    // ------------------------------------------------------------ actions
    fun answer() = current?.answer(VideoProfile.STATE_AUDIO_ONLY)
    fun reject() = current?.reject(false, null)
    fun hangup() = current?.disconnect()
    fun hold(on: Boolean) = if (on) current?.hold() else current?.unhold()
    @Suppress("DEPRECATION")
    fun mute(on: Boolean) { service?.setMuted(on) }
    @Suppress("DEPRECATION")
    fun speaker(on: Boolean) {
        service?.setAudioRoute(if (on) CallAudioState.ROUTE_SPEAKER else CallAudioState.ROUTE_WIRED_OR_EARPIECE)
    }
    fun dtmf(c: Char) { current?.playDtmfTone(c); current?.stopDtmfTone() }
    fun selectAccount(h: PhoneAccountHandle) = current?.phoneAccountSelected(h, false)

    @Suppress("DEPRECATION")
    fun accountsToChoose(ctx: Context): List<PhoneAccountHandle> {
        val d = current?.details
        val fromCall = d?.intentExtras?.getParcelableArrayList<PhoneAccountHandle>(Call.AVAILABLE_PHONE_ACCOUNTS)
            ?: d?.extras?.getParcelableArrayList<PhoneAccountHandle>(Call.AVAILABLE_PHONE_ACCOUNTS)
        return if (!fromCall.isNullOrEmpty()) fromCall else PhoneAccounts.list(ctx).map { it.handle }
    }
}
