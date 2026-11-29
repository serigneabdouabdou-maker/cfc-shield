package sn.cfc.sunuguard.privacy

import android.content.Context
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.os.Handler
import android.os.PowerManager
import sn.cfc.sunuguard.AlertActivity
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.service.SunuAccessibilityService
import sn.cfc.sunuguard.telecom.CallManager

/**
 * Anti-écoute : Android prévient dès qu'une application commence à enregistrer le micro.
 *  - pendant un appel téléphonique  -> alerte rouge (une appli enregistre votre conversation)
 *  - écran éteint ou appli invisible -> avertissement (écoute cachée possible)
 * Limite honnête : Android ne dit pas quelle appli enregistre ; CFC-Shield indique l'appli au premier
 * plan quand il la connaît, et la liste des applis ayant le micro est dans l'onglet Vie privée.
 */
class MicGuard(private val ctx: Context, private val handler: Handler) {

    private val am = ctx.getSystemService(Context.AUDIO_SERVICE) as AudioManager
    private var lastAlert = 0L
    private var recording = false

    private val callback = object : AudioManager.AudioRecordingCallback() {
        override fun onRecordingConfigChanged(configs: MutableList<AudioRecordingConfiguration>?) {
            val active = !configs.isNullOrEmpty()
            if (active && !recording) onRecordingStarted()
            if (!active && recording) CallManager.micAlert = null
            recording = active
        }
    }

    fun start() { runCatching { am.registerAudioRecordingCallback(callback, handler) } }
    fun stop() { runCatching { am.unregisterAudioRecordingCallback(callback) } }

    private fun inPhoneCall(): Boolean =
        CallManager.isActive || am.mode == AudioManager.MODE_IN_CALL

    private fun onRecordingStarted() {
        val now = System.currentTimeMillis()
        val fg = SunuAccessibilityService.lastForeground
        val screenOn = (ctx.getSystemService(Context.POWER_SERVICE) as PowerManager).isInteractive
        when {
            inPhoneCall() -> {
                val who = fg?.let { "(appli au premier plan : $it)" } ?: ""
                val msg = "Une application enregistre le micro pendant votre appel $who. " +
                    "Si vous n'enregistrez pas vous-même, une appli espion écoute peut-être la conversation."
                CallManager.micAlert = "Micro enregistré par une appli pendant l'appel"
                EventLog.add(ctx, ShieldEvent.Kind.PRIVACY, ShieldEvent.Severity.DANGER, "Écoute pendant un appel", msg)
                if (now - lastAlert > 60_000L) {
                    lastAlert = now
                    Notifier.critical(ctx, "Écoute détectée pendant l'appel", msg, null, AlertActivity.KIND_GENERIC)
                }
            }
            !screenOn -> {
                EventLog.add(ctx, ShieldEvent.Kind.PRIVACY, ShieldEvent.Severity.WARN, "Micro utilisé écran éteint",
                    "Une application enregistre le micro alors que l'écran est éteint.")
                if (now - lastAlert > 10 * 60_000L) {
                    lastAlert = now
                    Notifier.info(ctx, 5151, "Micro utilisé écran éteint",
                        "Une appli enregistre en arrière-plan. Vérifiez l'onglet Vie privée de CFC-Shield.")
                }
            }
            else -> EventLog.add(ctx, ShieldEvent.Kind.PRIVACY, ShieldEvent.Severity.INFO, "Micro utilisé",
                "Enregistrement démarré" + (fg?.let { " (appli au premier plan : $it)" } ?: ""))
        }
    }
}
