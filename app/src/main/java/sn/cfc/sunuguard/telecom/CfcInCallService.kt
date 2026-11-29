package sn.cfc.sunuguard.telecom

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.telecom.Call
import android.telecom.CallAudioState
import android.telecom.InCallService
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import sn.cfc.sunuguard.R

/**
 * Service d'appel de CFC-Shield quand il est l'appli Téléphone par défaut.
 * Android (Telecom) lui confie chaque appel ; la sonnerie reste gérée par le système.
 */
class CfcInCallService : InCallService() {

    override fun onCreate() {
        super.onCreate()
        CallManager.service = this
    }

    override fun onDestroy() {
        if (CallManager.service === this) CallManager.service = null
        super.onDestroy()
    }

    override fun onCallAdded(call: Call) {
        super.onCallAdded(call)
        CallManager.service = this
        CallManager.onAdded(this, call)
        CallNotifier.update(this)
        // Écran d'appel : direct si possible, sinon via la notification plein écran.
        runCatching {
            startActivity(Intent(this, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP))
        }
    }

    override fun onCallRemoved(call: Call) {
        super.onCallRemoved(call)
        CallManager.onRemoved(call)
        CallNotifier.update(this)
    }

    @Suppress("OVERRIDE_DEPRECATION", "DEPRECATION")
    override fun onCallAudioStateChanged(audioState: CallAudioState?) {
        CallManager.audio = audioState
    }
}

/** Notifications d'appel : entrant (plein écran, Répondre/Refuser) et en cours (Raccrocher). */
object CallNotifier {
    private const val CH_INCOMING = "cfc_call_incoming"
    private const val CH_ONGOING = "cfc_call_ongoing"
    private const val ID = 42

    private fun channels(ctx: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_INCOMING, "Appels entrants", NotificationManager.IMPORTANCE_HIGH).apply {
            setSound(null, null) // la sonnerie est jouée par Android
        })
        nm.createNotificationChannel(NotificationChannel(CH_ONGOING, "Appel en cours", NotificationManager.IMPORTANCE_LOW))
    }

    private fun flags() = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE

    private fun action(ctx: Context, act: String, code: Int) = PendingIntent.getBroadcast(
        ctx, code, Intent(ctx, CallActionReceiver::class.java).setAction(act), flags()
    )

    fun update(ctx: Context) {
        channels(ctx)
        val nm = NotificationManagerCompat.from(ctx)
        if (!CallManager.hasCall) { nm.cancel(ID); return }
        val open = PendingIntent.getActivity(ctx, 1,
            Intent(ctx, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), flags())
        val intel = CallManager.intel
        val who = intel?.title ?: "Appel"
        val risk = when (intel?.risk) {
            CallerIntel.Risk.DANGER -> "DANGER — "
            CallerIntel.Risk.WARN -> "Prudence — "
            else -> ""
        }
        val b = if (CallManager.isIncoming) {
            NotificationCompat.Builder(ctx, CH_INCOMING)
                .setContentTitle("Appel entrant : $who")
                .setContentText(risk + (intel?.summary ?: ""))
                .setCategory(NotificationCompat.CATEGORY_CALL)
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setFullScreenIntent(open, true)
                .addAction(0, "Refuser", action(ctx, CallActionReceiver.REJECT, 2))
                .addAction(0, "Répondre", action(ctx, CallActionReceiver.ANSWER, 3))
        } else {
            NotificationCompat.Builder(ctx, CH_ONGOING)
                .setContentTitle("Appel en cours : $who")
                .setContentText(intel?.summary ?: "")
                .setCategory(NotificationCompat.CATEGORY_CALL)
                .setUsesChronometer(CallManager.connectedAt > 0)
                .setWhen(if (CallManager.connectedAt > 0) CallManager.connectedAt else System.currentTimeMillis())
                .addAction(0, "Raccrocher", action(ctx, CallActionReceiver.HANGUP, 4))
        }
        b.setSmallIcon(R.drawable.ic_stat_shield).setOngoing(true).setContentIntent(open)
        runCatching { nm.notify(ID, b.build()) }
    }
}

class CallActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            ANSWER -> {
                CallManager.answer()
                runCatching {
                    context.startActivity(Intent(context, CallActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                }
            }
            REJECT -> CallManager.reject()
            HANGUP -> CallManager.hangup()
        }
    }

    companion object {
        const val ANSWER = "sn.cfc.sunuguard.CALL_ANSWER"
        const val REJECT = "sn.cfc.sunuguard.CALL_REJECT"
        const val HANGUP = "sn.cfc.sunuguard.CALL_HANGUP"
    }
}
