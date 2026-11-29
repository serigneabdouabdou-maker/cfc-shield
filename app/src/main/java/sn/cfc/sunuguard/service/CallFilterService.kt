package sn.cfc.sunuguard.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import sn.cfc.sunuguard.data.ScamDatabase

/**
 * Filtre d'appels : à chaque appel entrant, vérifie le numéro contre la base de menaces.
 * Si le numéro est connu comme arnaque, l'appel est rejeté et une notification informe l'utilisateur.
 *
 * La décision est LOCALE (base rapide), donc instantanée, même sans connexion.
 */
class CallFilterService : CallScreeningService() {

    override fun onScreenCall(callDetails: Call.Details) {
        ScamDatabase.ensureLoaded(applicationContext)

        val number = callDetails.handle?.schemeSpecificPart
        val isIncoming =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                callDetails.callDirection == Call.Details.DIRECTION_INCOMING
            else true

        if (isIncoming && ScamDatabase.isScamNumber(number)) {
            val response = CallResponse.Builder()
                .setDisallowCall(true)
                .setRejectCall(true)
                .setSkipCallLog(false)
                .setSkipNotification(true) // on met notre propre notification, plus explicite
                .build()
            respondToCall(callDetails, response)
            notifyBlocked(number ?: "inconnu")
        } else {
            // Laisser passer l'appel sans rien changer.
            respondToCall(callDetails, CallResponse.Builder().build())
        }
    }

    private fun notifyBlocked(number: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(NotificationManager::class.java)
            mgr.createNotificationChannel(
                NotificationChannel(CHANNEL, "Appels bloqués", NotificationManager.IMPORTANCE_HIGH)
            )
        }
        val n = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.sym_call_missed)
            .setContentTitle("Appel d'arnaque bloqué")
            .setContentText("Le numéro $number est signalé comme arnaque.")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        runCatching { NotificationManagerCompat.from(this).notify(number.hashCode(), n) }
    }

    companion object {
        private const val CHANNEL = "sunuguard_calls"
    }
}
