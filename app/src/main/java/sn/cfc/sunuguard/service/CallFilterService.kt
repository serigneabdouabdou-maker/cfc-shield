package sn.cfc.sunuguard.service

import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.TelecomManager
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent

/**
 * Filtre d'appels (rôle « appli d'identification de l'appelant et de spam » d'Android).
 *
 * Règles, toutes locales et instantanées :
 *  - numéro dans la base d'arnaques ou dans la liste noire de l'utilisateur -> rejeté
 *  - numéro masqué -> rejeté si l'option est active
 *  - numéro international -> avertissement (ou rejet si l'option est active)
 */
class CallFilterService : CallScreeningService() {

    override fun onScreenCall(callDetails: Call.Details) {
        val ctx = applicationContext
        ScamDatabase.ensureLoaded(ctx)

        val incoming = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            callDetails.callDirection == Call.Details.DIRECTION_INCOMING
        if (!incoming) {
            allow(callDetails); return
        }

        val number = callDetails.handle?.schemeSpecificPart
        val hidden = number.isNullOrBlank() ||
            callDetails.handlePresentation != TelecomManager.PRESENTATION_ALLOWED
        val shown = number ?: "numéro masqué"

        when {
            !hidden && ScamDatabase.isScamNumber(number) -> {
                block(callDetails)
                record("Appel d'arnaque bloqué", "$shown figure dans la liste des arnaques.", ShieldEvent.Severity.DANGER)
            }
            !hidden && sn.cfc.sunuguard.data.CommunityThreats.phoneLoaded(number)?.status == "suspect" -> {
                allow(callDetails)
                val e = sn.cfc.sunuguard.data.CommunityThreats.phoneLoaded(number)
                EventLog.add(ctx, ShieldEvent.Kind.CALL, ShieldEvent.Severity.WARN, "Appel d'un numéro signalé",
                    "$shown a été signalé par ${e?.reporters ?: 0} membre(s) de la communauté CFC.")
                Notifier.info(ctx, shown.hashCode(), "Attention : numéro signalé",
                    "$shown a été signalé par ${e?.reporters ?: 0} personne(s) pour arnaque. Ne donnez aucun code, ne faites aucun transfert.")
            }
            hidden && Prefs.blockHidden(ctx) -> {
                block(callDetails)
                record("Numéro masqué bloqué", "Un appel sans numéro a été rejeté.", ShieldEvent.Severity.WARN)
            }
            ScamDatabase.isInternational(number) && Prefs.blockInternational(ctx) -> {
                block(callDetails)
                record("Appel international bloqué", "$shown a été rejeté (appels internationaux bloqués).", ShieldEvent.Severity.WARN)
            }
            ScamDatabase.isInternational(number) && Prefs.warnInternational(ctx) -> {
                allow(callDetails)
                EventLog.add(ctx, ShieldEvent.Kind.CALL, ShieldEvent.Severity.WARN, "Appel international", "$shown")
                Notifier.info(ctx, shown.hashCode(), "Appel international : $shown",
                    "Prudence : ne donnez jamais votre code Wave, un code reçu par SMS ou vos identifiants.")
            }
            else -> allow(callDetails)
        }
    }

    private fun allow(d: Call.Details) = respondToCall(d, CallResponse.Builder().build())

    private fun block(d: Call.Details) {
        val b = CallResponse.Builder()
            .setDisallowCall(true)
            .setRejectCall(true)
            .setSkipCallLog(false)
            .setSkipNotification(true)
        respondToCall(d, b.build())
        Prefs.incBlockedCalls(applicationContext)
    }

    private fun record(title: String, detail: String, sev: ShieldEvent.Severity) {
        EventLog.add(applicationContext, ShieldEvent.Kind.CALL, sev, title, detail)
        Notifier.info(applicationContext, (title + detail).hashCode(), title, detail)
    }
}
