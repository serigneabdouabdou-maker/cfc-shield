package sn.cfc.sunuguard.forensic

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.telephony.SubscriptionManager
import androidx.core.content.ContextCompat
import sn.cfc.sunuguard.AlertActivity
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ShieldEvent

/**
 * Alerte changement de carte SIM : vol du téléphone, ou fraude à la SIM (« SIM swap »)
 * pour recevoir les codes de confirmation à la place du propriétaire.
 * Chaque nouvelle SIM reçoit un identifiant d'abonnement différent : on compare l'empreinte
 * (emplacement, identifiant, opérateur) avec la dernière connue.
 */
object SimWatch {
    private const val KEY = "known_sims"

    data class Sim(val slot: Int, val id: Int, val carrier: String, val mccMnc: String) {
        val key get() = "$slot|$id|$mccMnc"
        val text get() = "SIM ${slot + 1} : $carrier ($mccMnc)"
    }

    fun granted(ctx: Context) =
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun current(ctx: Context): List<Sim> {
        if (!granted(ctx)) return emptyList()
        val sm = ctx.getSystemService(SubscriptionManager::class.java) ?: return emptyList()
        return runCatching {
            sm.activeSubscriptionInfoList.orEmpty().map { i ->
                val mcc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) i.mccString ?: "" else i.mcc.toString()
                val mnc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) i.mncString ?: "" else i.mnc.toString()
                Sim(i.simSlotIndex, i.subscriptionId, i.carrierName?.toString()?.ifBlank { null } ?: "Opérateur inconnu", "$mcc$mnc")
            }
        }.getOrDefault(emptyList())
    }

    /** À appeler au démarrage et périodiquement. Premier passage = référence silencieuse. */
    fun check(ctx: Context) {
        if (!granted(ctx)) return
        val sims = current(ctx)
        val keys = sims.map { it.key }.toSet()
        val known = Prefs.knownSet(ctx, KEY)
        Prefs.saveKnownSet(ctx, KEY, keys)
        if (known == null || known == keys) return
        val added = sims.filter { it.key !in known }
        val removed = known.size - (known intersect keys).size
        if (added.isEmpty() && removed == 0) return
        val msg = buildString {
            if (added.isNotEmpty()) append("Nouvelle carte SIM détectée : ${added.joinToString { it.text }}. ")
            if (removed > 0) append("$removed carte(s) SIM retirée(s). ")
            append("Si ce n'est pas vous, votre téléphone ou votre numéro est peut-être volé : appelez votre opérateur et changez vos codes Wave.")
        }
        EventLog.add(ctx, ShieldEvent.Kind.SYSTEM, ShieldEvent.Severity.WARN, "Changement de carte SIM", msg)
        Notifier.critical(ctx, "Carte SIM changée", msg, null, AlertActivity.KIND_GENERIC)
    }
}
