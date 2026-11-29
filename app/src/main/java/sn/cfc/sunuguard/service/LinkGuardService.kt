package sn.cfc.sunuguard.service

import android.app.Notification
import android.os.Build
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import sn.cfc.sunuguard.AlertActivity
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.shield.LinkAnalyzer
import sn.cfc.sunuguard.shield.LinkVerdict

/**
 * Détecteur de liens piégés.
 *
 * Lit les notifications des messageries (SMS, WhatsApp, Telegram, Messenger, e-mail…),
 * en extrait UNIQUEMENT les liens, et les analyse localement.
 *  - lien dangereux : alerte rouge + le site est ajouté au pare-feu (bloqué même si on clique)
 *  - lien suspect   : notification de prudence
 * Le texte des messages n'est ni stocké ni envoyé : seuls l'appli et le nom du site sont journalisés.
 */
class LinkGuardService : NotificationListenerService() {

    private val recent = LinkedHashMap<String, Long>()

    override fun onListenerConnected() {
        super.onListenerConnected()
        running = true
        ScamDatabase.ensureLoaded(applicationContext)
        sn.cfc.sunuguard.data.StalkerwareDb.ensureLoaded(applicationContext)
        EventLog.add(this, ShieldEvent.Kind.LINK, ShieldEvent.Severity.INFO,
            "Détecteur de liens activé", "Les liens reçus dans vos messages sont vérifiés.")
    }

    override fun onListenerDisconnected() {
        running = false
        super.onListenerDisconnected()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        sbn ?: return
        val pkg = sbn.packageName ?: return
        if (pkg == packageName || pkg == "android" || pkg.startsWith("com.android.systemui")) return
        val text = extractText(sbn.notification?.extras ?: return)
        if (text.isBlank() || !text.contains('.')) return

        val verdicts = LinkAnalyzer.analyzeText(text).filter { it.level != LinkVerdict.Level.SAFE }
        if (verdicts.isEmpty()) return
        val appLabel = runCatching { SecurityAuditor(this).labelOf(pkg) }.getOrDefault(pkg)

        verdicts.forEach { v ->
            val key = v.host + v.level
            val now = System.currentTimeMillis()
            if (now - (recent[key] ?: 0L) < 10 * 60_000L) return@forEach
            recent[key] = now
            if (recent.size > 200) recent.remove(recent.keys.first())

            if (v.level == LinkVerdict.Level.DANGER) {
                val autoBlocked = ScamDatabase.addAutoDomain(this, v.host)
                val msg = "Lien reçu dans $appLabel : ${v.host}\n${v.reasons.joinToString(" · ")}.\n" +
                    "N'ouvrez pas ce lien." + if (autoBlocked || ScamDatabase.isScamDomain(v.host))
                    " Le pare-feu CFC-Shield le bloque désormais." else ""
                EventLog.add(this, ShieldEvent.Kind.LINK, ShieldEvent.Severity.DANGER,
                    "Lien piégé dans $appLabel", "${v.host} — ${v.reasons.joinToString(" · ")}")
                Notifier.critical(this, "Lien piégé reçu", msg, null, AlertActivity.KIND_LINK)
            } else {
                EventLog.add(this, ShieldEvent.Kind.LINK, ShieldEvent.Severity.WARN,
                    "Lien suspect dans $appLabel", "${v.host} — ${v.reasons.joinToString(" · ")}")
                Notifier.info(this, v.host.hashCode(), "Lien suspect dans $appLabel : ${v.host}",
                    "${v.reasons.joinToString(", ")}. Ne saisissez aucun code ni mot de passe sur ce site.")
            }
        }
    }

    /** Rassemble le texte visible d'une notification (titre, texte, texte long, lignes, conversations). */
    private fun extractText(extras: Bundle): String {
        val sb = StringBuilder()
        fun add(cs: CharSequence?) { if (!cs.isNullOrBlank()) sb.append(cs).append('\n') }
        add(extras.getCharSequence(Notification.EXTRA_TITLE))
        add(extras.getCharSequence(Notification.EXTRA_TEXT))
        add(extras.getCharSequence(Notification.EXTRA_BIG_TEXT))
        add(extras.getCharSequence(Notification.EXTRA_SUB_TEXT))
        extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach { add(it) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            @Suppress("DEPRECATION")
            val msgs = extras.getParcelableArray(Notification.EXTRA_MESSAGES)
            msgs?.forEach { p -> (p as? Bundle)?.getCharSequence("text")?.let { add(it) } }
        }
        return sb.toString()
    }

    companion object {
        @Volatile var running = false
    }
}
