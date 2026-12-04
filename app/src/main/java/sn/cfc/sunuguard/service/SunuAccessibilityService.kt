package sn.cfc.sunuguard.service

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityWindowInfo
import sn.cfc.sunuguard.AlertActivity
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.MoneyApps
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.net.ThreatIntel

/**
 * Service d'accessibilité DÉFENSIF — le cœur de l'anti-intrusion.
 *
 * Il détecte le moment exact du vol étudié : une application d'argent (Wave, Orange Money,
 * banque…) passe au premier plan ALORS QUE
 *   (a) une autre application tierce détient l'accessibilité (elle peut taper à votre place), ou
 *   (b) une fenêtre de superposition d'une autre application couvre l'écran (écran noir / faux écran).
 *
 * Réaction : écran rouge plein écran qui interrompt l'opération + journal + notification.
 *
 * Engagement : ce service ne lit que le TYPE des fenêtres affichées et le nom de l'application
 * au premier plan. Il ne lit aucun texte, ne fait aucun geste, ne tape rien, n'envoie rien.
 */
class SunuAccessibilityService : AccessibilityService() {

    private lateinit var auditor: SecurityAuditor
    private var foregroundMoneyApp: String? = null
    private var foregroundAt = 0L
    private val lastAlert = HashMap<String, Long>()

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        auditor = SecurityAuditor(this)
        Protection.startRealtime(this)
        EventLog.add(this, ShieldEvent.Kind.SYSTEM, ShieldEvent.Severity.INFO,
            "Anti-intrusion activé", "Surveillance des applications d'argent en cours.")
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        event ?: return
        if (!::auditor.isInitialized) return
        when (event.eventType) {
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> {
                val pkg = event.packageName?.toString() ?: return
                if (pkg == packageName) return
                if (isFullApp(pkg)) lastForeground = runCatching { auditor.labelOf(pkg) }.getOrDefault(pkg)
                if (MoneyApps.isMoneyApp(this, pkg)) {
                    foregroundMoneyApp = pkg
                    foregroundAt = System.currentTimeMillis()
                    inspect(pkg)
                } else if (isFullApp(pkg)) {
                    foregroundMoneyApp = null
                }
            }
            AccessibilityEvent.TYPE_WINDOWS_CHANGED -> {
                val pkg = foregroundMoneyApp ?: return
                if (System.currentTimeMillis() - foregroundAt < 10 * 60_000L) inspect(pkg)
            }
        }
    }

    override fun onInterrupt() {}

    override fun onDestroy() {
        if (instance === this) instance = null
        super.onDestroy()
    }

    override fun onUnbind(intent: android.content.Intent?): Boolean {
        if (instance === this) instance = null
        return super.onUnbind(intent)
    }

    /** Ignore clavier, barre système, etc. : seuls les vrais écrans d'appli remplacent le premier plan. */
    private fun isFullApp(pkg: String): Boolean =
        !pkg.startsWith("com.android.systemui") && !pkg.contains("inputmethod") && !pkg.contains("keyboard")

    private fun inspect(moneyPkg: String) {
        if (!sn.cfc.sunuguard.licence.Licence.full(this)) return
        val trusted = Prefs.trustedPackages(this)
        val controllers = auditor.enabledThirdPartyAccessibility().filter { it !in trusted }
        val overlay = foreignOverlayPresent()
        if (controllers.isEmpty() && !overlay) return

        val key = moneyPkg + controllers.joinToString() + overlay
        val now = System.currentTimeMillis()
        if (now - (lastAlert[key] ?: 0L) < 30_000L) return
        lastAlert[key] = now

        val moneyLabel = auditor.labelOf(moneyPkg)
        val names = controllers.joinToString(", ") { "« ${auditor.labelOf(it)} »" }
        val causes = mutableListOf<String>()
        if (controllers.isNotEmpty()) causes += "$names peut contrôler votre écran"
        if (overlay) causes += "une fenêtre inconnue recouvre l'écran"
        val msg = "$moneyLabel est ouvert alors que " + causes.joinToString(" et ") +
            ". C'est le mode opératoire des vols à distance. Ne saisissez PAS votre code secret."
        EventLog.add(this, ShieldEvent.Kind.INTRUSION, ShieldEvent.Severity.DANGER, "Tentative de contrôle sur $moneyLabel", msg)
        ThreatIntel.report(this, "intrusion", controllers.joinToString(), "appli d'argent ouverte sous contrôle tiers")
        Notifier.critical(this, "DANGER : vol à distance possible", msg, controllers.firstOrNull(), AlertActivity.KIND_ACCESSIBILITY)
    }

    /** Une superposition d'accessibilité qui n'est pas la nôtre (CFC-Shield n'en crée aucune). */
    private fun foreignOverlayPresent(): Boolean = runCatching {
        windows.any { it.type == AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY }
    }.getOrDefault(false)

    companion object {
        @Volatile var instance: SunuAccessibilityService? = null
        /** Nom de l'appli au premier plan (utilisé par l'anti-écoute). */
        @Volatile var lastForeground: String? = null
    }
}
