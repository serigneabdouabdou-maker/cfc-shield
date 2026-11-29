package sn.cfc.sunuguard.service

import android.accessibilityservice.AccessibilityService
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import android.view.accessibility.AccessibilityEvent
import sn.cfc.sunuguard.AlertActivity
import sn.cfc.sunuguard.net.ThreatIntel

/**
 * Service d'accessibilité DEFENSIF.
 *
 * Détecte le moment dangereux : une appli d'argent (Wave, Orange Money…) passe au premier plan
 * ALORS QU'une autre application tierce détient l'accessibilité (donc peut piloter l'écran).
 * C'est exactement le scénario du vol étudié.
 *
 * Réaction : BLOQUER (alerte plein écran qui interrompt l'utilisateur) + SIGNALER (report serveur),
 * en même temps. Ce service NE LIT PAS le contenu des fenêtres et NE PILOTE AUCUNE application.
 */
class SunuAccessibilityService : AccessibilityService() {

    private val moneyApps = setOf(
        "com.wave.personal",
        "com.wave.business",
        "com.orange.myorange.osn",
        "com.orange.orangemoney"
    )

    private var lastAlertAt = 0L

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null || event.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val pkg = event.packageName?.toString() ?: return
        if (pkg !in moneyApps) return

        val intrus = thirdPartyAccessibilityServices()
        if (intrus.isEmpty()) return

        // Anti-spam : une alerte au plus toutes les 10 secondes.
        val now = System.currentTimeMillis()
        if (now - lastAlertAt < 10_000) return
        lastAlertAt = now

        val rogue = intrus.joinToString(", ")
        // SIGNALER (arrière-plan, silencieux).
        ThreatIntel.report(this, "intrusion", rogue, "appli d'argent ouverte sous contrôle tiers")
        // BLOQUER (alerte plein écran).
        raiseFullScreenAlert(rogue)
    }

    override fun onInterrupt() { /* rien */ }

    private fun thirdPartyAccessibilityServices(): List<String> {
        val raw = Settings.Secure.getString(
            contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return emptyList()
        return raw.split(':')
            .filter { it.isNotBlank() }
            .map { it.substringBefore('/') }
            .filter { it != packageName && !isSystemPackage(it) }
            .distinct()
    }

    private fun isSystemPackage(pkg: String): Boolean = try {
        val app = packageManager.getApplicationInfo(pkg, 0)
        (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
    } catch (e: Exception) {
        false
    }

    private fun raiseFullScreenAlert(rogue: String) {
        createChannel()
        val intent = Intent(this, AlertActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(AlertActivity.EXTRA_ROGUE, rogue)
        }
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or
            (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0)
        val pending = PendingIntent.getActivity(this, 0, intent, flags)

        val notif = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("⛔ Danger : contrôle à distance possible")
            .setContentText("Ne saisissez pas votre code. Appli de contrôle : $rogue")
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setFullScreenIntent(pending, true)
            .setAutoCancel(true)
            .build()
        runCatching { NotificationManagerCompat.from(this).notify(ALERT_ID, notif) }

        // Tenter aussi l'ouverture directe de l'alerte (certaines versions l'autorisent depuis un service d'accessibilité).
        runCatching { startActivity(intent) }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID, "Alertes de sécurité", NotificationManager.IMPORTANCE_HIGH
            ).apply { description = "Alertes quand une application d'argent est exposée." }
            mgr.createNotificationChannel(channel)
        }
    }

    companion object {
        private const val CHANNEL_ID = "sunuguard_alerts"
        private const val ALERT_ID = 1001
    }
}
