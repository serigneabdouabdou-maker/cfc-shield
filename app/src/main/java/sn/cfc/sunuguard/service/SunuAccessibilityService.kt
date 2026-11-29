package sn.cfc.sunuguard.service

import android.accessibilityservice.AccessibilityService
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import android.view.accessibility.AccessibilityEvent

/**
 * Service d'accessibilité DEFENSIF.
 *
 * Rôle unique : détecter le moment dangereux où une application d'argent (Wave, Orange Money…)
 * passe au premier plan ALORS QU'une autre application tierce détient l'accessibilité
 * (donc peut piloter l'écran). C'est exactement le scénario du vol étudié.
 *
 * Ce service NE LIT PAS le contenu des fenêtres (canRetrieveWindowContent=false) et
 * NE PILOTE AUCUNE application. Il observe l'état du système et envoie une alerte.
 */
class SunuAccessibilityService : AccessibilityService() {

    private val moneyApps = setOf(
        "com.wave.personal",
        "com.wave.business",
        "com.orange.myorange.osn",
        "com.orange.orangemoney"
    )

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        if (event.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val pkg = event.packageName?.toString() ?: return
        if (pkg !in moneyApps) return

        val intrus = thirdPartyAccessibilityServices()
        if (intrus.isNotEmpty()) {
            alert(
                "Danger : contrôle à distance possible",
                "Une appli d'argent est ouverte pendant qu'une autre application contrôle l'écran : " +
                    intrus.joinToString(", ") + ". Ne saisissez pas votre code."
            )
        }
    }

    override fun onInterrupt() { /* rien */ }

    /** Services d'accessibilité actifs qui ne sont ni les nôtres ni ceux du système. */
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

    private fun alert(title: String, text: String) {
        createChannel()
        val notif = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .build()
        try {
            NotificationManagerCompat.from(this).notify(ALERT_ID, notif)
        } catch (e: SecurityException) {
            // POST_NOTIFICATIONS non accordé : ignoré silencieusement.
        }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Alertes de sécurité",
                NotificationManager.IMPORTANCE_HIGH
            ).apply { description = "Alertes quand une application d'argent est exposée." }
            mgr.createNotificationChannel(channel)
        }
    }

    companion object {
        private const val CHANNEL_ID = "sunuguard_alerts"
        private const val ALERT_ID = 1001
    }
}
