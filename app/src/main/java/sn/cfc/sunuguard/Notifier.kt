package sn.cfc.sunuguard

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import sn.cfc.sunuguard.service.SunuAccessibilityService

/** Notifications et alertes plein écran. */
object Notifier {
    const val CH_PROTECTION = "cfc_protection"
    const val CH_ALERTS = "cfc_alerts"
    const val CH_INFO = "cfc_info"
    const val ID_FOREGROUND = 1

    fun createChannels(ctx: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(
            NotificationChannel(CH_PROTECTION, "Protection active", NotificationManager.IMPORTANCE_MIN).apply {
                description = "Indique que CFC-Shield surveille le téléphone."
                setShowBadge(false)
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_ALERTS, "Alertes de sécurité", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Intrusion, application dangereuse, prise de contrôle de l'écran."
                enableVibration(true)
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_INFO, "Appels et réseau", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "Appels bloqués, liens dangereux bloqués."
            }
        )
    }

    private fun pendingFlags() = PendingIntent.FLAG_UPDATE_CURRENT or
        (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0)

    fun openAppIntent(ctx: Context): PendingIntent =
        PendingIntent.getActivity(
            ctx, 0,
            Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            pendingFlags()
        )

    fun foregroundNotification(ctx: Context, text: String) =
        NotificationCompat.Builder(ctx, CH_PROTECTION)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("CFC-Shield protège ce téléphone")
            .setContentText(text)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setContentIntent(openAppIntent(ctx))
            .build()

    /**
     * Alerte critique : notification prioritaire + écran rouge plein écran.
     * L'écran est ouvert directement par le service d'accessibilité s'il est actif
     * (seul composant autorisé par Android à ouvrir un écran depuis l'arrière-plan).
     */
    fun critical(ctx: Context, title: String, message: String, pkg: String? = null, kind: String = AlertActivity.KIND_GENERIC, path: String? = null) {
        createChannels(ctx)
        val intent = Intent(ctx, AlertActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(AlertActivity.EXTRA_TITLE, title)
            putExtra(AlertActivity.EXTRA_MESSAGE, message)
            putExtra(AlertActivity.EXTRA_PKG, pkg)
            putExtra(AlertActivity.EXTRA_KIND, kind)
            putExtra(AlertActivity.EXTRA_PATH, path)
        }
        val pending = PendingIntent.getActivity(ctx, (title + pkg + path + message).hashCode(), intent, pendingFlags())

        val b = NotificationCompat.Builder(ctx, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(pending)
            .setFullScreenIntent(pending, true)
            .setAutoCancel(true)
        if (pkg != null) {
            val del = PendingIntent.getActivity(
                ctx, ("del$pkg").hashCode(),
                Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                pendingFlags()
            )
            b.addAction(0, "Désinstaller", del)
        }
        runCatching { NotificationManagerCompat.from(ctx).notify((title + pkg + path + message).hashCode(), b.build()) }

        SunuAccessibilityService.instance?.let { svc -> runCatching { svc.startActivity(intent) } }
    }

    fun info(ctx: Context, id: Int, title: String, message: String) {
        createChannels(ctx)
        val n = NotificationCompat.Builder(ctx, CH_INFO)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(openAppIntent(ctx))
            .setAutoCancel(true)
            .build()
        runCatching { NotificationManagerCompat.from(ctx).notify(id, n) }
    }
}
