package sn.cfc.sunuguard.service

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.provider.Settings
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import sn.cfc.sunuguard.AlertActivity
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.audit.Finding
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.MoneyApps
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.shield.ApkWatcher

/**
 * Protection en TEMPS RÉEL (service permanent).
 *
 *  1. Nouvelle application installée ou mise à jour  -> analysée immédiatement.
 *  2. Nouveau service d'accessibilité activé          -> alerte (prise de contrôle possible).
 *  3. Nouveau lecteur de notifications activé         -> alerte (vol des codes OTP).
 *  4. Nouvel administrateur de l'appareil             -> alerte (anti-désinstallation).
 *
 * L'analyse est locale. Seuls sont envoyés au serveur CFC : l'état de licence (empreinte anonyme du téléphone),
 * les signalements faits par l'utilisateur et, si la protection collective est active, les menaces détectées.
 */
class ShieldService : Service() {

    private lateinit var worker: HandlerThread
    private lateinit var handler: Handler
    private lateinit var auditor: SecurityAuditor
    private var apkWatcher: ApkWatcher? = null
    private var micGuard: sn.cfc.sunuguard.privacy.MicGuard? = null
    private var ticks = 0L
    private var subListener: android.telephony.SubscriptionManager.OnSubscriptionsChangedListener? = null

    private val settingsObserver by lazy {
        object : ContentObserver(handler) {
            override fun onChange(selfChange: Boolean) {
                checkAccessibility()
                checkNotificationListeners()
            }
        }
    }

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val pkg = intent.data?.schemeSpecificPart ?: return
            if (pkg == packageName) return
            MoneyApps.invalidate()
            if (intent.action == Intent.ACTION_PACKAGE_REMOVED) return
            handler.post { onPackageInstalled(pkg, intent.action == Intent.ACTION_PACKAGE_REPLACED) }
        }
    }

    private val periodic = object : Runnable {
        override fun run() {
            checkAdmins()
            val w = apkWatcher
            if (w == null) startApkWatcher() else w.sweep()
            if (sn.cfc.sunuguard.net.ThreatFeeds.isStale(this@ShieldService)) {
                sn.cfc.sunuguard.net.ThreatFeeds.updateAsync(this@ShieldService)
            }
            ticks++
            if (ticks % 5 == 0L && sn.cfc.sunuguard.licence.Licence.full(this@ShieldService)) runCatching { sn.cfc.sunuguard.forensic.SimWatch.check(this@ShieldService) }
            if (ticks % 720 == 4L) sn.cfc.sunuguard.licence.Licence.pingAsync(this@ShieldService)
            if (ticks % 60 == 1L) runCatching { sn.cfc.sunuguard.forensic.BlackBox.archive(this@ShieldService) }
            if (ticks % 10 == 0L) runCatching { sn.cfc.sunuguard.net.NetLog.save(this@ShieldService) }
            if (ticks % 60 == 9L && FirewallVpnService.running) runCatching { sn.cfc.sunuguard.net.PrivateDns.warnIfStrict(this@ShieldService) }
            if (ticks % 30 == 2L) sn.cfc.sunuguard.data.CommunityThreats.syncAsync(this@ShieldService, 25 * 60_000L)
            if (ticks % 30 == 7L) sn.cfc.sunuguard.data.Detections.flushAsync(this@ShieldService)
            if (ticks % 360 == 3L) sn.cfc.sunuguard.update.UpdateManager.checkAsync(this@ShieldService, notify = true)
            handler.postDelayed(this, 60_000L)
        }
    }

    override fun onCreate() {
        super.onCreate()
        running = true
        Notifier.createChannels(this)
        goForeground()

        auditor = SecurityAuditor(this)
        worker = HandlerThread("cfc-shield-realtime").also { it.start() }
        handler = Handler(worker.looper)

        contentResolver.registerContentObserver(
            Settings.Secure.getUriFor(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES), false, settingsObserver
        )
        contentResolver.registerContentObserver(
            Settings.Secure.getUriFor("enabled_notification_listeners"), false, settingsObserver
        )

        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        ContextCompat.registerReceiver(this, packageReceiver, filter, ContextCompat.RECEIVER_EXPORTED)

        handler.post {
            checkAccessibility()
            checkNotificationListeners()
            checkAdmins()
            runCatching { sn.cfc.sunuguard.forensic.SimWatch.check(this) }
            runCatching { sn.cfc.sunuguard.forensic.BlackBox.archive(this) }
        }
        watchSubscriptions()
        handler.postDelayed(periodic, 60_000L)
        handler.post { startApkWatcher() }
        if (sn.cfc.sunuguard.licence.Licence.full(this)) micGuard = sn.cfc.sunuguard.privacy.MicGuard(this, handler).also { it.start() }
        sn.cfc.sunuguard.licence.Licence.pingAsync(this)
    }

    /** Démarre le bouclier anti-APK dès que l'accès aux fichiers est accordé. */
    private fun startApkWatcher() {
        if (!sn.cfc.sunuguard.licence.Licence.full(this)) return
        if (apkWatcher != null || !sn.cfc.sunuguard.Protection.allFilesAccess(this)) return
        apkWatcher = ApkWatcher(this, handler).also { it.start() }
        EventLog.add(this, ShieldEvent.Kind.FILE, ShieldEvent.Severity.INFO,
            "Bouclier anti-APK activé", "Les fichiers téléchargés sont analysés avant installation.")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        goForeground()
        return START_STICKY
    }

    private fun goForeground() {
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        runCatching {
            ServiceCompat.startForeground(
                this, Notifier.ID_FOREGROUND,
                Notifier.foregroundNotification(this, "Surveillance des applis, de l'écran et des messages"),
                type
            )
        }
    }

    /** Alerte immédiate quand une carte SIM est insérée ou retirée. */
    private fun watchSubscriptions() {
        if (!sn.cfc.sunuguard.forensic.SimWatch.granted(this)) return
        runCatching {
            val sm = getSystemService(android.telephony.SubscriptionManager::class.java) ?: return
            val l = object : android.telephony.SubscriptionManager.OnSubscriptionsChangedListener() {
                override fun onSubscriptionsChanged() {
                    handler.postDelayed({ runCatching { sn.cfc.sunuguard.forensic.SimWatch.check(this@ShieldService) } }, 3_000L)
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) sm.addOnSubscriptionsChangedListener({ handler.post(it) }, l)
            else Handler(mainLooper).post { runCatching { sm.addOnSubscriptionsChangedListener(l) } }
            subListener = l
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        running = false
        subListener?.let { l -> runCatching { getSystemService(android.telephony.SubscriptionManager::class.java)?.removeOnSubscriptionsChangedListener(l) } }
        runCatching { sn.cfc.sunuguard.net.NetLog.save(this) }
        apkWatcher?.stop()
        micGuard?.stop()
        runCatching { contentResolver.unregisterContentObserver(settingsObserver) }
        runCatching { unregisterReceiver(packageReceiver) }
        handler.removeCallbacksAndMessages(null)
        worker.quitSafely()
        super.onDestroy()
    }

    // ------------------------------------------------------------------ détections

    private fun onPackageInstalled(pkg: String, update: Boolean) {
        val label = auditor.labelOf(pkg)
        val f = auditor.analyzePackage(pkg)
        if (f == null) {
            EventLog.add(this, ShieldEvent.Kind.APP, ShieldEvent.Severity.INFO,
                if (update) "Mise à jour analysée : $label" else "Nouvelle appli analysée : $label",
                "$pkg — aucun signal malveillant.")
            return
        }
        val sev = if (f.level == Finding.Level.DANGER) ShieldEvent.Severity.DANGER else ShieldEvent.Severity.WARN
        EventLog.add(this, ShieldEvent.Kind.APP, sev, f.title, f.detail)
        if (f.level == Finding.Level.DANGER) {
            Notifier.critical(this, "Application dangereuse installée", "« $label » : ${f.detail}", pkg, AlertActivity.KIND_APP)
        } else {
            Notifier.info(this, pkg.hashCode(), "Application à vérifier : $label", f.detail)
        }
    }

    private fun checkAccessibility() {
        if (!sn.cfc.sunuguard.licence.Licence.full(this)) return
        val current = auditor.enabledThirdPartyAccessibility().toSet()
        val diff = diffAndSave(KEY_ACC, current)
        val trusted = Prefs.trustedPackages(this)
        diff.filter { it !in trusted }.forEach { pkg ->
            val label = auditor.labelOf(pkg)
            val sideloaded = !auditor.isFromTrustedStore(pkg)
            val msg = "« $label » vient d'obtenir le contrôle de l'écran (accessibilité). " +
                "Elle peut lire, taper et valider à votre place." +
                (if (sideloaded) " Elle a été installée hors magasin officiel : c'est le signe d'un logiciel espion." else "") +
                " Si ce n'est pas vous, désactivez-la tout de suite."
            EventLog.add(this, ShieldEvent.Kind.INTRUSION,
                if (sideloaded) ShieldEvent.Severity.DANGER else ShieldEvent.Severity.WARN,
                "Contrôle de l'écran accordé à $label", msg)
            Notifier.critical(this, "Prise de contrôle de l'écran", msg, pkg, AlertActivity.KIND_ACCESSIBILITY)
        }
    }

    private fun checkNotificationListeners() {
        if (!sn.cfc.sunuguard.licence.Licence.full(this)) return
        val current = runCatching {
            androidx.core.app.NotificationManagerCompat.getEnabledListenerPackages(this)
        }.getOrDefault(emptySet()).filter { it != packageName && !auditor.isSystemPackage(it) }.toSet()
        val diff = diffAndSave(KEY_NOTIF, current)
        diff.forEach { pkg ->
            val label = auditor.labelOf(pkg)
            val msg = "« $label » peut maintenant lire toutes vos notifications, y compris les codes de confirmation."
            EventLog.add(this, ShieldEvent.Kind.INTRUSION, ShieldEvent.Severity.WARN, "Accès aux notifications : $label", msg)
            Notifier.critical(this, "Accès à vos notifications", msg, pkg, AlertActivity.KIND_APP)
        }
    }

    private fun checkAdmins() {
        if (!sn.cfc.sunuguard.licence.Licence.full(this)) return
        val current = auditor.thirdPartyAdmins()
        val diff = diffAndSave(KEY_ADMIN, current)
        diff.forEach { pkg ->
            val label = auditor.labelOf(pkg)
            val msg = "« $label » est devenue administrateur de l'appareil : elle peut empêcher sa désinstallation."
            EventLog.add(this, ShieldEvent.Kind.INTRUSION, ShieldEvent.Severity.DANGER, "Nouvel administrateur : $label", msg)
            Notifier.critical(this, "Nouvel administrateur de l'appareil", msg, pkg, AlertActivity.KIND_APP)
        }
    }

    /** Retourne les nouveaux éléments depuis le dernier passage. Premier passage = référence silencieuse. */
    private fun diffAndSave(key: String, current: Set<String>): Set<String> {
        val known = Prefs.knownSet(this, key)
        Prefs.saveKnownSet(this, key, current)
        return if (known == null) emptySet() else current - known
    }

    companion object {
        @Volatile var running = false
        private const val KEY_ACC = "known_acc"
        private const val KEY_NOTIF = "known_notif"
        private const val KEY_ADMIN = "known_admin"
    }
}
