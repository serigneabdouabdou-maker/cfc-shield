package sn.cfc.sunuguard

import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.service.FirewallVpnService
import sn.cfc.sunuguard.service.ShieldService
import sn.cfc.sunuguard.service.SunuAccessibilityService

/** État des modules de protection et raccourcis vers les bons écrans de réglages. */
object Protection {

    data class Status(
        val notifications: Boolean,
        val accessibility: Boolean,
        val callFilter: Boolean,
        val callFilterSupported: Boolean,
        val firewall: Boolean,
        val battery: Boolean,
        val realtime: Boolean,
        val apkShield: Boolean,
        val linkGuard: Boolean,
        val dialer: Boolean,
        val phonePerms: Boolean,
        val blackBox: Boolean
    ) {
        val missing: Int
            get() = listOf(notifications, accessibility, callFilter || !callFilterSupported, firewall, battery, apkShield, linkGuard,
                dialer, phonePerms, blackBox).count { !it }
        val complete: Boolean get() = missing == 0
    }

    fun status(ctx: Context) = Status(
        notifications = NotificationManagerCompat.from(ctx).areNotificationsEnabled(),
        accessibility = accessibilityEnabled(ctx),
        callFilter = callRoleHeld(ctx) || sn.cfc.sunuguard.telecom.PhoneAccounts.isDefaultDialer(ctx),
        callFilterSupported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q,
        firewall = FirewallVpnService.running,
        battery = batteryExempt(ctx),
        realtime = ShieldService.running,
        apkShield = allFilesAccess(ctx),
        linkGuard = linkGuardEnabled(ctx),
        dialer = sn.cfc.sunuguard.telecom.PhoneAccounts.isDefaultDialer(ctx),
        phonePerms = sn.cfc.sunuguard.telecom.PhoneAccounts.hasPhonePermissions(ctx),
        blackBox = sn.cfc.sunuguard.forensic.BlackBox.hasAccess(ctx)
    )

    /** Bouclier anti-APK : accès aux fichiers téléchargés. */
    fun allFilesAccess(ctx: Context): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) android.os.Environment.isExternalStorageManager()
        else ContextCompat.checkSelfPermission(ctx, android.Manifest.permission.READ_EXTERNAL_STORAGE) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED

    fun allFilesIntent(ctx: Context): Intent =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
            Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:${ctx.packageName}"))
        else appDetailsIntent(ctx)

    fun allFilesFallbackIntent(): Intent? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION) else null

    /** Détecteur de liens : accès aux notifications accordé à CFC-Shield. */
    fun linkGuardEnabled(ctx: Context): Boolean =
        NotificationManagerCompat.getEnabledListenerPackages(ctx).contains(ctx.packageName)

    fun notificationAccessIntent(): Intent = Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)

    fun accessibilityEnabled(ctx: Context): Boolean {
        val raw = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            ?: return false
        val me = ComponentName(ctx, SunuAccessibilityService::class.java)
        return raw.split(':').any { ComponentName.unflattenFromString(it) == me }
    }

    fun callRoleHeld(ctx: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        val rm = ctx.getSystemService(RoleManager::class.java) ?: return false
        return runCatching { rm.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) }.getOrDefault(false)
    }

    fun callRoleRequestIntent(ctx: Context): Intent? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        val rm = ctx.getSystemService(RoleManager::class.java) ?: return null
        if (!rm.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) return null
        return rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING)
    }

    fun batteryExempt(ctx: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        return pm.isIgnoringBatteryOptimizations(ctx.packageName)
    }

    // --- Intents vers les réglages ---
    fun appDetailsIntent(ctx: Context, pkg: String = ctx.packageName) =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))

    fun accessibilitySettingsIntent() = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)

    fun defaultAppsIntent() = Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)

    fun batteryIntent(ctx: Context) =
        Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${ctx.packageName}"))

    fun notificationSettingsIntent(ctx: Context): Intent =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, ctx.packageName)
        } else appDetailsIntent(ctx)

    fun uninstallIntent(pkg: String) = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))

    /** Android 13+ bloque l'accessibilité des applis installées hors magasin : étape « paramètres restreints ». */
    val needsRestrictedSettingsStep: Boolean get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU

    /**
     * Android 13+ : une appli installée depuis un fichier est « restreinte » (accessibilité, lecteur de notifications
     * et données d'utilisation grisés) tant que l'utilisateur n'a pas choisi « Autoriser les paramètres restreints ».
     * Une appli installée par l'Installateur CFC (câble USB) n'est pas restreinte.
     */
    fun restrictedSettingsBlocked(ctx: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        return runCatching {
            val aom = ctx.getSystemService(android.app.AppOpsManager::class.java)
            aom.unsafeCheckOpNoThrow("android:access_restricted_settings", android.os.Process.myUid(), ctx.packageName) ==
                android.app.AppOpsManager.MODE_ERRORED
        }.getOrDefault(false)
    }

    // --- Démarrage des services ---
    fun startRealtime(ctx: Context) {
        runCatching { ContextCompat.startForegroundService(ctx, Intent(ctx, ShieldService::class.java)) }
    }

    fun vpnPrepareIntent(ctx: Context): Intent? = VpnService.prepare(ctx)

    fun startFirewall(ctx: Context) {
        Prefs.setFirewallWanted(ctx, true)
        runCatching {
            ctx.startService(Intent(ctx, FirewallVpnService::class.java).setAction(FirewallVpnService.ACTION_START))
        }
    }

    fun stopFirewall(ctx: Context) {
        Prefs.setFirewallWanted(ctx, false)
        runCatching {
            ctx.startService(Intent(ctx, FirewallVpnService::class.java).setAction(FirewallVpnService.ACTION_STOP))
        }
    }
}
