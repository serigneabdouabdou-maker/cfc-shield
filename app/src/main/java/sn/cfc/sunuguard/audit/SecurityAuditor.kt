package sn.cfc.sunuguard.audit

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.provider.Telephony
import androidx.core.app.NotificationManagerCompat
import sn.cfc.sunuguard.data.MoneyApps
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ScamDatabase
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Locale

/** Un constat de sécurité. [pkg] permet de proposer des actions (désinstaller, infos). */
data class Finding(
    val level: Level,
    val category: Category,
    val title: String,
    val detail: String,
    val pkg: String? = null
) {
    enum class Level { INFO, WARN, DANGER }
    enum class Category { CONTROL, APPS, MESSAGES, SYSTEM }
}

data class AuditReport(val findings: List<Finding>, val score: Int, val appsScanned: Int) {
    val dangers: Int get() = findings.count { it.level == Finding.Level.DANGER }
    val warnings: Int get() = findings.count { it.level == Finding.Level.WARN }
}

/**
 * Analyse du téléphone en LECTURE SEULE. Ne modifie rien.
 * Recherche les signaux d'un cheval de Troie bancaire / logiciel espion :
 * contrôle de l'écran, lecture des SMS et notifications (codes OTP), applis déguisées,
 * installations hors magasin, administrateurs, indicateurs connus (paquet, empreinte).
 */
class SecurityAuditor(private val context: Context) {

    private val pm: PackageManager = context.packageManager

    private val trustedInstallers = setOf(
        "com.android.vending",                 // Google Play
        "com.sec.android.app.samsungapps",     // Galaxy Store
        "com.transsnet.store",                 // Palm Store (Tecno/Infinix/itel)
        "com.huawei.appmarket",
        "com.xiaomi.market",
        "com.heytap.market", "com.oppo.market"
    )

    private val knownSmsApps = setOf(
        "com.google.android.apps.messaging",
        "com.samsung.android.messaging",
        "com.android.mms",
        "com.transsion.message"
    )

    fun runFullAudit(): AuditReport {
        ScamDatabase.ensureLoaded(context)
        val findings = mutableListOf<Finding>()
        findings += auditAccessibilityServices()
        findings += auditNotificationListeners()
        findings += auditDefaultSmsApp()
        findings += auditDeviceAdmins()
        val (appFindings, scanned) = auditInstalledApps()
        findings += appFindings
        findings += auditSystem()

        val dangers = findings.count { it.level == Finding.Level.DANGER }
        val warns = findings.count { it.level == Finding.Level.WARN }
        val score = (100 - dangers * 25 - warns * 6).coerceIn(0, 100)
        Prefs.saveScan(context, score)
        val sorted = findings.sortedBy {
            when (it.level) {
                Finding.Level.DANGER -> 0
                Finding.Level.WARN -> 1
                Finding.Level.INFO -> 2
            }
        }
        return AuditReport(sorted, score, scanned)
    }

    // ---------------------------------------------------------------- contrôle de l'écran

    /** Paquets tiers ayant un service d'accessibilité ACTIVÉ (hors CFC-Shield et système). */
    fun enabledThirdPartyAccessibility(): List<String> {
        val raw = Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            ?: return emptyList()
        return raw.split(':').filter { it.isNotBlank() }
            .map { ComponentName.unflattenFromString(it)?.packageName ?: it.substringBefore('/') }
            .filter { it != context.packageName && !isSystemPackage(it) }
            .distinct()
    }

    fun auditAccessibilityServices(): List<Finding> {
        val third = enabledThirdPartyAccessibility()
        if (third.isEmpty()) {
            return listOf(
                Finding(Finding.Level.INFO, Finding.Category.CONTROL,
                    "Contrôle de l'écran", "Aucune application tierce ne contrôle l'écran.")
            )
        }
        val trusted = Prefs.trustedPackages(context)
        return third.map { pkg ->
            val label = labelOf(pkg)
            val sideloaded = !isFromTrustedStore(pkg)
            when {
                pkg in trusted -> Finding(Finding.Level.INFO, Finding.Category.CONTROL,
                    "Accessibilité approuvée : $label", "$pkg — vous avez déclaré faire confiance à cette appli.", pkg)
                sideloaded -> Finding(Finding.Level.DANGER, Finding.Category.CONTROL,
                    "Contrôle de l'écran par $label",
                    "$pkg a l'accessibilité ET a été installée hors magasin officiel. Elle peut lire l'écran, " +
                        "taper à votre place et valider des paiements. C'est le mode opératoire du vol Wave.", pkg)
                else -> Finding(Finding.Level.WARN, Finding.Category.CONTROL,
                    "Accessibilité active : $label",
                    "$pkg peut contrôler l'écran. Gardez-la seulement si vous l'avez activée vous-même.", pkg)
            }
        }
    }

    // ---------------------------------------------------------------- SMS / notifications (codes OTP)

    fun auditNotificationListeners(): List<Finding> {
        val listeners = runCatching { NotificationManagerCompat.getEnabledListenerPackages(context) }
            .getOrDefault(emptySet())
            .filter { it != context.packageName && !isSystemPackage(it) }
        return listeners.map { pkg ->
            val sideloaded = !isFromTrustedStore(pkg)
            Finding(
                if (sideloaded) Finding.Level.DANGER else Finding.Level.WARN,
                Finding.Category.MESSAGES,
                "Lit vos notifications : ${labelOf(pkg)}",
                "$pkg lit toutes vos notifications, y compris les codes de confirmation Wave/banque." +
                    (if (sideloaded) " Installée hors magasin officiel : très suspect." else ""),
                pkg
            )
        }
    }

    fun auditDefaultSmsApp(): List<Finding> {
        val pkg = Telephony.Sms.getDefaultSmsPackage(context) ?: return emptyList()
        return if (pkg in knownSmsApps || isSystemPackage(pkg)) {
            listOf(Finding(Finding.Level.INFO, Finding.Category.MESSAGES, "Appli SMS par défaut", labelOf(pkg)))
        } else {
            listOf(
                Finding(Finding.Level.DANGER, Finding.Category.MESSAGES,
                    "Appli SMS par défaut inhabituelle : ${labelOf(pkg)}",
                    "$pkg reçoit tous vos SMS en premier (codes OTP). Les chevaux de Troie bancaires prennent cette place.", pkg)
            )
        }
    }

    fun auditDeviceAdmins(): List<Finding> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager ?: return emptyList()
        val admins = dpm.activeAdmins.orEmpty()
        return admins.filter { !isSystemPackage(it.packageName) }.map { comp ->
            val pkg = comp.packageName
            Finding(
                if (isFromTrustedStore(pkg)) Finding.Level.WARN else Finding.Level.DANGER,
                Finding.Category.CONTROL,
                "Administrateur de l'appareil : ${labelOf(pkg)}",
                "$pkg peut verrouiller le téléphone et empêcher sa propre désinstallation.", pkg
            )
        }
    }

    fun thirdPartyAdmins(): Set<String> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager ?: return emptySet()
        return dpm.activeAdmins.orEmpty().map { it.packageName }.filter { !isSystemPackage(it) }.toSet()
    }

    // ---------------------------------------------------------------- applications

    fun auditInstalledApps(): Pair<List<Finding>, Int> {
        val packages: List<PackageInfo> = try {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        } catch (e: Exception) {
            return listOf(
                Finding(Finding.Level.WARN, Finding.Category.APPS, "Scan des applis",
                    "Impossible de lister les applications : ${e.message}")
            ) to 0
        }
        val declaresAccessibility = packagesDeclaringAccessibility()
        val findings = mutableListOf<Finding>()
        var scanned = 0
        for (info in packages) {
            val app = info.applicationInfo ?: continue
            if (isSystemApp(app) || info.packageName == context.packageName) continue
            scanned++
            analyze(info, declaresAccessibility)?.let { findings += it }
        }
        if (findings.isEmpty()) {
            findings += Finding(Finding.Level.INFO, Finding.Category.APPS, "Applications",
                "$scanned applications analysées : aucune ne présente de signature malveillante.")
        }
        return findings to scanned
    }

    /** Analyse une seule application (utilisé en temps réel à chaque installation). */
    fun analyzePackage(pkg: String): Finding? {
        ScamDatabase.ensureLoaded(context)
        val info = try {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
        } catch (e: Exception) {
            return null
        }
        val app = info.applicationInfo ?: return null
        if (isSystemApp(app)) return null
        return analyze(info, packagesDeclaringAccessibility())
    }

    private fun analyze(info: PackageInfo, declaresAccessibility: Set<String>): Finding? {
        val pkg = info.packageName
        if (pkg in Prefs.trustedPackages(context)) return null
        val app = info.applicationInfo ?: return null
        val label = labelOf(pkg)
        val perms = info.requestedPermissions?.toSet() ?: emptySet()
        val sideloaded = !isFromTrustedStore(pkg)

        val reasons = mutableListOf<String>()
        var points = 0

        if (ScamDatabase.isBadPackage(pkg)) { points += 10; reasons += "paquet malveillant connu" }
        sn.cfc.sunuguard.data.StalkerwareDb.ensureLoaded(context)
        val tracker = sn.cfc.sunuguard.data.StalkerwareDb.byPackage(pkg)
            ?: sn.cfc.sunuguard.privacy.PrivacyAuditor(context).certMatch(pkg)
        if (tracker != null) {
            points += if (tracker.isStalkerware) 10 else 5
            reasons += (if (tracker.isStalkerware) "logiciel de traque connu" else "logiciel de surveillance") + " : ${tracker.name}"
        }
        if (sideloaded) {
            val src = app.sourceDir
            if (src != null && ScamDatabase.isBadApkHash(sha256(src))) {
                points += 10; reasons += "empreinte d'un malware connu"
            }
            points += 2; reasons += "installée hors magasin officiel"
        }
        if ("android.permission.READ_SMS" in perms || "android.permission.RECEIVE_SMS" in perms) {
            points += 2; reasons += "lit les SMS"
        }
        if (pkg in declaresAccessibility) { points += 2; reasons += "peut demander le contrôle de l'écran" }
        if ("android.permission.SYSTEM_ALERT_WINDOW" in perms) { points += 1; reasons += "peut s'afficher par-dessus" }
        if (sideloaded && "android.permission.REQUEST_INSTALL_PACKAGES" in perms) {
            points += 1; reasons += "peut installer d'autres applis"
        }
        if (pm.getLaunchIntentForPackage(pkg) == null) { points += 2; reasons += "icône cachée" }
        if (looksRandom(pkg)) { points += 2; reasons += "nom de paquet aléatoire" }

        val lower = label.lowercase()
        val impersonation = sideloaded && !MoneyApps.isOfficial(pkg) &&
            MoneyApps.impersonatedNames.any { lower.contains(it) }
        if (impersonation) { points += 4; reasons += "se fait passer pour « $label »" }

        return when {
            points >= 7 -> Finding(Finding.Level.DANGER, Finding.Category.APPS,
                "Application dangereuse : $label",
                reasons.joinToString(" · ") + ". Signature typique d'un cheval de Troie bancaire. Désinstallez-la.", pkg)
            points >= 4 -> Finding(Finding.Level.WARN, Finding.Category.APPS,
                "Application à vérifier : $label", reasons.joinToString(" · ") + ".", pkg)
            else -> null
        }
    }

    // ---------------------------------------------------------------- système

    fun auditSystem(): List<Finding> {
        val out = mutableListOf<Finding>()
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        if (km != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !km.isDeviceSecure) {
            out += Finding(Finding.Level.WARN, Finding.Category.SYSTEM, "Aucun verrouillage d'écran",
                "Sans code ni empreinte, n'importe qui peut ouvrir vos applis d'argent.")
        }
        val adb = runCatching { Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) }.getOrDefault(0)
        if (adb == 1) {
            out += Finding(Finding.Level.WARN, Finding.Category.SYSTEM, "Débogage USB activé",
                "Désactivez-le hors du laboratoire : il permet d'installer des applis depuis un ordinateur.")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val patch = Build.VERSION.SECURITY_PATCH
            val date = runCatching { SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(patch) }.getOrNull()
            if (date != null) {
                val ageDays = (System.currentTimeMillis() - date.time) / 86_400_000L
                out += if (ageDays > 365) {
                    Finding(Finding.Level.WARN, Finding.Category.SYSTEM, "Correctifs de sécurité anciens",
                        "Dernier correctif Android : $patch (plus d'un an). Faites les mises à jour officielles.")
                } else {
                    Finding(Finding.Level.INFO, Finding.Category.SYSTEM, "Correctifs de sécurité", "Dernier correctif : $patch")
                }
            }
        }
        return out
    }

    // ---------------------------------------------------------------- utilitaires

    private fun packagesDeclaringAccessibility(): Set<String> = runCatching {
        @Suppress("DEPRECATION")
        pm.queryIntentServices(Intent("android.accessibilityservice.AccessibilityService"), PackageManager.GET_META_DATA)
            .mapNotNull { it.serviceInfo?.packageName }.toSet()
    }.getOrDefault(emptySet())

    /** Ex. com.s3e4.htzg.lpwa : segments courts, peu de voyelles, chiffres mélangés. */
    private fun looksRandom(pkg: String): Boolean {
        val parts = pkg.split('.').drop(1).filter { it.isNotEmpty() }
        if (parts.size < 2) return false
        val weird = parts.count { p ->
            val vowels = p.count { it in "aeiouy" }
            val digitsMixed = p.any { it.isDigit() } && p.any { it.isLetter() }
            p.length in 3..6 && (vowels <= 1 || digitsMixed)
        }
        return weird >= 2 && weird >= parts.size - 1
    }

    private fun sha256(path: String): String? = runCatching {
        val f = File(path)
        if (!f.exists() || f.length() > 150L * 1024 * 1024) return@runCatching null
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(f).use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        md.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    fun isFromTrustedStore(pkg: String): Boolean = installerOf(pkg) in trustedInstallers

    private fun installerOf(pkg: String): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(pkg).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(pkg)
        }
    } catch (e: Exception) {
        null
    }

    fun labelOf(pkg: String): String = runCatching {
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    private fun isSystemApp(app: ApplicationInfo): Boolean =
        (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

    fun isSystemPackage(pkg: String): Boolean = try {
        isSystemApp(pm.getApplicationInfo(pkg, 0))
    } catch (e: Exception) {
        false
    }
}
