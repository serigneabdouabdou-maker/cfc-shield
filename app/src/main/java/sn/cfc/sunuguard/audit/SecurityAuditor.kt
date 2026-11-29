package sn.cfc.sunuguard.audit

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.provider.Telephony

/**
 * Un constat de sécurité : un élément observé et son niveau de gravité.
 */
data class Finding(
    val level: Level,
    val title: String,
    val detail: String
) {
    enum class Level { INFO, WARN, DANGER }
}

/**
 * SecurityAuditor : lit l'état de sécurité du téléphone en lecture seule.
 * Il ne modifie rien. Il sert à repérer les signaux d'une application malveillante
 * de type cheval de Troie bancaire (comme celui étudié dans l'affaire Wave).
 */
class SecurityAuditor(private val context: Context) {

    // Applications d'argent connues (à compléter selon le marché local).
    private val moneyApps = setOf(
        "com.wave.personal",
        "com.wave.business",
        "com.orange.myorange.osn",
        "com.orange.orangemoney",
        "com.freemoney.app"
    )

    // Sources d'installation considérées comme fiables.
    private val trustedInstallers = setOf(
        "com.android.vending",        // Google Play
        "com.transsnet.store",        // Palmstore (Tecno/Infinix/Itel)
        "com.sec.android.app.samsungapps"
    )

    fun runFullAudit(): List<Finding> {
        val findings = mutableListOf<Finding>()
        findings += auditAccessibilityServices()
        findings += auditDeviceAdmins()
        findings += auditDefaultSmsApp()
        findings += auditInstalledApps()
        if (findings.none { it.level != Finding.Level.INFO }) {
            findings.add(0, Finding(Finding.Level.INFO, "Aucun signal d'alerte", "Aucune menace évidente détectée lors de ce scan."))
        }
        return findings
    }

    /** Services d'accessibilité activés : la permission clé détournée par les malwares. */
    fun auditAccessibilityServices(): List<Finding> {
        val raw = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: ""
        if (raw.isBlank()) {
            return listOf(Finding(Finding.Level.INFO, "Accessibilité", "Aucun service d'accessibilité activé."))
        }
        return raw.split(':').filter { it.isNotBlank() }.map { component ->
            val pkg = component.substringBefore('/')
            val isOurs = pkg == context.packageName
            val isSystem = isSystemPackage(pkg)
            when {
                isOurs -> Finding(Finding.Level.INFO, "Accessibilité : SunuGuard", "Notre protection est active.")
                isSystem -> Finding(Finding.Level.INFO, "Accessibilité : système", "Service système : $pkg")
                else -> Finding(
                    Finding.Level.DANGER,
                    "Accessibilité d'une appli tierce",
                    "$pkg contrôle l'écran. Signal majeur si vous ne l'avez pas activé volontairement."
                )
            }
        }
    }

    /** Administrateurs de l'appareil : utilisés par les malwares pour bloquer leur désinstallation. */
    fun auditDeviceAdmins(): List<Finding> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            ?: return emptyList()
        val admins = dpm.activeAdmins ?: return listOf(
            Finding(Finding.Level.INFO, "Administrateurs", "Aucun administrateur de l'appareil actif.")
        )
        if (admins.isEmpty()) {
            return listOf(Finding(Finding.Level.INFO, "Administrateurs", "Aucun administrateur de l'appareil actif."))
        }
        return admins.map { comp ->
            val pkg = comp.packageName
            if (isSystemPackage(pkg)) {
                Finding(Finding.Level.INFO, "Administrateur système", pkg)
            } else {
                Finding(
                    Finding.Level.WARN,
                    "Administrateur tiers",
                    "$pkg est administrateur de l'appareil. Vérifiez : les malwares l'utilisent pour empêcher leur suppression."
                )
            }
        }
    }

    fun auditDefaultSmsApp(): List<Finding> {
        val pkg = Telephony.Sms.getDefaultSmsPackage(context) ?: return emptyList()
        return listOf(Finding(Finding.Level.INFO, "Appli SMS par défaut", pkg))
    }

    /** Scanne les applications tierces et signale les combinaisons suspectes. */
    fun auditInstalledApps(): List<Finding> {
        val pm = context.packageManager
        val findings = mutableListOf<Finding>()
        val packages: List<PackageInfo> = try {
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        } catch (e: Exception) {
            return listOf(Finding(Finding.Level.WARN, "Scan des applis", "Impossible de lister les applications : ${e.message}"))
        }

        for (info in packages) {
            val app = info.applicationInfo ?: continue
            if (isSystemApp(app)) continue
            val pkg = info.packageName
            if (pkg == context.packageName) continue

            val perms = info.requestedPermissions?.toSet() ?: emptySet()
            val readsSms = perms.any { it == "android.permission.READ_SMS" || it == "android.permission.RECEIVE_SMS" }
            val canOverlay = perms.contains("android.permission.SYSTEM_ALERT_WINDOW")
            val sideloaded = !trustedInstallers.contains(installerOf(pkg))
            val hiddenIcon = pm.getLaunchIntentForPackage(pkg) == null

            val reasons = mutableListOf<String>()
            if (sideloaded) reasons += "installée hors magasin officiel"
            if (readsSms) reasons += "lit les SMS"
            if (canOverlay) reasons += "peut s'afficher par-dessus"
            if (hiddenIcon) reasons += "sans icône visible"

            // Signature forte d'un cheval de Troie bancaire.
            val bankingSignature = sideloaded && readsSms && (canOverlay || hiddenIcon)

            val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(pkg)
            when {
                bankingSignature -> findings += Finding(
                    Finding.Level.DANGER,
                    "Application très suspecte : $label",
                    "$pkg — ${reasons.joinToString(", ")}. Combinaison typique d'un cheval de Troie bancaire."
                )
                reasons.size >= 2 -> findings += Finding(
                    Finding.Level.WARN,
                    "Application à vérifier : $label",
                    "$pkg — ${reasons.joinToString(", ")}."
                )
            }
        }
        if (findings.isEmpty()) {
            findings += Finding(Finding.Level.INFO, "Scan des applis", "Aucune application tierce suspecte détectée.")
        }
        return findings
    }

    private fun installerOf(pkg: String): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            context.packageManager.getInstallSourceInfo(pkg).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getInstallerPackageName(pkg)
        }
    } catch (e: Exception) {
        null
    }

    private fun isSystemApp(app: ApplicationInfo): Boolean =
        (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

    private fun isSystemPackage(pkg: String): Boolean = try {
        isSystemApp(context.packageManager.getApplicationInfo(pkg, 0))
    } catch (e: Exception) {
        false
    }
}
