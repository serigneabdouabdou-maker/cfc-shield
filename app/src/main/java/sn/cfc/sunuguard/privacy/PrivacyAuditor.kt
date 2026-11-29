package sn.cfc.sunuguard.privacy

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import sn.cfc.sunuguard.audit.Finding
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.StalkerwareDb
import java.security.MessageDigest

/** Une application et ce qu'elle peut faire contre votre vie privée. */
data class PrivacyApp(
    val pkg: String,
    val label: String,
    val mic: Boolean,
    val location: Boolean,
    val backgroundLocation: Boolean,
    val camera: Boolean,
    val sms: Boolean,
    val callLog: Boolean,
    val sideloaded: Boolean,
    val hiddenIcon: Boolean,
    val stalkerware: StalkerwareDb.Entry?
)

data class PrivacyReport(val findings: List<Finding>, val apps: List<PrivacyApp>) {
    val micApps get() = apps.filter { it.mic }
    val locationApps get() = apps.filter { it.location }
    val trackers get() = apps.filter { it.stalkerware != null }
}

/**
 * Anti-traque / anti-écoute (analyse) :
 *  - logiciels de traque connus (nom de paquet ET certificat de signature, même renommés)
 *  - applis qui ont réellement reçu le micro, la position (y compris en arrière-plan), l'appareil photo,
 *    les SMS ou le journal d'appels — signalées si elles sont cachées ou installées hors magasin.
 */
class PrivacyAuditor(private val ctx: Context) {
    private val pm = ctx.packageManager
    private val auditor = SecurityAuditor(ctx)

    fun run(): PrivacyReport {
        StalkerwareDb.ensureLoaded(ctx)
        val apps = mutableListOf<PrivacyApp>()
        val findings = mutableListOf<Finding>()
        @Suppress("DEPRECATION")
        val list: List<PackageInfo> = runCatching { pm.getInstalledPackages(PackageManager.GET_PERMISSIONS) }.getOrDefault(emptyList())
        for (info in list) {
            val app = info.applicationInfo ?: continue
            if (info.packageName == ctx.packageName) continue
            val system = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            val granted = grantedPermissions(info)
            val stalker = StalkerwareDb.byPackage(info.packageName) ?: certMatch(info.packageName)
            if (system && stalker == null) continue
            val pa = PrivacyApp(
                pkg = info.packageName,
                label = auditor.labelOf(info.packageName),
                mic = "android.permission.RECORD_AUDIO" in granted,
                location = "android.permission.ACCESS_FINE_LOCATION" in granted || "android.permission.ACCESS_COARSE_LOCATION" in granted,
                backgroundLocation = "android.permission.ACCESS_BACKGROUND_LOCATION" in granted,
                camera = "android.permission.CAMERA" in granted,
                sms = "android.permission.READ_SMS" in granted || "android.permission.RECEIVE_SMS" in granted,
                callLog = "android.permission.READ_CALL_LOG" in granted,
                sideloaded = !auditor.isFromTrustedStore(info.packageName),
                hiddenIcon = pm.getLaunchIntentForPackage(info.packageName) == null,
                stalkerware = stalker
            )
            if (pa.mic || pa.location || pa.camera || pa.sms || pa.callLog || stalker != null) apps += pa

            when {
                stalker != null -> findings += Finding(
                    if (stalker.isStalkerware) Finding.Level.DANGER else Finding.Level.WARN, Finding.Category.CONTROL,
                    (if (stalker.isStalkerware) "Logiciel de traque : " else "Logiciel de surveillance : ") + pa.label,
                    "${pa.pkg} correspond à « ${stalker.name} » (base Echap). Il peut transmettre votre position, " +
                        "vos messages, vos appels ou votre micro à une autre personne.", pa.pkg
                )
                pa.sideloaded && pa.hiddenIcon && (pa.backgroundLocation || pa.mic) -> findings += Finding(
                    Finding.Level.DANGER, Finding.Category.CONTROL, "Espion caché possible : ${pa.label}",
                    "${pa.pkg} n'a pas d'icône, vient d'en dehors du magasin officiel et a accès " +
                        listOfNotNull(if (pa.backgroundLocation) "à votre position en permanence" else null,
                            if (pa.mic) "au micro" else null).joinToString(" et ") + ".", pa.pkg
                )
                pa.sideloaded && pa.backgroundLocation -> findings += Finding(
                    Finding.Level.WARN, Finding.Category.CONTROL, "Suit votre position en permanence : ${pa.label}",
                    "${pa.pkg} (hors magasin officiel) peut connaître votre position même fermée.", pa.pkg
                )
            }
        }
        if (findings.isEmpty()) findings += Finding(Finding.Level.INFO, Finding.Category.CONTROL, "Aucun logiciel de traque",
            "${StalkerwareDb.counts().first} logiciels de traque connus recherchés : aucun trouvé.")
        val sorted = apps.sortedWith(compareByDescending<PrivacyApp> { it.stalkerware != null }
            .thenByDescending { it.sideloaded }.thenByDescending { it.backgroundLocation }.thenBy { it.label.lowercase() })
        return PrivacyReport(findings, sorted)
    }

    private fun grantedPermissions(info: PackageInfo): Set<String> {
        val req = info.requestedPermissions ?: return emptySet()
        val flags = info.requestedPermissionsFlags ?: return emptySet()
        return req.indices.filter { flags[it] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }.map { req[it] }.toSet()
    }

    /** Recherche par certificat de signature (SHA-1), qui trahit un stalkerware même renommé. */
    fun certMatch(pkg: String): StalkerwareDb.Entry? = runCatching {
        val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures
        }
        sigs?.firstNotNullOfOrNull { s ->
            val sha1 = MessageDigest.getInstance("SHA-1").digest(s.toByteArray()).joinToString("") { "%02X".format(it) }
            StalkerwareDb.byCertSha1(sha1)
        }
    }.getOrNull()
}
