package sn.cfc.sunuguard.forensic

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import sn.cfc.sunuguard.audit.Finding
import java.io.File

/**
 * Contrôle d'intégrité du téléphone : système modifié (root), démarrage non vérifié,
 * chargeur d'amorçage déverrouillé, options de développement, débogage USB, verrouillage,
 * chiffrement, émulateur. Lecture seule.
 */
object Integrity {

    data class Result(val findings: List<Finding>, val bootState: String?, val rooted: Boolean)

    private val suPaths = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/sd/xbin/su",
        "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su", "/system/app/Superuser.apk"
    )
    private val rootApps = listOf(
        "com.topjohnwu.magisk", "io.github.huskydg.magisk", "io.github.vvb2060.magisk", "me.weishu.kernelsu",
        "com.koushikdutta.superuser", "eu.chainfire.supersu", "com.noshufou.android.su", "me.bmax.apatch"
    )

    fun prop(name: String): String? = runCatching {
        val p = Runtime.getRuntime().exec(arrayOf("getprop", name))
        p.inputStream.bufferedReader().use { it.readText().trim() }.ifEmpty { null }
    }.getOrNull()

    fun check(ctx: Context): Result {
        val out = mutableListOf<Finding>()
        val pm = ctx.packageManager

        // Root
        val suFound = suPaths.any { runCatching { File(it).exists() }.getOrDefault(false) }
        val rootApp = rootApps.firstOrNull { runCatching { pm.getPackageInfo(it, 0); true }.getOrDefault(false) }
        val testKeys = Build.TAGS?.contains("test-keys") == true
        val rooted = suFound || rootApp != null
        if (rooted) {
            out += Finding(Finding.Level.DANGER, Finding.Category.SYSTEM, "Téléphone rooté",
                "Le système a été modifié (" + listOfNotNull(if (suFound) "binaire su présent" else null,
                    rootApp?.let { "appli $it" }).joinToString(", ") +
                    "). Une appli malveillante peut alors tout contrôler, y compris contourner CFC-Shield.")
        }
        if (testKeys) out += Finding(Finding.Level.WARN, Finding.Category.SYSTEM, "Système signé avec des clés de test",
            "Le micrologiciel n'est pas une version officielle signée par le fabricant.")

        // Démarrage vérifié et chargeur d'amorçage
        val boot = prop("ro.boot.verifiedbootstate")
        when (boot) {
            "green" -> out += Finding(Finding.Level.INFO, Finding.Category.SYSTEM, "Démarrage vérifié",
                "État « green » : système d'origine, non modifié.")
            "yellow", "orange" -> out += Finding(Finding.Level.DANGER, Finding.Category.SYSTEM, "Démarrage non vérifié ($boot)",
                "Le chargeur d'amorçage est déverrouillé ou le système a été remplacé.")
            "red" -> out += Finding(Finding.Level.DANGER, Finding.Category.SYSTEM, "Démarrage en échec de vérification",
                "Le système ne passe pas la vérification du fabricant.")
        }
        val locked = prop("ro.boot.flash.locked") ?: prop("ro.boot.vbmeta.device_state")
        if (locked == "0" || locked == "unlocked") out += Finding(Finding.Level.WARN, Finding.Category.SYSTEM,
            "Chargeur d'amorçage déverrouillé", "Quelqu'un avec le téléphone en main peut installer un système modifié.")

        // Options de développement / débogage
        val dev = runCatching { Settings.Global.getInt(ctx.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) }.getOrDefault(0)
        val adb = runCatching { Settings.Global.getInt(ctx.contentResolver, Settings.Global.ADB_ENABLED, 0) }.getOrDefault(0)
        val wifiAdb = runCatching { Settings.Global.getInt(ctx.contentResolver, "adb_wifi_enabled", 0) }.getOrDefault(0)
        if (wifiAdb == 1) out += Finding(Finding.Level.DANGER, Finding.Category.SYSTEM, "Débogage sans fil activé",
            "Le téléphone accepte des commandes à distance par le Wi-Fi : c'est une technique utilisée par le malware « TV Pro ».")
        if (adb == 1) out += Finding(Finding.Level.WARN, Finding.Category.SYSTEM, "Débogage USB activé",
            "À désactiver hors laboratoire : il permet d'installer des applis depuis un ordinateur.")
        else if (dev == 1) out += Finding(Finding.Level.INFO, Finding.Category.SYSTEM, "Options de développement activées",
            "Sans danger seules, mais à désactiver si vous ne les utilisez pas.")

        // Verrouillage et chiffrement
        val km = ctx.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        if (km != null && !km.isDeviceSecure) out += Finding(Finding.Level.WARN, Finding.Category.SYSTEM,
            "Aucun verrouillage d'écran", "Sans code ni empreinte, n'importe qui peut ouvrir vos applis d'argent.")
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val enc = dpm?.storageEncryptionStatus
        if (enc == DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE || enc == DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED) {
            out += Finding(Finding.Level.WARN, Finding.Category.SYSTEM, "Stockage non chiffré",
                "En cas de vol, les données du téléphone peuvent être lues.")
        }

        // Émulateur (utile en laboratoire)
        val emulator = Build.FINGERPRINT.startsWith("generic") || Build.HARDWARE.contains("goldfish") ||
            Build.HARDWARE.contains("ranchu") || Build.MODEL.contains("Emulator") || Build.PRODUCT.contains("sdk")
        if (emulator) out += Finding(Finding.Level.INFO, Finding.Category.SYSTEM, "Émulateur détecté",
            "CFC-Shield tourne dans un téléphone virtuel (environnement de laboratoire).")

        // Correctifs
        val patch = Build.VERSION.SECURITY_PATCH
        val age = runCatching {
            (System.currentTimeMillis() - java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).parse(patch)!!.time) / 86_400_000L
        }.getOrNull()
        if (age != null) out += if (age > 365) Finding(Finding.Level.WARN, Finding.Category.SYSTEM, "Correctifs de sécurité anciens",
            "Dernier correctif : $patch (plus d'un an). Faites les mises à jour officielles.")
        else Finding(Finding.Level.INFO, Finding.Category.SYSTEM, "Correctifs de sécurité", "Dernier correctif : $patch")

        return Result(out, boot, rooted)
    }
}
