package sn.cfc.sunuguard.forensic

import android.content.Context
import android.hardware.display.DisplayManager
import android.media.AudioManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import sn.cfc.sunuguard.audit.Finding
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.MoneyApps
import sn.cfc.sunuguard.data.Prefs

/**
 * « Ouvrir Wave en sécurité » : contrôle express juste avant d'ouvrir une appli d'argent.
 * Vérifie qu'aucune appli ne contrôle l'écran, que l'écran n'est pas diffusé, qu'aucun appel ne
 * guide l'utilisateur, que le débogage est coupé et qu'aucune appli dangereuse n'est installée.
 */
object SafeCheck {

    data class Item(val level: Finding.Level, val title: String, val detail: String, val pkg: String? = null)
    data class Result(val items: List<Item>) {
        val dangers get() = items.count { it.level == Finding.Level.DANGER }
        val warnings get() = items.count { it.level == Finding.Level.WARN }
        val clean get() = dangers == 0 && warnings == 0
    }

    const val WAVE = "com.wave.personal"

    /** Appli d'argent à ouvrir : Wave si présente, sinon la première appli d'argent installée. */
    fun defaultTarget(ctx: Context): String? {
        val pm = ctx.packageManager
        if (pm.getLaunchIntentForPackage(WAVE) != null) return WAVE
        return MoneyApps.protectedPackages(ctx).firstOrNull { pm.getLaunchIntentForPackage(it) != null }
    }

    fun run(ctx: Context): Result {
        val a = SecurityAuditor(ctx)
        val items = mutableListOf<Item>()
        val trusted = Prefs.trustedPackages(ctx)

        a.enabledThirdPartyAccessibility().filter { it != ctx.packageName && !a.isSystemPackage(it) }.forEach { p ->
            val label = a.labelOf(p)
            items += if (p in trusted) Item(Finding.Level.WARN, "« $label » peut contrôler l'écran",
                "Vous lui faites confiance, mais elle peut lire et toucher l'écran de Wave.", p)
            else Item(Finding.Level.DANGER, "« $label » contrôle l'écran",
                "Cette appli peut voir votre solde, lire vos codes et appuyer à votre place. Désactivez-la avant d'ouvrir Wave.", p)
        }

        runCatching {
            val dm = ctx.getSystemService(DisplayManager::class.java)
            val extra = dm.getDisplays(DisplayManager.DISPLAY_CATEGORY_PRESENTATION).size
            if (extra > 0 || dm.displays.size > 1) items += Item(Finding.Level.DANGER, "Écran partagé ou diffusé",
                "L'écran est envoyé vers un autre appareil (partage d'écran, diffusion). Arrêtez-le avant toute opération.")
        }

        runCatching {
            val am = ctx.getSystemService(AudioManager::class.java)
            if (am.mode == AudioManager.MODE_IN_CALL || am.mode == AudioManager.MODE_IN_COMMUNICATION)
                items += Item(Finding.Level.WARN, "Un appel est en cours",
                    "Personne de Wave ne vous demande d'ouvrir l'appli pendant un appel. Raccrochez si on vous guide.")
        }

        runCatching {
            if (Settings.Global.getInt(ctx.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1)
                items += Item(Finding.Level.WARN, "Débogage USB activé",
                    "Un ordinateur branché peut piloter le téléphone. Désactivez-le dans les options pour les développeurs.")
        }

        a.thirdPartyAdmins().forEach { p ->
            items += Item(Finding.Level.WARN, "« ${a.labelOf(p)} » est administrateur",
                "Elle peut verrouiller le téléphone ou empêcher sa propre suppression.", p)
        }

        runCatching { NotificationManagerCompat.getEnabledListenerPackages(ctx) }.getOrDefault(emptySet())
            .filter { it != ctx.packageName && !a.isSystemPackage(it) && !a.isFromTrustedStore(it) }
            .forEach { p ->
                items += Item(Finding.Level.WARN, "« ${a.labelOf(p)} » lit vos notifications",
                    "Installée hors magasin officiel, elle peut lire les codes reçus par SMS.", p)
            }

        runCatching { a.auditInstalledApps().first }.getOrDefault(emptyList())
            .filter { it.level == Finding.Level.DANGER }
            .forEach { f -> items += Item(Finding.Level.DANGER, f.title, f.detail, f.pkg) }

        return Result(items.distinctBy { it.title })
    }
}
