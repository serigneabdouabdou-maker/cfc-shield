package sn.cfc.sunuguard.net

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings

/**
 * « DNS privé » d'Android (Android 9+).
 *
 * - Désactivé ou Automatique : les requêtes DNS passent par le pare-feu CFC (en automatique, Android essaie
 *   le chiffrement vers le serveur du réseau ; ce serveur, c'est le pare-feu, qui répond en clair : rien n'échappe).
 * - Nom d'hôte précis (ex. dns.google, one.one.one.one) : Android envoie TOUT le DNS chiffré directement à ce
 *   fournisseur, en dehors du pare-feu. Le filtrage CFC ne voit plus rien. C'est ce mode qu'on signale.
 *
 * Android ne permet pas à une appli de changer ce réglage : on peut seulement le détecter et guider l'utilisateur.
 */
object PrivateDns {

    /** Nom du fournisseur imposé (mode strict), ou null si le pare-feu voit bien les requêtes. */
    fun strictProvider(ctx: Context): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
        val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return null
        @Suppress("DEPRECATION")
        val networks = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
        for (n in networks) {
            val caps = runCatching { cm.getNetworkCapabilities(n) }.getOrNull() ?: continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val name = runCatching { cm.getLinkProperties(n)?.privateDnsServerName }.getOrNull()
            if (!name.isNullOrBlank()) return name
        }
        // Repli : réglage global (lisible sur la plupart des téléphones).
        return runCatching {
            val mode = Settings.Global.getString(ctx.contentResolver, "private_dns_mode")
            if (mode == "hostname") Settings.Global.getString(ctx.contentResolver, "private_dns_specifier")?.ifBlank { null } ?: "fournisseur précis"
            else null
        }.getOrNull()
    }

    /** Ouvre les réglages réseau (Android ne propose pas d'accès direct garanti à l'écran « DNS privé »). */
    fun settingsIntent(): Intent =
        Intent("android.settings.PRIVATE_DNS_SETTINGS").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    fun fallbackIntent(): Intent =
        Intent(Settings.ACTION_WIRELESS_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    fun openSettings(ctx: Context) {
        val ok = runCatching { ctx.startActivity(settingsIntent()) }.isSuccess
        if (!ok) runCatching { ctx.startActivity(fallbackIntent()) }
    }

    @Volatile private var lastWarning = 0L

    /** Prévient (journal + notification, au plus une fois par jour) si le pare-feu est contourné. */
    fun warnIfStrict(ctx: Context) {
        val provider = strictProvider(ctx) ?: return
        val now = System.currentTimeMillis()
        if (now - lastWarning < 24 * 3600_000L) return
        lastWarning = now
        sn.cfc.sunuguard.data.EventLog.add(ctx, sn.cfc.sunuguard.data.ShieldEvent.Kind.NETWORK,
            sn.cfc.sunuguard.data.ShieldEvent.Severity.WARN, "Pare-feu contourné par le DNS privé",
            "Android envoie le DNS directement à $provider. $HELP")
        sn.cfc.sunuguard.Notifier.info(ctx, 7802, "Le pare-feu ne voit pas vos connexions",
            "« DNS privé » est réglé sur $provider. Mettez-le sur Automatique pour que CFC-Shield bloque les sites dangereux.")
    }

    const val HELP = "Réglages > Connexions (ou Réseau et Internet) > Autres paramètres > DNS privé > « Automatique » ou « Désactivé »."
}
