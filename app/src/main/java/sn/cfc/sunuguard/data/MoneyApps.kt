package sn.cfc.sunuguard.data

import android.content.Context
import android.content.pm.ApplicationInfo

/**
 * Applications d'argent à protéger (mobile money, banques).
 * Détection par liste connue + mots-clés du nom affiché, pour couvrir les applis locales
 * sans dépendre d'un nom de paquet exact.
 */
object MoneyApps {

    private val knownPackages = setOf(
        "com.wave.personal",
        "com.wave.business",
        "com.orange.myorange.osn",
        "com.orange.orangemoney"
    )

    private val labelKeywords = listOf(
        "wave", "orange money", "max it", "maxit", "free money", "wizall", "yup", "kpay",
        "wari", "e-money", "emoney", "mobile money", "momo", "banque", "bank", "ecobank",
        "cbao", "sgbs", "uba", "bicis", "coris", "money", "wallet", "pay"
    )

    // Noms suspects quand ils sont portés par une appli installée hors magasin officiel.
    val impersonatedNames = listOf(
        "wave", "orange", "free money", "mise à jour", "mise a jour", "update", "système",
        "systeme", "system", "google", "play", "sécurité", "securite", "security", "service"
    )

    @Volatile private var cache: Set<String>? = null
    @Volatile private var cacheAt = 0L

    fun isMoneyApp(ctx: Context, pkg: String): Boolean = pkg in protectedPackages(ctx)

    fun protectedPackages(ctx: Context): Set<String> {
        val now = System.currentTimeMillis()
        cache?.let { if (now - cacheAt < 5 * 60_000) return it }
        val pm = ctx.packageManager
        val found = knownPackages.toMutableSet()
        runCatching {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(0).forEach { app ->
                if (app.packageName == ctx.packageName) return@forEach
                if ((app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                ) return@forEach
                val label = runCatching { pm.getApplicationLabel(app).toString().lowercase() }.getOrDefault("")
                val pkg = app.packageName.lowercase()
                if (labelKeywords.any { kw -> label.contains(kw) } || pkg.contains("wave") || pkg.contains("money")) {
                    found += app.packageName
                }
            }
        }
        cache = found
        cacheAt = now
        return found
    }

    fun invalidate() { cache = null }

    /** Paquet officiel connu (ne doit pas être signalé comme imitation). */
    fun isOfficial(pkg: String): Boolean = pkg in knownPackages
}
