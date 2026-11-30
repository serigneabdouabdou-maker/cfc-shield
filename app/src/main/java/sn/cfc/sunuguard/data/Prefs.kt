package sn.cfc.sunuguard.data

import android.content.Context
import android.content.SharedPreferences

/** Réglages de l'utilisateur et état mémorisé de la surveillance. */
object Prefs {
    private const val NAME = "cfc_shield_prefs"

    private fun sp(ctx: Context): SharedPreferences =
        ctx.applicationContext.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    // --- Filtre d'appels ---
    fun blockHidden(ctx: Context) = sp(ctx).getBoolean("block_hidden", false)
    fun setBlockHidden(ctx: Context, v: Boolean) = sp(ctx).edit().putBoolean("block_hidden", v).apply()

    fun warnInternational(ctx: Context) = sp(ctx).getBoolean("warn_intl", true)
    fun setWarnInternational(ctx: Context, v: Boolean) = sp(ctx).edit().putBoolean("warn_intl", v).apply()

    fun blockInternational(ctx: Context) = sp(ctx).getBoolean("block_intl", false)
    fun setBlockInternational(ctx: Context, v: Boolean) = sp(ctx).edit().putBoolean("block_intl", v).apply()

    // --- Pare-feu ---
    fun firewallWanted(ctx: Context) = sp(ctx).getBoolean("fw_wanted", false)
    fun setFirewallWanted(ctx: Context, v: Boolean) = sp(ctx).edit().putBoolean("fw_wanted", v).apply()

    fun blockedDnsCount(ctx: Context) = sp(ctx).getInt("dns_blocked", 0)
    fun incBlockedDns(ctx: Context) {
        val p = sp(ctx); p.edit().putInt("dns_blocked", p.getInt("dns_blocked", 0) + 1).apply()
    }

    fun blockedCallsCount(ctx: Context) = sp(ctx).getInt("calls_blocked", 0)
    fun incBlockedCalls(ctx: Context) {
        val p = sp(ctx); p.edit().putInt("calls_blocked", p.getInt("calls_blocked", 0) + 1).apply()
    }

    // --- Applications auxquelles l'utilisateur fait confiance (accessibilité légitime) ---
    fun trustedPackages(ctx: Context): Set<String> = sp(ctx).getStringSet("trusted", emptySet())?.toSet() ?: emptySet()
    fun trust(ctx: Context, pkg: String) {
        sp(ctx).edit().putStringSet("trusted", trustedPackages(ctx) + pkg).apply()
    }
    fun untrust(ctx: Context, pkg: String) {
        sp(ctx).edit().putStringSet("trusted", trustedPackages(ctx) - pkg).apply()
    }

    // --- Instantanés pour détecter les changements en temps réel ---
    fun knownSet(ctx: Context, key: String): Set<String>? =
        if (sp(ctx).contains(key)) sp(ctx).getStringSet(key, emptySet())?.toSet() else null

    fun saveKnownSet(ctx: Context, key: String, v: Set<String>) =
        sp(ctx).edit().putStringSet(key, v).apply()

    fun lastScanScore(ctx: Context) = sp(ctx).getInt("last_score", -1)
    fun lastScanAt(ctx: Context) = sp(ctx).getLong("last_scan_at", 0L)
    fun saveScan(ctx: Context, score: Int) =
        sp(ctx).edit().putInt("last_score", score).putLong("last_scan_at", System.currentTimeMillis()).apply()

    // --- Verrouillage de CFC-Shield ---
    fun appLock(ctx: Context) = sp(ctx).getBoolean("app_lock", false)
    fun setAppLock(ctx: Context, v: Boolean) = sp(ctx).edit().putBoolean("app_lock", v).apply()

    // --- Journal réseau : applis coupées d'Internet (résolution DNS refusée) ---
    fun netBlockedApps(ctx: Context): Set<String> = sp(ctx).getStringSet("net_blocked", emptySet())?.toSet() ?: emptySet()
    fun setNetBlocked(ctx: Context, pkg: String, blocked: Boolean) {
        val cur = netBlockedApps(ctx)
        sp(ctx).edit().putStringSet("net_blocked", if (blocked) cur + pkg else cur - pkg).apply()
    }

    // --- Rapport : dernier nom de client / référence saisis ---
    fun reportClient(ctx: Context) = sp(ctx).getString("report_client", "") ?: ""
    fun reportRef(ctx: Context) = sp(ctx).getString("report_ref", "") ?: ""
    fun saveReportMeta(ctx: Context, client: String, ref: String) =
        sp(ctx).edit().putString("report_client", client).putString("report_ref", ref).apply()
}
