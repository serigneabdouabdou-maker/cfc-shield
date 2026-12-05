package sn.cfc.sunuguard.data

import android.content.Context
import com.google.i18n.phonenumbers.PhoneNumberUtil
import sn.cfc.sunuguard.net.CfcCloud
import java.io.File
import java.security.MessageDigest

/**
 * Liste de menaces de la communauté CFC, synchronisée depuis le serveur et gardée sur le téléphone.
 * Les numéros ne circulent que sous forme d'empreinte SHA-256 : le téléphone compare l'empreinte
 * de l'appelant, sans jamais recevoir la liste des numéros en clair.
 */
object CommunityThreats {

    data class Entry(val status: String, val category: String, val reporters: Int) {
        /** Seul « confirme » (validé par un modérateur CFC) peut bloquer. « suspect » = avertissement. */
        val confirmed get() = status == "confirme"
    }

    private val phones = HashMap<String, Entry>()
    private val domains = HashMap<String, Entry>()
    private val apps = HashMap<String, Entry>()
    private val senders = HashMap<String, Entry>()
    private val apks = HashMap<String, Entry>()
    private var loaded = false
    @Volatile private var syncing = false

    private const val PREFS = "community"
    private fun file(ctx: Context) = File(ctx.filesDir, "community_threats.tsv")

    @Synchronized
    fun counts(): IntArray = intArrayOf(phones.size, domains.size, apps.size, senders.size)

    fun lastSync(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong("synced_at", 0L)

    // ------------------------------------------------------------------------------------------ consultation

    fun phone(ctx: Context, raw: String?): Entry? { ensureLoaded(ctx); return phoneLoaded(raw) }

    /** Versions sans contexte (liste déjà chargée par ScamDatabase.ensureLoaded). */
    fun phoneLoaded(raw: String?): Entry? {
        val n = normalizePhone(raw) ?: return null
        val h = sha256(n)
        synchronized(this) { return phones[h] }
    }

    /** Entrée exacte pour ce nom de domaine (sans parcourir les parents : voir TrustPolicy.domainVerdict). */
    fun domainEntry(host: String): Entry? = synchronized(this) { domains[host] }

    /** Statut communautaire (« suspect » / « confirme ») d'un nom exact, ou null. */
    fun domainStatus(host: String): String? = domainEntry(host)?.status

    fun app(ctx: Context, pkg: String?): Entry? { ensureLoaded(ctx); return appLoaded(pkg) }

    fun appLoaded(pkg: String?): Entry? {
        pkg ?: return null
        synchronized(this) { return apps[pkg.lowercase()] }
    }

    fun apk(ctx: Context, sha256: String?): Entry? {
        sha256 ?: return null
        ensureLoaded(ctx)
        synchronized(this) { return apks[sha256.lowercase()] }
    }

    fun sender(ctx: Context, name: String?): Entry? {
        val n = name?.lowercase()?.filterNot { it.isWhitespace() } ?: return null
        ensureLoaded(ctx)
        synchronized(this) { return senders[n] }
    }

    /** Même normalisation que le serveur : format international +221XXXXXXXXX. */
    fun normalizePhone(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        return runCatching {
            val u = PhoneNumberUtil.getInstance()
            u.format(u.parse(raw, "SN"), PhoneNumberUtil.PhoneNumberFormat.E164)
        }.getOrNull() ?: run {
            var v = raw.filter { it.isDigit() || it == '+' }
            if (v.startsWith("00")) v = "+" + v.substring(2)
            if (!v.startsWith("+")) v = when {
                v.length == 9 && (v[0] == '7' || v[0] == '3') -> "+221$v"
                else -> "+$v"
            }
            v.takeIf { Regex("""^\+\d{6,15}$""").matches(it) }
        }
    }

    fun sha256(s: String): String =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    // ------------------------------------------------------------------------------------------ synchronisation

    /** Télécharge les menaces modifiées depuis la dernière fois. À appeler hors du fil principal. */
    fun sync(ctx: Context): Int {
        if (syncing) return 0
        syncing = true
        try {
            ensureLoaded(ctx)
            val p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            var since = p.getString("since", null)
            var changed = 0
            val newApps = mutableListOf<String>()
            for (page in 0 until 20) {
                val arr = CfcCloud.threatsSince(since)
                synchronized(this) {
                    for (i in 0 until arr.length()) {
                        val o = arr.getJSONObject(i)
                        since = o.getString("updated_at")
                        val kind = o.getString("kind")
                        val status = o.getString("status")
                        val key = if (kind == "phone") o.getString("value_hash")
                            else o.optString("value").takeIf { it.isNotBlank() && it != "null" }?.lowercase()
                        val map = mapFor(kind)
                        if (key == null || map == null) continue
                        // Défense en profondeur : une liste empoisonnée ne peut pas viser un site officiel ou un nom générique.
                        if (!TrustPolicy.acceptsCommunityKey(kind, key)) { map.remove(key); continue }
                        if (status == "suspect" || status == "confirme") {
                            val before = map[key]
                            map[key] = Entry(status, o.optString("category", "autre"), o.optInt("reporters"))
                            if (kind == "app" && (before == null || before.status != status)) newApps += key
                        } else map.remove(key)
                        changed++
                    }
                }
                if (arr.length() < 1000) break
            }
            p.edit().putString("since", since).putLong("synced_at", System.currentTimeMillis()).apply()
            save(ctx)
            alertInstalled(ctx, newApps)
            return changed
        } finally {
            syncing = false
        }
    }

    /** Une appli installée sur CE téléphone vient d'être signalée par le réseau CFC : alerte immédiate. */
    private fun alertInstalled(ctx: Context, pkgs: List<String>) {
        if (pkgs.isEmpty()) return
        val pm = ctx.packageManager
        pkgs.filter { p -> p != ctx.packageName && runCatching { pm.getPackageInfo(p, 0) }.isSuccess }.forEach { p ->
            val e = synchronized(this) { apps[p] } ?: return@forEach
            val label = runCatching { pm.getApplicationLabel(pm.getApplicationInfo(p, 0)).toString() }.getOrDefault(p)
            val how = if (e.confirmed) "confirmée comme malveillante par CFC" else "détectée comme dangereuse sur plusieurs téléphones du réseau CFC"
            EventLog.add(ctx, ShieldEvent.Kind.APP, ShieldEvent.Severity.DANGER, "Appli dangereuse installée : $label",
                "$p — $how.")
            sn.cfc.sunuguard.Notifier.critical(ctx, "Appli dangereuse sur votre téléphone",
                "« $label » vient d'être $how. Désinstallez-la maintenant et n'ouvrez pas Wave ou Orange Money avant.",
                p, sn.cfc.sunuguard.AlertActivity.KIND_APP)
        }
    }

    fun syncAsync(ctx: Context, minIntervalMs: Long = 20 * 60_000L) {
        val app = ctx.applicationContext
        if (System.currentTimeMillis() - lastSync(app) < minIntervalMs) return
        Thread({ runCatching { sync(app) } }, "cfc-community").start()
    }

    private fun mapFor(kind: String) = when (kind) {
        "phone" -> phones; "domain" -> domains; "app" -> apps; "sms_sender" -> senders; "apk" -> apks; else -> null
    }

    // ------------------------------------------------------------------------------------------ stockage local

    @Synchronized
    fun ensureLoaded(ctx: Context) {
        if (loaded) return
        loaded = true
        runCatching {
            file(ctx).takeIf { it.exists() }?.forEachLine { line ->
                val c = line.split('\t')
                if (c.size < 5) return@forEachLine
                if (!TrustPolicy.acceptsCommunityKey(c[0], c[1])) return@forEachLine
                mapFor(c[0])?.put(c[1], Entry(c[2], c[3], c[4].toIntOrNull() ?: 0))
            }
        }
    }

    @Synchronized
    private fun save(ctx: Context) {
        runCatching {
            file(ctx).bufferedWriter().use { w ->
                listOf("phone" to phones, "domain" to domains, "app" to apps, "sms_sender" to senders, "apk" to apks).forEach { (k, m) ->
                    m.forEach { (key, e) -> w.write("$k\t$key\t${e.status}\t${e.category}\t${e.reporters}\n") }
                }
            }
        }
    }
}
