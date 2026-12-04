package sn.cfc.sunuguard.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * Base locale des menaces : numéros, domaines, empreintes d'APK, serveurs C2, noms de paquets.
 *
 * - Démarre avec les indicateurs réels de l'affaire Wave analysée (seeds).
 * - Fusionne les mises à jour du serveur (ThreatIntel) et les ajouts de l'utilisateur.
 * - Toutes les décisions (appel, DNS, appli) se font ICI, en local : instantané et hors ligne.
 */
object ScamDatabase {

    private const val PREFS = "sunuguard_threats"
    private const val KEY = "payload"
    private const val KEY_USER = "user_payload"

    private val scamNumbers = linkedSetOf<String>()
    private val scamDomains = linkedSetOf<String>()
    private val badApkHashes = linkedSetOf<String>()
    private val c2Hosts = linkedSetOf<String>()
    private val badPackages = linkedSetOf<String>()

    // Listes personnelles de l'utilisateur (modifiables dans l'appli)
    private val userNumbers = linkedSetOf<String>()
    private val userDomains = linkedSetOf<String>()
    // Domaines bloqués automatiquement par le détecteur de liens (liens piégés reçus)
    private val autoDomains = linkedSetOf<String>()
    // Domaines issus des flux publics en ligne (URLhaus, hameçonnage) — voir ThreatFeeds
    private val feedDomains = HashSet<String>()

    @Volatile private var loaded = false

    // Indicateurs de compromission réels (affaire du faux Wave).
    private val seedDomains = listOf("galaxygamerhub.com", "huohaishnfv.beer")
    private val seedC2 = listOf("cloud.huohaishnfv.beer")
    private val seedHashes = listOf("8c7bd2aedbfdee80b582b0c9b576d40ef70ec75d5a9c0b8e400ed4adb6c11e69")
    private val seedPackages = listOf("com.s3e4.htzg.lpwa")

    @Synchronized
    fun ensureLoaded(context: Context) {
        CommunityThreats.ensureLoaded(context)
        if (loaded) return
        scamDomains.addAll(seedDomains)
        c2Hosts.addAll(seedC2)
        badApkHashes.addAll(seedHashes)
        badPackages.addAll(seedPackages)
        val sp = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        sp.getString(KEY, null)?.let { mergeJson(it) }
        sp.getString(KEY_USER, null)?.let { raw ->
            runCatching {
                val o = JSONObject(raw)
                o.optJSONArray("numbers")?.let { a -> for (i in 0 until a.length()) userNumbers.add(a.optString(i)) }
                o.optJSONArray("domains")?.let { a -> for (i in 0 until a.length()) userDomains.add(a.optString(i)) }
                o.optJSONArray("auto")?.let { a -> for (i in 0 until a.length()) autoDomains.add(a.optString(i)) }
            }
        }
        loadFeeds(context)
        loaded = true
    }

    /** Charge les listes téléchargées par ThreatFeeds (fichiers locaux). */
    fun loadFeeds(context: Context) {
        val dir = java.io.File(context.filesDir, "feeds")
        val fresh = HashSet<String>()
        listOf("urlhaus.txt", "phishing.txt").forEach { n ->
            val f = java.io.File(dir, n)
            if (f.exists()) runCatching { f.forEachLine { l -> val d = l.trim(); if (d.contains('.')) fresh += d } }
        }
        synchronized(this) { feedDomains.clear(); feedDomains.addAll(fresh) }
    }

    @Synchronized fun feedCount(): Int = feedDomains.size

    data class Stats(val numbers: Int, val domains: Int, val hashes: Int, val packages: Int)

    @Synchronized
    fun stats() = Stats(
        scamNumbers.size + userNumbers.size,
        scamDomains.size + c2Hosts.size + userDomains.size + autoDomains.size + feedDomains.size,
        badApkHashes.size,
        badPackages.size
    )

    fun isScamNumber(raw: String?): Boolean {
        val n = normalizeNumber(raw) ?: return false
        synchronized(this) { if (n in scamNumbers || n in userNumbers) return true }
        // Liste de la communauté CFC : seuls les numéros confirmés par CFC sont bloqués.
        return CommunityThreats.phoneLoaded(raw)?.confirmed == true
    }

    /** Vrai si l'hôte ou l'un de ses domaines parents est connu comme malveillant. */
    fun isScamDomain(host: String?): Boolean {
        val h = host?.lowercase()?.trim()?.trimEnd('.') ?: return false
        if (h.isEmpty()) return false
        synchronized(this) {
            var cur = h
            while (true) {
                if (cur in scamDomains || cur in c2Hosts || cur in userDomains || cur in autoDomains || cur in feedDomains) return true
                val dot = cur.indexOf('.')
                if (dot < 0) break
                cur = cur.substring(dot + 1)
            }
        }
        // Liste de la communauté CFC (sites suspects ou confirmés).
        return CommunityThreats.domainLoaded(h) != null
    }

    fun isBadApkHash(sha256: String?): Boolean {
        val h = sha256?.lowercase()?.trim() ?: return false
        synchronized(this) { return h in badApkHashes }
    }

    fun isBadPackage(pkg: String?): Boolean {
        pkg ?: return false
        synchronized(this) { if (pkg in badPackages) return true }
        return CommunityThreats.appLoaded(pkg)?.confirmed == true
    }

    // --- Listes de l'utilisateur ---
    @Synchronized fun userNumbers(): List<String> = userNumbers.toList()
    @Synchronized fun userDomains(): List<String> = userDomains.toList()

    @Synchronized
    fun reportNumberLocally(context: Context, raw: String): Boolean {
        val n = normalizeNumber(raw) ?: return false
        val added = userNumbers.add(n)
        persistUser(context)
        return added
    }

    @Synchronized
    fun removeUserNumber(context: Context, n: String) {
        userNumbers.remove(n); persistUser(context)
    }

    @Synchronized
    fun addUserDomain(context: Context, raw: String): Boolean {
        val d = raw.lowercase().trim()
            .removePrefix("https://").removePrefix("http://")
            .substringBefore('/').substringBefore(':').trimEnd('.')
        if (d.isEmpty() || !d.contains('.')) return false
        val added = userDomains.add(d)
        persistUser(context)
        return added
    }

    /** Ajout automatique d'un domaine piégé détecté dans un message (bloqué ensuite par le pare-feu). */
    @Synchronized
    fun addAutoDomain(context: Context, domain: String): Boolean {
        val d = domain.lowercase().trim().trimEnd('.')
        if (d.isEmpty() || !d.contains('.')) return false
        val added = autoDomains.add(d)
        if (added) persistUser(context)
        return added
    }

    @Synchronized fun autoDomains(): List<String> = autoDomains.toList()

    @Synchronized
    fun removeUserDomain(context: Context, d: String) {
        userDomains.remove(d); autoDomains.remove(d); persistUser(context)
    }

    /** Fusionne une charge JSON venue du serveur. */
    @Synchronized
    fun mergeFromServer(context: Context, json: String) {
        mergeJson(json)
        persist(context)
    }

    private fun mergeJson(json: String) {
        runCatching {
            val o = JSONObject(json)
            o.optJSONArray("numbers")?.let { for (i in 0 until it.length()) normalizeNumber(it.optString(i))?.let(scamNumbers::add) }
            o.optJSONArray("domains")?.let { for (i in 0 until it.length()) scamDomains.add(it.optString(i).lowercase()) }
            o.optJSONArray("hashes")?.let { for (i in 0 until it.length()) badApkHashes.add(it.optString(i).lowercase()) }
            o.optJSONArray("c2")?.let { for (i in 0 until it.length()) c2Hosts.add(it.optString(i).lowercase()) }
            o.optJSONArray("packages")?.let { for (i in 0 until it.length()) badPackages.add(it.optString(i)) }
        }
    }

    private fun persist(context: Context) {
        val o = JSONObject()
            .put("numbers", JSONArray(scamNumbers.toList()))
            .put("domains", JSONArray(scamDomains.toList()))
            .put("hashes", JSONArray(badApkHashes.toList()))
            .put("c2", JSONArray(c2Hosts.toList()))
            .put("packages", JSONArray(badPackages.toList()))
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY, o.toString()).apply()
    }

    private fun persistUser(context: Context) {
        val o = JSONObject()
            .put("numbers", JSONArray(userNumbers.toList()))
            .put("domains", JSONArray(userDomains.toList()))
            .put("auto", JSONArray(autoDomains.toList()))
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_USER, o.toString()).apply()
    }

    /** Normalise un numéro sénégalais : retire espaces/tirets, gère +221 / 00221 / 221. */
    fun normalizeNumber(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        var n = raw.filter { it.isDigit() || it == '+' }
        n = n.removePrefix("+")
        if (n.startsWith("00")) n = n.substring(2)
        if (n.startsWith("221") && n.length > 9) n = n.substring(3)
        return n.ifBlank { null }
    }

    /** Vrai si le numéro vient clairement de l'étranger (indicatif autre que +221). */
    fun isInternational(raw: String?): Boolean {
        if (raw.isNullOrBlank()) return false
        val n = raw.filter { it.isDigit() || it == '+' }
        val intl = n.startsWith("+") || n.startsWith("00")
        if (!intl) return false
        val digits = n.removePrefix("+").removePrefix("00")
        return !digits.startsWith("221")
    }
}
