package sn.cfc.sunuguard.data

import android.content.Context
import org.json.JSONObject

/**
 * Base locale des menaces connues : numéros, domaines, empreintes d'APK, serveurs C2.
 *
 * - Démarre avec des "seeds" (menaces déjà identifiées, dont l'affaire Wave analysée).
 * - Fusionne les mises à jour venues du serveur (voir ThreatIntel) et les signalements locaux.
 * - Persistée dans les SharedPreferences pour fonctionner hors connexion.
 *
 * La recherche est LOCALE et rapide : c'est elle qui sert aux décisions synchrones
 * (filtrage d'appel). Le réseau se contente de l'alimenter en arrière-plan.
 */
object ScamDatabase {

    private const val PREFS = "sunuguard_threats"
    private const val KEY = "payload"

    private val scamNumbers = linkedSetOf<String>()
    private val scamDomains = linkedSetOf<String>()
    private val badApkHashes = linkedSetOf<String>()
    private val c2Hosts = linkedSetOf<String>()
    private var loaded = false

    // Menaces connues de départ (issues de l'analyse réelle).
    private val seedDomains = listOf("galaxygamerhub.com", "huohaishnfv.beer")
    private val seedC2 = listOf("cloud.huohaishnfv.beer")
    private val seedHashes = listOf(
        "8c7bd2aedbfdee80b582b0c9b576d40ef70ec75d5a9c0b8e400ed4adb6c11e69"
    )

    @Synchronized
    fun ensureLoaded(context: Context) {
        if (loaded) return
        scamDomains.addAll(seedDomains)
        c2Hosts.addAll(seedC2)
        badApkHashes.addAll(seedHashes)
        val saved = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, null)
        if (saved != null) mergeJson(saved)
        loaded = true
    }

    @Synchronized
    fun stats(): Triple<Int, Int, Int> = Triple(scamNumbers.size, scamDomains.size, badApkHashes.size)

    fun isScamNumber(raw: String?): Boolean {
        val n = normalizeNumber(raw) ?: return false
        synchronized(this) { return scamNumbers.contains(n) }
    }

    fun isScamDomain(host: String?): Boolean {
        val h = host?.lowercase()?.trim() ?: return false
        synchronized(this) {
            return scamDomains.any { h == it || h.endsWith(".$it") } ||
                c2Hosts.any { h == it || h.endsWith(".$it") }
        }
    }

    fun isBadApkHash(sha256: String?): Boolean {
        val h = sha256?.lowercase()?.trim() ?: return false
        synchronized(this) { return badApkHashes.contains(h) }
    }

    /** Signalement local (l'utilisateur marque un numéro comme arnaque). */
    @Synchronized
    fun reportNumberLocally(context: Context, raw: String) {
        val n = normalizeNumber(raw) ?: return
        scamNumbers.add(n)
        persist(context)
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
        }
    }

    private fun persist(context: Context) {
        val o = JSONObject()
        o.put("numbers", org.json.JSONArray(scamNumbers.toList()))
        o.put("domains", org.json.JSONArray(scamDomains.toList()))
        o.put("hashes", org.json.JSONArray(badApkHashes.toList()))
        o.put("c2", org.json.JSONArray(c2Hosts.toList()))
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY, o.toString()).apply()
    }

    /** Normalise un numéro sénégalais : retire espaces/tirets, gère +221 / 00221 / 221. */
    fun normalizeNumber(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        var n = raw.filter { it.isDigit() || it == '+' }
        n = n.removePrefix("+")
        if (n.startsWith("00")) n = n.substring(2)
        if (n.startsWith("221")) n = n.substring(3)
        return if (n.isBlank()) null else n
    }
}
