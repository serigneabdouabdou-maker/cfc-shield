package sn.cfc.sunuguard.net

import android.content.Context
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.data.StalkerwareDb
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Mise à jour des menaces depuis Internet (sources publiques et gratuites).
 *  - URLhaus (abuse.ch, via le miroir urlhaus-filter, CC0) : sites qui distribuent des malwares
 *  - Phishing filter (même auteur, listes publiques) : sites d'hameçonnage
 *  - Echap stalkerware-indicators (CC-BY 4.0) : logiciels de traque
 * Les domaines alimentent le pare-feu et le détecteur de liens ; aucune donnée personnelle n'est envoyée.
 */
object ThreatFeeds {

    data class Source(val id: String, val label: String, val urls: List<String>)

    private val malware = Source("urlhaus", "Sites de malwares (URLhaus)", listOf(
        "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt",
        "https://curbengh.github.io/malware-filter/urlhaus-filter-hosts-online.txt",
        "https://malware-filter.pages.dev/urlhaus-filter-hosts-online.txt"
    ))
    private val phishing = Source("phishing", "Sites d'hameçonnage", listOf(
        "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt",
        "https://curbengh.github.io/malware-filter/phishing-filter-hosts.txt",
        "https://malware-filter.pages.dev/phishing-filter-hosts.txt"
    ))
    private const val ECHAP = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"

    data class Result(val ok: Boolean, val domains: Int, val stalkerApps: Int, val message: String)

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("cfc_feeds", Context.MODE_PRIVATE)
    fun lastUpdate(ctx: Context): Long = prefs(ctx).getLong("last", 0L)
    fun lastCount(ctx: Context): Int = prefs(ctx).getInt("count", 0)

    /** À appeler hors du fil principal. */
    @Synchronized
    fun update(ctx: Context): Result {
        prefs(ctx).edit().putLong("attempt", System.currentTimeMillis()).apply()
        val dir = File(ctx.filesDir, "feeds").apply { mkdirs() }
        var total = 0
        var okSources = 0
        for (src in listOf(malware, phishing)) {
            val body = fetchFirst(src.urls) ?: continue
            val domains = parseHosts(body)
            if (domains.size >= 10) {
                File(dir, "${src.id}.txt").writeText(domains.joinToString("\n"))
                total += domains.size
                okSources++
            }
        }
        var stalker = 0
        fetchFirst(listOf(ECHAP + "ioc.yaml"))?.let { yaml ->
            val (pk, certs) = parseIocYaml(yaml)
            if (pk.size > 100) {
                File(dir, "stalkerware_packages.tsv").writeText(pk.joinToString("\n"))
                File(dir, "stalkerware_certs.tsv").writeText(certs.joinToString("\n"))
                stalker = pk.size; okSources++
            }
        }
        fetchFirst(listOf(ECHAP + "generated/hosts"))?.let { body ->
            val h = parseHosts(body)
            if (h.size > 100) { File(dir, "stalkerware_hosts.txt").writeText(h.joinToString("\n")); okSources++ }
        }
        ScamDatabase.loadFeeds(ctx)
        StalkerwareDb.reload(ctx)
        val ok = okSources > 0
        if (ok) prefs(ctx).edit().putLong("last", System.currentTimeMillis()).putInt("count", ScamDatabase.feedCount()).apply()
        val msg = if (ok) "${ScamDatabase.feedCount()} sites dangereux et ${StalkerwareDb.counts().first} logiciels de traque à jour"
        else "Mise à jour impossible (pas de connexion ?)"
        EventLog.add(ctx, ShieldEvent.Kind.SYSTEM, if (ok) ShieldEvent.Severity.INFO else ShieldEvent.Severity.WARN,
            if (ok) "Base de menaces mise à jour" else "Échec de mise à jour des menaces", msg)
        return Result(ok, total, stalker, msg)
    }

    /** Périmée (plus de 12 h) et pas de tentative dans la dernière heure. */
    fun isStale(ctx: Context): Boolean {
        val now = System.currentTimeMillis()
        return now - lastUpdate(ctx) > 12 * 3_600_000L && now - prefs(ctx).getLong("attempt", 0L) > 3_600_000L
    }

    /** Lance la mise à jour sur un fil séparé (n'importe où). */
    fun updateAsync(ctx: Context, done: ((Result) -> Unit)? = null) {
        val app = ctx.applicationContext
        Thread({ val r = runCatching { update(app) }.getOrElse { Result(false, 0, 0, "Erreur : ${it.message}") }; done?.invoke(r) },
            "cfc-feeds").start()
    }

    private fun fetchFirst(urls: List<String>): String? {
        for (u in urls) {
            val r = runCatching {
                val c = (URL(u).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 10_000; readTimeout = 20_000
                    setRequestProperty("User-Agent", "CFC-Shield/0.5 (lab)")
                }
                try {
                    if (c.responseCode == 200) c.inputStream.bufferedReader().use { it.readText() } else null
                } finally { c.disconnect() }
            }.getOrNull()
            if (!r.isNullOrBlank()) return r
        }
        return null
    }

    /** Lignes « 0.0.0.0 domaine » ou « domaine » ; commentaires « # » ignorés. */
    fun parseHosts(body: String): List<String> = body.lineSequence()
        .map { it.substringBefore('#').trim() }
        .filter { it.isNotEmpty() }
        .map { it.split(Regex("\\s+")).last().lowercase().trimEnd('.') }
        .filter { it.contains('.') && it != "0.0.0.0" && it != "127.0.0.1" && it != "localhost" && !it.matches(Regex("^[0-9.]+$")) }
        .distinct().toList()

    /** Lecture minimale du fichier ioc.yaml d'Echap (structure régulière). */
    private fun parseIocYaml(yaml: String): Pair<List<String>, List<String>> {
        val pk = mutableListOf<String>(); val certs = mutableListOf<String>()
        var name = "?"; var type = "stalkerware"; var section = ""
        val pending = mutableListOf<Pair<String, String>>()
        fun flush() {
            pending.forEach { (sec, v) ->
                if (sec == "packages") pk += "$v\t$name\t$type" else certs += "${v.uppercase()}\t$name\t$type"
            }
            pending.clear()
        }
        yaml.lineSequence().forEach { raw ->
            val line = raw.trimEnd()
            when {
                line.startsWith("- name:") -> { flush(); name = line.substringAfter(":").trim(); type = "stalkerware"; section = "" }
                line.startsWith("  type:") -> type = line.substringAfter(":").trim()
                line.startsWith("  ") && !line.startsWith("  -") && line.trim().endsWith(":") -> section = line.trim().removeSuffix(":")
                line.startsWith("  - ") && (section == "packages" || section == "certificates") ->
                    pending += section to line.removePrefix("  - ").trim()
                !line.startsWith(" ") && !line.startsWith("-") && line.isNotBlank() -> section = ""
            }
        }
        flush()
        return pk to certs
    }
}
