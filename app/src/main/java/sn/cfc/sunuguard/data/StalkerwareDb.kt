package sn.cfc.sunuguard.data

import android.content.Context
import java.io.File

/**
 * Indicateurs des logiciels de traque (stalkerware) et de surveillance (watchware).
 * Source : projet « stalkerware-indicators » de l'association Echap (licence CC-BY 4.0),
 * embarqué dans l'appli puis mis à jour depuis Internet (ThreatFeeds).
 *  - noms de paquets  -> détection même si l'icône est cachée
 *  - certificats SHA-1 -> détection même si l'appli a été renommée
 *  - serveurs         -> bloqués par le pare-feu
 */
object StalkerwareDb {

    data class Entry(val name: String, val type: String) {
        val isStalkerware get() = type == "stalkerware"
    }

    private val packages = HashMap<String, Entry>()
    private val certs = HashMap<String, Entry>()
    private val hosts = HashSet<String>()
    @Volatile private var loaded = false

    @Synchronized
    fun ensureLoaded(ctx: Context) {
        if (loaded) return
        readTsv(openText(ctx, "stalkerware_packages.tsv")) { k, e -> packages[k] = e }
        readTsv(openText(ctx, "stalkerware_certs.tsv")) { k, e -> certs[k.uppercase()] = e }
        openText(ctx, "stalkerware_hosts.txt").lineSequence().map { it.trim().lowercase() }
            .filter { it.contains('.') && !it.startsWith("#") }.forEach { hosts += it }
        loaded = true
    }

    /** Fichier mis à jour (filesDir) s'il existe, sinon version embarquée (assets). */
    private fun openText(ctx: Context, name: String): String {
        val updated = File(ctx.filesDir, "feeds/$name")
        return runCatching { if (updated.exists() && updated.length() > 0) updated.readText() else null }.getOrNull()
            ?: runCatching { ctx.assets.open(name).bufferedReader().use { it.readText() } }.getOrDefault("")
    }

    private fun readTsv(text: String, put: (String, Entry) -> Unit) {
        text.lineSequence().forEach { line ->
            val p = line.split('\t')
            if (p.size >= 3 && p[0].isNotBlank()) put(p[0].trim(), Entry(p[1].trim(), p[2].trim()))
        }
    }

    @Synchronized fun byPackage(pkg: String): Entry? = packages[pkg]
    @Synchronized fun byCertSha1(sha1: String): Entry? = certs[sha1.uppercase()]
    @Synchronized fun isTrackerHost(host: String): Boolean {
        var cur = host.lowercase().trimEnd('.')
        while (true) {
            if (cur in hosts) return true
            val dot = cur.indexOf('.')
            if (dot < 0) return false
            cur = cur.substring(dot + 1)
        }
    }

    @Synchronized fun counts() = Triple(packages.size, certs.size, hosts.size)

    /** Recharge après une mise à jour en ligne. */
    @Synchronized
    fun reload(ctx: Context) {
        packages.clear(); certs.clear(); hosts.clear(); loaded = false
        ensureLoaded(ctx)
    }
}
