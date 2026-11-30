package sn.cfc.sunuguard.net

import android.content.Context
import android.content.pm.ApplicationInfo
import java.io.File

/**
 * Journal réseau par application : quelle appli a demandé quel site, combien de fois, et ce qui a été bloqué.
 * Alimenté par le pare-feu DNS local (Android 10+ : identification de l'appli propriétaire de chaque requête).
 * Conservé sur le téléphone uniquement.
 */
object NetLog {

    class AppNet(val uid: Int, var pkg: String, var label: String, var system: Boolean) {
        var queries = 0
        var blocked = 0
        var last = 0L
        val domains = LinkedHashMap<String, Int>()
        val blockedDomains = LinkedHashSet<String>()
        fun topDomains(n: Int = 8) = domains.entries.sortedByDescending { it.value }.take(n).map { it.key to it.value }
    }

    private val apps = HashMap<Int, AppNet>()
    private var loaded = false
    private var dirty = false
    private var lastSave = 0L
    @Volatile var since = System.currentTimeMillis(); private set

    private fun file(ctx: Context) = File(ctx.filesDir, "netlog.tsv")

    @Synchronized
    fun record(ctx: Context, uid: Int, domain: String, blocked: Boolean) {
        load(ctx)
        val a = apps.getOrPut(uid) { resolve(ctx, uid) }
        a.queries++
        a.last = System.currentTimeMillis()
        if (a.domains.size < 300 || a.domains.containsKey(domain)) a.domains[domain] = (a.domains[domain] ?: 0) + 1
        if (blocked) { a.blocked++; if (a.blockedDomains.size < 100) a.blockedDomains += domain }
        dirty = true
        if (a.last - lastSave > 30_000L) save(ctx)
    }

    @Synchronized
    fun snapshot(ctx: Context): List<AppNet> {
        load(ctx)
        return apps.values.sortedWith(compareByDescending<AppNet> { it.blocked }.thenByDescending { it.queries })
    }

    @Synchronized
    fun clear(ctx: Context) {
        apps.clear(); since = System.currentTimeMillis(); dirty = true; save(ctx)
    }

    private fun resolve(ctx: Context, uid: Int): AppNet {
        val pm = ctx.packageManager
        val pkgs = runCatching { pm.getPackagesForUid(uid)?.toList() }.getOrNull().orEmpty()
        val pkg = pkgs.firstOrNull() ?: when (uid) { 0 -> "root"; 1000 -> "android"; 1051 -> "dns"; else -> "uid:$uid" }
        val ai = runCatching { pm.getApplicationInfo(pkg, 0) }.getOrNull()
        val label = ai?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() }
            ?: if (uid < 10000) "Système Android" else pkg
        val system = ai == null || ai.flags and ApplicationInfo.FLAG_SYSTEM != 0
        return AppNet(uid, pkg, if (pkgs.size > 1) "$label (+${pkgs.size - 1})" else label, system)
    }

    @Synchronized
    fun save(ctx: Context) {
        if (!dirty) return
        lastSave = System.currentTimeMillis()
        dirty = false
        runCatching {
            file(ctx).bufferedWriter().use { w ->
                w.write("#since\t$since\n")
                apps.values.forEach { a ->
                    val doms = a.domains.entries.sortedByDescending { it.value }.take(150).joinToString(",") { "${it.key}=${it.value}" }
                    w.write(listOf(a.uid, a.pkg, a.label.replace('\t', ' '), if (a.system) 1 else 0, a.queries, a.blocked, a.last,
                        doms, a.blockedDomains.joinToString(",")).joinToString("\t"))
                    w.write("\n")
                }
            }
        }
    }

    private fun load(ctx: Context) {
        if (loaded) return
        loaded = true
        runCatching {
            file(ctx).takeIf { it.exists() }?.forEachLine { line ->
                if (line.startsWith("#since\t")) { since = line.substringAfter('\t').toLongOrNull() ?: since; return@forEachLine }
                val c = line.split('\t')
                if (c.size < 9) return@forEachLine
                val a = AppNet(c[0].toInt(), c[1], c[2], c[3] == "1")
                a.queries = c[4].toInt(); a.blocked = c[5].toInt(); a.last = c[6].toLong()
                c[7].split(',').filter { it.contains('=') }.forEach { a.domains[it.substringBeforeLast('=')] = it.substringAfterLast('=').toIntOrNull() ?: 1 }
                c[8].split(',').filter { it.isNotBlank() }.forEach { a.blockedDomains += it }
                apps[a.uid] = a
            }
        }
    }
}
