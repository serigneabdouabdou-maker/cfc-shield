package sn.cfc.sunuguard.forensic

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Process
import android.provider.Settings
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.MoneyApps
import sn.cfc.sunuguard.data.StalkerwareDb
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Boîte noire du téléphone : chronologie de ce qui s'est passé à l'écran.
 *
 * Source : les statistiques d'utilisation d'Android (autorisation « Accès aux données d'utilisation »),
 * qui enregistrent chaque passage d'une appli au premier plan, l'allumage/extinction de l'écran,
 * le verrouillage et les redémarrages. Android ne les garde que quelques jours : CFC-Shield les
 * archive donc chaque heure sur le téléphone (30 jours), pour qu'une enquête reste possible.
 */
object BlackBox {

    enum class Kind { APP, SCREEN_ON, SCREEN_OFF, UNLOCK, LOCK, BOOT, SHUTDOWN, FG_SERVICE }
    enum class Tag { NONE, MONEY, SUSPECT, TRACKER }

    data class Entry(val time: Long, val kind: Kind, val pkg: String, val label: String, val tag: Tag, val risky: Boolean = false)

    @Suppress("DEPRECATION")
    fun hasAccess(ctx: Context): Boolean = runCatching {
        val ops = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        else ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        mode == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    fun accessIntent(): Intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)

    /** Lit la chronologie d'Android entre [from] et [to] (heure locale du téléphone). */
    fun read(ctx: Context, from: Long, to: Long): List<Entry> {
        if (!hasAccess(ctx)) return emptyList()
        val usm = ctx.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val events = runCatching { usm.queryEvents(from, to) }.getOrNull() ?: return emptyList()
        val classifier = Classifier(ctx)
        val out = ArrayList<Entry>()
        val e = UsageEvents.Event()
        var lastPkg: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(e)
            val pkg = e.packageName ?: continue
            val kind = when (e.eventType) {
                UsageEvents.Event.MOVE_TO_FOREGROUND -> Kind.APP
                15 -> Kind.SCREEN_ON          // SCREEN_INTERACTIVE (API 28)
                16 -> Kind.SCREEN_OFF         // SCREEN_NON_INTERACTIVE
                17 -> Kind.LOCK               // KEYGUARD_SHOWN
                18 -> Kind.UNLOCK             // KEYGUARD_HIDDEN
                19 -> Kind.FG_SERVICE         // FOREGROUND_SERVICE_START (API 29)
                26 -> Kind.SHUTDOWN           // DEVICE_SHUTDOWN (API 29)
                27 -> Kind.BOOT               // DEVICE_STARTUP
                else -> null
            } ?: continue
            if (kind == Kind.APP) {
                if (pkg == lastPkg) continue          // même appli, autre écran : on ne répète pas
                lastPkg = pkg
            }
            if (kind == Kind.FG_SERVICE && classifier.tag(pkg) == Tag.NONE) continue // seulement les services suspects
            out += Entry(e.timeStamp, kind, pkg, classifier.label(pkg), if (kind == Kind.APP || kind == Kind.FG_SERVICE) classifier.tag(pkg) else Tag.NONE)
        }
        return markRiskySequences(out)
    }

    /**
     * Une appli suspecte au premier plan, puis une appli d'argent dans les 30 minutes :
     * c'est la séquence d'un vol par prise de contrôle. Les deux lignes sont marquées.
     */
    private fun markRiskySequences(list: List<Entry>): List<Entry> {
        val out = list.toMutableList()
        for (i in out.indices) {
            if (out[i].tag != Tag.MONEY) continue
            for (j in i - 1 downTo 0) {
                if (out[i].time - out[j].time > 30 * 60_000L) break
                if (out[j].tag == Tag.SUSPECT || out[j].tag == Tag.TRACKER) {
                    out[i] = out[i].copy(risky = true); out[j] = out[j].copy(risky = true)
                }
            }
        }
        return out
    }

    /** Étiquette chaque appli : argent, suspecte (hors magasin + contrôle d'écran/SMS), traqueur. */
    class Classifier(private val ctx: Context) {
        private val auditor = SecurityAuditor(ctx)
        private val accessibility = auditor.enabledThirdPartyAccessibility().toSet()
        private val labels = HashMap<String, String>()
        private val tags = HashMap<String, Tag>()
        init { StalkerwareDb.ensureLoaded(ctx) }

        fun label(pkg: String) = labels.getOrPut(pkg) {
            when (pkg) {
                "android" -> "Système Android"
                else -> auditor.labelOf(pkg)
            }
        }

        fun tag(pkg: String): Tag = tags.getOrPut(pkg) {
            when {
                StalkerwareDb.byPackage(pkg) != null -> Tag.TRACKER
                MoneyApps.isMoneyApp(ctx, pkg) -> Tag.MONEY
                pkg in accessibility && !auditor.isFromTrustedStore(pkg) -> Tag.SUSPECT
                auditor.analyzePackage(pkg) != null -> Tag.SUSPECT
                else -> Tag.NONE
            }
        }
    }

    // ------------------------------------------------------------------ archivage (30 jours)

    private fun dir(ctx: Context) = File(ctx.filesDir, "blackbox").apply { mkdirs() }
    private val dayFmt get() = SimpleDateFormat("yyyy-MM-dd", Locale.US)

    /** Archive les dernières heures dans un fichier par jour (appelé chaque heure par le service). */
    @Synchronized
    fun archive(ctx: Context) {
        if (!hasAccess(ctx)) return
        val p = ctx.getSharedPreferences("cfc_blackbox", Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val from = maxOf(p.getLong("archived_to", now - 7 * 86_400_000L), now - 7 * 86_400_000L)
        val entries = read(ctx, from, now)
        entries.groupBy { dayFmt.format(Date(it.time)) }.forEach { (day, list) ->
            File(dir(ctx), "$day.tsv").appendText(list.joinToString("") {
                "${it.time}\t${it.kind}\t${it.pkg}\t${it.label.replace('\t', ' ')}\t${it.tag}\t${it.risky}\n"
            })
        }
        p.edit().putLong("archived_to", now).apply()
        // purge > 30 jours
        val limit = dayFmt.format(Date(now - 30 * 86_400_000L))
        dir(ctx).listFiles()?.filter { it.name.removeSuffix(".tsv") < limit }?.forEach { it.delete() }
    }

    /** Chronologie complète : archive locale + données encore présentes dans Android (sans doublons). */
    fun timeline(ctx: Context, from: Long, to: Long): List<Entry> {
        val live = read(ctx, from, to)
        val archived = ArrayList<Entry>()
        dir(ctx).listFiles()?.sortedBy { it.name }?.forEach { f ->
            runCatching {
                f.forEachLine { l ->
                    val p = l.split('\t')
                    if (p.size >= 6) {
                        val t = p[0].toLongOrNull() ?: return@forEachLine
                        if (t in from..to) archived += Entry(t, Kind.valueOf(p[1]), p[2], p[3], Tag.valueOf(p[4]), p[5] == "true")
                    }
                }
            }
        }
        val seen = HashSet<String>()
        return (live + archived).sortedByDescending { it.time }
            .filter { seen.add("${it.time}|${it.kind}|${it.pkg}") }
    }

    fun describe(e: Entry): String = when (e.kind) {
        Kind.APP -> e.label
        Kind.SCREEN_ON -> "Écran allumé"
        Kind.SCREEN_OFF -> "Écran éteint"
        Kind.UNLOCK -> "Téléphone déverrouillé"
        Kind.LOCK -> "Écran de verrouillage affiché"
        Kind.BOOT -> "Démarrage du téléphone"
        Kind.SHUTDOWN -> "Arrêt du téléphone"
        Kind.FG_SERVICE -> "Service actif : ${e.label}"
    }
}
