package sn.cfc.sunuguard.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.json.JSONArray

/** Un événement de sécurité visible dans l'application (journal temps réel). */
data class ShieldEvent(
    val time: Long,
    val kind: Kind,
    val severity: Severity,
    val title: String,
    val detail: String
) {
    enum class Kind { INTRUSION, APP, CALL, NETWORK, SYSTEM, FILE, LINK, PRIVACY }
    enum class Severity { INFO, WARN, DANGER }
}

/**
 * Journal local des événements (1000 derniers), stocké sur le téléphone uniquement.
 *
 * Base SQLite : chaque événement est UNE petite insertion (au lieu de relire et réécrire tout le journal
 * à chaque fois, comme avant la version 0.8.117). Le ménage (au-delà de 1000) se fait toutes les 50 insertions.
 * L'ancien journal (SharedPreferences) est repris automatiquement au premier lancement.
 */
object EventLog {
    const val MAX = 1000
    private const val TRIM_EVERY = 50
    private const val LEGACY_PREFS = "cfc_shield_events"
    private const val LEGACY_KEY = "events"

    private var helper: Helper? = null
    private var insertsSinceTrim = 0
    private var legacyChecked = false

    private class Helper(ctx: Context) : SQLiteOpenHelper(ctx, "cfc_events.db", null, 1) {
        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER NOT NULL, " +
                "k TEXT NOT NULL, s TEXT NOT NULL, ti TEXT NOT NULL, d TEXT NOT NULL DEFAULT '')")
            db.execSQL("CREATE INDEX events_k ON events(k)")
        }
        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
    }

    @Synchronized
    private fun db(ctx: Context): SQLiteDatabase {
        val h = helper ?: Helper(ctx.applicationContext).also { helper = it }
        val db = h.writableDatabase
        if (!legacyChecked) { legacyChecked = true; migrateLegacy(ctx.applicationContext, db) }
        return db
    }

    @Synchronized
    fun add(ctx: Context, kind: ShieldEvent.Kind, severity: ShieldEvent.Severity, title: String, detail: String) {
        runCatching {
            val db = db(ctx)
            db.insert("events", null, ContentValues().apply {
                put("t", System.currentTimeMillis()); put("k", kind.name); put("s", severity.name)
                put("ti", title.take(300)); put("d", detail.take(2000))
            })
            if (++insertsSinceTrim >= TRIM_EVERY) { insertsSinceTrim = 0; trim(db) }
        }
    }

    fun all(ctx: Context): List<ShieldEvent> = query(ctx, null)

    fun byKind(ctx: Context, vararg kinds: ShieldEvent.Kind): List<ShieldEvent> =
        if (kinds.isEmpty()) emptyList() else query(ctx, kinds.map { it.name })

    @Synchronized
    fun clear(ctx: Context) { runCatching { db(ctx).delete("events", null, null) } }

    private fun query(ctx: Context, kinds: List<String>?): List<ShieldEvent> = runCatching {
        val db = db(ctx)
        val where = kinds?.let { k -> "k IN (" + k.joinToString(",") { "?" } + ")" }
        db.query("events", arrayOf("t", "k", "s", "ti", "d"), where, kinds?.toTypedArray(),
            null, null, "id DESC", MAX.toString()).use { c ->
            val out = ArrayList<ShieldEvent>(c.count)
            while (c.moveToNext()) {
                val k = runCatching { ShieldEvent.Kind.valueOf(c.getString(1)) }.getOrNull() ?: continue
                val s = runCatching { ShieldEvent.Severity.valueOf(c.getString(2)) }.getOrNull() ?: continue
                out += ShieldEvent(c.getLong(0), k, s, c.getString(3), c.getString(4) ?: "")
            }
            out
        }
    }.getOrDefault(emptyList())

    private fun trim(db: SQLiteDatabase) {
        db.execSQL("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - $MAX")
    }

    /** Reprise unique de l'ancien journal JSON (versions ≤ 0.8.116). */
    private fun migrateLegacy(ctx: Context, db: SQLiteDatabase) {
        val prefs = ctx.getSharedPreferences(LEGACY_PREFS, Context.MODE_PRIVATE)
        val raw = prefs.getString(LEGACY_KEY, null) ?: return
        runCatching {
            val arr = JSONArray(raw)
            db.beginTransaction()
            try {
                // L'ancien journal va du plus récent au plus ancien : insertion à l'envers pour garder l'ordre.
                for (i in arr.length() - 1 downTo 0) {
                    val o = arr.optJSONObject(i) ?: continue
                    db.insert("events", null, ContentValues().apply {
                        put("t", o.optLong("t")); put("k", o.optString("k")); put("s", o.optString("s"))
                        put("ti", o.optString("ti")); put("d", o.optString("d"))
                    })
                }
                db.setTransactionSuccessful()
            } finally { db.endTransaction() }
        }
        prefs.edit().remove(LEGACY_KEY).apply()
    }
}
