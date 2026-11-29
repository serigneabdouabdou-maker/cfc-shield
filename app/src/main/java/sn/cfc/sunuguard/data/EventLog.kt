package sn.cfc.sunuguard.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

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

/** Journal local des événements (200 derniers), stocké sur le téléphone uniquement. */
object EventLog {
    private const val PREFS = "cfc_shield_events"
    private const val KEY = "events"
    private const val MAX = 1000

    @Synchronized
    fun add(ctx: Context, kind: ShieldEvent.Kind, severity: ShieldEvent.Severity, title: String, detail: String) {
        val list = load(ctx).toMutableList()
        list.add(0, ShieldEvent(System.currentTimeMillis(), kind, severity, title, detail))
        save(ctx, list.take(MAX))
    }

    @Synchronized
    fun all(ctx: Context): List<ShieldEvent> = load(ctx)

    fun byKind(ctx: Context, vararg kinds: ShieldEvent.Kind): List<ShieldEvent> =
        all(ctx).filter { it.kind in kinds }

    @Synchronized
    fun clear(ctx: Context) = save(ctx, emptyList())

    private fun load(ctx: Context): List<ShieldEvent> {
        val raw = ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY, null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                runCatching {
                    ShieldEvent(
                        o.getLong("t"),
                        ShieldEvent.Kind.valueOf(o.getString("k")),
                        ShieldEvent.Severity.valueOf(o.getString("s")),
                        o.getString("ti"),
                        o.optString("d")
                    )
                }.getOrNull()
            }
        }.getOrDefault(emptyList())
    }

    private fun save(ctx: Context, list: List<ShieldEvent>) {
        val arr = JSONArray()
        list.forEach {
            arr.put(
                JSONObject().put("t", it.time).put("k", it.kind.name).put("s", it.severity.name)
                    .put("ti", it.title).put("d", it.detail)
            )
        }
        ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY, arr.toString()).apply()
    }
}
