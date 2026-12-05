package sn.cfc.sunuguard.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import sn.cfc.sunuguard.licence.Licence
import sn.cfc.sunuguard.net.CfcCloud

/**
 * Protection collective : envoi automatique et anonyme des menaces détectées sur ce téléphone
 * (nom d'appli dangereuse, empreinte d'APK piégé, domaine d'un lien piégé).
 * Jamais de message, de numéro, d'URL complète ni d'identité. Désactivable dans « Ma licence ».
 * Ce sont des OBSERVATIONS non fiables : le serveur vérifie le téléphone, ignore le niveau annoncé et ne compte que les
 * téléphones de confiance. Plusieurs observations → « suspect » (avertissement) ; seul un modérateur CFC peut confirmer.
 */
object Detections {

    private const val PREFS = "detections"
    private const val MAX_QUEUE = 100
    private const val RESEND_MS = 24 * 3_600_000L

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun enabled(ctx: Context) = prefs(ctx).getBoolean("enabled", true)
    fun setEnabled(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean("enabled", on).apply()
    fun sentCount(ctx: Context) = prefs(ctx).getInt("sent_total", 0)

    /** Ajoute une détection à envoyer (dédoublonnée sur 24 h). kind = app | apk | domain. */
    @Synchronized
    fun add(ctx: Context, kind: String, value: String?, danger: Boolean, reason: String) {
        if (value.isNullOrBlank() || !enabled(ctx) || kind !in setOf("app", "apk", "domain")) return
        val v = value.trim().lowercase()
        if (v == ctx.packageName) return
        // Mêmes règles que le serveur : jamais d'observation sur un site/appli officiel ou un nom trop générique.
        if (kind == "domain" && (TrustPolicy.normalizeHost(v) == null || TrustPolicy.isProtectedDomain(TrustPolicy.normalizeHost(v)!!))) return
        if (kind == "app" && TrustPolicy.isProtectedApp(v)) return
        val p = prefs(ctx)
        val key = "sent:$kind:$v"
        if (System.currentTimeMillis() - p.getLong(key, 0L) < RESEND_MS) return
        val queue = runCatching { JSONArray(p.getString("queue", "[]")) }.getOrDefault(JSONArray())
        for (i in 0 until queue.length()) {
            val o = queue.getJSONObject(i)
            if (o.optString("kind") == kind && o.optString("value") == v) return
        }
        if (queue.length() >= MAX_QUEUE) return
        queue.put(JSONObject().put("kind", kind).put("value", v).put("level", if (danger) "danger" else "warn")
            .put("reason", reason.take(180)))
        p.edit().putString("queue", queue.toString()).apply()
    }

    /** Envoie la file au serveur, en arrière-plan. */
    fun flushAsync(ctx: Context) {
        val app = ctx.applicationContext
        if (!enabled(app)) return
        Thread({ runCatching { flush(app) } }, "cfc-detections").start()
    }

    @Synchronized
    fun flush(ctx: Context): Int {
        val p = prefs(ctx)
        val queue = runCatching { JSONArray(p.getString("queue", "[]")) }.getOrDefault(JSONArray())
        if (queue.length() == 0) return 0
        if (Licence.state(ctx).checkedAt == 0L) Licence.ping(ctx)
        val batch = JSONArray()
        for (i in 0 until minOf(queue.length(), 50)) batch.put(queue.getJSONObject(i))
        val body = JSONObject().put("p_hash", Licence.deviceHash(ctx)).put("p_items", batch)
        CfcCloud.authedRpc(ctx, "report_detections", body.toString())
        val now = System.currentTimeMillis()
        val e = p.edit()
        for (i in 0 until batch.length()) {
            val o = batch.getJSONObject(i)
            e.putLong("sent:${o.getString("kind")}:${o.getString("value")}", now)
        }
        val rest = JSONArray()
        for (i in batch.length() until queue.length()) rest.put(queue.getJSONObject(i))
        e.putString("queue", rest.toString()).putInt("sent_total", p.getInt("sent_total", 0) + batch.length()).apply()
        return batch.length()
    }
}
