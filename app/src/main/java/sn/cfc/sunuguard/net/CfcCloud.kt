package sn.cfc.sunuguard.net

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import sn.cfc.sunuguard.BuildConfig
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.UUID

/**
 * Client du serveur CFC Sécurité (Supabase).
 * Compte anonyme automatique : aucun numéro, aucun e-mail. Le serveur ne connaît qu'un identifiant aléatoire.
 */
object CfcCloud {

    class CloudException(msg: String) : Exception(msg)

    data class FeedItem(val id: Long, val createdAt: String, val kind: String, val display: String, val category: String,
                        val threatStatus: String, val reporters: Int, val message: String?, val audioUrl: String?, val author: String)

    data class Lookup(val kind: String, val display: String, val category: String, val status: String,
                      val reporters: Int, val publishedMessages: Int)

    data class Alert(val id: Long, val title: String, val body: String, val audioUrl: String?, val level: String, val createdAt: String)

    data class MyReport(val id: Long, val kind: String, val value: String, val category: String, val status: String, val createdAt: String)

    private const val PREFS = "cfc_cloud"
    private val base get() = BuildConfig.SUPABASE_URL
    private val key get() = BuildConfig.SUPABASE_KEY

    val categories = linkedMapOf(
        "arnaque_wave" to "Arnaque Wave / Orange Money",
        "faux_agent" to "Faux agent (banque, opérateur, police)",
        "faux_lien" to "Faux lien / faux site",
        "appli_espionne" to "Appli espionne ou piégée",
        "faux_gain" to "Faux gain / loterie / emploi",
        "harcelement" to "Harcèlement / menaces",
        "autre" to "Autre"
    )

    val kinds = linkedMapOf("phone" to "Numéro de téléphone", "domain" to "Site ou lien", "app" to "Application (nom du paquet)",
        "sms_sender" to "Expéditeur de SMS")

    fun statusLabel(s: String) = when (s) {
        "confirme" -> "Arnaque confirmée par CFC"
        "suspect" -> "Suspect : signalé par plusieurs personnes"
        "en_attente" -> "En cours de vérification"
        "conteste" -> "Contesté, retiré"
        "rejete" -> "Signalement rejeté"
        "publie" -> "Publié"
        else -> s
    }

    // ------------------------------------------------------------------------------------------ session anonyme

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Synchronized
    private fun token(ctx: Context): Pair<String, String> {
        val p = prefs(ctx)
        val access = p.getString("access", null)
        val refresh = p.getString("refresh", null)
        val uid = p.getString("uid", null)
        val exp = p.getLong("exp", 0L)
        if (access != null && uid != null && System.currentTimeMillis() < exp - 60_000L) return access to uid
        val json = if (refresh != null) {
            runCatching { call("POST", "/auth/v1/token?grant_type=refresh_token", JSONObject().put("refresh_token", refresh).toString()) }
                .getOrNull()
        } else null
        val res = json ?: try {
            call("POST", "/auth/v1/signup", JSONObject().put("data", JSONObject()).toString())
        } catch (e: CloudException) {
            if (e.message?.contains("anonymous", true) == true)
                throw CloudException("Le serveur CFC n'accepte pas encore les comptes anonymes (réglage à activer par CFC).")
            throw e
        }
        val o = JSONObject(res)
        val a = o.getString("access_token")
        val u = o.getJSONObject("user").getString("id")
        p.edit().putString("access", a).putString("refresh", o.optString("refresh_token"))
            .putString("uid", u).putLong("exp", System.currentTimeMillis() + o.optLong("expires_in", 3600) * 1000).apply()
        return a to u
    }

    /** Appel d'une fonction du serveur avec le compte anonyme du téléphone. */
    fun authedRpc(ctx: Context, name: String, body: String): String {
        val (access, _) = token(ctx)
        return call("POST", "/rest/v1/rpc/$name", body, access)
    }

    fun hasAccount(ctx: Context) = prefs(ctx).getString("uid", null) != null
    fun pseudo(ctx: Context) = prefs(ctx).getString("pseudo", "") ?: ""

    // ------------------------------------------------------------------------------------------ actions

    fun report(ctx: Context, kind: String, value: String, category: String, message: String?, voice: File?, anonymous: Boolean) {
        val (access, uid) = token(ctx)
        val audioPath = voice?.let { uploadVoice(access, uid, it) }
        val body = JSONObject().put("kind", kind).put("value_raw", value).put("category", category)
            .put("anonymous", anonymous)
        if (!message.isNullOrBlank()) body.put("message", message.trim().take(500))
        if (audioPath != null) body.put("audio_path", audioPath)
        call("POST", "/rest/v1/reports", body.toString(), access, prefer = "return=minimal")
    }

    /** Signalement rapide en arrière-plan (bouton « Bloquer et signaler », lien dangereux bloqué). */
    fun reportAsync(ctx: Context, kind: String, value: String, category: String) {
        val app = ctx.applicationContext
        Thread({
            val r = runCatching { report(app, kind, value, category, null, null, anonymous = true) }
            sn.cfc.sunuguard.data.EventLog.add(app, sn.cfc.sunuguard.data.ShieldEvent.Kind.SYSTEM,
                sn.cfc.sunuguard.data.ShieldEvent.Severity.INFO,
                if (r.isSuccess) "Signalé à la communauté CFC" else "Signalement non envoyé",
                if (r.isSuccess) value else "$value — ${r.exceptionOrNull()?.message}")
        }, "cfc-report").start()
    }

    fun dispute(ctx: Context, kind: String, value: String, message: String, contact: String?) {
        val (access, _) = token(ctx)
        val body = JSONObject().put("kind", kind).put("value_raw", value).put("message", message.trim().take(1000))
        if (!contact.isNullOrBlank()) body.put("contact", contact.trim().take(100))
        call("POST", "/rest/v1/disputes", body.toString(), access, prefer = "return=minimal")
    }

    fun setPseudo(ctx: Context, pseudo: String) {
        val (access, _) = token(ctx)
        val p = pseudo.trim().take(30)
        call("POST", "/rest/v1/rpc/set_pseudo", JSONObject().put("p_pseudo", p).toString(), access)
        prefs(ctx).edit().putString("pseudo", p).apply()
    }

    fun myReports(ctx: Context): List<MyReport> {
        if (!hasAccount(ctx)) return emptyList()
        val (access, _) = token(ctx)
        val arr = JSONArray(call("GET", "/rest/v1/reports?select=id,kind,value_raw,category,status,created_at&order=id.desc&limit=50",
            null, access))
        return (0 until arr.length()).map { i -> arr.getJSONObject(i).let {
            MyReport(it.getLong("id"), it.getString("kind"), it.getString("value_raw"), it.getString("category"),
                it.getString("status"), it.getString("created_at"))
        } }
    }

    fun lookup(kind: String, value: String): Lookup? {
        val arr = JSONArray(call("POST", "/rest/v1/rpc/lookup", JSONObject().put("p_kind", kind).put("p_value", value).toString()))
        if (arr.length() == 0) return null
        val o = arr.getJSONObject(0)
        return Lookup(o.getString("kind"), o.getString("display"), o.getString("category"), o.getString("status"),
            o.optInt("reporters"), o.optInt("published_messages"))
    }

    fun feed(before: Long? = null): List<FeedItem> {
        val body = JSONObject().put("p_limit", 30).put("p_before", before ?: JSONObject.NULL)
        val arr = JSONArray(call("POST", "/rest/v1/rpc/community_feed", body.toString()))
        val paths = (0 until arr.length()).mapNotNull { i ->
            arr.getJSONObject(i).optString("audio_path").takeIf { a -> a.isNotBlank() && a != "null" } }
        val signed = runCatching { signVoices(paths) }.getOrDefault(emptyMap())
        return (0 until arr.length()).map { i -> arr.getJSONObject(i).let {
            FeedItem(it.getLong("id"), it.getString("created_at"), it.getString("kind"), it.getString("display"),
                it.getString("category"), it.getString("threat_status"), it.optInt("reporters"),
                it.optString("message").takeIf { m -> m.isNotBlank() && m != "null" },
                it.optString("audio_path").takeIf { a -> a.isNotBlank() && a != "null" }?.let { a -> signed[a] },
                it.optString("author", "Anonyme"))
        } }
    }

    fun alerts(): List<Alert> {
        val arr = JSONArray(call("GET", "/rest/v1/alerts?select=id,title,body,audio_url,level,created_at&order=id.desc&limit=20"))
        return (0 until arr.length()).map { i -> arr.getJSONObject(i).let {
            Alert(it.getLong("id"), it.getString("title"), it.optString("body"),
                it.optString("audio_url").takeIf { a -> a.isNotBlank() && a != "null" }, it.optString("level", "info"),
                it.getString("created_at"))
        } }
    }

    /** Menaces modifiées depuis [since] (ISO-8601), page par page. */
    fun threatsSince(since: String?, limit: Int = 1000): JSONArray {
        val filter = since?.let { "&updated_at=gt." + URLEncoder.encode(it, "UTF-8") } ?: ""
        return JSONArray(call("GET",
            "/rest/v1/threats?select=kind,value_hash,value,category,status,reporters,updated_at&order=updated_at.asc&limit=$limit$filter"))
    }

    /**
     * Les vocaux sont privés (depuis 0.8.117) : le serveur délivre des liens d'écoute valables 1 heure,
     * uniquement pour les vocaux des signalements publiés (règle vérifiée côté serveur).
     */
    private fun signVoices(paths: List<String>): Map<String, String> {
        if (paths.isEmpty()) return emptyMap()
        val body = JSONObject().put("expiresIn", 3600).put("paths", JSONArray(paths.distinct()))
        val arr = JSONArray(call("POST", "/storage/v1/object/sign/voices", body.toString()))
        val out = HashMap<String, String>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val path = o.optString("path")
            val url = o.optString("signedURL").ifBlank { o.optString("signedUrl") }
            if (path.isBlank() || url.isBlank() || url == "null") continue
            out[path] = if (url.startsWith("http")) url else "$base/storage/v1$url"
        }
        return out
    }

    private fun uploadVoice(access: String, uid: String, f: File): String {
        if (f.length() > 1_000_000) throw CloudException("Vocal trop long (30 secondes maximum).")
        val path = "$uid/${UUID.randomUUID()}.m4a"
        val c = URL("$base/storage/v1/object/voices/$path").openConnection() as HttpURLConnection
        c.requestMethod = "POST"; c.doOutput = true
        c.connectTimeout = 15_000; c.readTimeout = 30_000
        c.setRequestProperty("apikey", key)
        c.setRequestProperty("Authorization", "Bearer $access")
        c.setRequestProperty("Content-Type", "audio/mp4")
        c.outputStream.use { out -> f.inputStream().use { it.copyTo(out) } }
        val code = c.responseCode
        if (code == 400 || code == 403) throw CloudException("Limite atteinte : 5 messages vocaux par jour. Envoyez votre signalement sans vocal ou réessayez demain.")
        if (code !in 200..299) throw CloudException("Envoi du vocal impossible ($code).")
        return path
    }

    // ------------------------------------------------------------------------------------------ HTTP

    private fun call(method: String, path: String, body: String? = null, access: String? = null, prefer: String? = null): String {
        val c = URL(base + path).openConnection() as HttpURLConnection
        try {
            c.requestMethod = method
            c.connectTimeout = 15_000; c.readTimeout = 30_000
            c.setRequestProperty("apikey", key)
            if (access != null) c.setRequestProperty("Authorization", "Bearer $access")
            c.setRequestProperty("Accept", "application/json")
            if (prefer != null) c.setRequestProperty("Prefer", prefer)
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toByteArray()) }
            }
            val code = c.responseCode
            val text = (if (code in 200..299) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
            if (code !in 200..299) {
                val msg = runCatching { JSONObject(text).let { it.optString("message").ifBlank { it.optString("msg") }
                    .ifBlank { it.optString("error_description") } } }.getOrNull()
                throw CloudException(msg?.takeIf { it.isNotBlank() } ?: "Serveur CFC indisponible ($code)")
            }
            return text.ifBlank { "[]" }
        } catch (e: CloudException) {
            throw e
        } catch (e: Exception) {
            throw CloudException("Pas de connexion au serveur CFC.")
        } finally {
            c.disconnect()
        }
    }
}
