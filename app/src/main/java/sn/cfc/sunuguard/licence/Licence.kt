package sn.cfc.sunuguard.licence

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.telephony.TelephonyManager
import org.json.JSONObject
import sn.cfc.sunuguard.BuildConfig
import sn.cfc.sunuguard.net.CfcCloud
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/**
 * Licence CFC-Shield.
 * - Gratuit pour tous : Communauté (vérifier, signaler, alertes CFC) et filtre des appels signalés.
 * - Protection complète : pendant l'essai gratuit, puis avec un code de licence vendu par CFC.
 * Le téléphone est identifié par une empreinte anonyme (ANDROID_ID haché) : la licence et l'essai
 * survivent à une réinstallation, sans nom ni numéro.
 */
object Licence {

    data class State(
        val full: Boolean,
        val trialEnds: Long,
        val licenceCode: String?,
        val client: String?,
        val plan: String?,
        val licenceExpires: Long,
        val licenceActive: Boolean,
        val region: String?,
        val checkedAt: Long,
        /** Heure de référence (anti-recul d'horloge). */
        val now: Long = System.currentTimeMillis(),
        /** Vrai si la date de fin d'essai vient du serveur CFC. */
        val trialConfirmed: Boolean = true
    ) {
        val inTrial get() = !(licenceActive && licenceExpires > now) && trialEnds > now
        val trialDaysLeft get() = LicencePolicy.daysLeft(now, trialEnds)
        val fullAccess get() = LicencePolicy.isFull(now, licenceActive, licenceExpires, trialEnds)
    }

    val regions = listOf("Dakar", "Diourbel", "Fatick", "Kaffrine", "Kaolack", "Kédougou", "Kolda", "Louga", "Matam",
        "Saint-Louis", "Sédhiou", "Tambacounda", "Thiès", "Ziguinchor", "Hors du Sénégal")

    private const val PREFS = "licence"
    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** Protection complète disponible ? (décision locale, hors connexion, mise à jour par le serveur). */
    fun full(ctx: Context): Boolean = state(ctx).fullAccess

    fun state(ctx: Context): State {
        val p = prefs(ctx)
        val local = System.currentTimeMillis()
        val firstLocal = p.getLong("first_local", 0L).takeIf { it > 0 } ?: local.also {
            p.edit().putLong("first_local", it).apply()
        }
        // Anti-recul d'horloge : on retient la plus grande heure vue (écriture au plus toutes les 10 minutes).
        val maxSeen = p.getLong("max_seen", 0L)
        if (local - maxSeen > 10 * 60_000L) p.edit().putLong("max_seen", local).apply()
        val now = LicencePolicy.trustedNow(local, maxSeen)
        val serverTrialEnd = if (p.contains("trial_ends")) p.getLong("trial_ends", 0L) else null
        return State(
            now = now,
            trialConfirmed = serverTrialEnd != null,
            full = p.getBoolean("full", true),
            trialEnds = LicencePolicy.effectiveTrialEnd(serverTrialEnd, firstLocal),
            licenceCode = p.getString("code", null),
            client = p.getString("client", null),
            plan = p.getString("plan", null),
            licenceExpires = p.getLong("lic_expires", 0L),
            licenceActive = p.getBoolean("lic_active", false),
            region = p.getString("region", null),
            checkedAt = p.getLong("checked_at", 0L)
        )
    }

    fun region(ctx: Context) = prefs(ctx).getString("region", null)
    fun regionAsked(ctx: Context) = prefs(ctx).getBoolean("region_asked", false)
    fun setRegion(ctx: Context, region: String?) {
        prefs(ctx).edit().putString("region", region).putBoolean("region_asked", true).apply()
        pingAsync(ctx, force = true)
    }
    fun skipRegion(ctx: Context) = prefs(ctx).edit().putBoolean("region_asked", true).apply()

    // ------------------------------------------------------------------------------------------ serveur

    /** Signale le téléphone au serveur et récupère l'état de la licence. Hors fil principal. */
    fun ping(ctx: Context): State {
        val body = JSONObject()
            .put("p_hash", deviceHash(ctx))
            .put("p_build", BuildConfig.VERSION_CODE)
            .put("p_android", Build.VERSION.RELEASE ?: "")
            .put("p_brand", (Build.MANUFACTURER ?: "").replaceFirstChar { it.uppercase() })
            .put("p_country", country(ctx) ?: JSONObject.NULL)
            .put("p_region", region(ctx) ?: JSONObject.NULL)
        val res = JSONObject(CfcCloud.authedRpc(ctx, "device_ping", body.toString()))
        save(ctx, res)
        return state(ctx)
    }

    fun pingAsync(ctx: Context, force: Boolean = false) {
        val app = ctx.applicationContext
        if (!force && System.currentTimeMillis() - state(app).checkedAt < 12 * 3_600_000L) return
        Thread({ runCatching { ping(app) } }, "cfc-licence").start()
    }

    /** Active un code. Retourne l'état, ou lève une erreur avec un message lisible. */
    fun activate(ctx: Context, code: String): State {
        if (state(ctx).checkedAt == 0L) ping(ctx)
        val body = JSONObject().put("p_hash", deviceHash(ctx)).put("p_code", code.trim())
        val res = JSONObject(CfcCloud.authedRpc(ctx, "activate_licence", body.toString()))
        res.optString("error").takeIf { it.isNotBlank() && it != "null" }?.let { throw CfcCloud.CloudException(it) }
        save(ctx, res)
        return state(ctx)
    }

    private fun save(ctx: Context, o: JSONObject) {
        val e = prefs(ctx).edit()
        e.putBoolean("full", o.optBoolean("full", true))
        parseTime(o.optString("trial_ends"))?.let { e.putLong("trial_ends", it) }
        val l = o.optJSONObject("licence")
        if (l != null) {
            e.putString("code", l.optString("code")).putString("client", l.optString("client"))
                .putString("plan", l.optString("plan")).putBoolean("lic_active", l.optBoolean("active"))
                .putLong("lic_expires", parseTime(l.optString("expires_at")) ?: 0L)
        } else {
            e.remove("code").remove("client").remove("plan").putBoolean("lic_active", false).putLong("lic_expires", 0L)
        }
        o.optString("region").takeIf { it.isNotBlank() && it != "null" }?.let {
            if (region(ctx) == null) e.putString("region", it)
        }
        // L'heure du serveur fait foi : elle corrige aussi une horloge de téléphone réglée dans le futur.
        parseTime(o.optString("server_time"))?.let { e.putLong("max_seen", it) }
        e.putLong("checked_at", System.currentTimeMillis())
        e.apply()
    }

    private fun parseTime(iso: String?): Long? = runCatching {
        if (iso.isNullOrBlank() || iso == "null") return null
        val f = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        f.parse(iso.take(19))!!.time
    }.getOrNull()

    /** Empreinte anonyme du téléphone : ne permet pas de retrouver la personne. */
    @SuppressLint("HardwareIds")
    fun deviceHash(ctx: Context): String {
        val id = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ANDROID_ID)
            ?: prefs(ctx).getString("fallback_id", null)
            ?: java.util.UUID.randomUUID().toString().also { prefs(ctx).edit().putString("fallback_id", it).apply() }
        return MessageDigest.getInstance("SHA-256").digest("cfc-shield:$id".toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    private fun country(ctx: Context): String? = runCatching {
        val tm = ctx.getSystemService(TelephonyManager::class.java)
        (tm.simCountryIso?.takeIf { it.isNotBlank() } ?: tm.networkCountryIso?.takeIf { it.isNotBlank() })?.uppercase()
    }.getOrNull()

    fun planLabel(plan: String?) = when (plan) {
        "particulier" -> "Particulier"; "commercant" -> "Commerçant"; "entreprise" -> "Entreprise"; "partenaire" -> "Partenaire"
        else -> plan ?: ""
    }
}
