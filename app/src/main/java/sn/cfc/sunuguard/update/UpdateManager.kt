package sn.cfc.sunuguard.update

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import org.json.JSONArray
import org.json.JSONObject
import sn.cfc.sunuguard.BuildConfig
import sn.cfc.sunuguard.Notifier
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ShieldEvent
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Système de mise à jour CFC (sans Play Store).
 *
 * - La télécommande est dans Supabase (table app_config) : stable_build, min_build, update_notes, announcement.
 * - Les APK sont fabriqués et signés par GitHub Actions, publiés en « release » v<numéro>.
 * - L'appli ne propose une version que si Fallou l'a publiée (stable_build), sauf en mode testeur.
 * - Avant d'installer : empreinte SHA-256 vérifiée, et signature identique à celle de l'appli installée
 *   (un faux CFC-Shield est refusé avant même qu'Android ne le refuse).
 */
object UpdateManager {

    data class Release(val code: Int, val name: String, val apkUrl: String, val shaUrl: String?, val notes: String, val test: Boolean)

    data class State(
        val current: Int,
        val release: Release?,
        val minBuild: Int,
        val notes: String,
        val announcement: String,
        val checkedAt: Long,
        val error: String? = null
    ) {
        val available get() = release != null && release.code > current
        val mandatory get() = minBuild > current
    }

    private const val PREFS = "updates"
    private const val UA = "CFC-Shield-Updater"

    @Volatile var last: State? = null
        private set

    fun currentBuild(): Int = BuildConfig.VERSION_CODE

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    fun testerMode(ctx: Context) = prefs(ctx).getBoolean("tester", false)
    fun setTesterMode(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean("tester", on).apply()

    /** Dernier état connu (fonctionne hors connexion). */
    fun cached(ctx: Context): State {
        last?.let { return it }
        val p = prefs(ctx)
        val rel = p.getString("release", null)?.let { runCatching { parseCached(JSONObject(it)) }.getOrNull() }
        return State(currentBuild(), rel, p.getInt("min_build", 0), p.getString("notes", "") ?: "",
            p.getString("announcement", "") ?: "", p.getLong("checked_at", 0L))
    }

    /** Vérifie en ligne (à appeler hors du fil principal). */
    fun check(ctx: Context, notify: Boolean = false): State {
        val state = runCatching {
            val cfg = fetchConfig()
            val stable = cfg["stable_build"]?.toIntOrNull() ?: 0
            val minBuild = cfg["min_build"]?.toIntOrNull() ?: 0
            val notes = cfg["update_notes"].orEmpty()
            val announcement = cfg["announcement"].orEmpty()
            val candidates = mutableListOf<Release>()
            if (stable > 0) fetchRelease(stable)?.let { candidates += it.copy(test = false, notes = notes.ifBlank { it.notes }) }
            if (testerMode(ctx)) fetchLatestTest()?.let { candidates += it }
            val best = candidates.filter { it.code > currentBuild() }.maxByOrNull { it.code }
            State(currentBuild(), best, minBuild, notes, announcement, System.currentTimeMillis())
        }.getOrElse { e ->
            cached(ctx).copy(error = e.message ?: "pas de connexion")
        }
        if (state.error == null) save(ctx, state)
        last = state
        if (notify && state.available) maybeNotify(ctx, state)
        return state
    }

    fun checkAsync(ctx: Context, notify: Boolean = true) {
        val app = ctx.applicationContext
        Thread({ runCatching { check(app, notify) } }, "cfc-update").start()
    }

    private fun maybeNotify(ctx: Context, s: State) {
        val r = s.release ?: return
        val p = prefs(ctx)
        if (p.getInt("notified", 0) >= r.code) return
        p.edit().putInt("notified", r.code).apply()
        Notifier.info(ctx, 7700, if (s.mandatory) "Mise à jour obligatoire de CFC-Shield" else "Nouvelle version de CFC-Shield",
            "Version ${r.name} disponible. Ouvrez CFC-Shield pour l'installer." + if (s.notes.isNotBlank()) " ${s.notes}" else "")
    }

    // ------------------------------------------------------------------------------------------ téléchargement

    /** Télécharge, vérifie l'empreinte et la signature. Retourne le fichier prêt à installer. */
    fun download(ctx: Context, r: Release, progress: (Float) -> Unit): File {
        val dir = File(ctx.cacheDir, "updates").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val file = File(dir, "CFC-Shield-${r.code}.apk")
        val md = MessageDigest.getInstance("SHA-256")
        val conn = open(r.apkUrl)
        val total = conn.contentLengthLong.takeIf { it > 0 } ?: -1L
        conn.inputStream.use { input ->
            file.outputStream().use { out ->
                val buf = ByteArray(64 * 1024)
                var done = 0L
                while (true) {
                    val n = input.read(buf); if (n <= 0) break
                    out.write(buf, 0, n); md.update(buf, 0, n); done += n
                    if (total > 0) progress(done.toFloat() / total)
                }
            }
        }
        val sha = md.digest().joinToString("") { "%02x".format(it) }
        r.shaUrl?.let { url ->
            val expected = get(url).trim().split(Regex("\\s+")).firstOrNull()?.lowercase()
            if (expected != null && expected != sha) { file.delete(); error("Empreinte incorrecte : fichier corrompu ou modifié.") }
        }
        if (!sameSigner(ctx, file)) {
            file.delete()
            EventLog.add(ctx, ShieldEvent.Kind.SYSTEM, ShieldEvent.Severity.DANGER, "Mise à jour refusée",
                "La version ${r.name} n'est pas signée avec la clé de cette installation.")
            error("Signature différente : cette version n'est pas signée par la même clé CFC. " +
                "Si vous avez une version de test ancienne, désinstallez-la puis installez la version officielle.")
        }
        EventLog.add(ctx, ShieldEvent.Kind.SYSTEM, ShieldEvent.Severity.INFO, "Mise à jour téléchargée",
            "Version ${r.name} — SHA-256 $sha")
        return file
    }

    fun canInstall(ctx: Context): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.O || ctx.packageManager.canRequestPackageInstalls()

    fun allowInstallIntent(ctx: Context): Intent =
        Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + ctx.packageName))

    fun installIntent(ctx: Context, file: File): Intent {
        val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".files", file)
        return Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    @Suppress("DEPRECATION")
    private fun sameSigner(ctx: Context, apk: File): Boolean = runCatching {
        val pm = ctx.packageManager
        fun certs(info: android.content.pm.PackageInfo?): Set<String> {
            info ?: return emptySet()
            val sigs = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.let {
                if (it.hasMultipleSigners()) it.apkContentsSigners else it.signingCertificateHistory
            } else info.signatures
            return sigs.orEmpty().map { s -> MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) } }.toSet()
        }
        val flag = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val mine = certs(pm.getPackageInfo(ctx.packageName, flag))
        val archive = pm.getPackageArchiveInfo(apk.absolutePath, flag)?.also { it.applicationInfo?.let { ai ->
            ai.sourceDir = apk.absolutePath; ai.publicSourceDir = apk.absolutePath } }
        if (archive?.packageName != ctx.packageName) return@runCatching false
        val theirs = certs(archive)
        mine.isNotEmpty() && theirs.isNotEmpty() && mine.intersect(theirs).isNotEmpty()
    }.getOrDefault(false)

    // ------------------------------------------------------------------------------------------ réseau

    private fun fetchConfig(): Map<String, String> {
        val url = BuildConfig.SUPABASE_URL + "/rest/v1/app_config?select=key,value"
        val arr = JSONArray(get(url, supabase = true))
        return (0 until arr.length()).associate { i -> arr.getJSONObject(i).let { it.getString("key") to it.optString("value") } }
    }

    private fun fetchRelease(code: Int): Release? = runCatching {
        parseRelease(JSONObject(get("https://api.github.com/repos/${BuildConfig.UPDATE_REPO}/releases/tags/v$code")))
    }.getOrNull()

    private fun fetchLatestTest(): Release? {
        val arr = JSONArray(get("https://api.github.com/repos/${BuildConfig.UPDATE_REPO}/releases?per_page=10"))
        return (0 until arr.length()).mapNotNull { runCatching { parseRelease(arr.getJSONObject(it)) }.getOrNull() }
            .maxByOrNull { it.code }
    }

    private fun parseRelease(o: JSONObject): Release? {
        if (o.optBoolean("draft")) return null
        val tag = o.optString("tag_name")
        val code = tag.removePrefix("v").toIntOrNull() ?: return null
        if (!tag.startsWith("v")) return null
        val assets = o.optJSONArray("assets") ?: return null
        var apk: String? = null; var sha: String? = null
        for (i in 0 until assets.length()) {
            val a = assets.getJSONObject(i)
            val n = a.optString("name"); val u = a.optString("browser_download_url")
            if (n.endsWith(".apk")) apk = u
            if (n.endsWith(".sha256")) sha = u
        }
        return Release(code, o.optString("name").ifBlank { tag }, apk ?: return null, sha,
            o.optString("body").take(600), o.optBoolean("prerelease"))
    }

    private fun open(url: String, supabase: Boolean = false): HttpURLConnection {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 15_000; c.readTimeout = 30_000
        c.instanceFollowRedirects = true
        c.setRequestProperty("User-Agent", UA)
        if (supabase) c.setRequestProperty("apikey", BuildConfig.SUPABASE_KEY)
        else c.setRequestProperty("Accept", "application/vnd.github+json, application/octet-stream, */*")
        if (c.responseCode !in 200..299) error("Serveur indisponible (${c.responseCode})")
        return c
    }

    private fun get(url: String, supabase: Boolean = false): String =
        open(url, supabase).inputStream.bufferedReader().use { it.readText() }

    // ------------------------------------------------------------------------------------------ cache

    private fun save(ctx: Context, s: State) {
        prefs(ctx).edit()
            .putInt("min_build", s.minBuild).putString("notes", s.notes).putString("announcement", s.announcement)
            .putLong("checked_at", s.checkedAt)
            .putString("release", s.release?.let {
                JSONObject().put("code", it.code).put("name", it.name).put("apk", it.apkUrl).put("sha", it.shaUrl ?: "")
                    .put("notes", it.notes).put("test", it.test).toString()
            })
            .apply()
    }

    private fun parseCached(o: JSONObject) = Release(o.getInt("code"), o.getString("name"), o.getString("apk"),
        o.optString("sha").ifBlank { null }, o.optString("notes"), o.optBoolean("test"))
}
