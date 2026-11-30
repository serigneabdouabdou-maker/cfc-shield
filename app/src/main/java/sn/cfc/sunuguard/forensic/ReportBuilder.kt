package sn.cfc.sunuguard.forensic

import android.content.ContentValues
import android.content.Context
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.text.Layout
import android.text.StaticLayout
import android.text.TextPaint
import sn.cfc.sunuguard.CompanyInfo
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.R
import sn.cfc.sunuguard.audit.Finding
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.data.StalkerwareDb
import sn.cfc.sunuguard.privacy.PrivacyAuditor
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Rapport forensique PDF aux couleurs de CFC : état du téléphone, menaces, vie privée,
 * intégrité, cartes SIM, boîte noire et journal. Empreinte SHA-256 calculée à la fin
 * pour prouver que le fichier n'a pas été modifié après sa remise.
 */
object ReportBuilder {

    data class Report(val file: File, val sha256: String, val pages: Int, val dangers: Int, val warnings: Int)

    private const val W = 595
    private const val H = 842
    private const val M = 40f
    private val BLUE = Color.parseColor("#0870B0")
    private val RED = Color.parseColor("#D61F17")
    private val INK = Color.parseColor("#0D1B2C")
    private val MUTED = Color.parseColor("#4A5B70")
    private val GREEN = Color.parseColor("#15803D")
    private val ORANGE = Color.parseColor("#C2410C")
    private val TINT = Color.parseColor("#EDF3FA")

    fun build(ctx: Context, client: String, ref: String, hours: Int = 48): Report {
        val now = System.currentTimeMillis()
        val fmt = SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.FRENCH)
        val stamp = SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date(now))
        val version = runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: "?"

        // --- collecte
        val audit = SecurityAuditor(ctx).runFullAudit()
        val privacy = PrivacyAuditor(ctx).run()
        val integrity = Integrity.check(ctx)
        val status = Protection.status(ctx)
        val sims = SimWatch.current(ctx)
        val timeline = BlackBox.timeline(ctx, now - hours * 3_600_000L, now)
            .filter { it.tag != BlackBox.Tag.NONE || it.kind != BlackBox.Kind.APP }
        val alerts = EventLog.all(ctx).filter { it.severity != ShieldEvent.Severity.INFO && now - it.time < 30L * 86_400_000L }

        val findings = (audit.findings + privacy.findings.filter { it.level != Finding.Level.INFO })
            .distinctBy { it.title }
        val dangers = findings.count { it.level == Finding.Level.DANGER }
        val warns = findings.count { it.level == Finding.Level.WARN }

        val doc = PdfDocument()
        val w = Writer(ctx, doc, ref.ifBlank { "Rapport $stamp" }, version)

        // --- page de garde
        w.title("Rapport de sécurité du téléphone")
        w.text("Établi par CFC-Shield $version · ${CompanyInfo.COMPANY}", 9f, MUTED)
        w.space(8f)
        w.keyValues(listOf(
            "Date du rapport" to fmt.format(Date(now)),
            "Client" to client.ifBlank { "—" },
            "Référence" to ref.ifBlank { "—" },
            "Téléphone" to "${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})",
            "Système" to "Android ${Build.VERSION.RELEASE} · correctif ${Build.VERSION.SECURITY_PATCH}",
            "Démarrage vérifié" to (integrity.bootState ?: "non disponible"),
            "Applications analysées" to "${audit.appsScanned}",
            "Score de sécurité" to "${audit.score} / 100"
        ))
        w.space(6f)
        val verdict = when {
            dangers > 0 -> "MENACE DÉTECTÉE : $dangers problème(s) grave(s) et $warns point(s) à vérifier."
            warns > 0 -> "Aucune menace grave. $warns point(s) à vérifier."
            else -> "Aucune menace détectée."
        }
        w.callout(verdict, if (dangers > 0) RED else if (warns > 0) ORANGE else GREEN)

        // --- constats
        w.section("1. Constats de sécurité")
        val order = listOf(Finding.Level.DANGER, Finding.Level.WARN)
        val important = findings.filter { it.level in order }.sortedBy { order.indexOf(it.level) }
        if (important.isEmpty()) w.text("Aucun constat grave ou à vérifier.", 10f, INK)
        important.forEach { f ->
            w.finding(f.level, f.title, f.detail)
        }

        // --- protections
        w.section("2. Protections CFC-Shield actives")
        w.keyValues(listOf(
            "Anti-intrusion (accessibilité)" to onOff(status.accessibility),
            "Surveillance temps réel" to onOff(status.realtime),
            "Appli Téléphone CFC" to onOff(status.dialer),
            "Filtre d'appels" to onOff(status.callFilter),
            "Pare-feu réseau" to onOff(status.firewall),
            "Bouclier anti-APK" to onOff(status.apkShield),
            "Détecteur de liens" to onOff(status.linkGuard),
            "Boîte noire" to onOff(BlackBox.hasAccess(ctx)),
            "Base de menaces" to "${ScamDatabase.stats().domains} sites · ${StalkerwareDb.counts().first} logiciels de traque"
        ))

        // --- vie privée
        w.section("3. Vie privée : micro, position, traqueurs")
        w.text("Logiciels de traque trouvés : ${privacy.trackers.size} · applis avec accès au micro : ${privacy.micApps.size} · " +
            "applis avec accès à la position : ${privacy.locationApps.size}.", 10f, INK)
        privacy.apps.filter { it.stalkerware != null || (it.sideloaded && (it.mic || it.backgroundLocation)) }.take(20).forEach { a ->
            w.bullet("${a.label} (${a.pkg}) — " + listOfNotNull(
                a.stalkerware?.let { "traqueur : ${it.name}" }, if (a.mic) "micro" else null,
                if (a.backgroundLocation) "position permanente" else null, if (a.sideloaded) "hors magasin" else null,
                if (a.hiddenIcon) "icône cachée" else null).joinToString(", "))
        }

        // --- SIM
        w.section("4. Cartes SIM")
        if (sims.isEmpty()) w.text("Information non disponible (autorisation téléphone non accordée).", 10f, MUTED)
        sims.forEach { w.bullet(it.text) }

        // --- boîte noire
        w.section("5. Boîte noire (dernières $hours heures)")
        if (!BlackBox.hasAccess(ctx)) {
            w.text("La boîte noire n'est pas activée (accès aux données d'utilisation non accordé).", 10f, MUTED)
        } else if (timeline.isEmpty()) {
            w.text("Aucun événement notable sur la période.", 10f, MUTED)
        } else {
            w.text("Événements notables : écran, verrouillage, applis d'argent, applis suspectes. Les séquences à risque " +
                "(appli suspecte puis appli d'argent en moins de 30 min) sont marquées « RISQUE ».", 9f, MUTED)
            timeline.sortedBy { it.time }.takeLast(120).forEach { e ->
                val tag = when (e.tag) {
                    BlackBox.Tag.MONEY -> " [argent]"
                    BlackBox.Tag.SUSPECT -> " [suspect]"
                    BlackBox.Tag.TRACKER -> " [traqueur]"
                    else -> ""
                }
                w.timelineRow(fmt.format(Date(e.time)), BlackBox.describe(e) + tag, e.risky)
            }
        }

        // --- alertes
        w.section("6. Alertes des 30 derniers jours")
        if (alerts.isEmpty()) w.text("Aucune alerte.", 10f, MUTED)
        alerts.take(60).forEach { a ->
            w.timelineRow(fmt.format(Date(a.time)), "${a.title} — ${a.detail}", a.severity == ShieldEvent.Severity.DANGER)
        }

        // --- méthode
        w.section("7. Méthode et limites")
        w.text("Analyse réalisée sur le téléphone, en lecture seule, par l'application CFC-Shield : applications installées et " +
            "leurs autorisations, services d'accessibilité, administrateurs, lecteurs de notifications, appli SMS par défaut, " +
            "intégrité du système, statistiques d'utilisation d'Android et journal de CFC-Shield. Aucune donnée n'a été " +
            "envoyée hors du téléphone. Les statistiques d'utilisation ne couvrent que les jours conservés par Android et " +
            "par l'archive de CFC-Shield ; un téléphone réinitialisé ne contient plus ces traces.", 9.5f, INK)
        w.space(10f)
        w.text("${CompanyInfo.COMPANY} — ${CompanyInfo.TAGLINE}", 9f, MUTED)
        w.text("Contact : ${CompanyInfo.PHONE} · ${CompanyInfo.LOCATION}", 9f, MUTED)

        w.finish()
        val dir = File(ctx.cacheDir, "reports").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val safeRef = ref.ifBlank { "rapport" }.replace(Regex("[^A-Za-z0-9_-]"), "_").take(30)
        val file = File(dir, "CFC-Shield_${safeRef}_$stamp.pdf")
        file.outputStream().use { doc.writeTo(it) }
        val pages = doc.pages.size
        doc.close()
        val sha = MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) }
        File(dir, file.name + ".sha256").writeText("$sha  ${file.name}\n")
        EventLog.add(ctx, ShieldEvent.Kind.SYSTEM, ShieldEvent.Severity.INFO, "Rapport PDF généré",
            "${file.name} — SHA-256 $sha")
        return Report(file, sha, pages, dangers, warns)
    }

    /** Copie le rapport dans Téléchargements (Android 10+). Retourne le nom affiché ou null. */
    fun saveToDownloads(ctx: Context, file: File): String? = runCatching {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return@runCatching null
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, file.name)
            put(MediaStore.MediaColumns.MIME_TYPE, "application/pdf")
            put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/CFC-Shield")
        }
        val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return@runCatching null
        ctx.contentResolver.openOutputStream(uri)?.use { out -> file.inputStream().use { it.copyTo(out) } }
        "Téléchargements/CFC-Shield/${file.name}"
    }.getOrNull()

    private fun onOff(b: Boolean) = if (b) "Actif" else "Inactif"

    /** Mise en page : en-tête et pied de page CFC, coupure de page automatique. */
    private class Writer(ctx: Context, private val doc: PdfDocument, private val ref: String, private val version: String) {
        private val logo = runCatching { BitmapFactory.decodeResource(ctx.resources, R.drawable.cfc_logo) }.getOrNull()
        private var page: PdfDocument.Page? = null
        private var canvas: Canvas? = null
        private var y = 0f
        private var n = 0
        private val bottom = H - 50f
        private val width = W - 2 * M

        init { newPage() }

        private fun newPage() {
            page?.let { doc.finishPage(it) }
            n++
            val p = doc.startPage(PdfDocument.PageInfo.Builder(W, H, n).create())
            page = p
            val c = p.canvas
            canvas = c
            val fill = Paint(Paint.ANTI_ALIAS_FLAG)
            fill.color = BLUE; c.drawRect(0f, 0f, W.toFloat(), 26f, fill)
            fill.color = RED; c.drawRect(0f, 26f, W.toFloat(), 29f, fill)
            val t = TextPaint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.WHITE; textSize = 8.5f; typeface = Typeface.DEFAULT_BOLD }
            c.drawText("CFC — Cissé Family Company · Sécurité numérique", M, 17f, t)
            t.typeface = Typeface.DEFAULT
            val r = "Réf. $ref"
            c.drawText(r, W - M - t.measureText(r), 17f, t)
            if (n == 1 && logo != null) {
                val h = 52f; val wl = h * logo.width / logo.height
                c.drawBitmap(logo, null, RectF(W - M - wl, 38f, W - M, 38f + h), null)
            }
            val f = TextPaint(Paint.ANTI_ALIAS_FLAG).apply { color = MUTED; textSize = 7.5f }
            val line = Paint().apply { color = Color.parseColor("#D9E3EF"); strokeWidth = 0.6f }
            c.drawLine(M, H - 38f, W - M, H - 38f, line)
            f.color = RED; f.typeface = Typeface.DEFAULT_BOLD
            c.drawText("Confidentiel — rapport établi pour le propriétaire du téléphone", M, H - 26f, f)
            f.color = MUTED; f.typeface = Typeface.DEFAULT
            c.drawText("CFC-Shield $version · ${CompanyInfo.COMPANY}", M, H - 16f, f)
            val pg = "Page $n"
            c.drawText(pg, W - M - f.measureText(pg), H - 16f, f)
            y = if (n == 1) 100f else 46f
        }

        private fun ensure(h: Float) { if (y + h > bottom) newPage() }

        private fun layout(text: String, size: Float, color: Int, bold: Boolean = false, w: Float = width): StaticLayout {
            val tp = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
                this.color = color; textSize = size; typeface = if (bold) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            }
            return StaticLayout.Builder.obtain(text, 0, text.length, tp, w.toInt())
                .setAlignment(Layout.Alignment.ALIGN_NORMAL).setLineSpacing(1.5f, 1f).build()
        }

        private fun draw(l: StaticLayout, x: Float) {
            ensure(l.height.toFloat())
            val c = canvas ?: return
            c.save(); c.translate(x, y); l.draw(c); c.restore()
            y += l.height
        }

        fun space(h: Float) { y += h }
        fun title(t: String) { draw(layout(t, 19f, INK, true, width - 140f), M); space(4f) }
        fun text(t: String, size: Float, color: Int) { draw(layout(t, size, color), M); space(4f) }

        fun section(t: String) {
            space(10f); ensure(40f)
            draw(layout(t, 13f, BLUE, true), M)
            val c = canvas ?: return
            val p = Paint().apply { color = Color.parseColor("#D9E3EF"); strokeWidth = 0.8f }
            c.drawLine(M, y + 3f, W - M, y + 3f, p)
            space(9f)
        }

        fun keyValues(rows: List<Pair<String, String>>) {
            rows.forEach { (k, v) ->
                val lk = layout(k, 9.5f, MUTED, false, 150f)
                val lv = layout(v, 9.5f, INK, true, width - 160f)
                val h = maxOf(lk.height, lv.height).toFloat()
                ensure(h + 3f)
                val c = canvas ?: return
                c.save(); c.translate(M, y); lk.draw(c); c.restore()
                c.save(); c.translate(M + 160f, y); lv.draw(c); c.restore()
                y += h + 3f
            }
        }

        fun callout(t: String, color: Int) {
            val l = layout(t, 11f, INK, true, width - 24f)
            val h = l.height + 16f
            ensure(h)
            val c = canvas ?: return
            val bg = Paint().apply { this.color = TINT }
            c.drawRect(M, y, W - M, y + h, bg)
            val bar = Paint().apply { this.color = color }
            c.drawRect(M, y, M + 4f, y + h, bar)
            c.save(); c.translate(M + 14f, y + 8f); l.draw(c); c.restore()
            y += h + 6f
        }

        fun finding(level: Finding.Level, title: String, detail: String) {
            val color = if (level == Finding.Level.DANGER) RED else ORANGE
            val tag = if (level == Finding.Level.DANGER) "DANGER" else "À VÉRIFIER"
            val lt = layout("$tag — $title", 10f, color, true)
            val ld = layout(detail, 9f, INK)
            ensure((lt.height + ld.height + 8).toFloat())
            draw(lt, M); draw(ld, M); space(6f)
        }

        fun bullet(t: String) { draw(layout("•  $t", 9.5f, INK), M + 4f); space(2f) }

        fun timelineRow(time: String, what: String, risky: Boolean) {
            val lt = layout(time, 8.5f, MUTED, false, 90f)
            val lw = layout(if (risky) "RISQUE — $what" else what, 8.5f, if (risky) RED else INK, risky, width - 95f)
            val h = maxOf(lt.height, lw.height).toFloat()
            ensure(h + 2f)
            val c = canvas ?: return
            c.save(); c.translate(M, y); lt.draw(c); c.restore()
            c.save(); c.translate(M + 95f, y); lw.draw(c); c.restore()
            y += h + 2f
        }

        fun finish() { page?.let { doc.finishPage(it) }; page = null }
    }
}
