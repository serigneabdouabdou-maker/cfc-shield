package sn.cfc.sunuguard

import android.app.role.RoleManager
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import sn.cfc.sunuguard.audit.Finding
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.net.ThreatIntel

/**
 * Écran principal. UI construite en code (sans layout XML) pour un build minimal et robuste.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var results: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        ScamDatabase.ensureLoaded(applicationContext)
        ThreatIntel.syncNow(applicationContext)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ActivityCompat.requestPermissions(
                this, arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1
            )
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }

        root.addView(text("SunuGuard Lab", 22f, Typeface.BOLD, Color.BLACK))
        root.addView(text("Outil de sécurité — laboratoire", 13f, Typeface.NORMAL, Color.GRAY))
        root.addView(gap(dp(12)))

        root.addView(button("🔍 Analyser le téléphone") { runAudit() })
        root.addView(button("📞 Activer le filtre d'appels") { requestCallScreeningRole() })
        root.addView(button("⚙️ Réglages d'accessibilité") {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        })
        root.addView(button("🛡️ Réglages de sécurité") {
            runCatching { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) }
        })
        root.addView(gap(dp(12)))

        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(results)

        val scroll = ScrollView(this)
        scroll.addView(root)
        setContentView(scroll)

        runAudit()
    }

    private fun requestCallScreeningRole() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val rm = getSystemService(RoleManager::class.java)
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) {
                if (!rm.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)) {
                    startActivityForResult(
                        rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING), 2
                    )
                }
            }
        }
    }

    private fun runAudit() {
        results.removeAllViews()
        val findings = SecurityAuditor(this).runFullAudit()
        val danger = findings.count { it.level == Finding.Level.DANGER }
        val warn = findings.count { it.level == Finding.Level.WARN }
        val scoreColor = when {
            danger > 0 -> Color.parseColor("#D32F2F")
            warn > 0 -> Color.parseColor("#F9A825")
            else -> Color.parseColor("#2E7D32")
        }
        val scoreText = when {
            danger > 0 -> "⛔ $danger menace(s) détectée(s)"
            warn > 0 -> "⚠️ $warn point(s) à vérifier"
            else -> "✅ Aucun signal d'alerte"
        }
        results.addView(text("Résultat de l'analyse", 17f, Typeface.BOLD, Color.BLACK))
        results.addView(text(scoreText, 16f, Typeface.BOLD, scoreColor))
        val (nums, doms, hashes) = ScamDatabase.stats()
        results.addView(text("Base de menaces : $nums numéros · $doms domaines · $hashes empreintes", 12f, Typeface.NORMAL, Color.GRAY))
        results.addView(gap(dp(10)))
        findings.forEach { addFinding(it) }
    }

    private fun addFinding(f: Finding) {
        val color = when (f.level) {
            Finding.Level.DANGER -> Color.parseColor("#D32F2F")
            Finding.Level.WARN -> Color.parseColor("#F9A825")
            Finding.Level.INFO -> Color.parseColor("#455A64")
        }
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setBackgroundColor(Color.parseColor("#F5F5F5"))
        }
        card.addView(TextView(this).apply {
            text = f.title
            setTextColor(color)
            setTypeface(null, Typeface.BOLD)
            textSize = 14f
        })
        card.addView(TextView(this).apply {
            text = f.detail
            setTextColor(Color.DKGRAY)
            textSize = 12f
        })
        results.addView(card)
        results.addView(gap(dp(8)))
    }

    // --- helpers UI ---

    private fun text(s: String, size: Float, style: Int, color: Int): TextView =
        TextView(this).apply {
            text = s
            textSize = size
            setTextColor(color)
            setTypeface(null, style)
        }

    private fun button(s: String, onClick: () -> Unit): Button =
        Button(this).apply {
            text = s
            gravity = Gravity.START or Gravity.CENTER_VERTICAL
            setOnClickListener { onClick() }
        }

    private fun gap(h: Int): View =
        View(this).apply {
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, h)
        }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()
}
