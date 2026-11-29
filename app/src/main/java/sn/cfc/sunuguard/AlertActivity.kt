package sn.cfc.sunuguard

import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

/**
 * Alerte plein écran, bloquante : interrompt l'utilisateur quand une attaque de contrôle
 * à distance est détectée pendant l'usage d'une appli d'argent. C'est la "parade" légale
 * la plus forte sans root : on empêche l'utilisateur de saisir son code et on le guide.
 */
class AlertActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // S'afficher par-dessus tout, même écran verrouillé, et allumer l'écran.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(
                WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON or
                    WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON
            )
        }

        val rogue = intent.getStringExtra(EXTRA_ROGUE) ?: "une application tierce"

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(Color.parseColor("#B71C1C"))
            setPadding(dp(24), dp(24), dp(24), dp(24))
        }
        root.addView(TextView(this).apply {
            text = "⛔ DANGER"
            textSize = 34f
            setTextColor(Color.WHITE)
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
        })
        root.addView(TextView(this).apply {
            text = "Ne saisissez pas votre code !"
            textSize = 20f
            setTextColor(Color.WHITE)
            setTypeface(null, Typeface.BOLD)
            gravity = Gravity.CENTER
            setPadding(0, dp(16), 0, dp(16))
        })
        root.addView(TextView(this).apply {
            text = "Une application d'argent est ouverte pendant que « $rogue » contrôle votre écran. " +
                "C'est le signe d'une tentative de vol à distance.\n\n" +
                "1. Coupez le Wi-Fi et les données.\n" +
                "2. Désactivez ce service d'accessibilité.\n" +
                "3. Ne validez aucune opération."
            textSize = 15f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
        })
        root.addView(Button(this).apply {
            text = "Désactiver le service d'accessibilité"
            setOnClickListener {
                runCatching { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                finish()
            }
            val lp = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(24) }
            layoutParams = lp
        })
        root.addView(Button(this).apply {
            text = "J'ai compris"
            setOnClickListener { finish() }
        })

        setContentView(root)
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    companion object {
        const val EXTRA_ROGUE = "rogue"
    }
}
