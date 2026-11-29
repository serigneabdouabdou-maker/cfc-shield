package sn.cfc.sunuguard

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.ui.ShieldIcons
import sn.cfc.sunuguard.ui.ShieldTheme
import sn.cfc.sunuguard.ui.safeStart

/**
 * Écran rouge plein écran : interrompt l'utilisateur au moment du danger
 * (prise de contrôle pendant une opération d'argent, appli dangereuse installée…).
 */
class AlertActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON)
        }
        val title = intent.getStringExtra(EXTRA_TITLE) ?: "Danger détecté"
        val message = intent.getStringExtra(EXTRA_MESSAGE) ?: "Une menace a été détectée sur ce téléphone."
        val pkg = intent.getStringExtra(EXTRA_PKG)
        val kind = intent.getStringExtra(EXTRA_KIND) ?: KIND_GENERIC
        val path = intent.getStringExtra(EXTRA_PATH)

        val red = Color(0xFF7F1D1D)
        val white = Color(0xFFFFFFFF)
        setContent {
            ShieldTheme {
                Column(
                    Modifier.fillMaxSize().background(red).safeDrawingPadding()
                        .verticalScroll(rememberScrollState()).padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    Spacer(Modifier.height(24.dp))
                    Icon(ShieldIcons.ShieldAlert, contentDescription = null, tint = white, modifier = Modifier.size(84.dp))
                    Spacer(Modifier.height(16.dp))
                    Text(title.uppercase(), style = MaterialTheme.typography.headlineSmall, color = white,
                        fontWeight = FontWeight.Black, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(12.dp))
                    Text("Ne saisissez aucun code secret.", style = MaterialTheme.typography.titleMedium,
                        color = white, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(16.dp))
                    Text(message, style = MaterialTheme.typography.bodyLarge, color = white.copy(alpha = 0.92f),
                        textAlign = TextAlign.Center)
                    Spacer(Modifier.height(20.dp))
                    Column(
                        Modifier.fillMaxWidth().background(Color(0x33000000), RoundedCornerShape(14.dp)).padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        when (kind) {
                            KIND_FILE -> listOf(
                                "N'ouvrez pas ce fichier et ne l'installez pas.",
                                "Supprimez-le (bouton ci-dessous).",
                                "Prévenez la personne qui vous l'a envoyé : son téléphone est peut-être infecté."
                            )
                            KIND_LINK -> listOf(
                                "N'ouvrez pas ce lien, même s'il vient d'un proche.",
                                "Ne saisissez jamais votre code Wave ou bancaire sur un site reçu par message.",
                                "Supprimez le message et prévenez l'expéditeur."
                            )
                            else -> listOf(
                                "Coupez le Wi-Fi et les données mobiles.",
                                "Désactivez l'application en cause (bouton ci-dessous).",
                                "Ne validez aucune opération et appelez le service client de votre opérateur."
                            )
                        }.forEachIndexed { i, s ->
                            Row { Text("${i + 1}.  $s", style = MaterialTheme.typography.bodyMedium, color = white) }
                        }
                    }
                    Spacer(Modifier.height(24.dp))
                    val btnColors = ButtonDefaults.buttonColors(containerColor = white, contentColor = red)
                    if (kind == KIND_ACCESSIBILITY) {
                        Button(onClick = { safeStart(Protection.accessibilitySettingsIntent()); finish() },
                            colors = btnColors, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                            Text("Désactiver le contrôle de l'écran")
                        }
                    }
                    if (kind == KIND_FILE && path != null) {
                        Button(onClick = {
                            val ok = runCatching { java.io.File(path).delete() }.getOrDefault(false)
                            android.widget.Toast.makeText(this@AlertActivity,
                                if (ok) "Fichier supprimé" else "Suppression impossible : supprimez-le depuis Fichiers",
                                android.widget.Toast.LENGTH_LONG).show()
                            finish()
                        }, colors = btnColors, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                            Text("Supprimer ce fichier")
                        }
                    }
                    if (pkg != null) {
                        Spacer(Modifier.height(10.dp))
                        if (kind == KIND_ACCESSIBILITY) {
                            OutlinedButton(onClick = { safeStart(Protection.uninstallIntent(pkg)); finish() },
                                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = white)) {
                                Text("Désinstaller l'application")
                            }
                        } else {
                            Button(onClick = { safeStart(Protection.uninstallIntent(pkg)); finish() },
                                colors = btnColors, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                                Text("Désinstaller l'application")
                            }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(onClick = { finish() }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = white)) {
                        Text("J'ai compris")
                    }
                    if (pkg != null) {
                        TextButton(onClick = { Prefs.trust(this@AlertActivity, pkg); finish() }) {
                            Text("C'est moi qui l'ai activée, faire confiance", color = white.copy(alpha = 0.8f))
                        }
                    }
                    Spacer(Modifier.height(24.dp))
                }
            }
        }
    }

    companion object {
        const val EXTRA_TITLE = "title"
        const val EXTRA_MESSAGE = "message"
        const val EXTRA_PKG = "pkg"
        const val EXTRA_KIND = "kind"
        const val KIND_GENERIC = "generic"
        const val KIND_ACCESSIBILITY = "accessibility"
        const val KIND_APP = "app"
        const val KIND_FILE = "file"
        const val KIND_LINK = "link"
        const val EXTRA_PATH = "path"
    }
}
