package sn.cfc.sunuguard

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.pm.ShortcutInfoCompat
import androidx.core.content.pm.ShortcutManagerCompat
import androidx.core.graphics.drawable.IconCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.audit.Finding
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.ShieldEvent
import sn.cfc.sunuguard.forensic.SafeCheck
import sn.cfc.sunuguard.ui.Level
import sn.cfc.sunuguard.ui.ShieldCard
import sn.cfc.sunuguard.ui.ShieldIcons
import sn.cfc.sunuguard.ui.ShieldTheme
import sn.cfc.sunuguard.ui.StatusChip
import sn.cfc.sunuguard.ui.levelColor
import sn.cfc.sunuguard.ui.safeStart

/**
 * « Ouvrir Wave en sécurité » : contrôle express, puis ouverture de l'appli d'argent seulement si
 * le téléphone est sain. Accessible depuis l'accueil et par un raccourci sur l'écran d'accueil.
 */
class SafeLaunchActivity : ComponentActivity() {

    private var tick by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!sn.cfc.sunuguard.licence.Licence.full(this)) {
            startActivity(Intent(this, MainActivity::class.java).putExtra(MainActivity.EXTRA_LICENCE, true)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP))
            finish(); return
        }
        val target = intent.getStringExtra(EXTRA_PKG) ?: SafeCheck.defaultTarget(this)
        val auditor = SecurityAuditor(this)
        val targetLabel = target?.let { auditor.labelOf(it) } ?: "Wave"

        setContent {
            ShieldTheme {
                var result by remember { mutableStateOf<SafeCheck.Result?>(null) }
                LaunchedEffect(tick) {
                    result = null
                    result = withContext(Dispatchers.Default) { SafeCheck.run(this@SafeLaunchActivity) }
                }
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally) {
                        Spacer(Modifier.height(24.dp))
                        val r = result
                        val color = when {
                            r == null -> MaterialTheme.colorScheme.primary
                            r.dangers > 0 -> levelColor(Level.DANGER)
                            r.warnings > 0 -> levelColor(Level.WARN)
                            else -> levelColor(Level.SAFE)
                        }
                        Box(Modifier.size(96.dp), contentAlignment = Alignment.Center) {
                            if (r == null) CircularProgressIndicator(Modifier.size(96.dp), strokeWidth = 4.dp)
                            Icon(if (r != null && r.dangers > 0) ShieldIcons.ShieldAlert else ShieldIcons.ShieldCheck, null,
                                tint = color, modifier = Modifier.size(56.dp))
                        }
                        Spacer(Modifier.height(16.dp))
                        Text(
                            when {
                                r == null -> "Vérification avant d'ouvrir $targetLabel…"
                                r.dangers > 0 -> "N'ouvrez pas $targetLabel maintenant"
                                r.warnings > 0 -> "Prudence avant d'ouvrir $targetLabel"
                                else -> "Téléphone sain : $targetLabel peut être ouvert"
                            },
                            style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.onBackground,
                            textAlign = TextAlign.Center
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            when {
                                r == null -> "Contrôle de l'écran, du partage, des appels et des applis installées."
                                r.dangers > 0 -> "${r.dangers} danger(s) détecté(s). Corrigez-les d'abord : votre argent pourrait être volé."
                                r.warnings > 0 -> "${r.warnings} point(s) à vérifier avant toute opération."
                                else -> "Aucune appli ne contrôle l'écran, rien n'est diffusé, aucun appel en cours."
                            },
                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
                        )
                        Spacer(Modifier.height(20.dp))
                        r?.items?.forEach { item ->
                            ShieldCard(Modifier.fillMaxWidth().padding(bottom = 10.dp)) {
                                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        StatusChip(if (item.level == Finding.Level.DANGER) "Danger" else "À vérifier",
                                            if (item.level == Finding.Level.DANGER) Level.DANGER else Level.WARN)
                                        Spacer(Modifier.width(8.dp))
                                        Text(item.title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
                                    }
                                    Text(item.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    item.pkg?.let { p ->
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            if (item.title.contains("contrôle", true)) {
                                                TextButton(onClick = { safeStart(Protection.accessibilitySettingsIntent()) }) { Text("Désactiver") }
                                            }
                                            TextButton(onClick = { safeStart(Protection.uninstallIntent(p)) }) { Text("Désinstaller") }
                                        }
                                    }
                                }
                            }
                        }
                        if (r != null) {
                            Spacer(Modifier.height(8.dp))
                            if (target == null) {
                                Text("Aucune appli d'argent trouvée sur ce téléphone.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                            } else if (r.dangers == 0) {
                                Button(onClick = { open(target, targetLabel, r) },
                                    colors = ButtonDefaults.buttonColors(containerColor = levelColor(if (r.clean) Level.SAFE else Level.WARN)),
                                    modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) { Text("Ouvrir $targetLabel") }
                            }
                            Spacer(Modifier.height(10.dp))
                            OutlinedButton(onClick = { tick++ }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                                Text("Revérifier")
                            }
                            if (r.dangers > 0 && target != null) {
                                TextButton(onClick = { open(target, targetLabel, r) }) {
                                    Text("Ouvrir quand même (déconseillé)", color = levelColor(Level.DANGER))
                                }
                            }
                            TextButton(onClick = { finish() }) { Text("Fermer") }
                        }
                    }
                }
            }
        }
    }

    override fun onRestart() {
        super.onRestart()
        tick++
    }

    private fun open(pkg: String, label: String, r: SafeCheck.Result) {
        EventLog.add(this, ShieldEvent.Kind.APP,
            if (r.dangers > 0) ShieldEvent.Severity.WARN else ShieldEvent.Severity.INFO,
            "Ouverture sécurisée de $label",
            if (r.clean) "Contrôle express réussi." else "${r.dangers} danger(s), ${r.warnings} point(s) à vérifier au moment de l'ouverture.")
        val i = packageManager.getLaunchIntentForPackage(pkg)
        if (i == null || !safeStart(i)) Toast.makeText(this, "Impossible d'ouvrir $label", Toast.LENGTH_LONG).show()
        else finish()
    }

    companion object {
        const val EXTRA_PKG = "pkg"

        /** Ajoute « Wave sécurisé » sur l'écran d'accueil (raccourci épinglé). */
        fun pinShortcut(ctx: Context): Boolean {
            if (!ShortcutManagerCompat.isRequestPinShortcutSupported(ctx)) return false
            val target = SafeCheck.defaultTarget(ctx)
            val label = target?.let { SecurityAuditor(ctx).labelOf(it) } ?: "Wave"
            val intent = Intent(ctx, SafeLaunchActivity::class.java).setAction(Intent.ACTION_VIEW)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            target?.let { intent.putExtra(EXTRA_PKG, it) }
            val info = ShortcutInfoCompat.Builder(ctx, "safe_wave")
                .setShortLabel("$label sécurisé")
                .setLongLabel("Ouvrir $label en sécurité")
                .setIcon(IconCompat.createWithResource(ctx, R.mipmap.ic_launcher))
                .setIntent(intent)
                .build()
            return runCatching { ShortcutManagerCompat.requestPinShortcut(ctx, info, null) }.getOrDefault(false)
        }
    }
}
