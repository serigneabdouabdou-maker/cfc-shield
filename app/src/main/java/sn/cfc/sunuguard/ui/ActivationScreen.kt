package sn.cfc.sunuguard.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.Protection

/**
 * Activation guidée, étape par étape. Chaque étape affiche son état réel (relu à chaque retour
 * dans l'appli) et ouvre directement le bon écran de réglages Android.
 */
@Composable
fun ActivationScreen(status: Protection.Status, onChanged: () -> Unit) {
    val ctx = LocalContext.current
    var roleRefused by remember { mutableStateOf(false) }

    val notifLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { onChanged() }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        roleRefused = r.resultCode != Activity.RESULT_OK && !Protection.callRoleHeld(ctx)
        onChanged()
    }
    val phonePermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { onChanged() }
    val dialerLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { onChanged() }
    val storageLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { onChanged() }
    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) Protection.startFirewall(ctx)
        onChanged()
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))
        Text("Activer la protection totale", style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onBackground)
        Spacer(Modifier.height(4.dp))
        Text(
            "Android protège volontairement ces réglages : c'est vous qui donnez chaque autorisation. " +
                "Suivez les étapes dans l'ordre, l'état se met à jour quand vous revenez ici.",
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        var n = 1
        StepCard(n++, "Notifications", "Pour recevoir les alertes de vol, d'appels et de sites bloqués.", status.notifications) {
            Button(onClick = {
                if (Build.VERSION.SDK_INT >= 33) notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                else ctx.safeStart(Protection.notificationSettingsIntent(ctx))
            }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Autoriser les notifications") }
        }

        val restricted = Protection.restrictedSettingsBlocked(ctx)
        if (restricted) {
            Spacer(Modifier.height(12.dp))
            ShieldCard(borderColor = levelColor(Level.WARN)) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusChip("Android bloque 3 protections", Level.WARN)
                    Text("L'accessibilité, la boîte noire et le détecteur de liens sont grisés tant que l'étape 2 n'est pas faite. " +
                        "C'est une sécurité d'Android pour les applis installées depuis un fichier, pas une panne.",
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                    Text("En boutique, l'Installateur CFC (ordinateur + câble USB) active tout en une fois.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        if (Protection.needsRestrictedSettingsStep && (restricted || !status.accessibility || !status.linkGuard)) {
            StepCard(
                n++, "Débloquer les « paramètres restreints »",
                "Sur Android 13 et plus, une appli installée hors Play Store ne peut pas recevoir l'accessibilité " +
                    "tant que vous ne l'avez pas autorisée. C'est pour cela que les interrupteurs sont grisés.",
                done = !restricted,
                steps = listOf(
                    "Appuyez sur « Ouvrir les infos de CFC-Shield » ci-dessous.",
                    "En haut à droite, touchez ⋮ (les trois points).",
                    "Choisissez « Autoriser les paramètres restreints » et confirmez avec votre code ou votre empreinte.",
                    "Si les trois points n'affichent pas ce choix : faites d'abord l'étape « Anti-intrusion » une fois " +
                        "(Android dit « Paramètre restreint », appuyez sur OK), puis revenez ici.",
                    "Revenez dans CFC-Shield : cette étape passe au vert et les interrupteurs ne sont plus grisés."
                )
            ) {
                OutlinedButton(onClick = { ctx.safeStart(Protection.appDetailsIntent(ctx)) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Ouvrir les infos de CFC-Shield") }
            }
        }

        StepCard(
            n++, "Anti-intrusion (accessibilité)",
            "Le cœur de la protection : détecte quand une autre appli contrôle ou masque l'écran pendant Wave.",
            status.accessibility,
            steps = listOf(
                "Ouvrez « Applications installées » (ou « Services installés »).",
                "Touchez « CFC-Shield — Anti-intrusion ».",
                "Activez l'interrupteur, puis « Autoriser »."
            )
        ) {
            Button(onClick = { ctx.safeStart(Protection.accessibilitySettingsIntent()) },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Ouvrir l'accessibilité") }
        }

        StepCard(
            n++, "Autorisations du téléphone",
            "Appels, contacts, journal d'appels et cartes SIM : nécessaires pour la fiche appelant et l'appli Téléphone CFC.",
            status.phonePerms
        ) {
            Button(onClick = { phonePermLauncher.launch(sn.cfc.sunuguard.telecom.PhoneAccounts.phonePermissions) },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Autoriser") }
        }

        StepCard(
            n++, "Appli Téléphone CFC (par défaut)",
            "CFC-Shield affiche la fiche de sécurité de chaque appel en plein écran, avant que vous ne décrochiez. " +
                "Testez d'abord sur un téléphone de laboratoire ; vous pouvez revenir à l'ancienne appli dans Applis par défaut → Téléphone.",
            status.dialer,
            steps = listOf(
                "Touchez le bouton, puis choisissez « CFC-Shield » comme appli Téléphone.",
                "Si rien n'apparaît : Paramètres → Applications → Applis par défaut → Téléphone → CFC-Shield."
            )
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    sn.cfc.sunuguard.telecom.PhoneAccounts.defaultDialerRequestIntent(ctx)?.let { dialerLauncher.launch(it) }
                        ?: ctx.safeStart(Protection.defaultAppsIntent())
                }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Définir comme appli Téléphone") }
                OutlinedButton(onClick = { ctx.safeStart(Protection.defaultAppsIntent()) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Ouvrir les applis par défaut") }
            }
        }

        if (status.callFilterSupported && !status.dialer) {
            StepCard(
                n++, "Filtre d'appels",
                "Désigne CFC-Shield comme « appli d'identification de l'appelant et anti-spam ».",
                status.callFilter,
                steps = if (roleRefused) listOf(
                    "La fenêtre a été refusée ou n'est pas apparue (Android ne la montre plus après deux refus).",
                    "Touchez « Choisir dans les applis par défaut ».",
                    "Ouvrez « Appli ID appelant et spam » (ou « Identification de l'appelant »).",
                    "Sélectionnez CFC-Shield."
                ) else emptyList()
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        val i = Protection.callRoleRequestIntent(ctx)
                        if (i != null) roleLauncher.launch(i) else roleRefused = true
                    }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Activer le filtre d'appels") }
                    OutlinedButton(onClick = { ctx.safeStart(Protection.defaultAppsIntent()) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Choisir dans les applis par défaut") }
                }
            }
        }

        StepCard(
            n++, "Bouclier anti-APK",
            "Analyse chaque application téléchargée (navigateur, WhatsApp, Telegram, Bluetooth) avant son installation. " +
                "Android demande pour cela « l'accès à tous les fichiers » : CFC-Shield ne lit que les fichiers d'applications.",
            status.apkShield,
            steps = listOf(
                "Touchez le bouton ci-dessous.",
                "Activez « Autoriser l'accès pour gérer tous les fichiers » pour CFC-Shield.",
                "Revenez ici avec la flèche retour."
            )
        ) {
            Button(onClick = {
                if (Build.VERSION.SDK_INT >= 30) {
                    if (!ctx.safeStart(Protection.allFilesIntent(ctx))) Protection.allFilesFallbackIntent()?.let { ctx.safeStart(it) }
                } else storageLauncher.launch(Manifest.permission.READ_EXTERNAL_STORAGE)
            }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Autoriser l'analyse des téléchargements") }
        }

        StepCard(
            n++, "Détecteur de liens piégés",
            "Vérifie les liens reçus par SMS, WhatsApp, Telegram… CFC-Shield lit seulement les liens : " +
                "le texte de vos messages n'est ni enregistré ni envoyé.",
            status.linkGuard,
            steps = listOf(
                "Touchez le bouton ci-dessous (« Accès aux notifications »).",
                "Choisissez « CFC-Shield — Détecteur de liens » et activez-le, puis « Autoriser ».",
                "Si c'est grisé : faites d'abord l'étape « paramètres restreints » plus haut."
            )
        ) {
            Button(onClick = { ctx.safeStart(Protection.notificationAccessIntent()) },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Ouvrir l'accès aux notifications") }
        }

        StepCard(
            n++, "Pare-feu réseau",
            "Coupe les connexions vers les sites piégés et les serveurs des logiciels espions. " +
                "Android affichera une demande de « connexion VPN » : c'est un VPN local, rien ne sort du téléphone.",
            status.firewall
        ) {
            Button(onClick = {
                val prep = Protection.vpnPrepareIntent(ctx)
                if (prep != null) vpnLauncher.launch(prep) else { Protection.startFirewall(ctx); onChanged() }
            }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Activer le pare-feu") }
        }

        StepCard(
            n++, "Protection permanente",
            "Empêche Android (Samsung, Tecno…) d'endormir CFC-Shield pour économiser la batterie.",
            status.battery
        ) {
            Button(onClick = {
                if (!ctx.safeStart(Protection.batteryIntent(ctx))) ctx.safeStart(Protection.appDetailsIntent(ctx))
            }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Autoriser en arrière-plan") }
        }

        StepCard(
            n++, "Boîte noire",
            "Enregistre quelle appli était à l'écran et à quelle heure. Après un vol, elle prouve la séquence exacte.",
            status.blackBox,
            listOf("Choisissez CFC-Shield dans la liste", "Activez « Autoriser l'accès aux données d'utilisation »")
        ) {
            Button(onClick = { ctx.safeStart(sn.cfc.sunuguard.forensic.BlackBox.accessIntent()) },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Activer la boîte noire") }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun StepCard(
    number: Int,
    title: String,
    description: String,
    done: Boolean,
    steps: List<String> = emptyList(),
    action: @Composable () -> Unit
) {
    Spacer(Modifier.height(12.dp))
    ShieldCard(borderColor = if (done) levelColor(Level.SAFE).copy(alpha = 0.5f) else null) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.size(32.dp).clip(CircleShape)
                        .background(if (done) levelColor(Level.SAFE) else MaterialTheme.colorScheme.surfaceContainerHigh),
                    contentAlignment = Alignment.Center
                ) {
                    if (done) Icon(Icons.Filled.Check, contentDescription = "Terminé",
                        tint = LocalStatusColors.current.onStatus, modifier = Modifier.size(18.dp))
                    else Text("$number", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
                }
                Spacer(Modifier.width(12.dp))
                Text(title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f))
                StatusChip(if (done) "Fait" else "À faire", if (done) Level.SAFE else Level.WARN)
            }
            Spacer(Modifier.height(8.dp))
            Text(description, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (!done && steps.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Column(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.surfaceContainerHigh).padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    steps.forEachIndexed { i, s ->
                        Row {
                            Text("${i + 1}.", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary, modifier = Modifier.width(20.dp))
                            Text(s, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
                        }
                    }
                }
            }
            if (!done) {
                Spacer(Modifier.height(12.dp))
                action()
            }
        }
    }
}

/** Ouvre un écran de réglages sans planter si le fabricant l'a retiré. */
fun Context.safeStart(intent: Intent): Boolean = runCatching {
    startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)); true
}.getOrDefault(false)
