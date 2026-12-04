package sn.cfc.sunuguard.ui

import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.audit.AuditReport
import sn.cfc.sunuguard.data.ShieldEvent

@Composable
fun HomeScreen(
    status: Protection.Status,
    report: AuditReport?,
    lastScore: Int,
    scanning: Boolean,
    events: List<ShieldEvent>,
    onScan: () -> Unit,
    onOpenActivation: () -> Unit,
    onOpenTab: (tab: Int, sub: Int) -> Unit
) {
    val ctx = LocalContext.current
    val dangers = report?.dangers ?: 0
    val score = report?.score ?: lastScore
    val overall = when {
        dangers > 0 -> Level.DANGER
        !status.complete -> Level.WARN
        else -> Level.SAFE
    }
    val headline = when (overall) {
        Level.DANGER -> "Menace détectée"
        Level.WARN -> "Protection incomplète"
        else -> "Téléphone protégé"
    }
    val sub = when (overall) {
        Level.DANGER -> "$dangers problème(s) grave(s). Ouvrez l'analyse pour agir."
        Level.WARN -> "${status.missing} étape(s) à activer pour une protection totale."
        else -> "Anti-intrusion, appels et réseau surveillés en temps réel."
    }

    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)
    ) {
        Spacer(Modifier.height(8.dp))
        ShieldCard(borderColor = levelColor(overall).copy(alpha = 0.5f)) {
            Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.weight(1f)) {
                        StatusChip(
                            when (overall) { Level.DANGER -> "Danger"; Level.WARN -> "À compléter"; else -> "Protégé" },
                            overall
                        )
                        Spacer(Modifier.height(10.dp))
                        Text(headline, style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.onSurface)
                        Spacer(Modifier.height(4.dp))
                        Text(sub, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Spacer(Modifier.width(12.dp))
                    if (score >= 0) ScoreRing(score, if (score >= 80) Level.SAFE else if (score >= 50) Level.WARN else Level.DANGER, 96)
                    else Icon(ShieldIcons.Shield, null, tint = levelColor(overall), modifier = Modifier.size(72.dp))
                }
                Spacer(Modifier.height(18.dp))
                Button(
                    onClick = onScan,
                    enabled = !scanning,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.primary,
                        contentColor = MaterialTheme.colorScheme.onPrimary
                    )
                ) {
                    if (scanning) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                        Spacer(Modifier.width(10.dp))
                        Text("Analyse en cours…")
                    } else {
                        Icon(Icons.Filled.Search, null, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Analyser le téléphone")
                    }
                }
                if (!status.complete) {
                    Spacer(Modifier.height(8.dp))
                    androidx.compose.material3.OutlinedButton(
                        onClick = onOpenActivation,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(ShieldIcons.ShieldCheck, null, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Activer la protection totale")
                    }
                }
            }
        }

        UpdateHomeCard(0)
        LicenceHomeCards { onOpenTab(6, 0) }

        Spacer(Modifier.height(12.dp))
        ShieldCard(borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)) {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(ShieldIcons.ShieldCheck, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(28.dp))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Ouvrir Wave en sécurité", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                        Text("Contrôle express avant chaque opération : écran, partage, appel, applis dangereuses.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        if (!sn.cfc.sunuguard.licence.Licence.full(ctx)) onOpenTab(6, 0)
                        else ctx.safeStart(android.content.Intent(ctx, sn.cfc.sunuguard.SafeLaunchActivity::class.java))
                    },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp), shape = RoundedCornerShape(12.dp)) { Text("Vérifier et ouvrir") }
                    androidx.compose.material3.OutlinedButton(onClick = {
                        val ok = sn.cfc.sunuguard.SafeLaunchActivity.pinShortcut(ctx)
                        android.widget.Toast.makeText(ctx, if (ok) "Raccourci proposé sur l'écran d'accueil"
                            else "Votre écran d'accueil n'accepte pas les raccourcis", android.widget.Toast.LENGTH_LONG).show()
                    }, modifier = Modifier.weight(1f).heightIn(min = 48.dp), shape = RoundedCornerShape(12.dp)) { Text("Raccourci") }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        ShieldCard {
            Column(Modifier.padding(16.dp)) {
                Text("Communauté anti-arnaque", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                Text("Vérifiez un numéro ou un lien avant de répondre, et signalez les escrocs pour protéger tout le monde.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { onOpenTab(3, 1) }, modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        shape = RoundedCornerShape(12.dp)) { Text("Vérifier") }
                    androidx.compose.material3.OutlinedButton(onClick = { onOpenTab(3, 2) },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp), shape = RoundedCornerShape(12.dp)) { Text("Signaler") }
                }
            }
        }

        SectionTitle("Modules de protection")
        ShieldCard {
            Column {
                ModuleRow(
                    ShieldIcons.ShieldCheck, "Anti-intrusion",
                    "Bloque la prise de contrôle pendant Wave, Orange Money, banques",
                    if (status.accessibility) "Actif" else "Inactif",
                    if (status.accessibility) Level.SAFE else Level.DANGER, onOpenActivation
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    Icons.Filled.Notifications, "Surveillance temps réel",
                    "Nouvelles applis, accessibilité, administrateurs",
                    if (status.realtime) "Actif" else "Inactif",
                    if (status.realtime) Level.SAFE else Level.WARN, onOpenActivation
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    Icons.Filled.Call, "Appli Téléphone CFC",
                    "Fiche appelant en direct : pays, opérateur, réputation",
                    if (status.dialer) "Actif" else "Inactif",
                    if (status.dialer) Level.SAFE else Level.WARN
                ) { onOpenTab(1, 0) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    ShieldIcons.Mic, "Anti-écoute et anti-traque",
                    "Micro pendant les appels, logiciels de traque, position",
                    if (status.realtime) "Actif" else "Inactif",
                    if (status.realtime) Level.SAFE else Level.WARN
                ) { onOpenTab(2, 1) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    ShieldIcons.Block, "Filtre d'appels",
                    "Arnaques, numéros masqués, appels internationaux",
                    when {
                        !status.callFilterSupported -> "Non pris en charge"
                        status.callFilter -> "Actif"
                        else -> "Inactif"
                    },
                    if (status.callFilter) Level.SAFE else Level.WARN
                ) { if (status.callFilter) onOpenTab(1, 2) else onOpenActivation() }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    ShieldIcons.Shield, "Bouclier anti-APK",
                    "Analyse les applis téléchargées avant installation",
                    if (status.apkShield) "Actif" else "Inactif",
                    if (status.apkShield) Level.SAFE else Level.WARN
                ) { onOpenTab(2, 3) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    Icons.Filled.Search, "Détecteur de liens piégés",
                    "SMS, WhatsApp, Telegram : liens dangereux bloqués",
                    if (status.linkGuard) "Actif" else "Inactif",
                    if (status.linkGuard) Level.SAFE else Level.WARN
                ) { onOpenTab(2, 3) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    Icons.Filled.Lock, "Pare-feu réseau",
                    "Coupe les sites piégés et les serveurs espions",
                    if (status.firewall) "Actif" else "Inactif",
                    if (status.firewall) Level.SAFE else Level.WARN
                ) { onOpenTab(2, 2) }
            }
        }

        SectionTitle("Outils du laboratoire")
        ShieldCard {
            Column {
                ModuleRow(
                    Icons.Filled.List, "Boîte noire",
                    "Qui était à l'écran, à quelle heure : la séquence exacte d'un vol",
                    if (sn.cfc.sunuguard.forensic.BlackBox.hasAccess(ctx)) "Actif" else "Inactif",
                    if (sn.cfc.sunuguard.forensic.BlackBox.hasAccess(ctx)) Level.SAFE else Level.WARN
                ) { onOpenTab(4, 1) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    Icons.Filled.Share, "Rapport forensique PDF",
                    "Rapport signé SHA-256 aux couleurs de CFC, pour le client ou la plainte",
                    "Ouvrir", Level.INFO
                ) { onOpenTab(4, 2) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    Icons.Filled.Search, "Labo APK",
                    "Dissèque un APK : serveurs cachés, clés, capacités, fiche d'indicateurs",
                    "Ouvrir", Level.INFO
                ) { onOpenTab(2, 4) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ModuleRow(
                    Icons.Filled.Lock, "Réseau par application",
                    "Quelle appli contacte quels sites, coupure par appli",
                    if (status.firewall) "Actif" else "Inactif",
                    if (status.firewall) Level.SAFE else Level.WARN
                ) { onOpenTab(2, 2) }
            }
        }

        SectionTitle("Activité récente")
        ShieldCard {
            Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
                if (events.isEmpty()) EmptyState("Aucun événement pour l'instant. Les détections apparaîtront ici en temps réel.")
                events.take(6).forEachIndexed { i, e ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    EventRow(e.time, e.title, e.detail, e.severity.toLevel())
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

fun ShieldEvent.Severity.toLevel(): Level = when (this) {
    ShieldEvent.Severity.DANGER -> Level.DANGER
    ShieldEvent.Severity.WARN -> Level.WARN
    ShieldEvent.Severity.INFO -> Level.INFO
}


/** Bandeau licence (essai / mode gratuit) et question de la région à la première ouverture. */
@Composable
private fun LicenceHomeCards(onOpenLicence: () -> Unit) {
    val ctx = LocalContext.current
    val st = remember { sn.cfc.sunuguard.licence.Licence.state(ctx) }
    var askRegion by remember { mutableStateOf(!sn.cfc.sunuguard.licence.Licence.regionAsked(ctx)) }
    if (!st.licenceActive) {
        val full = sn.cfc.sunuguard.licence.Licence.full(ctx)
        Spacer(Modifier.height(12.dp))
        ShieldCard(borderColor = (if (full) MaterialTheme.colorScheme.primary else levelColor(Level.WARN)).copy(alpha = 0.5f)) {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (full) "Essai gratuit : ${st.trialDaysLeft} jour(s) restant(s)" else "Mode gratuit",
                        style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
                    Text(if (full) "Toute la protection est active. Gardez-la avec une licence CFC."
                        else "La Communauté reste active. Activez une licence pour la protection complète.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Spacer(Modifier.width(8.dp))
                androidx.compose.material3.TextButton(onClick = onOpenLicence) { Text("Licence") }
            }
        }
    }
    if (askRegion) {
        Spacer(Modifier.height(12.dp))
        RegionPicker(onPicked = { askRegion = false }, onSkip = { askRegion = false })
    }
}
