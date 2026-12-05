package sn.cfc.sunuguard.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.CompanyInfo
import sn.cfc.sunuguard.licence.Licence
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private fun buyIntent(): Intent = Intent(Intent.ACTION_VIEW, Uri.parse(
    "https://wa.me/${CompanyInfo.WHATSAPP}?text=" + Uri.encode("Bonjour CFC, je voudrais une licence CFC-Shield.")))

/** Écran « Ma licence » : état, activation d'un code, achat, région. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LicenceScreen(onChanged: () -> Unit = {}) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var state by remember { mutableStateOf(Licence.state(ctx)) }
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    val fmt = SimpleDateFormat("d MMMM yyyy", Locale.FRENCH)

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) { runCatching { Licence.ping(ctx) } }.onSuccess { state = it; onChanged() }
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp)) {
        val full = Licence.full(ctx)
        val lvl = when { state.licenceActive -> Level.SAFE; state.inTrial -> Level.INFO; else -> Level.WARN }
        ShieldCard(borderColor = levelColor(lvl).copy(alpha = 0.6f)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(if (full) ShieldIcons.ShieldCheck else ShieldIcons.Shield, null, tint = levelColor(lvl), modifier = Modifier.size(32.dp))
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(when {
                            state.licenceActive -> "Protection complète : licence active"
                            state.inTrial -> "Essai gratuit : ${state.trialDaysLeft} jour(s) restant(s)"
                            else -> "Mode gratuit"
                        }, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                        Text(when {
                            state.licenceActive -> "${state.client ?: ""} · ${Licence.planLabel(state.plan)} · jusqu'au ${fmt.format(Date(state.licenceExpires))}"
                            state.inTrial -> "Toutes les protections sont actives jusqu'au ${fmt.format(Date(state.trialEnds))}."
                            else -> "La Communauté et le filtre des numéros signalés restent actifs. La protection complète demande une licence."
                        }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                state.licenceCode?.let { Text("Code : $it", style = MaterialTheme.typography.labelMedium, fontFamily = Mono,
                    color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
        }

        SectionTitle("Ce qui est inclus")
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Gratuit pour tous", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
                Text("Vérifier un numéro ou un lien · Signaler une arnaque · Alertes CFC · Avertissement et blocage des numéros signalés · Téléphone CFC",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(6.dp))
                Text("Protection complète (licence)", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                Text("Anti-intrusion et alerte « code reçu sous contrôle » · Ouvrir Wave en sécurité · Pare-feu et journal réseau · " +
                    "Bouclier APK et détecteur de liens · Analyse du téléphone et vie privée · Alerte changement de SIM · Boîte noire · " +
                    "Rapport PDF · Laboratoire APK",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        SectionTitle(if (state.licenceActive) "Changer de code" else "Activer une licence")
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(value = code, onValueChange = { code = it.uppercase().take(20) }, singleLine = true,
                    label = { Text("Code de licence (ex. CFC-7K2P-9XQ4)") },
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters),
                    modifier = Modifier.fillMaxWidth())
                Button(enabled = code.filter { it.isLetterOrDigit() }.length >= 8 && !busy, onClick = {
                    busy = true; msg = null
                    scope.launch {
                        val r = withContext(Dispatchers.IO) { runCatching { Licence.activate(ctx, code) } }
                        r.onSuccess { state = it; code = ""; msg = true to "Licence activée. Merci de faire confiance à CFC !"; onChanged() }
                            .onFailure { msg = false to (it.message ?: "Activation impossible") }
                        busy = false
                    }
                }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(if (busy) "Vérification…" else "Activer") }
                msg?.let { (ok, t) -> Text(t, style = MaterialTheme.typography.bodyMedium, color = levelColor(if (ok) Level.SAFE else Level.DANGER)) }
                OutlinedButton(onClick = { ctx.safeStart(buyIntent()) }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text("Acheter une licence auprès de CFC (WhatsApp)")
                }
                Text("CFC · ${CompanyInfo.PHONE}", style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        SectionTitle("Protection collective")
        CollectiveCard()

        SectionTitle("Votre région")
        RegionPicker(onPicked = { onChanged() })
        Spacer(Modifier.height(24.dp))
    }
}

/** Choix de la région (statistiques CFC par région, sans GPS). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RegionPicker(onPicked: () -> Unit = {}, onSkip: (() -> Unit)? = null) {
    val ctx = LocalContext.current
    var region by remember { mutableStateOf(Licence.region(ctx)) }
    ShieldCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Dans quelle région vivez-vous ?", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            Text("Facultatif. Seule la région est envoyée à CFC, pour savoir où les arnaques frappent. Pas de GPS, pas d'adresse.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Licence.regions.forEach { r ->
                    FilterChip(selected = region == r, onClick = { region = r; Licence.setRegion(ctx, r); onPicked() }, label = { Text(r) })
                }
            }
            onSkip?.let { TextButton(onClick = { Licence.skipRegion(ctx); it() }) { Text("Ne pas répondre") } }
        }
    }
}

/** Affiche le contenu si la protection complète est disponible, sinon une invitation à activer une licence. */
@Composable
fun LicenceGate(feature: String, onOpenLicence: () -> Unit, content: @Composable () -> Unit) {
    val ctx = LocalContext.current
    if (Licence.full(ctx)) { content(); return }
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp)) {
        ShieldCard(borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.5f)) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp),
                horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(ShieldIcons.Shield, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(48.dp))
                Text("$feature : protection complète", style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface)
                Text("Votre essai gratuit est terminé. Activez une licence CFC pour retrouver cette protection. " +
                    "La Communauté anti-arnaque reste gratuite.",
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Button(onClick = onOpenLicence, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Activer une licence") }
                OutlinedButton(onClick = { ctx.safeStart(buyIntent()) }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text("Acheter auprès de CFC")
                }
            }
        }
    }
}


/** Réglage « Protection collective » : partage anonyme des menaces détectées. */
@Composable
private fun CollectiveCard() {
    val ctx = LocalContext.current
    var on by remember { mutableStateOf(sn.cfc.sunuguard.data.Detections.enabled(ctx)) }
    ShieldCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Partager les menaces détectées", style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface)
                    Text("Quand votre téléphone repère un APK piégé, une appli dangereuse ou un lien piégé, il prévient " +
                        "le réseau CFC. Vu sur plusieurs téléphones, il est bloqué chez tout le monde.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                androidx.compose.material3.Switch(checked = on, onCheckedChange = {
                    on = it; sn.cfc.sunuguard.data.Detections.setEnabled(ctx, it)
                })
            }
            Text("Envoyé : nom de l'appli, empreinte du fichier ou nom du site. Jamais vos messages, vos numéros, " +
                "vos contacts ni votre identité. ${sn.cfc.sunuguard.data.Detections.sentCount(ctx)} menace(s) partagée(s) par ce téléphone.",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
