package sn.cfc.sunuguard.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.material.icons.filled.Lock
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.CompanyInfo
import sn.cfc.sunuguard.R
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.StalkerwareDb

@Composable
fun AboutScreen(onOpenLicence: () -> Unit = {}, onOpenActivation: () -> Unit) {
    val ctx = LocalContext.current
    val version = remember {
        runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: "?"
    }
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))
        ShieldCard {
            Column {
                Image(
                    painterResource(R.drawable.cfc_logo), contentDescription = "Logo CFC — Cissé Family Company",
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxWidth().height(180.dp).clip(RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp))
                )
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        buildAnnotatedString {
                            withStyle(SpanStyle(color = CfcBrand.Blue, fontWeight = FontWeight.Bold)) { append("CFC") }
                            withStyle(SpanStyle(color = CfcBrand.Red, fontWeight = FontWeight.Bold)) { append("-Shield") }
                        },
                        style = MaterialTheme.typography.headlineSmall
                    )
                    Text("Version $version · Anti-intrusion, appels, réseau et vie privée",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("Conçu et développé par ${CompanyInfo.COMPANY}", style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }

        SectionTitle("L'entreprise")
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(CompanyInfo.COMPANY, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                Text(CompanyInfo.TAGLINE, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                Text(CompanyInfo.DESCRIPTION, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                Text("Responsable : ${CompanyInfo.RESPONSIBLE}", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        SectionTitle("Nous contacter")
        ShieldCard {
            Column {
                ContactRow(Icons.Filled.Call, "Téléphone", CompanyInfo.PHONE) {
                    ctx.safeStart(Intent(Intent.ACTION_DIAL, Uri.parse("tel:${CompanyInfo.PHONE_DIAL}")))
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ContactRow(ShieldIcons.Globe, "WhatsApp", CompanyInfo.PHONE) {
                    ctx.safeStart(Intent(Intent.ACTION_VIEW, Uri.parse("https://wa.me/${CompanyInfo.WHATSAPP}")))
                }
                if (CompanyInfo.EMAIL.isNotBlank()) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    ContactRow(Icons.Filled.Email, "E-mail", CompanyInfo.EMAIL) {
                        ctx.safeStart(Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:${CompanyInfo.EMAIL}")))
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ContactRow(Icons.Filled.LocationOn, "Adresse", CompanyInfo.LOCATION, null)
            }
        }

        SectionTitle("Protection")
        ShieldCard {
            Column {
                ContactRow(ShieldIcons.Shield, "Ma licence", licenceSummary(), onOpenLicence)
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                ContactRow(ShieldIcons.ShieldCheck, "Activer la protection totale", "Étapes guidées", onOpenActivation)
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                AppLockRow()
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                val st = ScamDatabase.stats()
                val sw = StalkerwareDb.counts()
                ContactRow(ShieldIcons.Shield, "Base de menaces",
                    "${st.domains} sites · ${st.numbers} numéros · ${sw.first} logiciels de traque", null)
            }
        }

        SectionTitle("Mises à jour")
        UpdateSettingsCard()

        SectionTitle("Sources et licences")
        ShieldCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                CompanyInfo.credits.forEach {
                    Text("• $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        Spacer(Modifier.height(16.dp))
        Text(CompanyInfo.LAB_NOTICE, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp))
        Spacer(Modifier.height(8.dp))
        Text(CompanyInfo.COPYRIGHT, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.padding(horizontal = 4.dp))
        Spacer(Modifier.height(28.dp))
    }
}

@Composable
private fun ContactRow(icon: ImageVector, title: String, value: String, onClick: (() -> Unit)?) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 60.dp)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            Text(value, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (onClick != null) Icon(Icons.Filled.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}


/** Interrupteur « Verrouiller CFC-Shield » : activer et désactiver demandent l'empreinte ou le code. */
@Composable
private fun AppLockRow() {
    val ctx = LocalContext.current
    val activity = ctx as? androidx.fragment.app.FragmentActivity
    var on by remember { mutableStateOf(sn.cfc.sunuguard.data.Prefs.appLock(ctx)) }
    val available = remember { sn.cfc.sunuguard.AppLock.available(ctx) }
    Row(Modifier.fillMaxWidth().heightIn(min = 60.dp).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Filled.Lock, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text("Verrouiller CFC-Shield", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            Text(if (available) "Empreinte ou code pour ouvrir l'appli, couper le pare-feu ou faire confiance à une appli"
                else "Configurez d'abord un verrouillage d'écran sur le téléphone",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        androidx.compose.material3.Switch(checked = on, enabled = available && activity != null, onCheckedChange = { want ->
            activity?.let {
                sn.cfc.sunuguard.AppLock.authenticate(it, if (want) "Activer le verrouillage" else "Désactiver le verrouillage", {
                    sn.cfc.sunuguard.data.Prefs.setAppLock(ctx, want); on = want
                    sn.cfc.sunuguard.data.EventLog.add(ctx, sn.cfc.sunuguard.data.ShieldEvent.Kind.SYSTEM,
                        if (want) sn.cfc.sunuguard.data.ShieldEvent.Severity.INFO else sn.cfc.sunuguard.data.ShieldEvent.Severity.WARN,
                        if (want) "Verrouillage activé" else "Verrouillage désactivé", "Accès à CFC-Shield par empreinte ou code.")
                })
            }
        })
    }
}


@Composable
private fun licenceSummary(): String {
    val s = sn.cfc.sunuguard.licence.Licence.state(LocalContext.current)
    return when {
        s.licenceActive -> "Licence active · ${sn.cfc.sunuguard.licence.Licence.planLabel(s.plan)}"
        s.inTrial -> "Essai gratuit · ${s.trialDaysLeft} jour(s)"
        else -> "Mode gratuit · activer un code"
    }
}
