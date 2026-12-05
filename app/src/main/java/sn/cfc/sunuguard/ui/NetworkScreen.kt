package sn.cfc.sunuguard.ui

import android.app.Activity
import android.os.Build
import androidx.compose.foundation.clickable
import androidx.compose.material3.TextButton
import sn.cfc.sunuguard.net.NetLog
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.data.ScamDatabase
import sn.cfc.sunuguard.data.ShieldEvent

@Composable
fun NetworkScreen(status: Protection.Status, tick: Int, onChanged: () -> Unit) {
    val ctx = LocalContext.current
    val guard = sn.cfc.sunuguard.LocalSensitiveGuard.current
    var local by remember { mutableIntStateOf(0) }
    val refresh = tick + local
    var domain by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val userDomains = remember(refresh) { ScamDatabase.userDomains() }
    val events = remember(refresh) { EventLog.byKind(ctx, ShieldEvent.Kind.NETWORK) }
    val privateDns = remember(refresh) { sn.cfc.sunuguard.net.PrivateDns.strictProvider(ctx) }

    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) Protection.startFirewall(ctx)
        onChanged()
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp)) {
        Spacer(Modifier.height(8.dp))
        ShieldCard(borderColor = if (status.firewall) levelColor(Level.SAFE).copy(alpha = 0.5f) else null) {
            Row(Modifier.padding(16.dp).heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Lock, null, tint = levelColor(if (status.firewall) Level.SAFE else Level.WARN),
                    modifier = Modifier.size(28.dp))
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("Pare-feu réseau", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                    Text(
                        if (status.firewall) "Actif : les sites piégés et serveurs espions sont coupés pour toutes les applis."
                        else "Inactif : activez-le pour couper les connexions dangereuses.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(checked = status.firewall, onCheckedChange = { on ->
                    if (on) {
                        val prep = Protection.vpnPrepareIntent(ctx)
                        if (prep != null) vpnLauncher.launch(prep) else { Protection.startFirewall(ctx); onChanged() }
                    } else {
                        guard.require("Couper le pare-feu") { Protection.stopFirewall(ctx); onChanged() }
                    }
                })
            }
        }

        if (privateDns != null) {
            Spacer(Modifier.height(12.dp))
            ShieldCard(borderColor = levelColor(Level.DANGER).copy(alpha = 0.6f)) {
                Column(Modifier.padding(16.dp)) {
                    Text("Le pare-feu est contourné", style = MaterialTheme.typography.titleMedium,
                        color = levelColor(Level.DANGER))
                    Spacer(Modifier.height(4.dp))
                    Text("« DNS privé » est réglé sur $privateDns : Android envoie vos requêtes directement à ce " +
                        "fournisseur, sans passer par CFC-Shield. Les sites dangereux ne peuvent pas être bloqués.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(4.dp))
                    Text(sn.cfc.sunuguard.net.PrivateDns.HELP, style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface)
                    TextButton(onClick = { sn.cfc.sunuguard.net.PrivateDns.openSettings(ctx) }) {
                        Text("Ouvrir les réglages")
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            StatTile("${Prefs.blockedDnsCount(ctx)}", "connexions bloquées", Modifier.weight(1f))
            StatTile("${ScamDatabase.stats().domains}", "domaines dangereux", Modifier.weight(1f))
        }

        AppNetworkSection(status.firewall, refresh) { local++ }

        SectionTitle("Bloquer un site")
        ShieldCard {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = domain, onValueChange = { domain = it; error = null },
                        label = { Text("Domaine ou lien") },
                        placeholder = { Text("exemple-arnaque.com") },
                        singleLine = true,
                        isError = error != null,
                        supportingText = { Text(error ?: "Le site et tous ses sous-domaines seront bloqués.") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    IconButton(onClick = {
                        if (ScamDatabase.addUserDomain(ctx, domain)) {
                            EventLog.add(ctx, ShieldEvent.Kind.NETWORK, ShieldEvent.Severity.INFO, "Site ajouté au pare-feu", domain)
                            domain = ""; local++
                        } else error = "Domaine invalide ou déjà bloqué"
                    }) { Icon(Icons.Filled.Add, contentDescription = "Bloquer ce site") }
                }
                userDomains.forEach { d ->
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(d, fontFamily = Mono, style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                        IconButton(onClick = { ScamDatabase.removeUserDomain(ctx, d); local++ }) {
                            Icon(Icons.Filled.Delete, contentDescription = "Retirer $d", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        SectionTitle("Connexions bloquées")
        ShieldCard {
            Column {
                if (events.isEmpty()) EmptyState("Aucune connexion dangereuse pour l'instant.")
                events.take(40).forEachIndexed { i, e ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                    EventRow(e.time, e.title, e.detail, e.severity.toLevel())
                }
            }
        }

        Spacer(Modifier.height(12.dp))
        Text(
            "Astuce : si « DNS privé » est réglé sur un fournisseur précis dans les réglages Android, " +
                "mettez-le sur « Automatique » pour que le pare-feu voie toutes les connexions.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp)
        )
        Spacer(Modifier.height(24.dp))
    }
}


/** Journal réseau par application + coupure par appli (Android 10+). */
@Composable
private fun AppNetworkSection(firewallOn: Boolean, refresh: Int, onChanged: () -> Unit) {
    val ctx = LocalContext.current
    val guard = sn.cfc.sunuguard.LocalSensitiveGuard.current
    var showSystem by remember { mutableStateOf(false) }
    var expanded by remember { mutableStateOf<Int?>(null) }
    var showAll by remember { mutableStateOf(false) }
    val apps = remember(refresh) { NetLog.snapshot(ctx) }
    val blocked = remember(refresh) { Prefs.netBlockedApps(ctx) }
    SectionTitle("Applications et réseau")
    ShieldCard {
        Column(Modifier.padding(vertical = 8.dp)) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                EmptyState("Le journal par application demande Android 10 ou plus récent.")
                return@Column
            }
            Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (firewallOn) "Quelle appli contacte quels sites, depuis le ${java.text.SimpleDateFormat("dd/MM HH:mm", java.util.Locale.FRENCH).format(java.util.Date(NetLog.since))}."
                    else "Activez le pare-feu pour voir quelle appli contacte quels sites.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f))
                TextButton(onClick = { NetLog.clear(ctx); onChanged() }) { Text("Remettre à zéro") }
            }
            Row(Modifier.padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Afficher les applis système", style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                Switch(checked = showSystem, onCheckedChange = { showSystem = it })
            }
            val list = apps.filter { showSystem || !it.system || it.blocked > 0 }
            if (list.isEmpty()) EmptyState("Aucune requête enregistrée pour l'instant.")
            (if (showAll) list else list.take(15)).forEach { a ->
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
                val isBlocked = a.pkg in blocked
                Column(Modifier.fillMaxWidth().clickable { expanded = if (expanded == a.uid) null else a.uid }
                    .padding(horizontal = 16.dp, vertical = 8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(a.label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                            Text("${a.queries} requête(s) · ${a.domains.size} site(s)" +
                                if (a.blocked > 0) " · ${a.blocked} bloquée(s)" else "",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (a.blocked > 0) levelColor(Level.DANGER) else MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (!a.pkg.startsWith("uid:") && a.pkg != ctx.packageName && a.uid >= 10000) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Switch(checked = !isBlocked, onCheckedChange = { on ->
                                    if (on) guard.require("Rétablir Internet pour ${a.label}") { Prefs.setNetBlocked(ctx, a.pkg, false); onChanged() }
                                    else Prefs.setNetBlocked(ctx, a.pkg, true)
                                    EventLog.add(ctx, ShieldEvent.Kind.NETWORK, ShieldEvent.Severity.INFO,
                                        if (on) "Internet rétabli pour une appli" else "Internet coupé pour une appli", "${a.label} (${a.pkg})")
                                    onChanged()
                                })
                                Text(if (isBlocked) "Coupé" else "Autorisé", style = MaterialTheme.typography.labelSmall,
                                    color = if (isBlocked) levelColor(Level.DANGER) else MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                    if (expanded == a.uid) {
                        Spacer(Modifier.height(6.dp))
                        Text(a.pkg, style = MaterialTheme.typography.labelSmall, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        a.blockedDomains.take(10).forEach {
                            Text("bloqué · $it", style = MaterialTheme.typography.bodySmall, fontFamily = Mono, color = levelColor(Level.DANGER))
                        }
                        a.topDomains(12).forEach { (d, n) ->
                            Text("$n × $d", style = MaterialTheme.typography.bodySmall, fontFamily = Mono, color = MaterialTheme.colorScheme.onSurface)
                        }
                    }
                }
            }
            if (list.size > 15) TextButton(onClick = { showAll = !showAll }, modifier = Modifier.padding(horizontal = 8.dp)) {
                Text(if (showAll) "Réduire" else "Tout voir (${list.size})")
            }
            Text("« Coupé » refuse les noms de sites demandés par l'appli. Une appli qui joint une adresse IP en dur " +
                "n'est pas arrêtée par ce filtre.", style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp))
        }
    }
}
