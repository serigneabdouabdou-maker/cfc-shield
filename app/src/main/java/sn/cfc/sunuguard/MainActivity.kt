package sn.cfc.sunuguard

import android.content.Intent
import android.os.Bundle
import androidx.fragment.app.FragmentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.Button
import androidx.compose.material3.Surface
import androidx.compose.ui.text.style.TextAlign
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Person
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import sn.cfc.sunuguard.audit.AuditReport
import sn.cfc.sunuguard.audit.SecurityAuditor
import sn.cfc.sunuguard.data.EventLog
import sn.cfc.sunuguard.data.Prefs
import sn.cfc.sunuguard.ui.AboutScreen
import sn.cfc.sunuguard.ui.ActivationScreen
import sn.cfc.sunuguard.ui.CfcBrand
import sn.cfc.sunuguard.ui.HomeScreen
import sn.cfc.sunuguard.ui.JournalHub
import sn.cfc.sunuguard.ui.Level
import sn.cfc.sunuguard.ui.PhoneScreen
import sn.cfc.sunuguard.ui.ProtectionScreen
import sn.cfc.sunuguard.ui.ShieldIcons
import sn.cfc.sunuguard.ui.ShieldTheme
import sn.cfc.sunuguard.ui.StatusChip

class MainActivity : FragmentActivity() {

    /** Incrémenté à chaque retour dans l'appli : relit l'état réel des protections. */
    private var resumeTick by mutableIntStateOf(0)
    /** Numéro reçu par « Composer » (tel:) à préremplir dans le clavier. */
    private var dialRequest by mutableStateOf<String?>(null)
    private var licenceRequest by mutableIntStateOf(0)
    /** Verrouillage de CFC-Shield (empreinte / code du téléphone). */
    private var locked by mutableStateOf(false)
    private var stoppedAt = 0L
    private var prompting = false
    /** État des mises à jour (télécommande Supabase). */
    private var updState by mutableStateOf<sn.cfc.sunuguard.update.UpdateManager.State?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        Protection.startRealtime(this)
        handleIntent(intent)
        locked = Prefs.appLock(this) && AppLock.available(this)
        updState = sn.cfc.sunuguard.update.UpdateManager.cached(this)
        val guard = guardFor(this)
        setContent {
            ShieldTheme {
                val upd = updState
                if (locked) LockScreen { unlock() }
                else if (upd != null && upd.mandatory) sn.cfc.sunuguard.ui.MandatoryUpdateScreen(upd)
                else CompositionLocalProvider(LocalSensitiveGuard provides guard) {
                    ShieldRoot(resumeTick, dialRequest, licenceRequest) { dialRequest = null }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(i: Intent?) {
        i?.getStringExtra(EXTRA_DIAL)?.let { dialRequest = it }
        if (i?.getBooleanExtra(EXTRA_LICENCE, false) == true) licenceRequest++
    }

    override fun onResume() {
        super.onResume()
        if (Prefs.appLock(this) && AppLock.available(this) && stoppedAt > 0 &&
            System.currentTimeMillis() - stoppedAt > LOCK_AFTER_MS) locked = true
        stoppedAt = 0L
        resumeTick++
        Protection.startRealtime(this)
        sn.cfc.sunuguard.data.CommunityThreats.syncAsync(this)
        sn.cfc.sunuguard.licence.Licence.pingAsync(this)
        if (locked) unlock()
        Thread({
            val s = runCatching { sn.cfc.sunuguard.update.UpdateManager.check(applicationContext) }.getOrNull()
            if (s != null) runOnUiThread { updState = s }
        }, "cfc-update-ui").start()
    }

    override fun onStop() {
        super.onStop()
        if (!prompting) stoppedAt = System.currentTimeMillis()
    }

    private fun unlock() {
        if (prompting) return
        prompting = true
        AppLock.authenticate(this, "Déverrouillez pour ouvrir la protection",
            onSuccess = { prompting = false; locked = false },
            onFail = { prompting = false })
    }

    companion object {
        const val EXTRA_DIAL = "sn.cfc.sunuguard.DIAL"
        const val EXTRA_LICENCE = "sn.cfc.sunuguard.LICENCE"
        private const val LOCK_AFTER_MS = 60_000L
    }
}

@Composable
private fun LockScreen(onUnlock: () -> Unit) {
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(Modifier.fillMaxSize().padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = androidx.compose.foundation.layout.Arrangement.Center) {
            Icon(ShieldIcons.ShieldCheck, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(88.dp))
            Spacer(Modifier.height(20.dp))
            Text("CFC-Shield est verrouillé", style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onBackground, textAlign = TextAlign.Center)
            Spacer(Modifier.height(8.dp))
            Text("Empreinte, visage ou code du téléphone : personne d'autre ne peut couper votre protection.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center)
            Spacer(Modifier.height(28.dp))
            Button(onClick = onUnlock, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Déverrouiller") }
        }
    }
}

private data class Tab(val label: String, val icon: ImageVector)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ShieldRoot(resumeTick: Int, dialRequest: String?, licenceRequest: Int, onDialUsed: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var tab by remember { mutableIntStateOf(0) }
    var phoneSub by remember { mutableIntStateOf(0) }
    var protectionSub by remember { mutableIntStateOf(0) }
    var journalSub by remember { mutableIntStateOf(0) }
    var communitySub by remember { mutableIntStateOf(0) }
    var showActivation by remember { mutableStateOf(false) }
    var localTick by remember { mutableIntStateOf(0) }
    var report by remember { mutableStateOf<AuditReport?>(null) }
    var scanning by remember { mutableStateOf(false) }

    val tick = resumeTick + localTick
    val status = remember(tick) { Protection.status(ctx) }
    val events = remember(tick, report) { EventLog.all(ctx) }

    LaunchedEffect(licenceRequest) { if (licenceRequest > 0) { tab = 6; showActivation = false } }
    LaunchedEffect(dialRequest) { if (dialRequest != null) { tab = 1; phoneSub = 0; showActivation = false } }

    val refresh: () -> Unit = {
        localTick++
        scope.launch { delay(900); localTick++ }
    }
    val scan: () -> Unit = {
        if (!scanning) {
            scanning = true
            scope.launch {
                report = withContext(Dispatchers.Default) { SecurityAuditor(ctx).runFullAudit() }
                scanning = false
                localTick++
            }
        }
    }
    LaunchedEffect(Unit) { scan() }

    BackHandler(enabled = showActivation || tab != 0) {
        if (showActivation) showActivation = false else tab = 0
    }

    val tabs = listOf(
        Tab("Accueil", Icons.Filled.Home),
        Tab("Téléphone", Icons.Filled.Call),
        Tab("Protection", ShieldIcons.ShieldCheck),
        Tab("Communauté", Icons.Filled.Person),
        Tab("Journal", Icons.Filled.List)
    )

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                navigationIcon = {
                    if (showActivation) {
                        IconButton(onClick = { showActivation = false }) {
                            Icon(Icons.Filled.ArrowBack, contentDescription = "Retour")
                        }
                    }
                },
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        if (!showActivation) {
                            Icon(ShieldIcons.ShieldCheck, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(28.dp))
                            Spacer(Modifier.width(10.dp))
                        }
                        Column {
                            if (showActivation) {
                                Text("Activation", style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onBackground)
                            } else {
                                Text(
                                    buildAnnotatedString {
                                        withStyle(SpanStyle(color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.Bold)) { append("CFC") }
                                        withStyle(SpanStyle(color = MaterialTheme.colorScheme.secondary, fontWeight = FontWeight.Bold)) { append("-Shield") }
                                    },
                                    style = MaterialTheme.typography.titleLarge
                                )
                                Text("par ${CompanyInfo.COMPANY}", style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                },
                actions = {
                    if (!showActivation) {
                        IconButton(onClick = { tab = 5 }) {
                            Icon(Icons.Filled.Info, contentDescription = "À propos de CFC-Shield",
                                tint = if (tab == 5) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        StatusChip(
                            if (status.complete) "Protégé" else "${status.missing} à activer",
                            if (status.complete) Level.SAFE else Level.WARN,
                            Modifier.padding(end = 12.dp)
                        )
                    }
                }
            )
        },
        bottomBar = {
            if (!showActivation) {
                NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainer) {
                    tabs.forEachIndexed { i, t ->
                        NavigationBarItem(
                            selected = tab == i,
                            onClick = { tab = i },
                            icon = { Icon(t.icon, contentDescription = null) },
                            label = { Text(t.label, maxLines = 1, style = MaterialTheme.typography.labelSmall) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = MaterialTheme.colorScheme.onPrimary,
                                indicatorColor = MaterialTheme.colorScheme.primary,
                                selectedTextColor = MaterialTheme.colorScheme.primary,
                                unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        )
                    }
                }
            }
        }
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding)) {
            if (showActivation) {
                ActivationScreen(status, refresh)
            } else when (tab) {
                0 -> HomeScreen(
                    status, report, Prefs.lastScanScore(ctx), scanning, events,
                    onScan = scan,
                    onOpenActivation = { showActivation = true },
                    onOpenTab = { t, s -> tab = t; if (t == 1) phoneSub = s; if (t == 2) protectionSub = s; if (t == 3) communitySub = s; if (t == 4) journalSub = s }
                )
                1 -> PhoneScreen(status, tick, dialRequest, onDialUsed, refresh, phoneSub) { phoneSub = it }
                2 -> sn.cfc.sunuguard.ui.LicenceGate("Protection", { tab = 6 }) {
                    ProtectionScreen(protectionSub, { protectionSub = it }, status, tick, report, scanning, scan,
                        { showActivation = true }, refresh)
                }
                3 -> sn.cfc.sunuguard.ui.CommunityScreen(communitySub, { communitySub = it })
                4 -> JournalHub(journalSub, { journalSub = it }, tick) { tab = 6 }
                6 -> sn.cfc.sunuguard.ui.LicenceScreen { refresh() }
                else -> AboutScreen(onOpenLicence = { tab = 6 }) { showActivation = true }
            }
        }
    }
}
