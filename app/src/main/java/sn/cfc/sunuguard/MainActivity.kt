package sn.cfc.sunuguard

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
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
import sn.cfc.sunuguard.ui.JournalScreen
import sn.cfc.sunuguard.ui.Level
import sn.cfc.sunuguard.ui.PhoneScreen
import sn.cfc.sunuguard.ui.ProtectionScreen
import sn.cfc.sunuguard.ui.ShieldIcons
import sn.cfc.sunuguard.ui.ShieldTheme
import sn.cfc.sunuguard.ui.StatusChip

class MainActivity : ComponentActivity() {

    /** Incrémenté à chaque retour dans l'appli : relit l'état réel des protections. */
    private var resumeTick by mutableIntStateOf(0)
    /** Numéro reçu par « Composer » (tel:) à préremplir dans le clavier. */
    private var dialRequest by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        Protection.startRealtime(this)
        handleIntent(intent)
        setContent {
            ShieldTheme {
                ShieldRoot(resumeTick, dialRequest) { dialRequest = null }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(i: Intent?) {
        i?.getStringExtra(EXTRA_DIAL)?.let { dialRequest = it }
    }

    override fun onResume() {
        super.onResume()
        resumeTick++
        Protection.startRealtime(this)
    }

    companion object {
        const val EXTRA_DIAL = "sn.cfc.sunuguard.DIAL"
    }
}

private data class Tab(val label: String, val icon: ImageVector)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ShieldRoot(resumeTick: Int, dialRequest: String?, onDialUsed: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var tab by remember { mutableIntStateOf(0) }
    var phoneSub by remember { mutableIntStateOf(0) }
    var protectionSub by remember { mutableIntStateOf(0) }
    var showActivation by remember { mutableStateOf(false) }
    var localTick by remember { mutableIntStateOf(0) }
    var report by remember { mutableStateOf<AuditReport?>(null) }
    var scanning by remember { mutableStateOf(false) }

    val tick = resumeTick + localTick
    val status = remember(tick) { Protection.status(ctx) }
    val events = remember(tick, report) { EventLog.all(ctx) }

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
        Tab("Journal", Icons.Filled.List),
        Tab("À propos", Icons.Filled.Info)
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
                    onOpenTab = { t, s -> tab = t; if (t == 1) phoneSub = s; if (t == 2) protectionSub = s }
                )
                1 -> PhoneScreen(status, tick, dialRequest, onDialUsed, refresh, phoneSub) { phoneSub = it }
                2 -> ProtectionScreen(protectionSub, { protectionSub = it }, status, tick, report, scanning, scan,
                    { showActivation = true }, refresh)
                3 -> JournalScreen(tick)
                else -> AboutScreen { showActivation = true }
            }
        }
    }
}
