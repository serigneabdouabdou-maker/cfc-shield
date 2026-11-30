package sn.cfc.sunuguard.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.Protection
import sn.cfc.sunuguard.audit.AuditReport

/** Onglet Protection : Analyse · Vie privée · Pare-feu · Liens & APK · Labo. */
@Composable
fun ProtectionScreen(
    sub: Int,
    onSub: (Int) -> Unit,
    status: Protection.Status,
    tick: Int,
    report: AuditReport?,
    scanning: Boolean,
    onScan: () -> Unit,
    onOpenActivation: () -> Unit,
    onChanged: () -> Unit
) {
    val tabs = listOf("Analyse", "Vie privée", "Pare-feu", "Liens & APK", "Labo")
    Column(Modifier.fillMaxWidth()) {
        ScrollableTabRow(selectedTabIndex = sub, edgePadding = 12.dp, containerColor = MaterialTheme.colorScheme.background) {
            tabs.forEachIndexed { i, t -> Tab(selected = sub == i, onClick = { onSub(i) }, text = { Text(t) }) }
        }
        when (sub) {
            0 -> ScanScreen(report, scanning, onScan)
            1 -> PrivacyScreen(tick)
            2 -> NetworkScreen(status, tick, onChanged)
            3 -> ShieldScreen(status, tick, onOpenActivation, onChanged)
            else -> LabScreen()
        }
    }
}
