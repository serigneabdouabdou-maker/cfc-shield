package sn.cfc.sunuguard.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import sn.cfc.sunuguard.telecom.CallerIntel

fun CallerIntel.Risk.toLevel(): Level = when (this) {
    CallerIntel.Risk.SAFE -> Level.SAFE
    CallerIntel.Risk.UNKNOWN -> Level.INFO
    CallerIntel.Risk.WARN -> Level.WARN
    CallerIntel.Risk.DANGER -> Level.DANGER
}

fun CallerIntel.Risk.label(): String = when (this) {
    CallerIntel.Risk.SAFE -> "Connu"
    CallerIntel.Risk.UNKNOWN -> "Inconnu"
    CallerIntel.Risk.WARN -> "Prudence"
    CallerIntel.Risk.DANGER -> "Danger"
}

/** Fiche appelant : origine, opérateur, type de ligne, réputation et raisons. */
@Composable
fun CallerCard(i: CallerIntel, modifier: Modifier = Modifier, compact: Boolean = false) {
    val level = i.risk.toLevel()
    Surface(modifier = modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp), color = levelContainer(level)) {
        Column(Modifier.padding(if (compact) 12.dp else 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(levelIcon(level), null, tint = levelColor(level), modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text("Fiche CFC-Shield", style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
                StatusChip(i.risk.label(), level)
            }
            InfoLine("Origine", listOfNotNull(i.country, i.regionCode?.let { "($it)" }).joinToString(" ").ifEmpty { "Inconnue" })
            if (i.operator != null) InfoLine("Opérateur", i.operator)
            if (i.lineType != null) InfoLine("Ligne", i.lineType)
            if (!compact && i.e164 != null) InfoLine("Format", i.e164, mono = true)
            if (i.reasons.isNotEmpty()) {
                Spacer(Modifier.height(2.dp))
                i.reasons.forEach {
                    Text("• $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }
    }
}

@Composable
private fun InfoLine(label: String, value: String, mono: Boolean = false) {
    Row {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(84.dp))
        Text(value, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface,
            fontFamily = if (mono) Mono else null)
    }
}
