package sn.cfc.sunuguard.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class Level { SAFE, WARN, DANGER, INFO }

/** Icônes de marque, même grille 24 dp et même style plein que Material Icons. */
object ShieldIcons {
    val Shield: ImageVector by lazy {
        ImageVector.Builder("Shield", 24.dp, 24.dp, 24f, 24f).apply {
            path(fill = SolidColor(Color.Black)) {
                moveTo(12f, 1.5f); lineTo(3.5f, 5f); verticalLineTo(11f)
                curveTo(3.5f, 16.5f, 7.1f, 21.4f, 12f, 22.8f)
                curveTo(16.9f, 21.4f, 20.5f, 16.5f, 20.5f, 11f)
                verticalLineTo(5f); close()
            }
        }.build()
    }
    val ShieldCheck: ImageVector by lazy {
        ImageVector.Builder("ShieldCheck", 24.dp, 24.dp, 24f, 24f).apply {
            path(fill = SolidColor(Color.Black)) {
                moveTo(12f, 1.5f); lineTo(3.5f, 5f); verticalLineTo(11f)
                curveTo(3.5f, 16.5f, 7.1f, 21.4f, 12f, 22.8f)
                curveTo(16.9f, 21.4f, 20.5f, 16.5f, 20.5f, 11f)
                verticalLineTo(5f); close()
                moveTo(10.5f, 16.2f); lineTo(6.8f, 12.5f); lineTo(8.2f, 11.1f); lineTo(10.5f, 13.4f)
                lineTo(15.8f, 8.1f); lineTo(17.2f, 9.5f); close()
            }
        }.build()
    }
    val ShieldAlert: ImageVector by lazy {
        ImageVector.Builder("ShieldAlert", 24.dp, 24.dp, 24f, 24f).apply {
            path(fill = SolidColor(Color.Black)) {
                moveTo(12f, 1.5f); lineTo(3.5f, 5f); verticalLineTo(11f)
                curveTo(3.5f, 16.5f, 7.1f, 21.4f, 12f, 22.8f)
                curveTo(16.9f, 21.4f, 20.5f, 16.5f, 20.5f, 11f)
                verticalLineTo(5f); close()
                moveTo(11f, 7f); horizontalLineTo(13f); verticalLineTo(13f); horizontalLineTo(11f); close()
                moveTo(11f, 15f); horizontalLineTo(13f); verticalLineTo(17f); horizontalLineTo(11f); close()
            }
        }.build()
    }
}

@Composable
fun levelColor(level: Level): Color {
    val s = LocalStatusColors.current
    return when (level) {
        Level.SAFE -> s.safe
        Level.WARN -> s.warn
        Level.DANGER -> s.danger
        Level.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
    }
}

@Composable
fun levelContainer(level: Level): Color {
    val s = LocalStatusColors.current
    return when (level) {
        Level.SAFE -> s.safeContainer
        Level.WARN -> s.warnContainer
        Level.DANGER -> s.dangerContainer
        Level.INFO -> MaterialTheme.colorScheme.surfaceContainerHigh
    }
}

fun levelIcon(level: Level): ImageVector = when (level) {
    Level.SAFE -> Icons.Filled.CheckCircle
    Level.WARN -> Icons.Filled.Warning
    Level.DANGER -> ShieldIcons.ShieldAlert
    Level.INFO -> Icons.Filled.Info
}

/** Pastille d'état : icône + texte (jamais la couleur seule). */
@Composable
fun StatusChip(text: String, level: Level, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(50),
        color = levelContainer(level)
    ) {
        Row(
            Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(levelIcon(level), contentDescription = null, tint = levelColor(level), modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(5.dp))
            Text(text, style = MaterialTheme.typography.labelSmall, color = levelColor(level))
        }
    }
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text.uppercase(Locale.FRENCH),
        modifier = modifier.padding(top = 20.dp, bottom = 8.dp, start = 4.dp),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
fun ShieldCard(modifier: Modifier = Modifier, borderColor: Color? = null, content: @Composable () -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, borderColor ?: MaterialTheme.colorScheme.outline)
    ) { content() }
}

/** Ligne cliquable d'un module de protection (zone tactile ≥ 56 dp). */
@Composable
fun ModuleRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    statusText: String,
    level: Level,
    onClick: (() -> Unit)? = null
) {
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            Modifier.size(40.dp).clip(RoundedCornerShape(12.dp)).background(levelContainer(level)),
            contentAlignment = Alignment.Center
        ) {
            Icon(icon, contentDescription = null, tint = levelColor(level), modifier = Modifier.size(22.dp))
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        StatusChip(statusText, level)
        if (onClick != null) {
            Icon(Icons.Filled.KeyboardArrowRight, contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
        }
    }
}

/** Anneau de score 0-100 avec valeur au centre. */
@Composable
fun ScoreRing(score: Int, level: Level, size: Int = 120) {
    Box(
        Modifier.size(size.dp).semantics { contentDescription = "Score de sécurité $score sur 100" },
        contentAlignment = Alignment.Center
    ) {
        CircularProgressIndicator(
            progress = { 1f },
            modifier = Modifier.size(size.dp),
            color = MaterialTheme.colorScheme.outline,
            strokeWidth = 10.dp,
            strokeCap = StrokeCap.Round
        )
        CircularProgressIndicator(
            progress = { (score.coerceIn(0, 100)) / 100f },
            modifier = Modifier.size(size.dp),
            color = levelColor(level),
            strokeWidth = 10.dp,
            strokeCap = StrokeCap.Round,
            trackColor = Color.Transparent
        )
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text("$score", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.onSurface)
            Text("/ 100", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun EventRow(time: Long, title: String, detail: String, level: Level) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.Top) {
        Box(Modifier.padding(top = 2.dp).size(28.dp).clip(CircleShape).background(levelContainer(level)),
            contentAlignment = Alignment.Center) {
            Icon(levelIcon(level), contentDescription = null, tint = levelColor(level), modifier = Modifier.size(16.dp))
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(formatTime(time), style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (detail.isNotBlank()) {
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 3, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
fun EmptyState(text: String) {
    Text(
        text,
        modifier = Modifier.fillMaxWidth().padding(20.dp),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
fun StatTile(value: String, label: String, modifier: Modifier = Modifier) {
    ShieldCard(modifier) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(value, style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.onSurface,
                fontWeight = FontWeight.Bold)
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

fun formatTime(t: Long): String {
    val now = System.currentTimeMillis()
    val d = now - t
    return when {
        d < 60_000 -> "à l'instant"
        d < 3_600_000 -> "il y a ${d / 60_000} min"
        d < 86_400_000 -> SimpleDateFormat("HH:mm", Locale.FRENCH).format(Date(t))
        else -> SimpleDateFormat("dd/MM HH:mm", Locale.FRENCH).format(Date(t))
    }
}
