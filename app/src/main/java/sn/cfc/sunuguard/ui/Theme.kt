package sn.cfc.sunuguard.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/*
 * Design system « CFC-Shield » aux couleurs de CFC — Cissé Family Company :
 * bleu CFC (#0870B0 / logo #0884C0), rouge CFC (#D61F17, la flèche du logo), blanc.
 * Mode clair par défaut (blanc), mode sombre bleu nuit. États sémantiques (vert = protégé,
 * orange = attention, rouge = danger) toujours accompagnés d'une icône et d'un texte.
 */

/** Couleurs de marque CFC, utilisables directement (logo, accents). */
object CfcBrand {
    val Blue = Color(0xFF0870B0)
    val BlueBright = Color(0xFF0884C0)
    val Red = Color(0xFFD61F17)
    val White = Color(0xFFFFFFFF)
}

@Immutable
data class StatusColors(
    val safe: Color,
    val warn: Color,
    val danger: Color,
    val onStatus: Color,
    val safeContainer: Color,
    val warnContainer: Color,
    val dangerContainer: Color
)

private val DarkStatus = StatusColors(
    safe = Color(0xFF34D399), warn = Color(0xFFFB923C), danger = Color(0xFFFF5A52),
    onStatus = Color(0xFF071324),
    safeContainer = Color(0xFF0B2E24), warnContainer = Color(0xFF3A2312), dangerContainer = Color(0xFF3D1214)
)

private val LightStatus = StatusColors(
    safe = Color(0xFF15803D), warn = Color(0xFFC2410C), danger = Color(0xFFD61F17),
    onStatus = Color(0xFFFFFFFF),
    safeContainer = Color(0xFFE3F6EA), warnContainer = Color(0xFFFFEDD5), dangerContainer = Color(0xFFFDE8E7)
)

val LocalStatusColors = staticCompositionLocalOf { LightStatus }

private val DarkColors = darkColorScheme(
    primary = Color(0xFF4FB0EC),
    onPrimary = Color(0xFF04233A),
    primaryContainer = Color(0xFF0B3A5C),
    onPrimaryContainer = Color(0xFFCDE8FA),
    secondary = Color(0xFFFF5A52),
    onSecondary = Color(0xFF3A0705),
    secondaryContainer = Color(0xFF4A1412),
    onSecondaryContainer = Color(0xFFFFDAD6),
    background = Color(0xFF071324),
    onBackground = Color(0xFFF2F6FC),
    surface = Color(0xFF071324),
    onSurface = Color(0xFFF2F6FC),
    surfaceVariant = Color(0xFF0F2238),
    onSurfaceVariant = Color(0xFFA9B9CD),
    surfaceContainer = Color(0xFF0F2238),
    surfaceContainerHigh = Color(0xFF173252),
    outline = Color(0xFF22406A),
    outlineVariant = Color(0xFF173252),
    error = Color(0xFFFF5A52),
    onError = Color(0xFF3A0705)
)

private val LightColors = lightColorScheme(
    primary = CfcBrand.Blue,
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE1F0FA),
    onPrimaryContainer = Color(0xFF053A5C),
    secondary = CfcBrand.Red,
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFFDE8E7),
    onSecondaryContainer = Color(0xFF5C0A06),
    background = Color(0xFFF5F8FC),
    onBackground = Color(0xFF0D1B2C),
    surface = Color(0xFFF5F8FC),
    onSurface = Color(0xFF0D1B2C),
    surfaceVariant = Color(0xFFFFFFFF),
    onSurfaceVariant = Color(0xFF4A5B70),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFEDF3FA),
    outline = Color(0xFFD9E3EF),
    outlineVariant = Color(0xFFEDF3FA),
    error = CfcBrand.Red,
    onError = Color(0xFFFFFFFF)
)

private val AppTypography = Typography(
    headlineMedium = TextStyle(fontWeight = FontWeight.Bold, fontSize = 26.sp, lineHeight = 32.sp, letterSpacing = (-0.3).sp),
    headlineSmall = TextStyle(fontWeight = FontWeight.Bold, fontSize = 22.sp, lineHeight = 28.sp),
    titleLarge = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 20.sp, lineHeight = 26.sp),
    titleMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 22.sp),
    titleSmall = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 21.sp),
    bodySmall = TextStyle(fontSize = 13.sp, lineHeight = 19.sp),
    labelLarge = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 20.sp),
    labelMedium = TextStyle(fontWeight = FontWeight.Medium, fontSize = 13.sp, lineHeight = 18.sp),
    labelSmall = TextStyle(fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp, letterSpacing = 0.4.sp)
)

/** Police à chasse fixe pour les valeurs techniques (paquets, domaines, numéros). */
val Mono = FontFamily.Monospace

@Composable
fun ShieldTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    androidx.compose.runtime.CompositionLocalProvider(LocalStatusColors provides if (dark) DarkStatus else LightStatus) {
        MaterialTheme(
            colorScheme = if (dark) DarkColors else LightColors,
            typography = AppTypography,
            content = content
        )
    }
}
