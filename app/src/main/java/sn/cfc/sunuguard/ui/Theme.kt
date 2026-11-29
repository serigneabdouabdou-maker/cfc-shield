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
 * Design system « CFC-Shield » (référence UI/UX Pro Max : Trust & Authority, minimal, sombre).
 * Fond ardoise #0F172A, cartes #1E293B, bordures #334155, texte #F8FAFC / #94A3B8.
 * Couleur de marque : or #F59E0B (confiance). États sémantiques toujours accompagnés
 * d'une icône et d'un texte (la couleur n'est jamais le seul indicateur).
 */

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
    safe = Color(0xFF22C55E), warn = Color(0xFFF97316), danger = Color(0xFFEF4444),
    onStatus = Color(0xFF0F172A),
    safeContainer = Color(0xFF0F2E1F), warnContainer = Color(0xFF3A2312), dangerContainer = Color(0xFF3B1418)
)

private val LightStatus = StatusColors(
    safe = Color(0xFF15803D), warn = Color(0xFFC2410C), danger = Color(0xFFB91C1C),
    onStatus = Color(0xFFFFFFFF),
    safeContainer = Color(0xFFDCFCE7), warnContainer = Color(0xFFFFEDD5), dangerContainer = Color(0xFFFEE2E2)
)

val LocalStatusColors = staticCompositionLocalOf { DarkStatus }

private val DarkColors = darkColorScheme(
    primary = Color(0xFFF59E0B),
    onPrimary = Color(0xFF0F172A),
    primaryContainer = Color(0xFF3B2A06),
    onPrimaryContainer = Color(0xFFFDE68A),
    secondary = Color(0xFFFBBF24),
    onSecondary = Color(0xFF0F172A),
    background = Color(0xFF0F172A),
    onBackground = Color(0xFFF8FAFC),
    surface = Color(0xFF0F172A),
    onSurface = Color(0xFFF8FAFC),
    surfaceVariant = Color(0xFF1E293B),
    onSurfaceVariant = Color(0xFF94A3B8),
    surfaceContainer = Color(0xFF1E293B),
    surfaceContainerHigh = Color(0xFF273449),
    outline = Color(0xFF334155),
    outlineVariant = Color(0xFF273449),
    error = Color(0xFFEF4444),
    onError = Color(0xFF0F172A)
)

private val LightColors = lightColorScheme(
    primary = Color(0xFFB45309),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFFEF3C7),
    onPrimaryContainer = Color(0xFF78350F),
    secondary = Color(0xFFD97706),
    onSecondary = Color(0xFFFFFFFF),
    background = Color(0xFFF8FAFC),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFF8FAFC),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFFFFFFF),
    onSurfaceVariant = Color(0xFF475569),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFF1F5F9),
    outline = Color(0xFFE2E8F0),
    outlineVariant = Color(0xFFF1F5F9),
    error = Color(0xFFB91C1C),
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
