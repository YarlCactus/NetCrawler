package org.netcrawler.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object NC {
    val bg = Color(0xFF0A0F1C)
    val surface = Color(0xFF111A2E)
    val surface2 = Color(0xFF172238)
    val line = Color(0xFF26324A)
    val text = Color(0xFFE2E8F0)
    val muted = Color(0xFF94A3B8)
    val cyan = Color(0xFF22D3EE)
    val violet = Color(0xFFA78BFA)
    val green = Color(0xFF34D399)
    val amber = Color(0xFFF59E0B)
    val red = Color(0xFFF87171)
    val pink = Color(0xFFDB2777)
}

private val scheme = darkColorScheme(
    primary = NC.cyan, onPrimary = Color(0xFF04131A), primaryContainer = Color(0xFF0E3A47),
    onPrimaryContainer = Color(0xFFB8F3FF), secondary = NC.violet, onSecondary = Color(0xFF1B1038),
    secondaryContainer = Color(0xFF2E2456), onSecondaryContainer = Color(0xFFE4DCFF), tertiary = NC.green,
    background = NC.bg, onBackground = NC.text, surface = NC.surface, onSurface = NC.text,
    surfaceVariant = NC.surface2, onSurfaceVariant = NC.muted, outline = NC.line, outlineVariant = NC.line,
    surfaceContainer = NC.surface, surfaceContainerHigh = NC.surface2, surfaceContainerLow = Color(0xFF0E1626),
    surfaceContainerHighest = Color(0xFF1C2943), error = NC.red,
)

val Mono = FontFamily.Monospace

private val type = Typography().run {
    copy(
        titleLarge = titleLarge.copy(fontWeight = FontWeight.SemiBold),
        titleMedium = titleMedium.copy(fontWeight = FontWeight.SemiBold),
        labelSmall = labelSmall.copy(letterSpacing = 0.8.sp),
    )
}

val monoSmall = TextStyle(fontFamily = Mono, fontSize = 12.sp, color = NC.muted)

@Composable
fun NetCrawlerTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = scheme, typography = type, content = content)
}
