package org.ratlines.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import org.ratlines.app.R

/**
 * Burrowfolk: cream by day, ink by night, following the phone. No amber;
 * the one filled accent is ink on cream (cream on ink), red stays rare —
 * off, offline, danger — and cards are outlined in warm grey.
 */
data class Palette(
    val bg: Color, val card: Color, val well: Color, val line: Color,
    val text: Color, val muted: Color, val accent: Color, val onAccent: Color, val red: Color,
)

val CreamDay = Palette(
    bg = Color(0xFFF2ECDF), card = Color(0xFFF8F4EB), well = Color(0xFFE6DECD), line = Color(0xFFD6CCBA),
    text = Color(0xFF141414), muted = Color(0xFF5C564C), accent = Color(0xFF141414), onAccent = Color(0xFFF2ECDF), red = Color(0xFFC8321F),
)
val InkNight = Palette(
    bg = Color(0xFF141414), card = Color(0xFF1C1B19), well = Color(0xFF2A2825), line = Color(0xFF34312C),
    text = Color(0xFFF2ECDF), muted = Color(0xFFA8A196), accent = Color(0xFFF2ECDF), onAccent = Color(0xFF141414), red = Color(0xFFEA5A48),
)

val LocalPalette = staticCompositionLocalOf { InkNight }

object Fonts {
    @OptIn(ExperimentalTextApi::class)
    val Display = FontFamily(
        Font(R.font.space_grotesk, FontWeight.Medium, variationSettings = FontVariation.Settings(FontVariation.weight(500))),
        Font(R.font.space_grotesk, FontWeight.Bold, variationSettings = FontVariation.Settings(FontVariation.weight(700))),
    )

    @OptIn(ExperimentalTextApi::class)
    val Body = FontFamily(
        listOf(400, 500, 600, 700).map { w -> Font(R.font.inter, FontWeight(w), variationSettings = FontVariation.Settings(FontVariation.weight(w))) },
    )
    val Mono = FontFamily.Monospace
}

private val base = Typography()
private val typography = Typography(
    headlineLarge = base.headlineLarge.copy(fontFamily = Fonts.Display, fontWeight = FontWeight.Bold),
    headlineMedium = base.headlineMedium.copy(fontFamily = Fonts.Display, fontWeight = FontWeight.Bold),
    headlineSmall = base.headlineSmall.copy(fontFamily = Fonts.Display, fontWeight = FontWeight.Bold),
    titleLarge = base.titleLarge.copy(fontFamily = Fonts.Display, fontWeight = FontWeight.Bold),
    titleMedium = base.titleMedium.copy(fontFamily = Fonts.Body, fontWeight = FontWeight.SemiBold),
    titleSmall = base.titleSmall.copy(fontFamily = Fonts.Body, fontWeight = FontWeight.SemiBold),
    bodyLarge = base.bodyLarge.copy(fontFamily = Fonts.Body),
    bodyMedium = base.bodyMedium.copy(fontFamily = Fonts.Body),
    bodySmall = base.bodySmall.copy(fontFamily = Fonts.Body),
    labelLarge = base.labelLarge.copy(fontFamily = Fonts.Body, fontWeight = FontWeight.SemiBold),
    labelMedium = base.labelMedium.copy(fontFamily = Fonts.Body),
    labelSmall = base.labelSmall.copy(fontFamily = Fonts.Body),
)

@Composable
fun RatlinesTheme(content: @Composable () -> Unit) {
    val p = if (isSystemInDarkTheme()) InkNight else CreamDay
    val dark = p == InkNight
    val scheme = (if (dark) darkColorScheme(
        primary = p.accent, onPrimary = p.onAccent, background = p.bg, onBackground = p.text, surface = p.card, onSurface = p.text,
        surfaceVariant = p.well, onSurfaceVariant = p.muted, outline = p.line, error = p.red, surfaceContainer = p.card,
    ) else lightColorScheme(
        primary = p.accent, onPrimary = p.onAccent, background = p.bg, onBackground = p.text, surface = p.card, onSurface = p.text,
        surfaceVariant = p.well, onSurfaceVariant = p.muted, outline = p.line, error = p.red, surfaceContainer = p.card,
    ))
    CompositionLocalProvider(LocalPalette provides p) {
        MaterialTheme(colorScheme = scheme, typography = typography) {
            // Text outside a Surface would otherwise default to black.
            CompositionLocalProvider(LocalContentColor provides p.text, content = content)
        }
    }
}
