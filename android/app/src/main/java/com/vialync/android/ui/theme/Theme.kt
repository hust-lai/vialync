package com.vialync.android.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat

// Palette sampled from Termius: slate-navy page background, one step lighter cards, vivid blue accent.
private val AccentBlue = Color(0xFF4C8DFF)
private val AccentBlueDark = Color(0xFF1D4ED8)
private val AccentCyan = Color(0xFF22D3EE)

private val DarkColors = darkColorScheme(
    primary = AccentBlue,
    onPrimary = Color(0xFF04142E),
    primaryContainer = Color(0xFF1B3A6B),
    onPrimaryContainer = Color(0xFFD6E4FF),
    secondary = AccentCyan,
    onSecondary = Color(0xFF04252C),
    secondaryContainer = Color(0xFF103D47),
    onSecondaryContainer = Color(0xFFA8EFFA),
    tertiary = Color(0xFF7DD3FC),
    onTertiary = Color(0xFF062A38),
    background = Color(0xFF1D2033),
    onBackground = Color(0xFFE7E9F3),
    surface = Color(0xFF32364A),
    onSurface = Color(0xFFE7E9F3),
    surfaceVariant = Color(0xFF3A3F55),
    onSurfaceVariant = Color(0xFFA7ADC3),
    surfaceContainerLowest = Color(0xFF171A27),
    surfaceContainerLow = Color(0xFF272B3E),
    surfaceContainer = Color(0xFF32364A),
    surfaceContainerHigh = Color(0xFF3B4057),
    surfaceContainerHighest = Color(0xFF454B63),
    outline = Color(0xFF4E546E),
    outlineVariant = Color(0xFF3B4057),
    error = Color(0xFFF85149),
    onError = Color(0xFF3A0A08),
    errorContainer = Color(0xFF5A1A17),
    onErrorContainer = Color(0xFFFFDAD6),
    inverseSurface = Color(0xFFE7E9F3),
    inverseOnSurface = Color(0xFF32364A),
    inversePrimary = AccentBlueDark,
)

private val LightColors = lightColorScheme(
    primary = AccentBlueDark,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE8FF),
    onPrimaryContainer = Color(0xFF0A2A66),
    secondary = Color(0xFF0E7490),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFCDEEF5),
    onSecondaryContainer = Color(0xFF05333D),
    tertiary = Color(0xFF0369A1),
    onTertiary = Color.White,
    background = Color(0xFFEDF1F2),
    onBackground = Color(0xFF16181D),
    surface = Color.White,
    onSurface = Color(0xFF16181D),
    surfaceVariant = Color(0xFFE8EAEF),
    onSurfaceVariant = Color(0xFF5F6675),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFF7F9FA),
    surfaceContainer = Color.White,
    surfaceContainerHigh = Color(0xFFF6F7FA),
    surfaceContainerHighest = Color(0xFFECEEF3),
    outline = Color(0xFFC9CDD6),
    outlineVariant = Color(0xFFE3E6EC),
    error = Color(0xFFB3261E),
    onError = Color.White,
    errorContainer = Color(0xFFF9DEDC),
    onErrorContainer = Color(0xFF410E0B),
    inverseSurface = Color(0xFF28324A),
    inverseOnSurface = Color(0xFFF2F5FB),
    inversePrimary = Color(0xFF9CC0FF),
)

private val VialyncShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp),
)

// Status accents shared by device/tunnel indicators; not part of the Material scheme.
val StatusOnline = Color(0xFF2EA043)
val StatusWarning = Color(0xFFD29922)

/** Site brand green (the website palette is black + green). */
val BrandGreen = Color(0xFF2EA043)

/** 品牌绿的浅色调，明度与原来的浅蓝 primaryContainer 相当，用于选中态背景。 */
val BrandGreenSoft = Color(0xFFDCF2E4)

@Composable
fun VialyncTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val colorScheme = if (darkTheme) DarkColors else LightColors

    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as Activity).window
            WindowCompat.getInsetsController(window, view).apply {
                isAppearanceLightStatusBars = !darkTheme
                isAppearanceLightNavigationBars = !darkTheme
            }
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        shapes = VialyncShapes,
        content = content,
    )
}
