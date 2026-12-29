package io.github.arshxm.separ.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val LocalSeparIsDark = staticCompositionLocalOf { false }

val LightSeparColorScheme = lightColorScheme(
    primary = LightPrimary,
    onPrimary = LightOnPrimary,
    primaryContainer = LightPrimaryContainer,
    onPrimaryContainer = LightOnPrimaryContainer,
    secondary = LightSecondary,
    onSecondary = LightOnSecondary,
    secondaryContainer = LightSecondaryContainer,
    onSecondaryContainer = LightOnSecondaryContainer,
    tertiary = LightTertiary,
    onTertiary = LightOnTertiary,
    tertiaryContainer = LightTertiaryContainer,
    onTertiaryContainer = LightOnTertiaryContainer,
    background = LightSurface,
    onBackground = LightOnSurface,
    surface = LightSurface,
    onSurface = LightOnSurface,
    surfaceVariant = LightSurfaceContainerHigh,
    onSurfaceVariant = LightOnSurfaceVariant,
    surfaceContainerLow = LightSurfaceContainerLow,
    surfaceContainer = LightSurfaceContainer,
    surfaceContainerHigh = LightSurfaceContainerHigh,
    surfaceContainerHighest = LightSurfaceContainerHighest,
    outline = LightOutline,
    outlineVariant = LightOutlineVariant,
    error = LightMaliciousColor,
    onError = Color.White,
    errorContainer = LightMaliciousContainer,
    onErrorContainer = LightOnMaliciousContainer
)

val DarkSeparColorScheme = darkColorScheme(
    primary = DarkPrimary,
    onPrimary = DarkOnPrimary,
    primaryContainer = DarkPrimaryContainer,
    onPrimaryContainer = DarkOnPrimaryContainer,
    secondary = DarkSecondary,
    onSecondary = DarkOnSecondary,
    secondaryContainer = DarkSecondaryContainer,
    onSecondaryContainer = DarkOnSecondaryContainer,
    tertiary = DarkTertiary,
    onTertiary = DarkOnTertiary,
    tertiaryContainer = DarkTertiaryContainer,
    onTertiaryContainer = DarkOnTertiaryContainer,
    background = DarkSurface,
    onBackground = DarkOnSurface,
    surface = DarkSurface,
    onSurface = DarkOnSurface,
    surfaceVariant = DarkSurfaceContainerHigh,
    onSurfaceVariant = DarkOnSurfaceVariant,
    surfaceContainerLow = DarkSurfaceContainerLow,
    surfaceContainer = DarkSurfaceContainer,
    surfaceContainerHigh = DarkSurfaceContainerHigh,
    surfaceContainerHighest = DarkSurfaceContainerHighest,
    outline = DarkOutline,
    outlineVariant = DarkOutlineVariant,
    error = DarkMaliciousColor,
    onError = DarkOnError,
    errorContainer = DarkMaliciousContainer,
    onErrorContainer = DarkOnMaliciousContainer
)

object SeparTheme {
    val severityColors: SeparSeverityColors
        @Composable
        @ReadOnlyComposable
        get() = LocalSeparSeverityColors.current

    val isDark: Boolean
        @Composable
        @ReadOnlyComposable
        get() = LocalSeparIsDark.current

    /**
     * Reviewer recommendation (not a decision): keeps Dark cards at surfaceContainer (#1A2224)
     * on #111719 surface while Light cards remain surfaceContainerLow (#EFF4F7).
     */
    @Composable
    @ReadOnlyComposable
    fun cardContainerColor(): Color = if (isDark) {
        MaterialTheme.colorScheme.surfaceContainer
    } else {
        MaterialTheme.colorScheme.surfaceContainerLow
    }

    /**
     * Separ Material 3 theme per DESIGN.md section 6.
     * Dynamic color defaults to false so documentation and severity roles remain consistent;
     * custom severity roles stay fixed even when dynamic color is enabled.
     */
    @Composable
    operator fun invoke(
        darkTheme: Boolean = isSystemInDarkTheme(),
        dynamicColor: Boolean = false,
        content: @Composable () -> Unit
    ) {
        val colorScheme = when {
            dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
                val context = LocalContext.current
                if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
            }

            darkTheme -> DarkSeparColorScheme
            else -> LightSeparColorScheme
        }

        val severityColors = if (darkTheme) DarkSeparSeverityColors else LightSeparSeverityColors

        CompositionLocalProvider(
            LocalSeparSeverityColors provides severityColors,
            LocalSeparIsDark provides darkTheme
        ) {
            MaterialTheme(
                colorScheme = colorScheme,
                typography = SeparTypography,
                shapes = SeparShapes,
                content = content
            )
        }
    }
}
