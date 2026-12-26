package io.github.arshxm.separ.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

@Immutable
data class SeverityRoleColors(
    val color: Color,
    val container: Color,
    val onContainer: Color
)

/**
 * Fixed semantic severity roles per DESIGN.md section 6.1.
 * Kept constant even when Material You dynamic color is enabled.
 */
@Immutable
data class SeparSeverityColors(
    val info: SeverityRoleColors,
    val suspicious: SeverityRoleColors,
    val malicious: SeverityRoleColors
)

val LightSeparSeverityColors = SeparSeverityColors(
    info = SeverityRoleColors(
        color = LightInfoColor,
        container = LightInfoContainer,
        onContainer = LightOnInfoContainer
    ),
    suspicious = SeverityRoleColors(
        color = LightSuspiciousColor,
        container = LightSuspiciousContainer,
        onContainer = LightOnSuspiciousContainer
    ),
    malicious = SeverityRoleColors(
        color = LightMaliciousColor,
        container = LightMaliciousContainer,
        onContainer = LightOnMaliciousContainer
    )
)

val DarkSeparSeverityColors = SeparSeverityColors(
    info = SeverityRoleColors(
        color = DarkInfoColor,
        container = DarkInfoContainer,
        onContainer = DarkOnInfoContainer
    ),
    suspicious = SeverityRoleColors(
        color = DarkSuspiciousColor,
        container = DarkSuspiciousContainer,
        onContainer = DarkOnSuspiciousContainer
    ),
    malicious = SeverityRoleColors(
        color = DarkMaliciousColor,
        container = DarkMaliciousContainer,
        onContainer = DarkOnMaliciousContainer
    )
)

val LocalSeparSeverityColors = staticCompositionLocalOf { LightSeparSeverityColors }
