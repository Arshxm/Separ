package io.github.arshxm.separ.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import io.github.arshxm.separ.ui.SeparDestination
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SeparThemeTokensTest {

    @Test
    fun `light and dark severity roles keep distinct container and onContainer colors`() {
        for ((schemeName, colors) in listOf(
            "light" to LightSeparSeverityColors,
            "dark" to DarkSeparSeverityColors
        )) {
            val roles = listOf(
                "info" to colors.info,
                "suspicious" to colors.suspicious,
                "malicious" to colors.malicious
            )
            for ((roleName, role) in roles) {
                assertNotEquals(
                    "$schemeName.$roleName container and onContainer must be distinct",
                    role.container,
                    role.onContainer
                )
                assertNotEquals(
                    "$schemeName.$roleName color and container must be distinct",
                    role.color,
                    role.container
                )
            }
        }
    }

    @Test
    fun `typography roles have no fontSize below 12 sp`() {
        val styles = listOf(
            "displayLarge" to SeparTypography.displayLarge,
            "displayMedium" to SeparTypography.displayMedium,
            "displaySmall" to SeparTypography.displaySmall,
            "headlineLarge" to SeparTypography.headlineLarge,
            "headlineMedium" to SeparTypography.headlineMedium,
            "headlineSmall" to SeparTypography.headlineSmall,
            "titleLarge" to SeparTypography.titleLarge,
            "titleMedium" to SeparTypography.titleMedium,
            "titleSmall" to SeparTypography.titleSmall,
            "bodyLarge" to SeparTypography.bodyLarge,
            "bodyMedium" to SeparTypography.bodyMedium,
            "bodySmall" to SeparTypography.bodySmall,
            "labelLarge" to SeparTypography.labelLarge,
            "labelMedium" to SeparTypography.labelMedium,
            "labelSmall" to SeparTypography.labelSmall,
            "evidence" to SeparEvidenceTextStyle
        )

        for ((name, style) in styles) {
            assertTrue(
                "$name fontSize (${style.fontSize}) must be >= 12.sp",
                style.fontSize.value >= 12f
            )
        }
    }

    @Test
    fun `typography roles use bundled Atkinson Hyperlegible Next and JetBrains Mono fonts`() {
        val uiStyles = listOf(
            "displayLarge" to SeparTypography.displayLarge,
            "displayMedium" to SeparTypography.displayMedium,
            "displaySmall" to SeparTypography.displaySmall,
            "headlineLarge" to SeparTypography.headlineLarge,
            "headlineMedium" to SeparTypography.headlineMedium,
            "headlineSmall" to SeparTypography.headlineSmall,
            "titleLarge" to SeparTypography.titleLarge,
            "titleMedium" to SeparTypography.titleMedium,
            "titleSmall" to SeparTypography.titleSmall,
            "bodyLarge" to SeparTypography.bodyLarge,
            "bodyMedium" to SeparTypography.bodyMedium,
            "bodySmall" to SeparTypography.bodySmall,
            "labelLarge" to SeparTypography.labelLarge,
            "labelMedium" to SeparTypography.labelMedium,
            "labelSmall" to SeparTypography.labelSmall
        )

        for ((name, style) in uiStyles) {
            assertEquals(
                "$name must use AtkinsonHyperlegibleNextFontFamily",
                AtkinsonHyperlegibleNextFontFamily,
                style.fontFamily
            )
            assertNotEquals(
                "$name must not fall back to FontFamily.Default",
                FontFamily.Default,
                style.fontFamily
            )
        }

        assertEquals(
            "SeparEvidenceTextStyle must use JetBrainsMonoFontFamily",
            JetBrainsMonoFontFamily,
            SeparEvidenceTextStyle.fontFamily
        )
        assertNotEquals(
            "SeparEvidenceTextStyle must not fall back to FontFamily.Monospace",
            FontFamily.Monospace,
            SeparEvidenceTextStyle.fontFamily
        )
    }

    @Test
    fun `SeparDestination has exactly 3 top-level destinations in order`() {
        assertEquals(
            listOf("Scan", "Reports", "Rules"),
            SeparDestination.entries.map { it.label }
        )
    }

    @Test
    fun `DarkSeparColorScheme onError matches dark M3 contrast token`() {
        assertEquals(Color(0xFF690005), DarkSeparColorScheme.onError)
    }
}
