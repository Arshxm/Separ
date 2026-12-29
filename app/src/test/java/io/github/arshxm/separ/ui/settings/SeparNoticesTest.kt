package io.github.arshxm.separ.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SeparNoticesTest {

    @Test
    fun `allNotices contains valid non-blank entries without duplicate names`() {
        val notices = SeparNotices.allNotices()
        assertTrue("Notices list must not be empty", notices.isNotEmpty())

        for (notice in notices) {
            assertTrue("Notice name must not be blank", notice.name.isNotBlank())
            assertTrue("License for ${notice.name} must not be blank", notice.license.isNotBlank())
            assertTrue("Scope for ${notice.name} must not be blank", notice.scope.isNotBlank())
            assertTrue("Details for ${notice.name} must not be blank", notice.details.isNotBlank())
        }

        val uniqueNames = notices.map { it.name }.toSet()
        assertEquals("Notice names must be unique", notices.size, uniqueNames.size)
    }

    @Test
    fun `allNotices includes Separ Apache-2_0, DRL 1_1 rules, typography note, and key shipped libraries`() {
        val notices = SeparNotices.allNotices()

        val separNotice = notices.firstOrNull {
            it.name.contains("Separ", ignoreCase = true) && it.license.contains("Apache-2.0")
        }
        assertTrue("Expected Separ Apache-2.0 notice", separNotice != null)

        val rulesNotice = notices.firstOrNull {
            it.license.contains("DRL 1.1") && it.details.contains("separately", ignoreCase = true)
        }
        assertTrue("Expected DRL 1.1 notice explaining separate rules license", rulesNotice != null)

        val typographyNotice = notices.firstOrNull {
            it.name.contains("Typography", ignoreCase = true) &&
                it.details.contains("Atkinson Hyperlegible Next") &&
                it.details.contains("JetBrains Mono")
        }
        assertTrue("Expected honest typography status notice", typographyNotice != null)

        val requiredLibraries = listOf(
            "ARSCLib",
            "apksig",
            "kaml",
            "SnakeYAML",
            "kotlinx.serialization",
            "Kotlin",
            "Compose",
            "Room",
            "WorkManager"
        )
        for (library in requiredLibraries) {
            assertTrue(
                "Expected notice entry for shipped library '$library'",
                notices.any { it.name.contains(library, ignoreCase = true) }
            )
        }
    }
}
