package io.github.arshxm.separ.ui.settings

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

        val atkinsonNotice = notices.firstOrNull {
            it.name == "Atkinson Hyperlegible Next" &&
                it.license == "SIL OFL 1.1" &&
                it.details.contains("assets/licenses/OFL-Atkinson-Hyperlegible-Next.txt")
        }
        assertTrue("Expected Atkinson Hyperlegible Next SIL OFL 1.1 notice", atkinsonNotice != null)

        val jetBrainsMonoNotice = notices.firstOrNull {
            it.name == "JetBrains Mono" &&
                it.license == "SIL OFL 1.1" &&
                it.details.contains("assets/licenses/OFL-JetBrains-Mono.txt")
        }
        assertTrue("Expected JetBrains Mono SIL OFL 1.1 notice", jetBrainsMonoNotice != null)

        assertFalse(
            "Pending Step 7b typography placeholder must be removed",
            notices.any {
                it.name.contains("Pending Step 7b", ignoreCase = true) ||
                    it.details.contains("Pending Step 7b", ignoreCase = true)
            }
        )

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
