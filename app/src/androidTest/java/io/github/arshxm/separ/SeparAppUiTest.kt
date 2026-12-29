package io.github.arshxm.separ

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.espresso.Espresso
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.arshxm.separ.data.SeparPreferences
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SeparAppUiTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun topLevelNavigation_andRulesBrowserOpensRuleDetail() {
        composeRule.onNode(hasText("Scan") and hasClickAction()).assertIsDisplayed()

        composeRule.onNode(hasText("Reports") and hasClickAction()).performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodes(hasText("Reports") and !hasClickAction())
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNode(hasText("Reports") and !hasClickAction()).assertIsDisplayed()

        composeRule.onNode(hasText("Rules") and hasClickAction()).performClick()
        composeRule.waitUntil(timeoutMillis = 10_000) {
            composeRule.onAllNodesWithText("9 bundled YAML rules", substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("9 bundled YAML rules", substring = true).assertIsDisplayed()

        composeRule.onNode(
            hasText("Can draw over other apps and read the screen") and hasClickAction()
        ).performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("What this rule checks")
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("What this rule checks").assertIsDisplayed()

        Espresso.pressBack()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("What this rule checks")
                .fetchSemanticsNodes().isEmpty()
        }

        composeRule.onNode(hasText("Scan") and hasClickAction()).performClick()
        composeRule.onNodeWithText("Scan installed apps").assertIsDisplayed()
    }

    @Test
    fun settings_persistsPreference_andNoticesShowsLicensesAndFonts() {
        val targetContext = InstrumentationRegistry.getInstrumentation().targetContext
        val prefs = SeparPreferences(targetContext)
        val initialValue = prefs.expandTechnicalDetailsByDefault

        composeRule.onNodeWithContentDescription("Settings").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("Expand technical details by default")
                .fetchSemanticsNodes().isNotEmpty()
        }

        try {
            composeRule.onNode(isToggleable()).performClick()
            composeRule.waitForIdle()
            assertEquals(!initialValue, prefs.expandTechnicalDetailsByDefault)

            composeRule.onNode(isToggleable()).performClick()
            composeRule.waitForIdle()
            assertEquals(initialValue, prefs.expandTechnicalDetailsByDefault)

            composeRule.onNodeWithText("Licenses & notices").performClick()
            composeRule.waitUntil(timeoutMillis = 5_000) {
                composeRule.onAllNodesWithText("Licenses & open-source notices")
                    .fetchSemanticsNodes().isNotEmpty()
            }

            composeRule.onNode(
                hasText("Separ (Application & Core Engine)") and hasText("Apache-2.0")
            ).assertIsDisplayed()
            composeRule.onNodeWithText("DRL 1.1").assertIsDisplayed()

            composeRule.onNode(hasScrollAction())
                .performScrollToNode(hasText("Atkinson Hyperlegible Next"))
            composeRule.onNodeWithText("Atkinson Hyperlegible Next").assertIsDisplayed()

            composeRule.onNode(hasScrollAction())
                .performScrollToNode(hasText("JetBrains Mono"))
            composeRule.onNodeWithText("JetBrains Mono").assertIsDisplayed()

            composeRule.onNodeWithContentDescription("Back").performClick()
            composeRule.waitUntil(timeoutMillis = 5_000) {
                composeRule.onAllNodesWithText("Expand technical details by default")
                    .fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.onNodeWithContentDescription("Back").performClick()
            composeRule.waitUntil(timeoutMillis = 5_000) {
                composeRule.onAllNodesWithText("Scan installed apps")
                    .fetchSemanticsNodes().isNotEmpty()
            }
        } finally {
            prefs.expandTechnicalDetailsByDefault = initialValue
        }
    }

    @Test
    fun scanInstalledSelf_opensAllFourReportTabs_andFindingDetailSheet() {
        composeRule.onNodeWithText("Scan installed apps").performClick()
        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodesWithText("apps shown", substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }

        composeRule.onNodeWithText("Search by app or package name")
            .performTextInput("io.github.arshxm.separ")

        composeRule.waitUntil(timeoutMillis = 10_000) {
            composeRule.onAllNodes(
                hasText("Separ") and hasText("io.github.arshxm.separ") and hasClickAction()
            ).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNode(
            hasText("Separ") and hasText("io.github.arshxm.separ") and hasClickAction()
        ).performClick()

        composeRule.waitUntil(timeoutMillis = 15_000) {
            composeRule.onAllNodes(hasText("Manifest") and hasClickAction())
                .fetchSemanticsNodes().isNotEmpty() &&
                composeRule.onAllNodesWithText("All (", substring = true)
                    .fetchSemanticsNodes().isNotEmpty()
        }

        composeRule.onNode(hasText("Manifest") and hasClickAction()).performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("Package metadata")
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Package metadata").assertIsDisplayed()

        composeRule.onNode(hasText("Signing") and hasClickAction()).performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("Signature verification & schemes")
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Signature verification & schemes").assertIsDisplayed()

        composeRule.onNode(hasText("Evidence") and hasClickAction()).performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText(
                "Evidence snippets are sanitized static excerpts captured during the scan."
            ).fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText(
            "Evidence snippets are sanitized static excerpts captured during the scan."
        ).assertIsDisplayed()

        composeRule.onNode(hasText("Findings") and hasClickAction()).performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("All (", substring = true)
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNode(hasScrollToIndexAction())
            .performScrollToNode(hasText("App has debugging turned on"))
        composeRule.onNode(hasText("App has debugging turned on") and hasClickAction()).performClick()

        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("Severity of the rule, not a verdict on the app.")
                .fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Severity of the rule, not a verdict on the app.").assertIsDisplayed()
        composeRule.onNodeWithText("What this means").assertIsDisplayed()
    }
}
