package io.github.arshxm.separ.ui.rules

import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.rules.RuleConditionItem
import io.github.arshxm.separ.core.rules.RuleWhen
import io.github.arshxm.separ.core.rules.SigningPattern
import io.github.arshxm.separ.core.rules.YamlRule
import io.github.arshxm.separ.core.rules.YamlRuleLoader
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RulesUiLogicTest {

    private fun findYamlRulesDir(): File {
        return listOf(File("../rules/yaml"), File("rules/yaml"))
            .firstOrNull { it.isDirectory }
            ?: error("rules/yaml directory not found")
    }

    @Test
    fun `sortRulesForDisplay orders by severity, confidence, then id`() {
        val bundled = YamlRuleLoader.loadRulesFromDirectory(findYamlRulesDir())
        assertEquals(9, bundled.size)

        val syntheticMalicious = YamlRule(
            schemaVersion = 1,
            id = "zzz-malicious-rule",
            author = "Contributor",
            title = "Synthetic malicious rule",
            severity = "malicious",
            confidence = "low",
            whenCondition = RuleWhen(
                all = listOf(RuleConditionItem(signing = SigningPattern(debugCertificate = true)))
            ),
            explanation = "Synthetic test fixture."
        )

        val sorted = sortRulesForDisplay(bundled + syntheticMalicious)
        assertEquals("zzz-malicious-rule", sorted.first().id)

        // Next come the two SUSPICIOUS/MEDIUM rules alphabetically by id
        assertEquals("perm-overlay-accessibility", sorted[1].id)
        assertEquals("perm-sms-notification-listener", sorted[2].id)

        // Next come INFO/HIGH rules alphabetically by id
        val infoHighIds = sorted.drop(3).take(5).map { it.id }
        assertEquals(
            listOf(
                "sign-debug-cert",
                "vuln-allow-backup",
                "vuln-cleartext-traffic",
                "vuln-debuggable",
                "vuln-exported-component-no-permission"
            ),
            infoHighIds
        )

        // Finally INFO/MEDIUM rules alphabetically by id
        assertEquals(
            listOf("perm-install-query", "vuln-low-target-sdk"),
            sorted.drop(8).map { it.id }
        )
    }

    @Test
    fun `filterRules matches severity and searches id, title, explanation, and author`() {
        val bundled = YamlRuleLoader.loadRulesFromDirectory(findYamlRulesDir())
        val customRule = YamlRule(
            schemaVersion = 1,
            id = "custom-author-rule",
            author = "FieldnotesSecurity",
            title = "Custom test rule",
            severity = "suspicious",
            confidence = "high",
            whenCondition = RuleWhen(
                all = listOf(RuleConditionItem(signing = SigningPattern(debugCertificate = true)))
            ),
            explanation = "Checks custom condition for test."
        )
        val all = bundled + customRule

        val suspiciousOnly = filterRules(
            rules = all,
            query = "",
            selectedSeverities = setOf(Severity.SUSPICIOUS)
        )
        assertEquals(
            listOf("custom-author-rule", "perm-overlay-accessibility", "perm-sms-notification-listener"),
            suspiciousOnly.map { it.id }
        )

        val byId = filterRules(all, query = "VULN-CLEARTEXT", selectedSeverities = emptySet())
        assertEquals(listOf("vuln-cleartext-traffic"), byId.map { it.id })

        val byTitle = filterRules(all, query = "test certificate", selectedSeverities = emptySet())
        assertEquals(listOf("sign-debug-cert"), byTitle.map { it.id })

        val byExplanation = filterRules(all, query = "one-time login codes", selectedSeverities = emptySet())
        assertEquals(listOf("perm-sms-notification-listener"), byExplanation.map { it.id })

        val byAuthor = filterRules(all, query = "fieldnotessecurity", selectedSeverities = emptySet())
        assertEquals(listOf("custom-author-rule"), byAuthor.map { it.id })

        val noMatch = filterRules(all, query = "no-such-rule-xyz", selectedSeverities = emptySet())
        assertTrue(noMatch.isEmpty())
    }

    @Test
    fun `countRulesBySeverity includes all Severity entries and totals 9 bundled rules`() {
        val bundled = YamlRuleLoader.loadRulesFromDirectory(findYamlRulesDir())
        val counts = countRulesBySeverity(bundled)

        assertEquals(Severity.entries.toSet(), counts.keys)
        assertEquals(0, counts.getValue(Severity.MALICIOUS))
        assertEquals(2, counts.getValue(Severity.SUSPICIOUS))
        assertEquals(7, counts.getValue(Severity.INFO))
        assertEquals(9, counts.values.sum())
    }

    @Test
    fun `summarizeRuleMatch produces non-blank criteria lines for every bundled YAML rule`() {
        val bundled = YamlRuleLoader.loadRulesFromDirectory(findYamlRulesDir())
        assertEquals(9, bundled.size)

        for (rule in bundled) {
            val summary = summarizeRuleMatch(rule)
            assertTrue(
                "Expected non-empty match summary for ${rule.id}",
                summary.isNotEmpty()
            )
            assertTrue(
                "Expected all summary lines non-blank for ${rule.id}",
                summary.all { it.isNotBlank() }
            )
        }

        val byId = bundled.associateBy { it.id }
        assertTrue(
            summarizeRuleMatch(byId.getValue("perm-overlay-accessibility"))
                .any { it.contains("SYSTEM_ALERT_WINDOW") }
        )
        assertTrue(
            summarizeRuleMatch(byId.getValue("vuln-exported-component-no-permission"))
                .single()
                .contains("excluding launcher entry")
        )
        assertTrue(
            summarizeRuleMatch(byId.getValue("vuln-low-target-sdk"))
                .single()
                .contains("28")
        )
        assertTrue(
            summarizeRuleMatch(byId.getValue("sign-debug-cert"))
                .single()
                .contains("debug/test certificate")
        )
    }
}
