package io.github.arshxm.separ.core.rules

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

class YamlRuleLoaderTest {

    @Test
    fun `test all 9 seed rules load successfully from disk`() {
        val rulesDir = File("../rules/yaml").takeIf { it.exists() } ?: File("rules/yaml")
        assertTrue(rulesDir.exists(), "rules/yaml directory must exist at ${rulesDir.absolutePath}")

        val rules = YamlRuleLoader.loadRulesFromDirectory(rulesDir)
        assertEquals(9, rules.size, "Must load exactly 9 seed rules")

        val ruleIds = rules.map { it.id }.toSet()
        val expectedIds = setOf(
            "perm-overlay-accessibility",
            "perm-sms-notification-listener",
            "perm-install-query",
            "sign-debug-cert",
            "vuln-debuggable",
            "vuln-allow-backup",
            "vuln-cleartext-traffic",
            "vuln-exported-component-no-permission",
            "vuln-low-target-sdk"
        )
        assertEquals(expectedIds, ruleIds)

        for (rule in rules) {
            assertEquals(1, rule.schemaVersion)
            assertEquals("Separ", rule.author)
            assertTrue(rule.title.isNotBlank())
            assertTrue(rule.explanation.isNotBlank())
            assertNotNull(rule.resolvedSeverity)
            assertNotNull(rule.resolvedConfidence)
        }
    }

    @Test
    fun `test author parsed on valid YAML rule and rejects missing or blank author`() {
        val validYaml = """
            schema_version: 1
            id: test-author-valid
            author: Alice Security
            title: Valid Author
            severity: info
            confidence: high
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()
        val loaded = YamlRuleLoader.loadRule(validYaml, "valid-author.yaml")
        assertEquals("Alice Security", loaded.author)

        val missingAuthorYaml = """
            schema_version: 1
            id: test-author-missing
            title: Missing Author
            severity: info
            confidence: high
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()
        val missingEx = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(missingAuthorYaml, "missing-author.yaml")
        }
        assertTrue(missingEx.message!!.contains("author"))

        val blankAuthorYaml = """
            schema_version: 1
            id: test-author-blank
            author: "   "
            title: Blank Author
            severity: info
            confidence: high
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()
        val blankEx = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(blankAuthorYaml, "blank-author.yaml")
        }
        assertTrue(blankEx.message!!.contains("author"))
    }

    @Test
    fun `test rejects unknown property in strict mode`() {
        val yaml = """
            schema_version: 1
            id: test-unknown
            author: Separ
            title: Test Unknown Property
            severity: info
            confidence: high
            unknown_property: true
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()

        val ex = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(yaml, "unknown-test.yaml")
        }
        assertTrue(ex.message!!.contains("unknown_property") || ex.message!!.contains("Unknown property"))
    }

    @Test
    fun `test rejects duplicate keys`() {
        val yaml = """
            schema_version: 1
            id: test-dup
            id: test-dup-2
            author: Separ
            title: Test Duplicate Key
            severity: info
            confidence: high
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()

        val ex = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(yaml, "dup-test.yaml")
        }
        assertTrue(ex.message!!.contains("duplicate key") || ex.message!!.contains("Duplicate key"))
    }

    @Test
    fun `test rejects anchors and aliases`() {
        val yaml = """
            schema_version: 1
            id: test-alias
            author: Separ
            title: &anchor Test Alias
            title_alias: *anchor
            severity: info
            confidence: high
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()

        val ex = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(yaml, "alias-test.yaml")
        }
        assertTrue(ex.message!!.contains("anchors and aliases are forbidden") || ex.message!!.contains("anchor"))
    }

    @Test
    fun `test rejects oversized rule files`() {
        val largeComment = "# " + "A".repeat(130 * 1024) + "\n"
        val yaml = largeComment + """
            schema_version: 1
            id: test-large
            author: Separ
            title: Large Rule
            severity: info
            confidence: high
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()

        val ex = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(yaml, "oversized.yaml")
        }
        assertTrue(ex.message!!.contains("exceeds maximum allowed size of 128 KB"))
    }

    @Test
    fun `test rejects invalid severity values`() {
        val yaml = """
            schema_version: 1
            id: test-invalid-sev
            author: Separ
            title: Invalid Severity
            severity: critical
            confidence: high
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()

        val ex = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(yaml, "invalid-sev.yaml")
        }
        assertTrue(ex.message!!.contains("invalid value 'critical'"))
    }

    @Test
    fun `test rejects application flags set to false`() {
        val yaml = """
            schema_version: 1
            id: test-app-false
            author: Separ
            title: App False
            severity: info
            confidence: high
            when:
              all:
                - application:
                    allow_backup: false
            explanation: Test explanation
        """.trimIndent()

        val ex = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(yaml, "app-false.yaml")
        }
        assertTrue(ex.message!!.contains("only 'true' is accepted in v1; 'false' is not permitted"))
    }

    @Test
    fun `test rejects schema_version other than 1`() {
        val yaml = """
            schema_version: 2
            id: test-schema-2
            author: Separ
            title: Schema 2
            severity: info
            confidence: high
            when:
              all:
                - target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()

        val ex = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(yaml, "schema-2.yaml")
        }
        assertTrue(ex.message!!.contains("expected 1, found 2"))
    }

    @Test
    fun `test rejects condition item with multiple keys`() {
        val yaml = """
            schema_version: 1
            id: test-multi-key
            author: Separ
            title: Multi Key Condition
            severity: info
            confidence: high
            when:
              all:
                - permissions_all:
                    - android.permission.INTERNET
                  target_sdk:
                    less_than: 28
            explanation: Test explanation
        """.trimIndent()

        val ex = assertThrows(RuleValidationException::class.java) {
            YamlRuleLoader.loadRule(yaml, "multi-key.yaml")
        }
        assertTrue(ex.message!!.contains("must contain exactly one condition key"))
    }
}
