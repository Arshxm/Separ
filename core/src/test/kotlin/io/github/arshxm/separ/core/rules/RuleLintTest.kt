package io.github.arshxm.separ.core.rules

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

class RuleLintTest {

    private val forbiddenWords = listOf(
        "critical",
        "danger",
        "safe",
        "clean",
        "infected",
        "delete immediately",
        "!",
        "anyone can",
        "publicly known"
    )

    private val imperativeFixPattern = Regex("\\b(set|remove|disable|require)\\b", RegexOption.IGNORE_CASE)

    @Test
    fun `test all yaml rules pass editorial and voice linting`() {
        val rulesDir = listOf(File("../rules/yaml"), File("rules/yaml")).firstOrNull { it.isDirectory }
            ?: error("rules/yaml directory not found")

        val yamlFiles = rulesDir.listFiles { f -> f.extension == "yaml" }?.toList().orEmpty()
        assertTrue(yamlFiles.size >= 9, "Expected at least 9 seed rules, found ${yamlFiles.size}")

        for (file in yamlFiles) {
            val rule = YamlRuleLoader.loadRule(file)

            // 0. Non-blank author required for rule attribution
            assertTrue(
                rule.author.isNotBlank(),
                "Rule '${rule.id}' author must not be blank"
            )

            // 1. Title under 60 characters
            assertTrue(
                rule.title.length < 60,
                "Rule '${rule.id}' title exceeds 60 characters (${rule.title.length}): '${rule.title}'"
            )

            // 2. No forbidden words or exclamation marks in title and explanation
            val combinedText = "${rule.title} ${rule.explanation}".lowercase()
            for (forbidden in forbiddenWords) {
                assertTrue(
                    !combinedText.contains(forbidden),
                    "Rule '${rule.id}' contains forbidden word/char '$forbidden'"
                )
            }

            // 3. No imperative fix wording in perm-* or sign-* rules
            if (rule.id.startsWith("perm-") || rule.id.startsWith("sign-")) {
                val match = imperativeFixPattern.find(rule.explanation)
                assertTrue(
                    match == null,
                    "Rule '${rule.id}' (perm/sign) must not contain imperative fix word '${match?.value}'"
                )
            }

            // 4. Suspicious rules must end with calm uncertainty disclaimer
            if (rule.severity.lowercase() == "suspicious") {
                assertTrue(
                    rule.explanation.trim().endsWith("This is a reason to look, not a conclusion."),
                    "Suspicious rule '${rule.id}' must end with 'This is a reason to look, not a conclusion.'"
                )
            }
        }
    }

    @Test
    fun `test RuleLintTest rejects banned phrases anyone can and publicly known`() {
        val testRuleAnyoneCan = "title: Test\nexplanation: Anyone can exploit this.\n"
        assertTrue(
            forbiddenWords.any { testRuleAnyoneCan.lowercase().contains(it) },
            "Rule lint must flag banned phrase 'anyone can'"
        )

        val testRulePubliclyKnown = "title: Test\nexplanation: This uses a publicly known key.\n"
        assertTrue(
            forbiddenWords.any { testRulePubliclyKnown.lowercase().contains(it) },
            "Rule lint must flag banned phrase 'publicly known'"
        )
    }
}
