package io.github.arshxm.separ.cli

import io.github.arshxm.separ.core.rules.RuleValidationException
import io.github.arshxm.separ.core.rules.YamlRule
import io.github.arshxm.separ.core.rules.YamlRuleLoader
import java.io.File

object RuleLoaderHelper {

    fun loadRules(customDir: String?): List<YamlRule> {
        if (customDir != null) {
            val dir = File(customDir)
            if (!dir.exists() || !dir.isDirectory) {
                throw RuleValidationException("Custom rules directory does not exist or is not a directory: $customDir")
            }
            return YamlRuleLoader.loadRulesFromDirectory(dir)
        }

        // Try loading from classpath resources (bundled into CLI jar)
        val indexStream = javaClass.getResourceAsStream("/rules/yaml/rules.list")
        if (indexStream != null) {
            val fileNames = indexStream.bufferedReader(Charsets.UTF_8).readLines()
                .map { it.trim() }
                .filter { it.isNotBlank() }

            val rules = mutableListOf<YamlRule>()
            for (name in fileNames) {
                val ruleStream = javaClass.getResourceAsStream("/rules/yaml/$name")
                    ?: throw RuleValidationException("Bundled rule resource '/rules/yaml/$name' not found")
                val text = ruleStream.bufferedReader(Charsets.UTF_8).readText()
                rules.add(YamlRuleLoader.loadRule(text, name))
            }
            return rules
        }

        // Development fallback: look on filesystem
        val fallbackDirs = listOf(File("rules/yaml"), File("../rules/yaml"))
        val existingDir = fallbackDirs.firstOrNull { it.isDirectory }
        if (existingDir != null) {
            return YamlRuleLoader.loadRulesFromDirectory(existingDir)
        }

        throw RuleValidationException("No rules found on classpath or filesystem")
    }
}
