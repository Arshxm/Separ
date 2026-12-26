package io.github.arshxm.separ.core.rules

import com.charleskorn.kaml.AnchorsAndAliases
import com.charleskorn.kaml.DuplicateKeyException
import com.charleskorn.kaml.ForbiddenAnchorOrAliasException
import com.charleskorn.kaml.UnknownPropertyException
import com.charleskorn.kaml.Yaml
import com.charleskorn.kaml.YamlConfiguration
import java.io.File

object YamlRuleLoader {

    const val MAX_RULE_FILE_SIZE_BYTES = 128 * 1024 // 128 KB cap

    private val yaml = Yaml(
        configuration = YamlConfiguration(
            strictMode = true,
            anchorsAndAliases = AnchorsAndAliases.Forbidden
        )
    )

    fun loadRule(yamlText: String, sourceName: String = "inline"): YamlRule {
        if (yamlText.toByteArray(Charsets.UTF_8).size > MAX_RULE_FILE_SIZE_BYTES) {
            throw RuleValidationException("Rule '$sourceName' exceeds maximum allowed size of 128 KB")
        }

        val rule = try {
            yaml.decodeFromString(YamlRule.serializer(), yamlText)
        } catch (e: DuplicateKeyException) {
            throw RuleValidationException("In rule '$sourceName': duplicate key '${e.originalPath}'", e)
        } catch (e: UnknownPropertyException) {
            throw RuleValidationException("In rule '$sourceName', field '${e.propertyName}': unknown property", e)
        } catch (e: ForbiddenAnchorOrAliasException) {
            throw RuleValidationException("In rule '$sourceName': anchors and aliases are forbidden", e)
        } catch (e: Throwable) {
            throw RuleValidationException("In rule '$sourceName': YAML decoding failed: ${e.message}", e)
        }

        validateRule(rule, sourceName)
        return rule
    }

    fun loadRule(file: File): YamlRule {
        if (!file.exists()) {
            throw RuleValidationException("Rule file '${file.path}' does not exist")
        }
        if (file.length() > MAX_RULE_FILE_SIZE_BYTES) {
            throw RuleValidationException("Rule file '${file.name}' exceeds maximum allowed size of 128 KB (${file.length()} bytes)")
        }
        return loadRule(file.readText(Charsets.UTF_8), file.name)
    }

    fun loadRulesFromDirectory(dir: File): List<YamlRule> {
        if (!dir.exists() || !dir.isDirectory) return emptyList()
        val files = dir.listFiles { f -> f.isFile && (f.extension == "yaml" || f.extension == "yml") }
            ?: return emptyList()
        return files.sortedBy { it.name }.map { loadRule(it) }
    }

    private fun validateRule(rule: YamlRule, sourceName: String) {
        if (rule.schemaVersion != 1) {
            throw RuleValidationException("In rule '$sourceName', field 'schema_version': expected 1, found ${rule.schemaVersion}")
        }
        if (rule.id.isBlank()) {
            throw RuleValidationException("In rule '$sourceName', field 'id': must not be blank")
        }
        if (rule.author.isBlank()) {
            throw RuleValidationException("In rule '$sourceName', field 'author': must not be blank")
        }
        if (rule.title.isBlank()) {
            throw RuleValidationException("In rule '$sourceName', field 'title': must not be blank")
        }
        if (rule.explanation.isBlank()) {
            throw RuleValidationException("In rule '$sourceName', field 'explanation': must not be blank")
        }

        val validSeverities = setOf("info", "suspicious", "malicious")
        if (rule.severity.lowercase() !in validSeverities) {
            throw RuleValidationException("In rule '$sourceName', field 'severity': invalid value '${rule.severity}'. Expected one of: info, suspicious, malicious")
        }

        val validConfidences = setOf("low", "medium", "high")
        if (rule.confidence.lowercase() !in validConfidences) {
            throw RuleValidationException("In rule '$sourceName', field 'confidence': invalid value '${rule.confidence}'. Expected one of: low, medium, high")
        }

        val hasAll = rule.whenCondition.all != null
        val hasAny = rule.whenCondition.any != null
        if ((hasAll && hasAny) || (!hasAll && !hasAny)) {
            throw RuleValidationException("In rule '$sourceName', field 'when': must contain exactly one combinator ('all' or 'any')")
        }

        val conditionList = rule.whenCondition.all ?: rule.whenCondition.any ?: emptyList()
        if (conditionList.isEmpty()) {
            throw RuleValidationException("In rule '$sourceName', field 'when': condition list must not be empty")
        }

        for (item in conditionList) {
            validateConditionItem(item, sourceName)
        }
    }

    private fun validateConditionItem(item: RuleConditionItem, sourceName: String) {
        var count = 0
        if (item.permissionsAll != null) count++
        if (item.permissionsAny != null) count++
        if (item.componentsAny != null) count++
        if (item.application != null) count++
        if (item.targetSdk != null) count++
        if (item.signing != null) count++

        if (count != 1) {
            throw RuleValidationException("In rule '$sourceName', condition item must contain exactly one condition key, found $count")
        }

        item.application?.let { app ->
            if (app.debuggable == false) {
                throw RuleValidationException("In rule '$sourceName', field 'application.debuggable': only 'true' is accepted in v1; 'false' is not permitted")
            }
            if (app.allowBackup == false) {
                throw RuleValidationException("In rule '$sourceName', field 'application.allow_backup': only 'true' is accepted in v1; 'false' is not permitted")
            }
            if (app.usesCleartextTraffic == false) {
                throw RuleValidationException("In rule '$sourceName', field 'application.uses_cleartext_traffic': only 'true' is accepted in v1; 'false' is not permitted")
            }
        }

        item.targetSdk?.let { sdk ->
            if (sdk.lessThan == null || sdk.lessThan <= 0) {
                throw RuleValidationException("In rule '$sourceName', field 'target_sdk.less_than': must be a positive integer")
            }
        }

        item.signing?.let { sig ->
            if (sig.debugCertificate != true) {
                throw RuleValidationException("In rule '$sourceName', field 'signing.debug_certificate': only 'true' is accepted in v1")
            }
        }
    }
}
