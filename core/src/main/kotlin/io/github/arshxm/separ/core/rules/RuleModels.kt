package io.github.arshxm.separ.core.rules

import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

class RuleValidationException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

@Serializable
data class ComponentPattern(
    val type: ComponentType? = null,
    val exported: Boolean? = null,
    val permission: String? = null,
    @SerialName("exclude_launcher")
    val excludeLauncher: Boolean? = null
)

@Serializable
data class ApplicationPattern(
    val debuggable: Boolean? = null,
    @SerialName("allow_backup")
    val allowBackup: Boolean? = null,
    @SerialName("uses_cleartext_traffic")
    val usesCleartextTraffic: Boolean? = null
)

@Serializable
data class TargetSdkPattern(
    @SerialName("less_than")
    val lessThan: Int? = null
)

@Serializable
data class SigningPattern(
    @SerialName("debug_certificate")
    val debugCertificate: Boolean? = null
)

@Serializable
data class RuleConditionItem(
    @SerialName("permissions_all")
    val permissionsAll: List<String>? = null,
    @SerialName("permissions_any")
    val permissionsAny: List<String>? = null,
    @SerialName("components_any")
    val componentsAny: List<ComponentPattern>? = null,
    val application: ApplicationPattern? = null,
    @SerialName("target_sdk")
    val targetSdk: TargetSdkPattern? = null,
    val signing: SigningPattern? = null
)

@Serializable
data class RuleWhen(
    val all: List<RuleConditionItem>? = null,
    val any: List<RuleConditionItem>? = null
)

@Serializable
data class YamlRule(
    @SerialName("schema_version")
    val schemaVersion: Int,
    val id: String,
    val author: String,
    val title: String,
    val severity: String,
    val confidence: String,
    val cwe: String? = null,
    @SerialName("when")
    val whenCondition: RuleWhen,
    val explanation: String,
    val references: List<String> = emptyList()
) {
    val resolvedSeverity: Severity
        get() = when (severity.lowercase()) {
            "info" -> Severity.INFO
            "suspicious" -> Severity.SUSPICIOUS
            "malicious" -> Severity.MALICIOUS
            else -> error("Invalid severity: $severity")
        }

    val resolvedConfidence: Confidence
        get() = when (confidence.lowercase()) {
            "low" -> Confidence.LOW
            "medium" -> Confidence.MEDIUM
            "high" -> Confidence.HIGH
            else -> error("Invalid confidence: $confidence")
        }
}
