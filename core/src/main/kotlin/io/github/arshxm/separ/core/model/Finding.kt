package io.github.arshxm.separ.core.model

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

object SeparJson {
    /**
     * Compact JSON for machine consumption, piping, and automated tooling.
     * Contract: encodeDefaults = true, ignoreUnknownKeys = true, prettyPrint = false.
     */
    val compact: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = false
    }

    /**
     * Formatted JSON for human inspection and file exports.
     * Contract: identical data semantics to [compact], with pretty printing.
     */
    val pretty: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = true
    }

    val default: Json = pretty
}

@Serializable
enum class Source {
    YARA,
    YAML,
    HEURISTIC
}

@Serializable
enum class Severity {
    INFO,
    SUSPICIOUS,
    MALICIOUS
}

@Serializable
enum class Confidence {
    LOW,
    MEDIUM,
    HIGH
}

@Serializable
data class Finding(
    val id: String,
    val title: String,
    val source: Source,
    val severity: Severity,
    val confidence: Confidence,
    val location: String,
    val evidence: String,
    val explanation: String,
    val references: List<String> = emptyList(),
    val author: String? = null
)
