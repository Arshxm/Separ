package io.github.arshxm.separ.core.yara

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.util.EvidenceSanitizer

/**
 * Maps raw YARA matches ([RawYaraMatch]) into domain [Finding]s per ADR 0017 section 5
 * and Decisions 2, 3, 4.
 */
object YaraFindingMapper {

    private const val RESERVED_SENTINEL_RULE_ID = "separ_sentinel"
    // 120-character preview cap (draft, unapproved; see ADR 0017 section 5)
    private const val MAX_PREVIEW_LENGTH = 120
    private const val MAX_OFFSETS_PER_PATTERN = 5

    // Draft wording from ADR 0017 section 5 (unapproved)
    const val GENERIC_EXPLANATION_FALLBACK =
        "This rule matched pattern indicators in the file, but no detailed explanation was provided with the rule definition. This is a reason to look, not a conclusion."

    // Trailing space-delimited note on invalid metadata (draft, unapproved; see ADR 0017 section 5)
    const val INVALID_METADATA_NOTE =
        "[Invalid severity/confidence in rule metadata; defaulted to INFO/LOW]"

    const val CONDITION_ONLY_EVIDENCE =
        "Rule matched on file conditions"

    fun map(matches: List<RawYaraMatch>): List<Finding> {
        // 1. Drop reserved rule id separ_sentinel
        val filtered = matches.filter { it.ruleId != RESERVED_SENTINEL_RULE_ID }

        // 2. Deterministic sort of raw matches before mapping: ruleId, entryName (ADR 0017 section 3.1.8)
        val sortedMatches = filtered.sortedWith(
            compareBy<RawYaraMatch> { it.ruleId }
                .thenBy { it.entryName }
        )

        // 3. Group by (ruleId, entryName) to ensure exactly one Finding per rule per entry (Decision 4)
        val grouped = sortedMatches.groupBy { it.ruleId to it.entryName }

        return grouped.map { (key, matchGroup) ->
            val ruleId = key.first
            val entryName = key.second

            // Combine metadata and strings across group if split across multiple match objects
            val combinedMeta = matchGroup.flatMap { it.meta }
            val rawStrings = matchGroup.flatMap { it.strings }

            // Sort strings deterministically: offset, identifier, declaration order (ADR 0017 section 3.1.8)
            val indexedStrings = rawStrings.mapIndexed { index, patternMatch ->
                IndexedPatternMatch(index, patternMatch)
            }.sortedWith(
                compareBy<IndexedPatternMatch> { it.patternMatch.offset }
                    .thenBy { it.patternMatch.identifier }
                    .thenBy { it.originalIndex }
            ).map { it.patternMatch }

            // Title: string or UTF-8 decoded bytes, fallback to ruleId (Decision 2), sanitized
            val rawTitle = extractStringMeta(combinedMeta, "title")?.ifBlank { null } ?: ruleId
            val title = EvidenceSanitizer.sanitizeSingleLine(rawTitle)

            // Explanation: string or UTF-8 decoded bytes, fallback to generic text (Decision 2), sanitized (preserving newlines/tabs)
            val rawExplanation = extractStringMeta(combinedMeta, "explanation")?.ifBlank { null }
                ?: GENERIC_EXPLANATION_FALLBACK
            val explanation = EvidenceSanitizer.sanitize(rawExplanation)

            // Severity & Confidence: case-insensitive; fallback to INFO / LOW with evidence note on invalid metadata
            val rawSeverity = extractStringMeta(combinedMeta, "severity")
            val rawConfidence = extractStringMeta(combinedMeta, "confidence")

            val parsedSeverity = parseSeverity(rawSeverity)
            val parsedConfidence = parseConfidence(rawConfidence)

            val hasInvalidMeta = parsedSeverity == null || parsedConfidence == null
            val severity: Severity
            val confidence: Confidence
            if (hasInvalidMeta) {
                severity = Severity.INFO
                confidence = Confidence.LOW
            } else {
                severity = parsedSeverity!!
                confidence = parsedConfidence!!
            }

            // References: meta.reference (single, delimited, or repeated entries; non-string ignored)
            val references = extractReferences(combinedMeta)

            // Author: string or UTF-8 decoded bytes, sanitized; null if absent or blank
            val author = extractStringMeta(combinedMeta, "author")
                ?.ifBlank { null }
                ?.let { EvidenceSanitizer.sanitizeSingleLine(it) }

            // Evidence: condition-only or pattern matches formatted as "$id at 0xOFFSET" (uppercase hex),
            // capped at first 5 offsets per pattern then "and N more", previews capped at 120 chars, sanitized
            val baseEvidence = if (indexedStrings.isEmpty()) {
                CONDITION_ONLY_EVIDENCE
            } else {
                formatStringsEvidence(indexedStrings)
            }

            val evidence = if (hasInvalidMeta) {
                // Trailing space-delimited note (draft, unapproved; see ADR 0017 section 5)
                "$baseEvidence $INVALID_METADATA_NOTE"
            } else {
                baseEvidence
            }

            Finding(
                id = ruleId,
                title = title,
                source = Source.YARA,
                severity = severity,
                confidence = confidence,
                location = EvidenceSanitizer.sanitizeSingleLine(entryName),
                evidence = evidence,
                explanation = explanation,
                references = references,
                author = author
            )
        }
    }

    private data class IndexedPatternMatch(
        val originalIndex: Int,
        val patternMatch: RawPatternMatch
    )

    private fun extractStringMeta(meta: List<YaraMetaEntry>, key: String): String? {
        val entry = meta.firstOrNull { it.key == key } ?: return null
        return when (val v = entry.value) {
            is YaraMetaValue.StringValue -> v.value
            is YaraMetaValue.BytesValue -> {
                val bytes = v.value.map { it.toByte() }.toByteArray()
                String(bytes, Charsets.UTF_8)
            }
            else -> null
        }
    }

    private fun parseSeverity(raw: String?): Severity? {
        if (raw == null) return null
        return when (raw.trim().lowercase()) {
            "info" -> Severity.INFO
            "suspicious" -> Severity.SUSPICIOUS
            "malicious" -> Severity.MALICIOUS
            else -> null
        }
    }

    private fun parseConfidence(raw: String?): Confidence? {
        if (raw == null) return null
        return when (raw.trim().lowercase()) {
            "low" -> Confidence.LOW
            "medium" -> Confidence.MEDIUM
            "high" -> Confidence.HIGH
            else -> null
        }
    }

    private fun extractReferences(meta: List<YaraMetaEntry>): List<String> {
        val refEntries = meta.filter { it.key == "reference" }
        val result = mutableListOf<String>()
        for (entry in refEntries) {
            val text = when (val v = entry.value) {
                is YaraMetaValue.StringValue -> v.value
                is YaraMetaValue.BytesValue -> {
                    val bytes = v.value.map { it.toByte() }.toByteArray()
                    String(bytes, Charsets.UTF_8)
                }
                else -> null
            } ?: continue

            val tokens = text.split(Regex("[,\\s]+"))
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .map { EvidenceSanitizer.sanitizeSingleLine(it) }
            result.addAll(tokens)
        }
        return result
    }

    private fun formatStringsEvidence(strings: List<RawPatternMatch>): String {
        // Group by pattern identifier preserving sorted order of first appearance
        val patternGroups = linkedMapOf<String, MutableList<RawPatternMatch>>()
        for (sm in strings) {
            patternGroups.getOrPut(sm.identifier) { mutableListOf() }.add(sm)
        }

        val parts = mutableListOf<String>()
        for ((identifier, matches) in patternGroups) {
            val capped = matches.take(MAX_OFFSETS_PER_PATTERN)
            for (m in capped) {
                val hexOffset = "0x" + m.offset.toString(16).uppercase()
                val decoded = m.match
                val cappedPreview = if (decoded.length > MAX_PREVIEW_LENGTH) {
                    decoded.substring(0, MAX_PREVIEW_LENGTH)
                } else {
                    decoded
                }
                val sanitized = EvidenceSanitizer.sanitizeSingleLine(cappedPreview)
                // Evidence format "$id at 0xOFFSET: <preview>" (draft, unapproved; see ADR 0017 section 5)
                val matchStr = if (sanitized.isNotEmpty()) {
                    "$identifier at $hexOffset: $sanitized"
                } else {
                    "$identifier at $hexOffset"
                }
                parts.add(matchStr)
            }
            if (matches.size > MAX_OFFSETS_PER_PATTERN) {
                val remaining = matches.size - MAX_OFFSETS_PER_PATTERN
                // "and N more" attached per pattern (draft, unapproved; see ADR 0017 section 5)
                parts.add("and $remaining more")
            }
        }
        // Joiner ", " between patterns (draft, unapproved; see ADR 0017 section 5)
        return parts.joinToString(", ")
    }
}
