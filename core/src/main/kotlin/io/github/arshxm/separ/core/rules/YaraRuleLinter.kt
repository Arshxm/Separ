package io.github.arshxm.separ.core.rules

/**
 * In-memory input representing one YARA rule file to lint.
 */
data class YaraRuleFile(
    val relativePath: String,
    val bytes: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is YaraRuleFile) return false
        return relativePath == other.relativePath && bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int {
        var result = relativePath.hashCode()
        result = 31 * result + bytes.contentHashCode()
        return result
    }
}

/**
 * A single policy or metadata violation found by [YaraRuleLinter].
 */
data class YaraLintViolation(
    val file: String,
    val ruleId: String?,
    val check: String,
    val message: String
)

/**
 * Pure Kotlin metadata and editorial policy linter for YARA rules (ADR 0019).
 *
 * Uses a small hand-written reader for rule names and `meta:` key/value lines;
 * syntax checking is handled separately by `yr check` in CI.
 * Performs no I/O and has no Android or `yr` dependency.
 */
object YaraRuleLinter {

    val REQUIRED_META_KEYS = listOf(
        "author",
        "title",
        "explanation",
        "severity",
        "confidence",
        "date",
        "description",
        "reference"
    )

    // Mirrored verbatim from RuleLintTest.kt
    val FORBIDDEN_WORDS = listOf(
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

    val ALLOWED_SEVERITIES = setOf("info", "suspicious", "malicious")
    val ALLOWED_CONFIDENCES = setOf("low", "medium", "high")

    const val MAX_TITLE_LENGTH = 60
    const val SUSPICIOUS_ENDING = "This is a reason to look, not a conclusion."
    const val RESERVED_RULE_ID = "separ_sentinel"
    const val RULE_MODIFIER_MESSAGE = "private/global rules are not supported in Separ rule bundles"

    private val ruleHeaderRegex = Regex("^\\s*((?:(?:private|global)\\s+)*)rule\\s+(\\w+)")
    private val metaStartRegex = Regex("^\\s*meta\\s*:\\s*(?://.*)?$")
    private val metaEndRegex = Regex("^\\s*(?:strings|condition)\\s*:")
    private val closingBraceRegex = Regex("^\\s*}\\s*(?://.*)?$")
    private val metaEntryRegex = Regex("^([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*(.*)$")

    private sealed interface MetaValue {
        data class StringValue(val value: String) : MetaValue
        data class NonString(val raw: String) : MetaValue
    }

    private data class RuleHeader(
        val lineIndex: Int,
        val id: String,
        val hasModifier: Boolean
    )

    private data class ParsedRule(
        val id: String,
        val hasModifier: Boolean,
        val meta: Map<String, MetaValue>
    )

    fun lint(files: List<YaraRuleFile>): List<YaraLintViolation> {
        val sortedFiles = files
            .map { it.relativePath.replace('\\', '/') to it.bytes }
            .sortedBy { it.first }

        val violations = mutableListOf<YaraLintViolation>()
        val seenRuleIds = mutableMapOf<String, String>()

        for ((path, bytes) in sortedFiles) {
            val contentBytes = if (hasUtf8Bom(bytes)) {
                violations.add(
                    YaraLintViolation(
                        file = path,
                        ruleId = null,
                        check = "bom",
                        message = "File starts with a UTF-8 BOM (EF BB BF)"
                    )
                )
                bytes.copyOfRange(3, bytes.size)
            } else {
                bytes
            }

            val text = contentBytes.toString(Charsets.UTF_8)
                .replace("\r\n", "\n")
                .replace('\r', '\n')

            val rules = parseRules(text)
            if (rules.isEmpty()) {
                violations.add(
                    YaraLintViolation(
                        file = path,
                        ruleId = null,
                        check = "no-rule",
                        message = "File contains no YARA rule"
                    )
                )
                continue
            }

            for (rule in rules) {
                if (rule.hasModifier) {
                    violations.add(
                        YaraLintViolation(
                            file = path,
                            ruleId = rule.id,
                            check = "rule-modifier",
                            message = RULE_MODIFIER_MESSAGE
                        )
                    )
                }

                val firstSeen = seenRuleIds.putIfAbsent(rule.id, path)
                if (firstSeen != null) {
                    violations.add(
                        YaraLintViolation(
                            file = path,
                            ruleId = rule.id,
                            check = "unique-id",
                            message = "Duplicate rule identifier '${rule.id}' (first seen in '$firstSeen')"
                        )
                    )
                }

                if (rule.id == RESERVED_RULE_ID) {
                    violations.add(
                        YaraLintViolation(
                            file = path,
                            ruleId = rule.id,
                            check = "reserved-id",
                            message = "Rule identifier '$RESERVED_RULE_ID' is reserved"
                        )
                    )
                }

                for (key in REQUIRED_META_KEYS) {
                    when (val entry = rule.meta[key]) {
                        null -> violations.add(
                            YaraLintViolation(
                                file = path,
                                ruleId = rule.id,
                                check = "required-meta",
                                message = "Rule '${rule.id}' is missing required meta field '$key'"
                            )
                        )
                        is MetaValue.StringValue -> if (entry.value.isBlank()) {
                            violations.add(
                                YaraLintViolation(
                                    file = path,
                                    ruleId = rule.id,
                                    check = "required-meta",
                                    message = "Rule '${rule.id}' has blank required meta field '$key'"
                                )
                            )
                        }
                        is MetaValue.NonString -> if (entry.raw.isBlank()) {
                            violations.add(
                                YaraLintViolation(
                                    file = path,
                                    ruleId = rule.id,
                                    check = "required-meta",
                                    message = "Rule '${rule.id}' has blank required meta field '$key'"
                                )
                            )
                        }
                    }
                }

                checkAllowedMetaValue(
                    violations = violations,
                    path = path,
                    rule = rule,
                    key = "severity",
                    allowed = ALLOWED_SEVERITIES,
                    checkName = "severity-value"
                )
                checkAllowedMetaValue(
                    violations = violations,
                    path = path,
                    rule = rule,
                    key = "confidence",
                    allowed = ALLOWED_CONFIDENCES,
                    checkName = "confidence-value"
                )

                val title = (rule.meta["title"] as? MetaValue.StringValue)?.value
                val explanation = (rule.meta["explanation"] as? MetaValue.StringValue)?.value
                val severity = (rule.meta["severity"] as? MetaValue.StringValue)?.value

                if (title != null && title.length >= MAX_TITLE_LENGTH) {
                    violations.add(
                        YaraLintViolation(
                            file = path,
                            ruleId = rule.id,
                            check = "title-length",
                            message = "Rule '${rule.id}' title must be under $MAX_TITLE_LENGTH characters (${title.length}): '$title'"
                        )
                    )
                }

                // Mirror RuleLintTest: lowercase "${title} ${explanation}" substring match
                val combinedText = "${title.orEmpty()} ${explanation.orEmpty()}".lowercase()
                for (forbidden in FORBIDDEN_WORDS) {
                    if (combinedText.contains(forbidden)) {
                        violations.add(
                            YaraLintViolation(
                                file = path,
                                ruleId = rule.id,
                                check = "forbidden-words",
                                message = "Rule '${rule.id}' contains forbidden word/char '$forbidden'"
                            )
                        )
                    }
                }

                if (severity?.trim()?.lowercase() == "suspicious" &&
                    explanation != null &&
                    explanation.isNotBlank() &&
                    !explanation.trim().endsWith(SUSPICIOUS_ENDING)
                ) {
                    violations.add(
                        YaraLintViolation(
                            file = path,
                            ruleId = rule.id,
                            check = "suspicious-wording",
                            message = "Suspicious rule '${rule.id}' must end with '$SUSPICIOUS_ENDING'"
                        )
                    )
                }
            }
        }

        return violations.sortedWith(
            compareBy<YaraLintViolation> { it.file }
                .thenBy { it.ruleId.orEmpty() }
                .thenBy { it.check }
                .thenBy { it.message }
        )
    }

    private fun checkAllowedMetaValue(
        violations: MutableList<YaraLintViolation>,
        path: String,
        rule: ParsedRule,
        key: String,
        allowed: Set<String>,
        checkName: String
    ) {
        when (val entry = rule.meta[key]) {
            null -> return
            is MetaValue.StringValue -> {
                if (entry.value.isBlank()) return
                val normalized = entry.value.trim().lowercase()
                if (normalized !in allowed) {
                    violations.add(
                        YaraLintViolation(
                            file = path,
                            ruleId = rule.id,
                            check = checkName,
                            message = "Rule '${rule.id}' has invalid $key value '${entry.value}' (allowed: ${allowed.joinToString(", ")})"
                        )
                    )
                }
            }
            is MetaValue.NonString -> {
                if (entry.raw.isBlank()) return
                violations.add(
                    YaraLintViolation(
                        file = path,
                        ruleId = rule.id,
                        check = checkName,
                        message = "Rule '${rule.id}' has non-string $key value '${entry.raw}' (must be a quoted string: ${allowed.joinToString(", ")})"
                    )
                )
            }
        }
    }

    private fun hasUtf8Bom(bytes: ByteArray): Boolean {
        return bytes.size >= 3 &&
            (bytes[0].toInt() and 0xFF) == 0xEF &&
            (bytes[1].toInt() and 0xFF) == 0xBB &&
            (bytes[2].toInt() and 0xFF) == 0xBF
    }

    private fun parseRules(text: String): List<ParsedRule> {
        val lines = text.split('\n')
        val ruleStarts = mutableListOf<RuleHeader>()
        for ((index, line) in lines.withIndex()) {
            val match = ruleHeaderRegex.find(line)
            if (match != null) {
                val modifiers = match.groupValues[1].trim()
                val ruleId = match.groupValues[2]
                ruleStarts.add(
                    RuleHeader(
                        lineIndex = index,
                        id = ruleId,
                        hasModifier = modifiers.isNotEmpty()
                    )
                )
            }
        }

        val parsed = mutableListOf<ParsedRule>()
        for (i in ruleStarts.indices) {
            val header = ruleStarts[i]
            val endIdx = if (i + 1 < ruleStarts.size) ruleStarts[i + 1].lineIndex else lines.size
            val meta = parseMetaSection(lines.subList(header.lineIndex + 1, endIdx))
            parsed.add(ParsedRule(id = header.id, hasModifier = header.hasModifier, meta = meta))
        }
        return parsed
    }

    private fun parseMetaSection(ruleLines: List<String>): Map<String, MetaValue> {
        val meta = linkedMapOf<String, MetaValue>()
        var inMeta = false
        for (rawLine in ruleLines) {
            if (!inMeta) {
                if (metaStartRegex.matches(rawLine)) {
                    inMeta = true
                }
                continue
            }
            if (metaEndRegex.containsMatchIn(rawLine) || closingBraceRegex.matches(rawLine)) {
                break
            }
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("//")) {
                continue
            }
            val match = metaEntryRegex.matchEntire(trimmed) ?: continue
            val key = match.groupValues[1]
            val rhs = match.groupValues[2].trim()
            if (rhs.isEmpty()) continue

            if (rhs.startsWith("\"")) {
                val parsedStr = parseQuotedString(rhs)
                if (parsedStr != null) {
                    meta[key] = MetaValue.StringValue(parsedStr)
                }
            } else {
                val withoutComment = rhs.substringBefore("//").trim()
                if (withoutComment.isNotEmpty()) {
                    meta[key] = MetaValue.NonString(withoutComment)
                }
            }
        }
        return meta
    }

    private fun parseQuotedString(input: String): String? {
        if (!input.startsWith("\"")) return null
        val sb = StringBuilder()
        var i = 1
        while (i < input.length) {
            val ch = input[i]
            when {
                ch == '\\' && i + 1 < input.length -> {
                    val next = input[i + 1]
                    when (next) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        else -> {
                            sb.append('\\')
                            sb.append(next)
                        }
                    }
                    i += 2
                }
                ch == '"' -> return sb.toString()
                else -> {
                    sb.append(ch)
                    i++
                }
            }
        }
        return null
    }
}
