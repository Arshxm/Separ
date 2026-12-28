package io.github.arshxm.separ.ui.rules

import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.rules.ComponentPattern
import io.github.arshxm.separ.core.rules.RuleConditionItem
import io.github.arshxm.separ.core.rules.YamlRule

private val severityOrder = mapOf(
    Severity.MALICIOUS to 0,
    Severity.SUSPICIOUS to 1,
    Severity.INFO to 2
)

private val confidenceOrder = mapOf(
    Confidence.HIGH to 0,
    Confidence.MEDIUM to 1,
    Confidence.LOW to 2
)

private val ruleDisplayComparator = Comparator<YamlRule> { a, b ->
    val sevComp = (severityOrder[a.resolvedSeverity] ?: 99)
        .compareTo(severityOrder[b.resolvedSeverity] ?: 99)
    if (sevComp != 0) return@Comparator sevComp

    val confComp = (confidenceOrder[a.resolvedConfidence] ?: 99)
        .compareTo(confidenceOrder[b.resolvedConfidence] ?: 99)
    if (confComp != 0) return@Comparator confComp

    a.id.compareTo(b.id)
}

/**
 * Sorts YAML rules deterministically by severity (Malicious -> Suspicious -> Info),
 * then confidence (High -> Medium -> Low), then rule id ascending.
 */
fun sortRulesForDisplay(rules: List<YamlRule>): List<YamlRule> {
    return rules.sortedWith(ruleDisplayComparator)
}

/**
 * Filters [rules] by case-insensitive [query] (matching id, title, explanation, or author)
 * and [selectedSeverities] (empty set matches all severities), preserving [sortRulesForDisplay] order.
 */
fun filterRules(
    rules: List<YamlRule>,
    query: String,
    selectedSeverities: Set<Severity>
): List<YamlRule> {
    val trimmedQuery = query.trim()
    val filtered = rules.filter { rule ->
        val passesSeverity = selectedSeverities.isEmpty() || rule.resolvedSeverity in selectedSeverities
        val passesQuery = trimmedQuery.isEmpty() ||
            rule.id.contains(trimmedQuery, ignoreCase = true) ||
            rule.title.contains(trimmedQuery, ignoreCase = true) ||
            rule.explanation.contains(trimmedQuery, ignoreCase = true) ||
            rule.author.contains(trimmedQuery, ignoreCase = true)
        passesSeverity && passesQuery
    }
    return sortRulesForDisplay(filtered)
}

/**
 * Counts rules per [Severity], always including keys for every [Severity] entry.
 */
fun countRulesBySeverity(rules: List<YamlRule>): Map<Severity, Int> {
    val counts = Severity.entries.associateWith { 0 }.toMutableMap()
    for (rule in rules) {
        val severity = rule.resolvedSeverity
        counts[severity] = counts.getValue(severity) + 1
    }
    return counts
}

/**
 * Formats a rule's structured `when` conditions into concise human-readable criteria lines.
 */
fun summarizeRuleMatch(rule: YamlRule): List<String> {
    val whenCond = rule.whenCondition
    val items = whenCond.all ?: whenCond.any ?: emptyList()
    val lines = mutableListOf<String>()

    if (whenCond.any != null && items.size > 1) {
        lines.add("Matches when any of the following conditions apply:")
    }

    for (item in items) {
        lines.addAll(summarizeConditionItem(item))
    }

    return lines
}

private fun summarizeConditionItem(item: RuleConditionItem): List<String> {
    val lines = mutableListOf<String>()

    item.permissionsAll?.takeIf { it.isNotEmpty() }?.let { perms ->
        lines.add("Requires all permissions: ${perms.joinToString(", ")}")
    }
    item.permissionsAny?.takeIf { it.isNotEmpty() }?.let { perms ->
        lines.add("Requires any permission: ${perms.joinToString(", ")}")
    }
    item.componentsAny?.forEach { pattern ->
        lines.add(summarizeComponentPattern(pattern))
    }
    item.application?.let { app ->
        app.debuggable?.let { value ->
            lines.add("Application flag: android:debuggable is $value")
        }
        app.allowBackup?.let { value ->
            lines.add("Application flag: android:allowBackup is $value")
        }
        app.usesCleartextTraffic?.let { value ->
            lines.add("Application flag: android:usesCleartextTraffic is $value")
        }
    }
    item.targetSdk?.lessThan?.let { threshold ->
        lines.add("Target SDK version is less than $threshold")
    }
    item.signing?.debugCertificate?.let { value ->
        if (value) {
            lines.add("Signing certificate matches an Android debug/test certificate")
        } else {
            lines.add("Signing certificate is not an Android debug/test certificate")
        }
    }

    return lines
}

private fun summarizeComponentPattern(pattern: ComponentPattern): String {
    val typeLabel = when (pattern.type) {
        ComponentType.ACTIVITY -> "activity"
        ComponentType.ACTIVITY_ALIAS -> "activity-alias"
        ComponentType.SERVICE -> "service"
        ComponentType.RECEIVER -> "receiver"
        ComponentType.PROVIDER -> "provider"
        null -> "any component"
    }
    val details = mutableListOf(typeLabel)
    when (pattern.exported) {
        true -> details.add("exported")
        false -> details.add("not exported")
        null -> Unit
    }
    when (val perm = pattern.permission) {
        null -> Unit
        "none" -> details.add("without a permission")
        else -> details.add("requiring permission $perm")
    }
    if (pattern.excludeLauncher == true) {
        details.add("excluding launcher entry")
    }
    return "Component: ${details.joinToString(", ")}"
}
