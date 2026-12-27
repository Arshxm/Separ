package io.github.arshxm.separ.ui.scan

import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.pipeline.FindingOrder
import io.github.arshxm.separ.scan.InstalledAppSummary

/**
 * Pure-Kotlin filter for the installed-apps picker list.
 * Hides system apps when [showSystemApps] is false and matches [query] case-insensitively
 * against app label or package name.
 */
fun filterInstalledApps(
    apps: List<InstalledAppSummary>,
    query: String,
    showSystemApps: Boolean
): List<InstalledAppSummary> {
    val trimmedQuery = query.trim()
    return apps.filter { app ->
        val passesSystemFilter = showSystemApps || !app.isSystemApp
        val passesQuery = trimmedQuery.isEmpty() ||
            app.appLabel.contains(trimmedQuery, ignoreCase = true) ||
            app.packageName.contains(trimmedQuery, ignoreCase = true)
        passesSystemFilter && passesQuery
    }
}

/**
 * Filters [findings] by [selectedSeverities] while preserving deterministic [FindingOrder].
 * An empty [selectedSeverities] set returns all findings.
 */
fun filterFindingsBySeverity(
    findings: List<Finding>,
    selectedSeverities: Set<Severity>
): List<Finding> {
    val filtered = if (selectedSeverities.isEmpty()) {
        findings
    } else {
        findings.filter { it.severity in selectedSeverities }
    }
    return FindingOrder.sort(filtered)
}

/**
 * Counts findings per [Severity], always including keys for all severities.
 */
fun countFindingsBySeverity(findings: List<Finding>): Map<Severity, Int> {
    val counts = Severity.entries.associateWith { 0 }.toMutableMap()
    for (finding in findings) {
        counts[finding.severity] = counts.getValue(finding.severity) + 1
    }
    return counts
}

/**
 * Formats an app version label cleanly from optional [versionName] and [versionCode].
 */
fun formatVersionSummary(versionName: String?, versionCode: Long?): String {
    val cleanName = versionName?.trim()?.takeIf { it.isNotEmpty() }
    return when {
        cleanName != null && versionCode != null -> "$cleanName ($versionCode)"
        cleanName != null -> cleanName
        versionCode != null -> "Build $versionCode"
        else -> "Version unknown"
    }
}
