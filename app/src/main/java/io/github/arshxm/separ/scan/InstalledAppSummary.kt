package io.github.arshxm.separ.scan

/**
 * Pure-Kotlin lightweight summary of an installed Android package for the picker list.
 * Avoids querying components or signing certificates up front across all installed apps.
 */
data class InstalledAppSummary(
    val packageName: String,
    val appLabel: String,
    val versionName: String?,
    val versionCode: Long,
    val isSystemApp: Boolean
)
