package io.github.arshxm.separ.core.model

import kotlinx.serialization.Serializable

/**
 * Top-level outcome of an APK or package analysis scan.
 *
 * @property findings All findings produced during analysis.
 * @property synthesizedManifest The reconstructed AndroidManifest.xml XML text, or null if unreadable or installed.
 */
@Serializable
data class ScanReport(
    val findings: List<Finding> = emptyList(),
    val synthesizedManifest: String? = null
)
