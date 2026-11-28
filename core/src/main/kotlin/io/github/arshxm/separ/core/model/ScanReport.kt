package io.github.arshxm.separ.core.model

import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.yara.YaraRunResult
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient

@Serializable
data class ApkMetadata(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String
)

/**
 * Top-level outcome of an APK or package analysis scan.
 * Follows the public machine contract (ADR 0016).
 *
 * @property reportVersion Schema version for the scan report (pinned to 1).
 * @property toolVersion Version of the Separ tool that generated the report.
 * @property apk Metadata describing the analyzed APK (file name, size, SHA-256).
 * @property findings Deterministically sorted findings produced during analysis.
 * @property synthesizedManifest The reconstructed AndroidManifest.xml text (excluded from JSON).
 * @property parsedManifest Structured manifest model for UI or inspection (excluded from JSON).
 */
@Serializable
data class ScanReport(
    val reportVersion: Int = 1,
    val toolVersion: String = SeparVersion.CURRENT,
    val apk: ApkMetadata,
    val findings: List<Finding> = emptyList(),
    @Transient
    val synthesizedManifest: String? = null,
    @Transient
    val parsedManifest: ParsedManifest? = null,
    @Transient
    val yaraOutcome: YaraRunResult? = null
)
