package io.github.arshxm.separ.ui.report

import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.pipeline.FindingOrder
import io.github.arshxm.separ.core.yara.YaraRunResult
import io.github.arshxm.separ.scan.InstalledAppScanResult
import io.github.arshxm.separ.scan.InstalledAppSummary
import io.github.arshxm.separ.ui.scan.formatVersionSummary

/**
 * Distinguishes whether a report came from PackageManager metadata or an APK archive scan.
 */
enum class ReportScanMode {
    INSTALLED_APP,
    APK_FILE
}

/**
 * Pure-Kotlin unified UI model rendered by [ReportScreen] for both installed-app and APK scans.
 */
data class SeparReportUiModel(
    val mode: ReportScanMode,
    val title: String,
    val subtitlePackageOrFile: String,
    val versionSummary: String?,
    val sha256: String?,
    val scopeNote: String,
    val findings: List<Finding>,
    val exportJson: String? = null,
    val savedReportId: String? = null,
    val manifest: ReportManifestSnapshot? = null,
    val signing: ReportSigningSnapshot? = null
) {
    companion object {
        fun fromInstalledApp(
            summary: InstalledAppSummary,
            scanResult: InstalledAppScanResult
        ): SeparReportUiModel {
            return SeparReportUiModel(
                mode = ReportScanMode.INSTALLED_APP,
                title = summary.appLabel,
                subtitlePackageOrFile = scanResult.packageName,
                versionSummary = formatVersionSummary(scanResult.versionName, scanResult.versionCode),
                sha256 = null,
                scopeNote = "Installed-app mode checks manifest metadata and signing certificate against bundled YAML rules. Full APK, DEX, and YARA inspection is available when scanning an APK file.",
                findings = FindingOrder.sort(scanResult.findings),
                manifest = ReportManifestSnapshot.fromParsedManifest(scanResult.parsedManifest),
                signing = ReportSigningSnapshot.fromSignatureInfo(scanResult.signatureInfo)
            )
        }

        fun fromApkScanReport(
            report: ScanReport,
            packageName: String? = report.parsedManifest?.packageName,
            versionName: String? = report.parsedManifest?.versionName,
            versionCode: Long? = report.parsedManifest?.versionCode,
            manifestSnapshot: ReportManifestSnapshot? = report.parsedManifest
                ?.takeIf { !it.isMalformed }
                ?.let(ReportManifestSnapshot::fromParsedManifest),
            signingSnapshot: ReportSigningSnapshot? = null,
            yaraApplied: Boolean? = null
        ): SeparReportUiModel {
            val cleanFileName = report.apk.fileName.trim().ifEmpty { "Selected APK" }
            val cleanPackage = packageName?.trim()?.takeIf { it.isNotEmpty() }
            val normalizedVersionCode = versionCode?.takeIf { it >= 0L }
            val hasVersion = !versionName.isNullOrBlank() || normalizedVersionCode != null
            val scopeNote = when {
                yaraApplied == true ||
                    report.yaraOutcome is YaraRunResult.Completed ||
                    report.yaraOutcome is YaraRunResult.Timeout ->
                    "APK file scan: checked archive structure, manifest, signing certificates, bundled YAML rules, and on-device YARA rules locally on this device."
                yaraApplied == false || report.yaraOutcome != null ->
                    "APK file scan: checked archive structure, manifest, signing certificates, and bundled YAML rules locally on this device. On-device YARA rules did not run for this scan."
                else ->
                    "APK file scan: checked archive structure, manifest, signing certificates, and bundled YAML rules locally on this device. YARA rules are not yet enabled on Android."
            }

            return SeparReportUiModel(
                mode = ReportScanMode.APK_FILE,
                title = cleanFileName,
                subtitlePackageOrFile = cleanPackage ?: "Package name unavailable",
                versionSummary = if (hasVersion) {
                    formatVersionSummary(versionName, normalizedVersionCode)
                } else {
                    null
                },
                sha256 = report.apk.sha256.trim().takeIf { it.isNotEmpty() },
                scopeNote = scopeNote,
                findings = FindingOrder.sort(report.findings),
                manifest = manifestSnapshot,
                signing = signingSnapshot
            )
        }
    }
}
