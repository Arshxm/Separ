package io.github.arshxm.separ.data

import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.pipeline.FindingOrder
import io.github.arshxm.separ.scan.InstalledAppScanResult
import io.github.arshxm.separ.scan.InstalledAppSummary
import io.github.arshxm.separ.ui.report.ReportManifestSnapshot
import io.github.arshxm.separ.ui.report.ReportScanMode
import io.github.arshxm.separ.ui.report.ReportSigningSnapshot
import io.github.arshxm.separ.ui.report.SeparReportUiModel
import io.github.arshxm.separ.ui.scan.countFindingsBySeverity
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put

/**
 * Honest JSON export payload for installed-app scans (which have no APK file metadata or SHA-256).
 */
data class InstalledAppExportPayload(
    val mode: String = "installed_app",
    val appLabel: String,
    val packageName: String,
    val versionSummary: String?,
    val scannedAtEpochMs: Long,
    val scopeNote: String,
    val findings: List<Finding>
)

/**
 * Pure-Kotlin mapper and export formatting helpers for persisted [SavedReportEntity] records.
 */
object SavedReportMapper {

    private val findingsListSerializer = ListSerializer(Finding.serializer())
    private val unsafeFileChars = Regex("[^A-Za-z0-9._-]+")
    private val collapsedHyphens = Regex("-+")

    fun fromInstalledApp(
        summary: InstalledAppSummary,
        scanResult: InstalledAppScanResult,
        id: String,
        createdAtEpochMs: Long
    ): SavedReportEntity {
        val uiModel = SeparReportUiModel.fromInstalledApp(summary, scanResult)
        val sortedFindings = FindingOrder.sort(uiModel.findings)
        val counts = countFindingsBySeverity(sortedFindings)
        val findingsJson = SeparJson.compact.encodeToString(findingsListSerializer, sortedFindings)
        val payload = InstalledAppExportPayload(
            mode = "installed_app",
            appLabel = uiModel.title,
            packageName = uiModel.subtitlePackageOrFile,
            versionSummary = uiModel.versionSummary,
            scannedAtEpochMs = createdAtEpochMs,
            scopeNote = uiModel.scopeNote,
            findings = sortedFindings
        )
        val exportJson = encodeInstalledAppExportPayload(payload)

        val manifestSnapshotJson = uiModel.manifest?.let(ReportManifestSnapshot::encodeToJson)
        val signingSnapshotJson = uiModel.signing?.let(ReportSigningSnapshot::encodeToJson)

        return SavedReportEntity(
            id = id,
            createdAtEpochMs = createdAtEpochMs,
            scanMode = ReportScanMode.INSTALLED_APP.name,
            title = uiModel.title,
            subtitlePackageOrFile = uiModel.subtitlePackageOrFile,
            versionSummary = uiModel.versionSummary,
            sha256 = null,
            scopeNote = uiModel.scopeNote,
            maliciousCount = counts.getValue(Severity.MALICIOUS),
            suspiciousCount = counts.getValue(Severity.SUSPICIOUS),
            infoCount = counts.getValue(Severity.INFO),
            totalFindings = sortedFindings.size,
            findingsJson = findingsJson,
            exportJson = exportJson,
            manifestSnapshotJson = manifestSnapshotJson,
            signingSnapshotJson = signingSnapshotJson
        )
    }

    fun fromApkScan(
        scanReport: ScanReport,
        uiModel: SeparReportUiModel,
        id: String,
        createdAtEpochMs: Long
    ): SavedReportEntity {
        val sortedFindings = FindingOrder.sort(uiModel.findings)
        val counts = countFindingsBySeverity(sortedFindings)
        val findingsJson = SeparJson.compact.encodeToString(findingsListSerializer, sortedFindings)
        val exportJson = SeparJson.compact.encodeToString(ScanReport.serializer(), scanReport)

        val manifestSnapshot = uiModel.manifest ?: scanReport.parsedManifest
            ?.takeIf { !it.isMalformed }
            ?.let(ReportManifestSnapshot::fromParsedManifest)
        val manifestSnapshotJson = manifestSnapshot?.let(ReportManifestSnapshot::encodeToJson)
        val signingSnapshotJson = uiModel.signing?.let(ReportSigningSnapshot::encodeToJson)

        return SavedReportEntity(
            id = id,
            createdAtEpochMs = createdAtEpochMs,
            scanMode = ReportScanMode.APK_FILE.name,
            title = uiModel.title,
            subtitlePackageOrFile = uiModel.subtitlePackageOrFile,
            versionSummary = uiModel.versionSummary,
            sha256 = uiModel.sha256,
            scopeNote = uiModel.scopeNote,
            maliciousCount = counts.getValue(Severity.MALICIOUS),
            suspiciousCount = counts.getValue(Severity.SUSPICIOUS),
            infoCount = counts.getValue(Severity.INFO),
            totalFindings = sortedFindings.size,
            findingsJson = findingsJson,
            exportJson = exportJson,
            manifestSnapshotJson = manifestSnapshotJson,
            signingSnapshotJson = signingSnapshotJson
        )
    }

    fun toUiModel(entity: SavedReportEntity): SeparReportUiModel {
        val mode = runCatching { ReportScanMode.valueOf(entity.scanMode) }
            .getOrDefault(ReportScanMode.APK_FILE)
        val decodedFindings = runCatching {
            SeparJson.compact.decodeFromString(findingsListSerializer, entity.findingsJson)
        }.getOrDefault(emptyList())
        val manifestSnapshot = entity.manifestSnapshotJson?.let(ReportManifestSnapshot::decodeFromJson)
        val signingSnapshot = entity.signingSnapshotJson?.let(ReportSigningSnapshot::decodeFromJson)

        return SeparReportUiModel(
            mode = mode,
            title = entity.title,
            subtitlePackageOrFile = entity.subtitlePackageOrFile,
            versionSummary = entity.versionSummary,
            sha256 = entity.sha256,
            scopeNote = entity.scopeNote,
            findings = FindingOrder.sort(decodedFindings),
            exportJson = entity.exportJson,
            savedReportId = entity.id,
            manifest = manifestSnapshot,
            signing = signingSnapshot
        )
    }

    fun encodeInstalledAppExportPayload(payload: InstalledAppExportPayload): String {
        val jsonObject = buildJsonObject {
            put("mode", payload.mode)
            put("appLabel", payload.appLabel)
            put("packageName", payload.packageName)
            if (payload.versionSummary != null) {
                put("versionSummary", payload.versionSummary)
            } else {
                put("versionSummary", JsonNull)
            }
            put("scannedAtEpochMs", payload.scannedAtEpochMs)
            put("scopeNote", payload.scopeNote)
            put("findings", SeparJson.compact.encodeToJsonElement(findingsListSerializer, payload.findings))
        }
        return SeparJson.compact.encodeToString(JsonObject.serializer(), jsonObject)
    }

    fun decodeInstalledAppExportPayload(json: String): InstalledAppExportPayload {
        val obj = SeparJson.compact.parseToJsonElement(json).jsonObject
        val findingsElement = obj.getValue("findings").jsonArray
        val findings = SeparJson.compact.decodeFromJsonElement(findingsListSerializer, findingsElement)
        val versionPrimitive = obj["versionSummary"] as? JsonPrimitive
        val versionSummary = if (versionPrimitive == null || versionPrimitive is JsonNull) {
            null
        } else {
            versionPrimitive.content
        }
        return InstalledAppExportPayload(
            mode = obj.getValue("mode").jsonPrimitive.content,
            appLabel = obj.getValue("appLabel").jsonPrimitive.content,
            packageName = obj.getValue("packageName").jsonPrimitive.content,
            versionSummary = versionSummary,
            scannedAtEpochMs = obj.getValue("scannedAtEpochMs").jsonPrimitive.long,
            scopeNote = obj.getValue("scopeNote").jsonPrimitive.content,
            findings = findings
        )
    }

    fun formatPrettyExportJson(compactJson: String): String {
        return runCatching {
            val element = SeparJson.compact.parseToJsonElement(compactJson)
            SeparJson.pretty.encodeToString(JsonElement.serializer(), element)
        }.getOrDefault(compactJson)
    }

    fun buildExportFileName(title: String, scanMode: ReportScanMode): String {
        val raw = title.trim()
        val withoutJson = if (raw.endsWith(".json", ignoreCase = true)) {
            raw.dropLast(5)
        } else {
            raw
        }
        val cleaned = withoutJson
            .replace(unsafeFileChars, "-")
            .replace(collapsedHyphens, "-")
            .trim('-', '.')
            .take(48)
            .trimEnd('-', '.')

        val base = if (cleaned.isNotEmpty()) {
            cleaned
        } else {
            when (scanMode) {
                ReportScanMode.INSTALLED_APP -> "separ-installed-app-report"
                ReportScanMode.APK_FILE -> "separ-apk-report"
            }
        }
        return "$base.json"
    }
}
