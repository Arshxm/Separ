package io.github.arshxm.separ.data

import io.github.arshxm.separ.core.manifest.ApplicationFlags
import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.model.ApkMetadata
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.signing.SignatureInfo
import io.github.arshxm.separ.core.signing.SignatureSchemeStatus
import io.github.arshxm.separ.scan.InstalledAppScanResult
import io.github.arshxm.separ.scan.InstalledAppSummary
import io.github.arshxm.separ.ui.report.ReportScanMode
import io.github.arshxm.separ.ui.report.SeparReportUiModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SavedReportMapperTest {

    private val sampleFindingInfo = Finding(
        id = "sign-debug-cert",
        title = "Signed with a test certificate",
        source = Source.YAML,
        severity = Severity.INFO,
        confidence = Confidence.HIGH,
        location = "META-INF/CERT.RSA",
        evidence = "CN=Android Debug, O=Android, C=US",
        explanation = "Apps from stores are normally signed with a private release key.",
        references = emptyList(),
        author = "Separ"
    )

    private val sampleFindingSuspicious = Finding(
        id = "perm-overlay-accessibility",
        title = "Can draw over other apps and read the screen",
        source = Source.YAML,
        severity = Severity.SUSPICIOUS,
        confidence = Confidence.MEDIUM,
        location = "AndroidManifest.xml:12",
        evidence = "SYSTEM_ALERT_WINDOW + BIND_ACCESSIBILITY_SERVICE",
        explanation = "This combination can overlay content and read screen events. This is a reason to look, not a conclusion.",
        references = listOf("https://attack.mitre.org/techniques/T1417/002/"),
        author = "Separ"
    )

    @Test
    fun `APK ScanReport round-trips through SavedReportEntity and preserves ScanReport JSON`() {
        val sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        val scanReport = ScanReport(
            apk = ApkMetadata(
                fileName = "update_v3.apk",
                sizeBytes = 4096L,
                sha256 = sha256
            ),
            findings = listOf(sampleFindingSuspicious, sampleFindingInfo),
            parsedManifest = ParsedManifest(
                packageName = "com.northwind.pay",
                versionName = "4.12.0",
                versionCode = 4120L,
                minSdkVersion = 26,
                targetSdkVersion = 34,
                permissions = emptyList(),
                applicationFlags = ApplicationFlags(
                    debuggable = false,
                    allowBackup = false,
                    usesCleartextTraffic = false
                ),
                components = emptyList()
            )
        )
        val uiModel = SeparReportUiModel.fromApkScanReport(scanReport)

        val entity = SavedReportMapper.fromApkScan(
            scanReport = scanReport,
            uiModel = uiModel,
            id = "report-apk-1",
            createdAtEpochMs = 1735300000000L
        )

        assertEquals(ReportScanMode.APK_FILE.name, entity.scanMode)
        assertEquals(0, entity.maliciousCount)
        assertEquals(1, entity.suspiciousCount)
        assertEquals(1, entity.infoCount)
        assertEquals(2, entity.totalFindings)
        assertEquals(sha256, entity.sha256)
        assertEquals("com.northwind.pay", entity.subtitlePackageOrFile)
        assertEquals("4.12.0 (4120)", entity.versionSummary)

        val restored = SavedReportMapper.toUiModel(entity)
        assertEquals(ReportScanMode.APK_FILE, restored.mode)
        assertEquals("report-apk-1", restored.savedReportId)
        assertEquals("update_v3.apk", restored.title)
        assertEquals("com.northwind.pay", restored.subtitlePackageOrFile)
        assertEquals("4.12.0 (4120)", restored.versionSummary)
        assertEquals(sha256, restored.sha256)
        assertEquals(
            listOf("perm-overlay-accessibility", "sign-debug-cert"),
            restored.findings.map { it.id }
        )

        val decodedReport = SeparJson.compact.decodeFromString(
            ScanReport.serializer(),
            restored.exportJson!!
        )
        assertEquals("update_v3.apk", decodedReport.apk.fileName)
        assertEquals(sha256, decodedReport.apk.sha256)
        assertEquals(2, decodedReport.findings.size)
        assertEquals("Separ", decodedReport.findings.first().author)

        val pretty = SavedReportMapper.formatPrettyExportJson(restored.exportJson!!)
        assertTrue(pretty.contains("\n"))
        assertTrue(pretty.contains("\"sha256\": \"$sha256\""))
    }

    @Test
    fun `Installed-app scan round-trips through SavedReportEntity with honest InstalledAppExportPayload`() {
        val summary = InstalledAppSummary(
            packageName = "org.fieldnotes.scanner",
            appLabel = "Fieldnotes Scanner",
            versionName = "2.4.1",
            versionCode = 241L,
            isSystemApp = false
        )
        val scanResult = InstalledAppScanResult(
            packageName = "org.fieldnotes.scanner",
            versionName = "2.4.1",
            versionCode = 241L,
            parsedManifest = ParsedManifest(
                packageName = "org.fieldnotes.scanner",
                versionName = "2.4.1",
                versionCode = 241L,
                minSdkVersion = 24,
                targetSdkVersion = 34,
                permissions = emptyList(),
                applicationFlags = ApplicationFlags(
                    debuggable = false,
                    allowBackup = true,
                    usesCleartextTraffic = false
                ),
                components = emptyList()
            ),
            signatureInfo = SignatureInfo(
                v1Status = SignatureSchemeStatus.NOT_CHECKED,
                v2Status = SignatureSchemeStatus.NOT_CHECKED,
                v3Status = SignatureSchemeStatus.NOT_CHECKED,
                v4Status = SignatureSchemeStatus.NOT_CHECKED,
                isVerified = false
            ),
            // Intentionally unsorted input
            findings = listOf(sampleFindingInfo, sampleFindingSuspicious)
        )

        val entity = SavedReportMapper.fromInstalledApp(
            summary = summary,
            scanResult = scanResult,
            id = "report-installed-1",
            createdAtEpochMs = 1735300001234L
        )

        assertEquals(ReportScanMode.INSTALLED_APP.name, entity.scanMode)
        assertEquals(0, entity.maliciousCount)
        assertEquals(1, entity.suspiciousCount)
        assertEquals(1, entity.infoCount)
        assertEquals(2, entity.totalFindings)

        val restored = SavedReportMapper.toUiModel(entity)
        assertEquals(ReportScanMode.INSTALLED_APP, restored.mode)
        assertEquals("report-installed-1", restored.savedReportId)
        assertEquals("Fieldnotes Scanner", restored.title)
        assertEquals("org.fieldnotes.scanner", restored.subtitlePackageOrFile)
        assertEquals(
            listOf("perm-overlay-accessibility", "sign-debug-cert"),
            restored.findings.map { it.id }
        )
        assertEquals(listOf("Separ", "Separ"), restored.findings.map { it.author })

        assertNotNull(restored.exportJson)
        assertFalse(restored.exportJson!!.contains("\"sha256\""))
        val payload = SavedReportMapper.decodeInstalledAppExportPayload(restored.exportJson!!)
        assertEquals("installed_app", payload.mode)
        assertEquals("Fieldnotes Scanner", payload.appLabel)
        assertEquals("org.fieldnotes.scanner", payload.packageName)
        assertEquals("2.4.1 (241)", payload.versionSummary)
        assertEquals(1735300001234L, payload.scannedAtEpochMs)
        assertEquals(2, payload.findings.size)
        assertEquals("Separ", payload.findings.first().author)
    }

    @Test
    fun `buildExportFileName sanitizes unsafe characters and falls back cleanly`() {
        assertEquals(
            "Northwind-Pay.json",
            SavedReportMapper.buildExportFileName("Northwind Pay", ReportScanMode.INSTALLED_APP)
        )
        assertEquals(
            "evil-update_v3.apk.json",
            SavedReportMapper.buildExportFileName("../../evil/update_v3.apk", ReportScanMode.APK_FILE)
        )
        assertEquals(
            "existing-report.json",
            SavedReportMapper.buildExportFileName("existing-report.json", ReportScanMode.APK_FILE)
        )
        assertEquals(
            "separ-installed-app-report.json",
            SavedReportMapper.buildExportFileName("   ///   ", ReportScanMode.INSTALLED_APP)
        )
        assertEquals(
            "separ-apk-report.json",
            SavedReportMapper.buildExportFileName("...", ReportScanMode.APK_FILE)
        )
    }
}
