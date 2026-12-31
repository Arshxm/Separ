package io.github.arshxm.separ.scan

import io.github.arshxm.separ.core.manifest.ApplicationFlags
import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.model.ApkMetadata
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.pipeline.ScanStage
import io.github.arshxm.separ.ui.report.ReportScanMode
import io.github.arshxm.separ.ui.report.SeparReportUiModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkScanProgressModelTest {

    @Test
    fun `buildChecklist transitions stages cleanly and marks YARA skipped`() {
        val initial = ApkScanProgressModel.buildChecklist(activeStage = null)
        assertEquals(
            listOf(
                ApkScanStageState.WAITING,
                ApkScanStageState.WAITING,
                ApkScanStageState.WAITING,
                ApkScanStageState.WAITING,
                ApkScanStageState.SKIPPED
            ),
            initial.map { it.state }
        )
        assertNull(ApkScanProgressModel.progressFraction(initial, isPreparing = true))
        assertNull(ApkScanProgressModel.progressFraction(initial, isPreparing = false))

        val duringExtract = ApkScanProgressModel.buildChecklist(activeStage = ScanStage.EXTRACT)
        assertEquals(
            listOf(
                ApkScanStageState.RUNNING,
                ApkScanStageState.WAITING,
                ApkScanStageState.WAITING,
                ApkScanStageState.WAITING,
                ApkScanStageState.SKIPPED
            ),
            duringExtract.map { it.state }
        )
        assertEquals(0.0f, ApkScanProgressModel.progressFraction(duringExtract)!!, 0.001f)

        val duringSigning = ApkScanProgressModel.buildChecklist(activeStage = ScanStage.SIGNING)
        assertEquals(
            listOf(
                ApkScanStageState.DONE,
                ApkScanStageState.DONE,
                ApkScanStageState.RUNNING,
                ApkScanStageState.WAITING,
                ApkScanStageState.SKIPPED
            ),
            duringSigning.map { it.state }
        )
        assertEquals(0.5f, ApkScanProgressModel.progressFraction(duringSigning)!!, 0.001f)

        val duringRules = ApkScanProgressModel.buildChecklist(activeStage = ScanStage.RULES)
        assertEquals(
            listOf(
                ApkScanStageState.DONE,
                ApkScanStageState.DONE,
                ApkScanStageState.DONE,
                ApkScanStageState.RUNNING,
                ApkScanStageState.SKIPPED
            ),
            duringRules.map { it.state }
        )
        assertEquals(0.75f, ApkScanProgressModel.progressFraction(duringRules)!!, 0.001f)

        val completed = ApkScanProgressModel.buildChecklist(
            activeStage = ScanStage.RULES,
            isCompleted = true
        )
        assertEquals(
            listOf(
                ApkScanStageState.DONE,
                ApkScanStageState.DONE,
                ApkScanStageState.DONE,
                ApkScanStageState.DONE,
                ApkScanStageState.SKIPPED
            ),
            completed.map { it.state }
        )
        assertEquals(1.0f, ApkScanProgressModel.progressFraction(completed)!!, 0.001f)
    }

    @Test
    fun `SeparReportUiModel maps parsed APK ScanReport with FindingOrder and honest scope`() {
        val infoFinding = Finding(
            id = "sign-debug-cert",
            title = "Signed with a test certificate",
            source = Source.YAML,
            severity = Severity.INFO,
            confidence = Confidence.HIGH,
            location = "META-INF/CERT.RSA",
            evidence = "CN=Android Debug",
            explanation = "Apps from stores are normally signed with a release key.",
            author = "Separ"
        )
        val suspiciousFinding = Finding(
            id = "archive-fake-encryption",
            title = "Fake encryption flag on archive entry",
            source = Source.HEURISTIC,
            severity = Severity.SUSPICIOUS,
            confidence = Confidence.MEDIUM,
            location = "classes.dex",
            evidence = "Flag set without encryption",
            explanation = "Some packers set this flag. This is a reason to look, not a conclusion."
        )
        val report = ScanReport(
            apk = ApkMetadata(
                fileName = "update_v3.apk",
                sizeBytes = 2048L,
                sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            ),
            findings = listOf(infoFinding, suspiciousFinding), // unsorted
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

        val uiModel = SeparReportUiModel.fromApkScanReport(report)
        assertEquals(ReportScanMode.APK_FILE, uiModel.mode)
        assertEquals("update_v3.apk", uiModel.title)
        assertEquals("com.northwind.pay", uiModel.subtitlePackageOrFile)
        assertEquals("4.12.0 (4120)", uiModel.versionSummary)
        assertEquals(report.apk.sha256, uiModel.sha256)
        assertTrue(uiModel.scopeNote.contains("YARA rules are not yet enabled"))
        assertEquals(
            listOf("archive-fake-encryption", "sign-debug-cert"),
            uiModel.findings.map { it.id }
        )
    }

    @Test
    fun `SeparReportUiModel handles malformed-manifest APK ScanReport cleanly`() {
        val malformedFinding = Finding(
            id = "manifest-malformed",
            title = "Manifest could not be read",
            source = Source.HEURISTIC,
            severity = Severity.SUSPICIOUS,
            confidence = Confidence.MEDIUM,
            location = "AndroidManifest.xml",
            evidence = "Truncated AXML chunk",
            explanation = "The manifest is damaged or tampered with. This is a reason to look, not a conclusion."
        )
        val report = ScanReport(
            apk = ApkMetadata(
                fileName = "broken.apk",
                sizeBytes = 512L,
                sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
            ),
            findings = listOf(malformedFinding),
            parsedManifest = null
        )

        val uiModel = SeparReportUiModel.fromApkScanReport(
            report = report,
            packageName = null,
            versionName = null,
            versionCode = null
        )
        assertEquals(ReportScanMode.APK_FILE, uiModel.mode)
        assertEquals("broken.apk", uiModel.title)
        assertEquals("Package name unavailable", uiModel.subtitlePackageOrFile)
        assertNull(uiModel.versionSummary)
        assertEquals(listOf("manifest-malformed"), uiModel.findings.map { it.id })
    }

    @Test
    fun `buildChecklist with yaraEnabled transitions YARA stage from WAITING to RUNNING to DONE`() {
        val duringRules = ApkScanProgressModel.buildChecklist(
            activeStage = ScanStage.RULES,
            yaraEnabled = true
        )
        assertEquals(ApkScanStageState.WAITING, duringRules.last().state)
        assertEquals(0.6f, ApkScanProgressModel.progressFraction(duringRules)!!, 0.001f)

        val duringYara = ApkScanProgressModel.buildChecklist(
            activeStage = ScanStage.YARA,
            yaraEnabled = true
        )
        assertEquals(ApkScanStageState.RUNNING, duringYara.last().state)
        assertEquals(0.8f, ApkScanProgressModel.progressFraction(duringYara)!!, 0.001f)

        val completed = ApkScanProgressModel.buildChecklist(
            activeStage = ScanStage.YARA,
            isCompleted = true,
            yaraEnabled = true
        )
        assertEquals(ApkScanStageState.DONE, completed.last().state)
        assertEquals(1.0f, ApkScanProgressModel.progressFraction(completed)!!, 0.001f)
    }
}
