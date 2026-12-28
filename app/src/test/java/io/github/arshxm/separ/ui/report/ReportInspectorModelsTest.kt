package io.github.arshxm.separ.ui.report

import io.github.arshxm.separ.core.manifest.ApplicationFlags
import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.core.manifest.IntentFilter
import io.github.arshxm.separ.core.manifest.ManifestComponent
import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.model.ApkMetadata
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.signing.CertificateDetails
import io.github.arshxm.separ.core.signing.SignatureInfo
import io.github.arshxm.separ.core.signing.SignatureSchemeStatus
import io.github.arshxm.separ.data.SavedReportEntity
import io.github.arshxm.separ.data.SavedReportMapper
import io.github.arshxm.separ.scan.InstalledAppScanResult
import io.github.arshxm.separ.scan.InstalledAppSummary
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportInspectorModelsTest {

    private fun sampleManifest(): ParsedManifest {
        return ParsedManifest(
            packageName = "com.northwind.wallet",
            versionName = "3.2.1",
            versionCode = 321L,
            minSdkVersion = 24,
            targetSdkVersion = 34,
            permissions = listOf(
                "android.permission.INTERNET",
                "android.permission.SYSTEM_ALERT_WINDOW"
            ),
            applicationFlags = ApplicationFlags(
                debuggable = true,
                allowBackup = false,
                usesCleartextTraffic = true
            ),
            components = listOf(
                ManifestComponent(
                    type = ComponentType.ACTIVITY,
                    name = "com.northwind.wallet.MainActivity",
                    effectiveExported = true,
                    intentFilters = listOf(
                        IntentFilter(
                            actions = listOf("android.intent.action.MAIN"),
                            categories = listOf("android.intent.category.LAUNCHER")
                        )
                    )
                ),
                ManifestComponent(
                    type = ComponentType.SERVICE,
                    name = "com.northwind.wallet.SyncService",
                    permission = "com.northwind.wallet.permission.SYNC",
                    effectiveExported = false
                ),
                ManifestComponent(
                    type = ComponentType.PROVIDER,
                    name = "com.northwind.wallet.FileProvider",
                    readPermission = "com.northwind.wallet.READ",
                    writePermission = "com.northwind.wallet.WRITE",
                    effectiveExported = true
                )
            )
        )
    }

    private fun sampleApkSignatureInfo(): SignatureInfo {
        return SignatureInfo(
            v1Status = SignatureSchemeStatus.NOT_PRESENT,
            v2Status = SignatureSchemeStatus.PRESENT,
            v3Status = SignatureSchemeStatus.PRESENT,
            v4Status = SignatureSchemeStatus.NOT_CHECKED,
            isVerified = true,
            isUnreadable = false,
            unreadableReason = null,
            hasDebugCertificate = true,
            certificates = listOf(
                CertificateDetails(
                    subject = "CN=Android Debug, O=Android, C=US",
                    issuer = "CN=Android Debug, O=Android, C=US",
                    validFrom = "2024-01-01T00:00:00Z",
                    validTo = "2054-01-01T00:00:00Z",
                    signatureAlgorithm = "SHA256withRSA",
                    sha256Fingerprint = "AA:BB:CC:DD",
                    sha1Fingerprint = "11:22:33:44",
                    isDebugCertificate = true
                )
            ),
            warnings = listOf("APK signed with a known debug certificate"),
            errors = listOf("Minor test warning")
        )
    }

    @Test
    fun `ReportManifestSnapshot maps ParsedManifest and round-trips through JSON`() {
        val manifest = sampleManifest()
        val snapshot = ReportManifestSnapshot.fromParsedManifest(manifest)
        val encoded = ReportManifestSnapshot.encodeToJson(snapshot)
        val decoded = ReportManifestSnapshot.decodeFromJson(encoded)

        assertEquals(snapshot, decoded)
        assertNotNull(decoded)
        decoded!!
        assertEquals("com.northwind.wallet", decoded.packageName)
        assertEquals("3.2.1", decoded.versionName)
        assertEquals(321L, decoded.versionCode)
        assertEquals(24, decoded.minSdkVersion)
        assertEquals(34, decoded.targetSdkVersion)
        assertTrue(decoded.debuggable)
        assertFalse(decoded.allowBackup)
        assertEquals(true, decoded.usesCleartextTraffic)
        assertEquals(
            listOf("android.permission.INTERNET", "android.permission.SYSTEM_ALERT_WINDOW"),
            decoded.permissions
        )
        assertEquals(3, decoded.components.size)
        assertTrue(decoded.components[0].hasLauncherIntent)
        assertTrue(decoded.components[0].effectiveExported)
        assertEquals("com.northwind.wallet.permission.SYNC", decoded.components[1].permission)
        assertEquals("com.northwind.wallet.READ", decoded.components[2].readPermission)
        assertEquals("com.northwind.wallet.WRITE", decoded.components[2].writePermission)
    }

    @Test
    fun `ReportSigningSnapshot maps APK and installed-app SignatureInfo and round-trips through JSON`() {
        val apkSig = sampleApkSignatureInfo()
        val apkSnapshot = ReportSigningSnapshot.fromSignatureInfo(apkSig)
        val apkDecoded = ReportSigningSnapshot.decodeFromJson(
            ReportSigningSnapshot.encodeToJson(apkSnapshot)
        )

        assertEquals(apkSnapshot, apkDecoded)
        assertNotNull(apkDecoded)
        apkDecoded!!
        assertEquals(SignatureSchemeStatus.NOT_PRESENT, apkDecoded.v1Status)
        assertEquals(SignatureSchemeStatus.PRESENT, apkDecoded.v2Status)
        assertEquals(SignatureSchemeStatus.PRESENT, apkDecoded.v3Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, apkDecoded.v4Status)
        assertTrue(apkDecoded.isVerified)
        assertTrue(apkDecoded.hasDebugCertificate)
        assertEquals(1, apkDecoded.certificates.size)
        assertEquals("AA:BB:CC:DD", apkDecoded.certificates.first().sha256Fingerprint)
        assertEquals("11:22:33:44", apkDecoded.certificates.first().sha1Fingerprint)
        assertEquals(listOf("APK signed with a known debug certificate"), apkDecoded.warnings)
        assertEquals(listOf("Minor test warning"), apkDecoded.errors)

        val installedSig = SignatureInfo(
            v1Status = SignatureSchemeStatus.NOT_CHECKED,
            v2Status = SignatureSchemeStatus.NOT_CHECKED,
            v3Status = SignatureSchemeStatus.NOT_CHECKED,
            v4Status = SignatureSchemeStatus.NOT_CHECKED,
            isVerified = false
        )
        val installedSnapshot = ReportSigningSnapshot.fromSignatureInfo(installedSig)
        val installedDecoded = ReportSigningSnapshot.decodeFromJson(
            ReportSigningSnapshot.encodeToJson(installedSnapshot)
        )

        assertEquals(installedSnapshot, installedDecoded)
        assertNotNull(installedDecoded)
        installedDecoded!!
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, installedDecoded.v1Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, installedDecoded.v2Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, installedDecoded.v3Status)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, installedDecoded.v4Status)
        assertFalse(installedDecoded.isVerified)
    }

    @Test
    fun `extractEvidenceItems preserves FindingOrder and filters out items with blank location and evidence`() {
        val infoWithLocationOnly = Finding(
            id = "sign-debug-cert",
            title = "Signed with a test certificate",
            source = Source.YAML,
            severity = Severity.INFO,
            confidence = Confidence.HIGH,
            location = "META-INF/CERT.RSA",
            evidence = "",
            explanation = "Debug certificate check.",
            author = "Separ"
        )
        val suspiciousWithBoth = Finding(
            id = "perm-overlay-accessibility",
            title = "Overlay and accessibility",
            source = Source.YAML,
            severity = Severity.SUSPICIOUS,
            confidence = Confidence.MEDIUM,
            location = "AndroidManifest.xml:15",
            evidence = "SYSTEM_ALERT_WINDOW",
            explanation = "Checks permissions."
        )
        val blankBoth = Finding(
            id = "blank-finding",
            title = "Blank evidence item",
            source = Source.HEURISTIC,
            severity = Severity.MALICIOUS,
            confidence = Confidence.HIGH,
            location = "   ",
            evidence = "",
            explanation = "Should be excluded from evidence list."
        )

        val items = extractEvidenceItems(listOf(infoWithLocationOnly, blankBoth, suspiciousWithBoth))

        assertEquals(listOf("perm-overlay-accessibility", "sign-debug-cert"), items.map { it.id })
        assertEquals("AndroidManifest.xml:15", items[0].location)
        assertEquals("SYSTEM_ALERT_WINDOW", items[0].evidence)
        assertEquals("META-INF/CERT.RSA", items[1].location)
        assertEquals("Separ", items[1].author)
    }

    @Test
    fun `SavedReportMapper round-trips manifest and signing snapshots for installed-app and APK reports`() {
        val manifest = sampleManifest()
        val sig = sampleApkSignatureInfo()

        val installedSummary = InstalledAppSummary(
            packageName = manifest.packageName,
            appLabel = "Northwind Wallet",
            versionName = manifest.versionName,
            versionCode = manifest.versionCode!!,
            isSystemApp = false
        )
        val installedScanResult = InstalledAppScanResult(
            packageName = manifest.packageName,
            versionName = manifest.versionName,
            versionCode = manifest.versionCode,
            parsedManifest = manifest,
            signatureInfo = SignatureInfo(
                v1Status = SignatureSchemeStatus.NOT_CHECKED,
                v2Status = SignatureSchemeStatus.NOT_CHECKED,
                v3Status = SignatureSchemeStatus.NOT_CHECKED,
                v4Status = SignatureSchemeStatus.NOT_CHECKED,
                isVerified = false,
                hasDebugCertificate = sig.hasDebugCertificate,
                certificates = sig.certificates
            ),
            findings = emptyList()
        )
        val installedEntity = SavedReportMapper.fromInstalledApp(
            summary = installedSummary,
            scanResult = installedScanResult,
            id = "installed-1",
            createdAtEpochMs = 1735300000000L
        )
        val restoredInstalled = SavedReportMapper.toUiModel(installedEntity)

        assertNotNull(restoredInstalled.manifest)
        assertNotNull(restoredInstalled.signing)
        assertEquals("com.northwind.wallet", restoredInstalled.manifest?.packageName)
        assertEquals(2, restoredInstalled.manifest?.permissions?.size)
        assertEquals(SignatureSchemeStatus.NOT_CHECKED, restoredInstalled.signing?.v2Status)
        assertTrue(restoredInstalled.signing?.hasDebugCertificate == true)

        val scanReport = ScanReport(
            apk = ApkMetadata(
                fileName = "wallet.apk",
                sizeBytes = 2048L,
                sha256 = "abcd1234"
            ),
            findings = emptyList(),
            parsedManifest = manifest
        )
        val apkUiModel = SeparReportUiModel.fromApkScanReport(
            report = scanReport,
            manifestSnapshot = ReportManifestSnapshot.fromParsedManifest(manifest),
            signingSnapshot = ReportSigningSnapshot.fromSignatureInfo(sig)
        )
        val apkEntity = SavedReportMapper.fromApkScan(
            scanReport = scanReport,
            uiModel = apkUiModel,
            id = "apk-1",
            createdAtEpochMs = 1735300005000L
        )
        val restoredApk = SavedReportMapper.toUiModel(apkEntity)

        assertEquals(apkUiModel.manifest, restoredApk.manifest)
        assertEquals(apkUiModel.signing, restoredApk.signing)
    }

    @Test
    fun `SavedReportMapper handles legacy v1 rows with null manifest and signing snapshot columns`() {
        val legacyEntity = SavedReportEntity(
            id = "legacy-v1-id",
            createdAtEpochMs = 1735200000000L,
            scanMode = ReportScanMode.APK_FILE.name,
            title = "legacy.apk",
            subtitlePackageOrFile = "com.example.legacy",
            versionSummary = "1.0 (1)",
            sha256 = "deadbeef",
            scopeNote = "Legacy scope note",
            maliciousCount = 0,
            suspiciousCount = 0,
            infoCount = 0,
            totalFindings = 0,
            findingsJson = "[]",
            exportJson = "{}",
            manifestSnapshotJson = null,
            signingSnapshotJson = null
        )

        val restored = SavedReportMapper.toUiModel(legacyEntity)

        assertEquals("legacy-v1-id", restored.savedReportId)
        assertEquals("legacy.apk", restored.title)
        assertNull(restored.manifest)
        assertNull(restored.signing)
    }
}
