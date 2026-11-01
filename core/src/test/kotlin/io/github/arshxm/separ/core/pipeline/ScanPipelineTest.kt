package io.github.arshxm.separ.core.pipeline

import com.android.apksig.ApkSigner
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import io.github.arshxm.separ.core.fixtures.SyntheticEntry
import io.github.arshxm.separ.core.fixtures.ZipFixtureBuilder
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.model.SeparVersion
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.rules.YamlRuleLoader
import io.github.arshxm.separ.core.signing.SignatureInspector
import kotlinx.serialization.encodeToString
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.FileInputStream
import java.nio.file.Path
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

class ScanPipelineTest {

    companion object {
        private lateinit var debugCert: X509Certificate
        private lateinit var debugPrivateKey: PrivateKey

        @BeforeAll
        @JvmStatic
        fun setUpKeys(@TempDir tempDir: Path) {
            val keystoreFile = tempDir.resolve("pipeline_debug.keystore").toFile()
            val javaHome = System.getProperty("java.home")
            val keytoolBin = File(javaHome, "bin/keytool.exe").takeIf { it.exists() }
                ?: File(javaHome, "bin/keytool")

            val cmd = listOf(
                keytoolBin.absolutePath,
                "-genkeypair",
                "-alias", "androiddebugkey",
                "-keypass", "android",
                "-keystore", keystoreFile.absolutePath,
                "-storepass", "android",
                "-dname", "CN=Android Debug, O=Android, C=US",
                "-validity", "10000",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12"
            )

            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            val exitCode = proc.waitFor()
            assertEquals(0, exitCode, "keytool execution failed")

            val ks = KeyStore.getInstance("PKCS12")
            FileInputStream(keystoreFile).use { ks.load(it, "android".toCharArray()) }
            debugCert = ks.getCertificate("androiddebugkey") as X509Certificate
            debugPrivateKey = ks.getKey("androiddebugkey", "android".toCharArray()) as PrivateKey
            keystoreFile.delete()
        }
    }

    private fun createAxmlBytes(
        packageName: String = "com.example.pipeline",
        targetSdk: Int = 30,
        debuggable: Boolean = true,
        allowBackup: Boolean = true,
        usesCleartextTraffic: Boolean = true
    ): ByteArray {
        val doc = ResXmlDocument()
        val manifest = doc.newElement("manifest")
        manifest.getOrCreateAttribute("package", 0).valueAsString = packageName

        val usesSdk = manifest.newElement("uses-sdk")
        usesSdk.getOrCreateAttribute("android:minSdkVersion", 0).valueAsString = "21"
        usesSdk.getOrCreateAttribute("android:targetSdkVersion", 0).valueAsString = targetSdk.toString()

        val app = manifest.newElement("application")
        app.getOrCreateAttribute("android:debuggable", 0).valueAsString = debuggable.toString()
        app.getOrCreateAttribute("android:allowBackup", 0).valueAsString = allowBackup.toString()
        app.getOrCreateAttribute("android:usesCleartextTraffic", 0).valueAsString = usesCleartextTraffic.toString()

        val act = app.newElement("activity")
        act.getOrCreateAttribute("android:name", 0).valueAsString = ".OpenActivity"
        act.getOrCreateAttribute("android:exported", 0).valueAsString = "true"

        doc.refreshFull()
        return doc.bytes
    }

    private fun loadSeedRules(): List<io.github.arshxm.separ.core.rules.YamlRule> {
        val dir = listOf(File("rules/yaml"), File("../rules/yaml")).first { it.isDirectory }
        return YamlRuleLoader.loadRulesFromDirectory(dir)
    }

    @Test
    fun `test successful scan executes all stages and sorts findings deterministically`(@TempDir tempDir: Path) {
        val axml = createAxmlBytes()
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to axml,
                "classes.dex" to "dex content".toByteArray()
            )
        )

        val apkFile = tempDir.resolve("test_app.apk").toFile()
        apkFile.writeBytes(zipBytes)

        val stagesCalled = mutableListOf<ScanStage>()
        val report = ScanPipeline.scan(
            source = FileApkSource(apkFile),
            rules = loadSeedRules(),
            onStage = { stagesCalled.add(it) }
        )

        assertEquals(1, report.reportVersion)
        assertEquals(SeparVersion.CURRENT, report.toolVersion)
        assertEquals("test_app.apk", report.apk.fileName)
        assertEquals(zipBytes.size.toLong(), report.apk.sizeBytes)
        assertEquals(64, report.apk.sha256.length)

        // Verify stage execution
        assertEquals(listOf(ScanStage.EXTRACT, ScanStage.MANIFEST, ScanStage.SIGNING, ScanStage.RULES), stagesCalled)

        // Verify manifest synthesis
        assertNotNull(report.synthesizedManifest)
        assertTrue(report.synthesizedManifest!!.contains("<!-- Reconstructed AndroidManifest.xml"))
        assertTrue(report.synthesizedManifest!!.contains("com.example.pipeline"))

        // Verify findings
        assertFalse(report.findings.isEmpty())
        val findingIds = report.findings.map { it.id }
        assertTrue(findingIds.contains("vuln-debuggable"))
        assertTrue(findingIds.contains("vuln-allow-backup"))
        assertTrue(findingIds.contains("vuln-cleartext-traffic"))
        assertTrue(findingIds.contains("vuln-exported-component-no-permission"))

        // Verify deterministic sorting: Severity (Malicious -> Suspicious -> Info), then Confidence, then location, then id
        val severityRank = mapOf(Severity.MALICIOUS to 0, Severity.SUSPICIOUS to 1, Severity.INFO to 2)
        for (i in 0 until report.findings.size - 1) {
            val a = report.findings[i]
            val b = report.findings[i + 1]
            val sA = severityRank[a.severity]!!
            val sB = severityRank[b.severity]!!
            assertTrue(sA <= sB, "Findings must be sorted by severity rank")
        }
    }

    @Test
    fun `test scan maps archive anomalies to heuristic findings`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(
                SyntheticEntry("classes.dex", "dex".toByteArray()),
                SyntheticEntry("lib/fake.so", "native code".toByteArray(), fakeEncrypted = true),
                SyntheticEntry("../escape.txt", "slip".toByteArray()),
                SyntheticEntry("assets/mismatch.bin", "central".toByteArray(), lfhNameOverride = "assets/local.bin")
            )
        )

        val source = ByteArrayApkSource("anomaly_test.apk", zipBytes)
        val report = ScanPipeline.scan(source = source, rules = emptyList())

        val anomalyIds = report.findings.map { it.id }
        assertTrue(anomalyIds.contains("archive-fake-encryption"))
        assertTrue(anomalyIds.contains("archive-path-traversal"))
        assertTrue(anomalyIds.contains("archive-header-mismatch"))

        val traversalFinding = report.findings.first { it.id == "archive-path-traversal" }
        assertEquals(Severity.SUSPICIOUS, traversalFinding.severity)
        assertEquals(Confidence.HIGH, traversalFinding.confidence)
        assertEquals("../escape.txt", traversalFinding.location)
        assertEquals(Source.HEURISTIC, traversalFinding.source)
    }

    @Test
    fun `test null-manifest path skips manifest rules while sign-debug-cert and anomaly findings are present`(@TempDir tempDir: Path) {
        val unsignedApk = tempDir.resolve("unsigned_null_manifest.apk").toFile()
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "classes.dex" to "dex bytes".toByteArray(),
                "../slip.txt" to "slip".toByteArray()
            )
        )
        unsignedApk.writeBytes(zipBytes)

        val signedApk = tempDir.resolve("signed_null_manifest.apk").toFile()
        val signerConfig = ApkSigner.SignerConfig.Builder(
            "debugKey",
            debugPrivateKey,
            listOf(debugCert)
        ).build()

        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(unsignedApk)
            .setOutputApk(signedApk)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .setMinSdkVersion(21)
            .build()
            .sign()

        val report = ScanPipeline.scan(source = FileApkSource(signedApk), rules = loadSeedRules())

        assertNull(report.synthesizedManifest)
        assertNull(report.parsedManifest)

        // Manifest rules must be skipped cleanly
        val manifestRuleIds = setOf("vuln-debuggable", "vuln-allow-backup", "vuln-cleartext-traffic", "vuln-exported-component-no-permission")
        val foundIds = report.findings.map { it.id }.toSet()
        assertTrue(foundIds.intersect(manifestRuleIds).isEmpty(), "Manifest rules must be skipped when manifest is null")

        // sign-debug-cert must be present
        assertTrue(foundIds.contains("sign-debug-cert"), "sign-debug-cert must be present on null-manifest signed APK")
        val signFinding = report.findings.first { it.id == "sign-debug-cert" }
        assertTrue(signFinding.evidence.endsWith("[signature not verified]"), "Evidence must note unverified signature on fallback APK")

        // anomaly finding must be present
        assertTrue(foundIds.contains("archive-path-traversal"), "archive-path-traversal finding must be present")
    }

    @Test
    fun `test not a zip input throws UnreadableArchiveException`() {
        val plainTextBytes = "This is definitely not a ZIP file or APK at all.".toByteArray()
        val source = ByteArrayApkSource("not_a_zip.apk", plainTextBytes)

        assertThrows<UnreadableArchiveException> {
            ScanPipeline.scan(source = source, rules = emptyList())
        }
    }

    @Test
    fun `test ScanReport JSON serialization excludes synthesizedManifest and parsedManifest`() {
        val axml = createAxmlBytes()
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf("AndroidManifest.xml" to axml)
        )

        val source = ByteArrayApkSource("json_test.apk", zipBytes)
        val report = ScanPipeline.scan(source = source, rules = emptyList())

        assertNotNull(report.synthesizedManifest)

        val json = SeparJson.compact.encodeToString(report)
        assertFalse(json.contains("synthesizedManifest"), "synthesizedManifest must be @Transient and excluded from JSON")
        assertFalse(json.contains("parsedManifest"), "parsedManifest must be @Transient and excluded from JSON")
        assertTrue(json.contains("\"reportVersion\":1"))
        assertTrue(json.contains("\"toolVersion\":\"${SeparVersion.CURRENT}\""))
        assertTrue(json.contains("\"apk\":{"))
        assertTrue(json.contains("\"findings\":["))

        val decoded = SeparJson.compact.decodeFromString<ScanReport>(json)
        assertEquals(report.reportVersion, decoded.reportVersion)
        assertEquals(report.toolVersion, decoded.toolVersion)
        assertEquals(report.apk, decoded.apk)
        assertEquals(report.findings, decoded.findings)
        assertNull(decoded.synthesizedManifest)
        assertNull(decoded.parsedManifest)
    }

    @Test
    fun `test FindingOrder compares manifest lines numerically with line-less location first and fails with text comparison`() {
        val fNoLine = Finding(
            id = "rule-root",
            title = "Title Root",
            source = Source.YAML,
            severity = Severity.INFO,
            confidence = Confidence.HIGH,
            location = "AndroidManifest.xml",
            evidence = "evRoot",
            explanation = "exp"
        )
        val fLine9 = Finding(
            id = "rule-a",
            title = "Title 9",
            source = Source.YAML,
            severity = Severity.INFO,
            confidence = Confidence.HIGH,
            location = "AndroidManifest.xml:9",
            evidence = "ev9",
            explanation = "exp"
        )
        val fLine10 = Finding(
            id = "rule-b",
            title = "Title 10",
            source = Source.YAML,
            severity = Severity.INFO,
            confidence = Confidence.HIGH,
            location = "AndroidManifest.xml:10",
            evidence = "ev10",
            explanation = "exp"
        )

        val sorted = FindingOrder.sort(listOf(fLine10, fLine9, fNoLine))
        val expected = listOf(fNoLine, fLine9, fLine10)
        assertEquals(expected, sorted, "Numeric comparison must order no-line, then line 9, then line 10")

        // Demonstrate that a text comparison on location fails because '1' < '9' in string comparison
        val textSorted = listOf(fLine10, fLine9, fNoLine).sortedWith { a, b -> a.location.compareTo(b.location) }
        val textOrder = listOf(fNoLine, fLine10, fLine9)
        assertEquals(textOrder, textSorted, "Text comparison puts line 10 before line 9")
        org.junit.jupiter.api.Assertions.assertNotEquals(expected, textSorted, "Text comparison fails to match numeric order")
    }

    @Test
    fun `test FindingOrder sorts by severity then confidence then location then id`() {
        val f1 = Finding("r1", "Title", Source.YAML, Severity.INFO, Confidence.HIGH, "b.txt", "ev", "exp")
        val f2 = Finding("r2", "Title", Source.YAML, Severity.MALICIOUS, Confidence.LOW, "a.txt", "ev", "exp")
        val f3 = Finding("r3", "Title", Source.YAML, Severity.SUSPICIOUS, Confidence.HIGH, "c.txt", "ev", "exp")
        val f4 = Finding("r4", "Title", Source.YAML, Severity.SUSPICIOUS, Confidence.MEDIUM, "a.txt", "ev", "exp")
        val f5 = Finding("r5", "Title", Source.YAML, Severity.INFO, Confidence.HIGH, "a.txt", "ev", "exp")

        val sorted = FindingOrder.sort(listOf(f1, f2, f3, f4, f5))
        // Expected order:
        // 1. f2 (MALICIOUS)
        // 2. f3 (SUSPICIOUS, HIGH)
        // 3. f4 (SUSPICIOUS, MEDIUM)
        // 4. f5 (INFO, HIGH, loc "a.txt")
        // 5. f1 (INFO, HIGH, loc "b.txt")
        assertEquals(listOf(f2, f3, f4, f5, f1), sorted)
    }
}
