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
import io.github.arshxm.separ.core.yara.FakeYaraScanner
import io.github.arshxm.separ.core.yara.RawPatternMatch
import io.github.arshxm.separ.core.yara.RawYaraMatch
import io.github.arshxm.separ.core.yara.UnscannedEntry
import io.github.arshxm.separ.core.yara.YaraMetaEntry
import io.github.arshxm.separ.core.yara.YaraMetaValue
import io.github.arshxm.separ.core.yara.YaraRunResult
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.jsonObject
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

    @Test
    fun `test golden wording for manifest-malformed finding in pipeline scan`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to "corrupted non-axml binary data".toByteArray(),
                "classes.dex" to "dex payload".toByteArray()
            )
        )
        val report = ScanPipeline.scan(source = ByteArrayApkSource("malformed_manifest.apk", zipBytes), rules = emptyList())
        val finding = report.findings.first { it.id == "manifest-malformed" }

        assertEquals("manifest-malformed", finding.id)
        assertEquals("AndroidManifest.xml could not be parsed", finding.title)
        assertEquals(Severity.SUSPICIOUS, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("AndroidManifest.xml", finding.location)
        assertEquals(
            "The manifest could not be read because the file is damaged, malformed, or intentionally tampered with. This is a reason to look, not a conclusion.",
            finding.explanation
        )
    }

    @Test
    fun `test golden wording for archive-path-traversal finding`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(
                SyntheticEntry("classes.dex", "dex payload".toByteArray()),
                SyntheticEntry("../traversal.txt", "payload".toByteArray())
            )
        )
        val report = ScanPipeline.scan(source = ByteArrayApkSource("traversal.apk", zipBytes), rules = emptyList())
        val finding = report.findings.first { it.id == "archive-path-traversal" }

        assertEquals("archive-path-traversal", finding.id)
        assertEquals("Path traversal in archive entry name", finding.title)
        assertEquals(Severity.SUSPICIOUS, finding.severity)
        assertEquals(Confidence.HIGH, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("../traversal.txt", finding.location)
        assertEquals(
            "An entry in this archive contains directory traversal characters. Standard extractors may write files outside the target directory if they do not check entry paths. This is a reason to look, not a conclusion.",
            finding.explanation
        )
    }

    @Test
    fun `test golden wording for archive-compression-ratio finding`() {
        val bombData = ByteArray(150_000)
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(SyntheticEntry("bomb.bin", bombData, compressed = true))
        )
        val report = ScanPipeline.scan(source = ByteArrayApkSource("ratio.apk", zipBytes), rules = emptyList())
        val finding = report.findings.first { it.id == "archive-compression-ratio" }

        assertEquals("archive-compression-ratio", finding.id)
        assertEquals("High compression ratio on archive entry", finding.title)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.LOW, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("bomb.bin", finding.location)
        assertEquals(
            "This entry expands to much more than its compressed size. Some files compress well naturally, and unusually high ratios can also appear in archive bombs designed to use up storage. This is a reason to look, not a conclusion.",
            finding.explanation
        )
    }

    @Test
    fun `test golden wording for archive-fake-encryption finding`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(SyntheticEntry("fake_enc.bin", "unencrypted data".toByteArray(), fakeEncrypted = true, compressed = false))
        )
        val report = ScanPipeline.scan(source = ByteArrayApkSource("fake_enc.apk", zipBytes), rules = emptyList())
        val finding = report.findings.first { it.id == "archive-fake-encryption" }

        assertEquals("archive-fake-encryption", finding.id)
        assertEquals("Fake encryption flag on archive entry", finding.title)
        assertEquals(Severity.SUSPICIOUS, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("fake_enc.bin", finding.location)
        assertEquals(
            "An entry in this archive has its encryption flag turned on, but the file is stored without encryption. Some packers do this to prevent standard analysis tools from reading the archive. This is a reason to look, not a conclusion.",
            finding.explanation
        )
    }

    @Test
    fun `test golden wording for archive-duplicate-entry finding`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            entries = listOf(
                SyntheticEntry("duplicate_entry.dex", "dex 1".toByteArray()),
                SyntheticEntry("other_entry.bin", "data".toByteArray())
            ),
            duplicateCentralEntries = true
        )
        val report = ScanPipeline.scan(source = ByteArrayApkSource("duplicate.apk", zipBytes), rules = emptyList())
        val finding = report.findings.first { it.id == "archive-duplicate-entry" }

        assertEquals("archive-duplicate-entry", finding.id)
        assertEquals("Duplicate archive entry name", finding.title)
        assertEquals(Severity.SUSPICIOUS, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("duplicate_entry.dex", finding.location)
        assertEquals(
            "This archive contains more than one file with the same name. Different tools and Android versions may read different copies of the file. This is a reason to look, not a conclusion.",
            finding.explanation
        )
    }

    @Test
    fun `test golden wording for archive-header-mismatch finding`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(SyntheticEntry(name = "central_header.bin", data = "mismatch data".toByteArray(), lfhNameOverride = "local_header.bin"))
        )
        val report = ScanPipeline.scan(source = ByteArrayApkSource("mismatch.apk", zipBytes), rules = emptyList())
        val finding = report.findings.first { it.id == "archive-header-mismatch" }

        assertEquals("archive-header-mismatch", finding.id)
        assertEquals("Archive header mismatch", finding.title)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("central_header.bin", finding.location)
        assertEquals(
            "The header records for this entry differ between the central directory and the local file header. This can happen when an archive is damaged or when an entry is altered.",
            finding.explanation
        )
    }

    @Test
    fun `test golden wording for signature-unreadable finding`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "classes.dex" to "dex payload".toByteArray(),
                "META-INF/CERT.SF" to "Signature-Version: 1.0\r\n".toByteArray(),
                "META-INF/CERT.RSA" to "corrupted non-cert binary data".toByteArray()
            )
        )
        val report = ScanPipeline.scan(source = ByteArrayApkSource("corrupted_sig.apk", zipBytes), rules = emptyList())
        val finding = report.findings.first { it.id == "signature-unreadable" }

        assertEquals("signature-unreadable", finding.id)
        assertEquals("Signing information could not be read", finding.title)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("META-INF/", finding.location)
        assertEquals(
            "The signature data could not be parsed completely. The signing block or certificate records in this file may be damaged, missing, or malformed.",
            finding.explanation
        )
    }

    @Test
    fun `test golden wording for archive anomaly with hostile bidi override and ESC byte asserts sanitized location`() {
        val hostileName = "../\u001b[31m\u202Ereversed_traversal.bin"
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(
                SyntheticEntry("classes.dex", "dex payload".toByteArray()),
                SyntheticEntry(hostileName, "hostile content".toByteArray())
            )
        )
        val report = ScanPipeline.scan(source = ByteArrayApkSource("hostile_entry.apk", zipBytes), rules = emptyList())
        val finding = report.findings.first { it.id == "archive-path-traversal" }

        assertEquals("archive-path-traversal", finding.id)
        assertEquals("Path traversal in archive entry name", finding.title)
        assertEquals(Severity.SUSPICIOUS, finding.severity)
        assertEquals(Confidence.HIGH, finding.confidence)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals("../\\u001b[31m\\u202ereversed_traversal.bin", finding.location)
        assertEquals(
            "An entry in this archive contains directory traversal characters. Standard extractors may write files outside the target directory if they do not check entry paths. This is a reason to look, not a conclusion.",
            finding.explanation
        )
    }

    @Test
    fun `test ScanReport JSON with transient yaraOutcome equals JSON without it`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf("AndroidManifest.xml" to createAxmlBytes())
        )
        val source = ByteArrayApkSource("transient_yara.apk", zipBytes)
        val reportWithout = ScanPipeline.scan(source = source, rules = loadSeedRules())
        assertNull(reportWithout.yaraOutcome)

        val reportWith = reportWithout.copy(
            yaraOutcome = YaraRunResult.Failed("engine failed", "exitCode=1")
        )
        val jsonWithout = SeparJson.compact.encodeToString(reportWithout)
        val jsonWith = SeparJson.compact.encodeToString(reportWith)

        assertEquals(jsonWithout, jsonWith)
        assertFalse(jsonWith.contains("yaraOutcome"))
    }

    @Test
    fun `test pipeline without yaraScanner leaves output identical to baseline and skips YARA stage`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf("AndroidManifest.xml" to createAxmlBytes())
        )
        val source = ByteArrayApkSource("baseline.apk", zipBytes)
        val rules = loadSeedRules()

        val stagesDefault = mutableListOf<ScanStage>()
        val reportDefault = ScanPipeline.scan(source = source, rules = rules, onStage = { stagesDefault.add(it) })

        val stagesNull = mutableListOf<ScanStage>()
        val reportNull = ScanPipeline.scan(
            source = source,
            rules = rules,
            yaraScanner = null,
            onStage = { stagesNull.add(it) }
        )

        assertEquals(listOf(ScanStage.EXTRACT, ScanStage.MANIFEST, ScanStage.SIGNING, ScanStage.RULES), stagesNull)
        assertEquals(stagesDefault, stagesNull)
        assertEquals(
            SeparJson.compact.encodeToString(reportDefault),
            SeparJson.compact.encodeToString(reportNull)
        )
        assertNull(reportNull.yaraOutcome)
    }

    @Test
    fun `test pipeline YARA Completed adds sorted YARA findings after YARA stage`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to createAxmlBytes(),
                "classes.dex" to "dex payload".toByteArray()
            )
        )
        val yaraMatch = RawYaraMatch(
            ruleId = "Android_Malicious_Test",
            entryName = "classes.dex",
            tags = listOf("test"),
            meta = listOf(
                YaraMetaEntry("title", YaraMetaValue.StringValue("Malicious pattern matched")),
                YaraMetaEntry("explanation", YaraMetaValue.StringValue("Matched test bytes.")),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("malicious")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
            ),
            strings = listOf(RawPatternMatch("\$m", 0L, "dex"))
        )
        val fakeScanner = FakeYaraScanner(YaraRunResult.Completed(matches = listOf(yaraMatch)))
        val stages = mutableListOf<ScanStage>()

        val report = ScanPipeline.scan(
            source = ByteArrayApkSource("yara_hit.apk", zipBytes),
            rules = loadSeedRules(),
            yaraScanner = fakeScanner,
            onStage = { stages.add(it) }
        )

        assertEquals(
            listOf(ScanStage.EXTRACT, ScanStage.MANIFEST, ScanStage.SIGNING, ScanStage.RULES, ScanStage.YARA),
            stages
        )
        assertEquals(1, fakeScanner.scanCount)
        assertEquals("Android_Malicious_Test", report.findings.first().id)
        assertEquals(Source.YARA, report.findings.first().source)
        assertEquals(Severity.MALICIOUS, report.findings.first().severity)
        assertTrue(report.yaraOutcome is YaraRunResult.Completed)
    }

    @Test
    fun `test pipeline YARA Unavailable emits yara-unavailable finding`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf("AndroidManifest.xml" to createAxmlBytes())
        )
        val fakeScanner = FakeYaraScanner(YaraRunResult.Unavailable("yr not on PATH"))
        val report = ScanPipeline.scan(
            source = ByteArrayApkSource("yara_unavail.apk", zipBytes),
            rules = emptyList(),
            yaraScanner = fakeScanner
        )

        val finding = report.findings.firstOrNull { it.id == "yara-unavailable" }
        assertNotNull(finding)
        assertEquals(Source.HEURISTIC, finding!!.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertTrue(report.yaraOutcome is YaraRunResult.Unavailable)
    }

    @Test
    fun `test pipeline YARA Timeout emits yara-scan-timeout and partial match findings`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to createAxmlBytes(),
                "classes.dex" to "dex".toByteArray(),
                "classes2.dex" to "dex2".toByteArray()
            )
        )
        val partial = RawYaraMatch(
            ruleId = "Partial_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("title", YaraMetaValue.StringValue("Partial match")),
                YaraMetaEntry("explanation", YaraMetaValue.StringValue("Matched before timeout. This is a reason to look, not a conclusion.")),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("suspicious")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("medium"))
            ),
            strings = emptyList()
        )
        val fakeScanner = FakeYaraScanner(
            YaraRunResult.Timeout(
                elapsedSeconds = 15,
                namedEntries = listOf("classes2.dex"),
                partialMatches = listOf(partial),
                requestedThreads = 1
            )
        )

        val report = ScanPipeline.scan(
            source = ByteArrayApkSource("yara_timeout.apk", zipBytes),
            rules = emptyList(),
            yaraScanner = fakeScanner
        )

        val timeoutFinding = report.findings.firstOrNull { it.id == "yara-scan-timeout" }
        assertNotNull(timeoutFinding)
        assertEquals("classes2.dex", timeoutFinding!!.location)
        assertTrue(timeoutFinding.evidence.contains("about 15 seconds"))

        val partialFinding = report.findings.firstOrNull { it.id == "Partial_Rule" }
        assertNotNull(partialFinding)
        assertEquals(Source.YARA, partialFinding!!.source)
    }

    @Test
    fun `test pipeline YARA IncompatibleVersion RulesRejected and Failed store transient outcome with no YARA findings and unchanged JSON`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf("AndroidManifest.xml" to createAxmlBytes())
        )
        val source = ByteArrayApkSource("yara_failures.apk", zipBytes)
        val rules = loadSeedRules()
        val baselineReport = ScanPipeline.scan(source = source, rules = rules)
        val baselineJson = SeparJson.compact.encodeToString(baselineReport)

        val outcomes = listOf(
            YaraRunResult.IncompatibleVersion("1.22.0", "1.23.0"),
            YaraRunResult.RulesRejected("error[E001]: syntax error", "bad.yar", 3),
            YaraRunResult.Failed("scan failed", "exitCode=1")
        )

        for (outcome in outcomes) {
            val report = ScanPipeline.scan(
                source = source,
                rules = rules,
                yaraScanner = FakeYaraScanner(outcome)
            )
            assertEquals(outcome, report.yaraOutcome)
            assertTrue(report.findings.none { it.source == Source.YARA || it.id == "yara-unavailable" || it.id == "yara-scan-timeout" })
            assertEquals(baselineJson, SeparJson.compact.encodeToString(report))
        }
    }

    @Test
    fun `test pipeline YARA piece selection includes dex so assets and synthesized manifest and excludes res png`() {
        val axml = createAxmlBytes()
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to axml,
                "classes.dex" to "dex1".toByteArray(),
                "classes2.dex" to "dex2".toByteArray(),
                "lib/arm64-v8a/libpayload.so" to "so-bytes".toByteArray(),
                "assets/config.bin" to "asset-bytes".toByteArray(),
                "res/drawable/icon.png" to "png-bytes".toByteArray()
            )
        )
        val fakeScanner = FakeYaraScanner(YaraRunResult.Completed(emptyList()))
        ScanPipeline.scan(
            source = ByteArrayApkSource("pieces.apk", zipBytes),
            rules = emptyList(),
            yaraScanner = fakeScanner
        )

        val entryNames = fakeScanner.lastScannedEntries.map { it.name }
        assertEquals(
            listOf(
                "classes.dex",
                "classes2.dex",
                "lib/arm64-v8a/libpayload.so",
                "assets/config.bin",
                "AndroidManifest.xml"
            ),
            entryNames
        )
        assertFalse(entryNames.contains("res/drawable/icon.png"))

        val manifestStreamText = fakeScanner.lastScannedEntries.last().openStream().bufferedReader().readText()
        assertTrue(manifestStreamText.contains("<!-- Reconstructed AndroidManifest.xml"))
    }

    @Test
    fun `test pipeline YARA Completed emits yara-unscanned-entries when unscannedEntries is non-empty`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to createAxmlBytes(),
                "classes.dex" to "dex1".toByteArray()
            )
        )
        val fakeScanner = FakeYaraScanner(
            YaraRunResult.Completed(
                matches = emptyList(),
                unscannedEntries = listOf(
                    UnscannedEntry("classes2.dex", "os error 32"),
                    UnscannedEntry("assets/locked\u001B.bin", "os error 5")
                )
            )
        )

        val report = ScanPipeline.scan(
            source = ByteArrayApkSource("yara_unscanned_completed.apk", zipBytes),
            rules = emptyList(),
            yaraScanner = fakeScanner
        )

        val unscannedFinding = report.findings.firstOrNull { it.id == "yara-unscanned-entries" }
        assertNotNull(unscannedFinding)
        assertEquals(Source.HEURISTIC, unscannedFinding!!.source)
        assertEquals(Severity.INFO, unscannedFinding.severity)
        assertEquals(Confidence.MEDIUM, unscannedFinding.confidence)
        assertEquals("", unscannedFinding.location)
        assertEquals("2 unscanned files: assets/locked\\u001b.bin, classes2.dex", unscannedFinding.evidence)
        assertEquals(
            "YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion.",
            unscannedFinding.explanation
        )
        assertTrue(unscannedFinding.references.isEmpty())

        // Verify JSON schema remains unchanged
        val jsonText = SeparJson.compact.encodeToString(report)
        val jsonKeys = SeparJson.compact.parseToJsonElement(jsonText).jsonObject.keys
        assertEquals(setOf("reportVersion", "toolVersion", "apk", "findings"), jsonKeys)
        assertFalse(jsonText.contains("yaraOutcome"))
        assertFalse(jsonText.contains("unscannedEntries"))
    }

    @Test
    fun `test pipeline YARA Timeout emits yara-unscanned-entries alongside yara-scan-timeout in deterministic order`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to createAxmlBytes(),
                "classes.dex" to "dex1".toByteArray()
            )
        )
        val infoHighYamlFindingRule = YamlRuleLoader.loadRulesFromDirectory(
            listOf(File("rules/yaml"), File("../rules/yaml")).first { it.isDirectory }
        ).filter { it.id == "vuln-debuggable" }

        val fakeScanner = FakeYaraScanner(
            YaraRunResult.Timeout(
                elapsedSeconds = 20,
                namedEntries = listOf("classes.dex", "classes2.dex"),
                partialMatches = emptyList(),
                requestedThreads = 2,
                unscannedEntries = listOf(UnscannedEntry("lib/arm64-v8a/locked.so", "os error 32"))
            )
        )

        val report = ScanPipeline.scan(
            source = ByteArrayApkSource("yara_unscanned_timeout.apk", zipBytes),
            rules = infoHighYamlFindingRule,
            yaraScanner = fakeScanner
        )

        val ids = report.findings.map { it.id }
        assertEquals(listOf("vuln-debuggable", "yara-scan-timeout", "yara-unscanned-entries"), ids)

        val unscannedFinding = report.findings.first { it.id == "yara-unscanned-entries" }
        assertEquals("1 unscanned file: lib/arm64-v8a/locked.so", unscannedFinding.evidence)
    }

    @Test
    fun `test pipeline does not emit yara-unscanned-entries when unscannedEntries is empty`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf("AndroidManifest.xml" to createAxmlBytes())
        )

        val completedReport = ScanPipeline.scan(
            source = ByteArrayApkSource("yara_clean_completed.apk", zipBytes),
            rules = emptyList(),
            yaraScanner = FakeYaraScanner(YaraRunResult.Completed(matches = emptyList(), unscannedEntries = emptyList()))
        )
        assertTrue(completedReport.findings.none { it.id == "yara-unscanned-entries" })

        val timeoutReport = ScanPipeline.scan(
            source = ByteArrayApkSource("yara_clean_timeout.apk", zipBytes),
            rules = emptyList(),
            yaraScanner = FakeYaraScanner(
                YaraRunResult.Timeout(
                    elapsedSeconds = 10,
                    namedEntries = emptyList(),
                    partialMatches = emptyList(),
                    requestedThreads = null,
                    unscannedEntries = emptyList()
                )
            )
        )
        assertTrue(timeoutReport.findings.any { it.id == "yara-scan-timeout" })
        assertTrue(timeoutReport.findings.none { it.id == "yara-unscanned-entries" })
    }
}
