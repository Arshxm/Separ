package io.github.arshxm.separ.cli

import com.reandroid.arsc.chunk.xml.ResXmlDocument
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.model.SeparVersion
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.yara.RawPatternMatch
import io.github.arshxm.separ.core.yara.RawYaraMatch
import io.github.arshxm.separ.core.yara.YaraEntrySource
import io.github.arshxm.separ.core.yara.YaraMetaEntry
import io.github.arshxm.separ.core.yara.YaraMetaValue
import io.github.arshxm.separ.core.yara.YaraRunResult
import io.github.arshxm.separ.core.yara.YaraScanner
import io.github.arshxm.separ.core.yara.YrScannerConfig
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SeparCliTest {

    private fun runCli(vararg args: String): CliResult {
        val outBytes = ByteArrayOutputStream()
        val errBytes = ByteArrayOutputStream()
        val out = PrintStream(outBytes, true, StandardCharsets.UTF_8.name())
        val err = PrintStream(errBytes, true, StandardCharsets.UTF_8.name())

        val exitCode = executeCli(args.toList().toTypedArray(), out, err)
        out.flush()
        err.flush()

        return CliResult(
            exitCode = exitCode,
            stdout = outBytes.toString(StandardCharsets.UTF_8.name()),
            stderr = errBytes.toString(StandardCharsets.UTF_8.name()),
            stdoutBytes = outBytes.toByteArray()
        )
    }

    private fun runCliWithYaraFactory(
        factory: (YrScannerConfig) -> YaraScanner,
        vararg args: String
    ): CliResult {
        val outBytes = ByteArrayOutputStream()
        val errBytes = ByteArrayOutputStream()
        val out = PrintStream(outBytes, true, StandardCharsets.UTF_8.name())
        val err = PrintStream(errBytes, true, StandardCharsets.UTF_8.name())

        val exitCode = executeCliWithYaraFactory(args.toList().toTypedArray(), out, err, factory)
        out.flush()
        err.flush()

        return CliResult(
            exitCode = exitCode,
            stdout = outBytes.toString(StandardCharsets.UTF_8.name()),
            stderr = errBytes.toString(StandardCharsets.UTF_8.name()),
            stdoutBytes = outBytes.toByteArray()
        )
    }

    private data class CliResult(
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
        val stdoutBytes: ByteArray
    )

    private fun createStandardZip(
        file: File,
        entries: List<Pair<String, ByteArray>>
    ): File {
        ZipOutputStream(file.outputStream()).use { zos ->
            for ((name, data) in entries) {
                val entry = ZipEntry(name).apply {
                    time = 1700000000000L // Deterministic timestamp
                    size = data.size.toLong()
                    val crc = CRC32()
                    crc.update(data)
                    setCrc(crc.value)
                }
                zos.putNextEntry(entry)
                zos.write(data)
                zos.closeEntry()
            }
        }
        return file
    }

    private fun buildGoldenAxml(): ByteArray {
        val doc = ResXmlDocument()
        val manifest = doc.newElement("manifest")
        manifest.getOrCreateAttribute("package", 0).valueAsString = "io.github.arshxm.separ.golden"

        val usesSdk = manifest.newElement("uses-sdk")
        usesSdk.getOrCreateAttribute("android:minSdkVersion", 0).valueAsString = "21"
        usesSdk.getOrCreateAttribute("android:targetSdkVersion", 0).valueAsString = "30"

        val app = manifest.newElement("application")
        app.getOrCreateAttribute("android:debuggable", 0).valueAsString = "true"

        doc.refreshFull()
        return doc.bytes
    }

    @Test
    fun `test JSON stdout round-trips through SeparJson compact and matches golden JSON file`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("golden_test.apk").toFile()
        val axml = buildGoldenAxml()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to axml))

        val result = runCli(apkFile.absolutePath, "--format", "json")
        assertEquals(0, result.exitCode, "CLI scan must exit with 0. Stderr: ${result.stderr}")

        // 1. Round-trip through SeparJson.compact
        val report = SeparJson.compact.decodeFromString<ScanReport>(result.stdout.trim())
        assertEquals(1, report.reportVersion)
        assertEquals(SeparVersion.CURRENT, report.toolVersion)
        assertEquals("golden_test.apk", report.apk.fileName)
        assertTrue(report.findings.any { it.id == "vuln-debuggable" })

        val roundTripped = SeparJson.compact.encodeToString(report)
        assertEquals(result.stdout.trim(), roundTripped, "Output must match compact single-line encoding")

        // 2. Matches committed golden JSON file
        val goldenFile = listOf(
            File("src/test/resources/golden_report.json"),
            File("cli/src/test/resources/golden_report.json")
        ).firstOrNull { it.exists() }
            ?: error("golden_report.json not found")

        val expectedJson = goldenFile.readText(StandardCharsets.UTF_8).replace("\r\n", "\n").trim()
        val actualJson = result.stdout.replace("\r\n", "\n").trim()
        assertEquals(expectedJson, actualJson, "JSON stdout must match committed golden report exactly")
    }

    @Test
    fun `test two runs produce byte-identical output for text and json`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("repeat_test.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to buildGoldenAxml()))

        // JSON mode
        val jsonRun1 = runCli(apkFile.absolutePath, "--format", "json")
        val jsonRun2 = runCli(apkFile.absolutePath, "--format", "json")
        assertEquals(0, jsonRun1.exitCode)
        assertEquals(0, jsonRun2.exitCode)
        assertTrue(jsonRun1.stdoutBytes.contentEquals(jsonRun2.stdoutBytes), "Two consecutive json runs must produce byte-identical output")

        // Text mode
        val textRun1 = runCli(apkFile.absolutePath, "--format", "text")
        val textRun2 = runCli(apkFile.absolutePath, "--format", "text")
        assertEquals(0, textRun1.exitCode)
        assertEquals(0, textRun2.exitCode)
        assertTrue(textRun1.stdoutBytes.contentEquals(textRun2.stdoutBytes), "Two consecutive text runs must produce byte-identical output")
    }

    private fun createHostileApk(apkFile: File): File {
        val hostileDoc = ResXmlDocument()
        val manifest = hostileDoc.newElement("manifest")
        // Hostile package name with ANSI CSI sequence and RLO
        manifest.getOrCreateAttribute("package", 0).valueAsString = "com.hostile\u001B[31m.\u202Eapp"

        val app = manifest.newElement("application")
        val act = app.newElement("activity")
        // Hostile component name with NUL, RLO, and ANSI
        act.getOrCreateAttribute("android:name", 0).valueAsString = ".Hostile\u0000Activity\u202E\u001B[0m"
        act.getOrCreateAttribute("android:exported", 0).valueAsString = "true"

        hostileDoc.refreshFull()
        val axml = hostileDoc.bytes

        // Hostile entry name
        return createStandardZip(
            apkFile,
            listOf(
                "AndroidManifest.xml" to axml,
                "hostile\u001B[32m\u0000\u202Efile.txt" to "payload".toByteArray(),
                "classes.dex" to "dex payload".toByteArray()
            )
        )
    }

    @Test
    fun `test hostile package name component name and entry name never reach stdout unescaped`(@TempDir tempDir: Path) {
        val apkFile = createHostileApk(tempDir.resolve("hostile_test.apk").toFile())

        // Test in text mode
        val textResult = runCli(apkFile.absolutePath, "--format", "text")
        assertEquals(0, textResult.exitCode)
        assertFalse(textResult.stdout.contains("\u001B"), "Raw ESC byte must never reach text stdout")
        assertFalse(textResult.stdout.contains("\u0000"), "Raw NUL byte must never reach text stdout")
        assertFalse(textResult.stdout.contains("\u202E"), "Raw RLO must never reach text stdout")
        assertTrue(textResult.stdout.contains("\\u001b"), "Escaped ESC sequence must be visible")
        assertTrue(textResult.stdout.contains("\\u0000"), "Escaped NUL must be visible")
        assertTrue(textResult.stdout.contains("\\u202e"), "Escaped RLO must be visible")

        // Test in --dump-manifest mode
        val dumpResult = runCli(apkFile.absolutePath, "--dump-manifest")
        assertEquals(0, dumpResult.exitCode)
        assertFalse(dumpResult.stdout.contains("\u001B"), "Raw ESC byte must never reach --dump-manifest stdout")
        assertFalse(dumpResult.stdout.contains("\u0000"), "Raw NUL byte must never reach --dump-manifest stdout")
        assertFalse(dumpResult.stdout.contains("\u202E"), "Raw RLO must never reach --dump-manifest stdout")
        assertTrue(dumpResult.stdout.contains("\\u001b"), "Escaped ESC must be visible in --dump-manifest")
        assertTrue(dumpResult.stdout.contains("\\u202e"), "Escaped RLO must be visible in --dump-manifest")
    }

    @Test
    fun `test CLI JSON output with hostile characters is sanitized and still parses as JSON`(@TempDir tempDir: Path) {
        val apkFile = createHostileApk(tempDir.resolve("hostile_json_test.apk").toFile())
        val yaraRulesDir = tempDir.resolve("yara_rules").toFile().apply { mkdirs() }

        // Plain YAML/manifest scan on the hostile APK
        val plainJsonResult = runCli(apkFile.absolutePath, "--format", "json")
        assertEquals(0, plainJsonResult.exitCode, "stderr=${plainJsonResult.stderr}")
        assertFalse(plainJsonResult.stdout.contains("\u202E"), "Raw RLO must never reach JSON stdout")
        assertFalse(plainJsonResult.stdout.contains("\u001B"), "Raw ESC byte must never reach JSON stdout")
        val plainReport = SeparJson.compact.decodeFromString<ScanReport>(plainJsonResult.stdout.trim())
        val exportedFinding = plainReport.findings.firstOrNull { it.id == "vuln-exported-component-no-permission" }
        assertNotNull(exportedFinding, "Expected vuln-exported-component-no-permission finding")
        assertTrue(exportedFinding!!.evidence.contains("\\u202e"), "Finding evidence must preserve escaped RLO")
        assertTrue(exportedFinding.evidence.contains("\\u001b"), "Finding evidence must preserve escaped ESC")

        // Also test a YARA finding whose title/location carry raw U+202E and ESC to CLI JSON stdout sanitization
        val yaraJsonResult = runCliWithYaraFactory(
            {
                object : YaraScanner {
                    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
                        entries.toList()
                        return YaraRunResult.Completed(
                            matches = listOf(
                                RawYaraMatch(
                                    ruleId = "Hostile_Json_Probe",
                                    entryName = "assets/evil\u202E\u001B.bin",
                                    tags = emptyList(),
                                    meta = listOf(
                                        YaraMetaEntry("title", YaraMetaValue.StringValue("Hostile \u202E\u001B hit")),
                                        YaraMetaEntry("explanation", YaraMetaValue.StringValue("Synthetic marker. This is a reason to look, not a conclusion.")),
                                        YaraMetaEntry("severity", YaraMetaValue.StringValue("suspicious")),
                                        YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
                                    ),
                                    strings = listOf(RawPatternMatch("\$h", 0L, "probe\u202E\u001B"))
                                )
                            )
                        )
                    }
                }
            },
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath,
            "--format",
            "json"
        )
        assertEquals(0, yaraJsonResult.exitCode, "stderr=${yaraJsonResult.stderr}")
        assertFalse(yaraJsonResult.stdout.contains("\u202E"), "Raw RLO must be escaped in JSON stdout")
        assertFalse(yaraJsonResult.stdout.contains("\u001B"), "Raw ESC byte must be escaped in JSON stdout")
        val yaraReport = SeparJson.compact.decodeFromString<ScanReport>(yaraJsonResult.stdout.trim())
        val yaraFinding = yaraReport.findings.firstOrNull { it.id == "Hostile_Json_Probe" }
        assertNotNull(yaraFinding, "Expected Hostile_Json_Probe finding in decoded ScanReport")
        assertEquals("assets/evil\\u202e\\u001b.bin", yaraFinding!!.location)
        assertEquals("Hostile \\u202e\\u001b hit", yaraFinding.title)
        assertTrue(yaraFinding.evidence.contains("\\u202e"), "YARA finding evidence must contain escaped RLO")
        assertTrue(yaraFinding.evidence.contains("\\u001b"), "YARA finding evidence must contain escaped ESC")
        assertFalse(yaraFinding.evidence.contains("\u202E"), "YARA finding evidence must not contain raw RLO")
        assertFalse(yaraFinding.evidence.contains("\u001B"), "YARA finding evidence must not contain raw ESC")
    }

    @Test
    fun `test vuln-exported-component-no-permission finding line N points to component line in synthesized manifest`(@TempDir tempDir: Path) {
        val doc = ResXmlDocument()
        val manifest = doc.newElement("manifest")
        manifest.getOrCreateAttribute("package", 0).valueAsString = "com.example.linecheck"

        val usesSdk = manifest.newElement("uses-sdk")
        usesSdk.getOrCreateAttribute("android:minSdkVersion", 0).valueAsString = "21"
        usesSdk.getOrCreateAttribute("android:targetSdkVersion", 0).valueAsString = "30"

        val app = manifest.newElement("application")
        val targetAct = app.newElement("activity")
        targetAct.getOrCreateAttribute("android:name", 0).valueAsString = ".ExposedPaymentActivity"
        targetAct.getOrCreateAttribute("android:exported", 0).valueAsString = "true"

        doc.refreshFull()
        val axml = doc.bytes

        val apkFile = tempDir.resolve("line_check.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to axml))

        val jsonResult = runCli(apkFile.absolutePath, "--format", "json")
        assertEquals(0, jsonResult.exitCode)

        val report = SeparJson.compact.decodeFromString<ScanReport>(jsonResult.stdout.trim())
        val finding = report.findings.firstOrNull { it.id == "vuln-exported-component-no-permission" }
        assertNotNull(finding, "Expected vuln-exported-component-no-permission finding")

        assertTrue(finding!!.location.startsWith("AndroidManifest.xml:"))
        val lineNum = finding.location.substringAfter("AndroidManifest.xml:").toInt()

        val dumpResult = runCli(apkFile.absolutePath, "--dump-manifest")
        assertEquals(0, dumpResult.exitCode)

        val lines = dumpResult.stdout.lines()
        assertTrue(lineNum in 1..lines.size, "Line $lineNum must be within synthesized manifest line count ${lines.size}")
        val matchingLine = lines[lineNum - 1]
        assertTrue(
            matchingLine.contains("ExposedPaymentActivity"),
            "Line $lineNum ('$matchingLine') must contain component name 'ExposedPaymentActivity'"
        )
    }

    @Test
    fun `test exit codes 0 1 and 2`(@TempDir tempDir: Path) {
        val axml = buildGoldenAxml()
        val validApk = tempDir.resolve("valid.apk").toFile()
        createStandardZip(validApk, listOf("AndroidManifest.xml" to axml))

        // Exit Code 0: valid scan completed
        val res0 = runCli(validApk.absolutePath)
        assertEquals(0, res0.exitCode)

        // Exit Code 0: null-manifest path (manifest rules skipped; scan still succeeds)
        val nullManifestApk = tempDir.resolve("null_manifest.apk").toFile()
        createStandardZip(nullManifestApk, listOf("classes.dex" to "dex".toByteArray()))
        val resNullManifest = runCli(nullManifestApk.absolutePath)
        assertEquals(0, resNullManifest.exitCode)

        // Exit Code 1: unreadable input (file does not exist)
        val resMissing = runCli(tempDir.resolve("non_existent.apk").toFile().absolutePath)
        assertEquals(1, resMissing.exitCode)
        assertTrue(resMissing.stderr.contains("does not exist"))

        // Exit Code 1: not-a-ZIP input
        val notZipFile = tempDir.resolve("corrupt.apk").toFile()
        notZipFile.writeText("This is plain text and not a ZIP archive at all.")
        val resNotZip = runCli(notZipFile.absolutePath)
        assertEquals(1, resNotZip.exitCode)
        assertTrue(resNotZip.stderr.contains("Scan could not complete"))

        // Exit Code 1: truncated archive (< 30 bytes, cannot read even Local File Header)
        val truncatedFile = tempDir.resolve("truncated.apk").toFile()
        truncatedFile.writeBytes("PK\u0003\u0004truncated".toByteArray())
        val resTruncated = runCli(truncatedFile.absolutePath)
        assertEquals(1, resTruncated.exitCode)
        assertTrue(resTruncated.stderr.contains("Scan could not complete") || resTruncated.stderr.contains("Cannot read"))

        // Exit Code 1: --dump-manifest on APK with missing manifest
        val resDumpNoManifest = runCli(nullManifestApk.absolutePath, "--dump-manifest")
        assertEquals(1, resDumpNoManifest.exitCode)
        assertTrue(resDumpNoManifest.stderr.contains("could not be extracted or parsed"))

        // Exit Code 1: invalid rules directory
        val invalidRulesDir = tempDir.resolve("invalid_rules").toFile()
        invalidRulesDir.mkdirs()
        File(invalidRulesDir, "broken.yaml").writeText("schema_version: 2\nid: broken\n")
        val resInvalidRule = runCli(validApk.absolutePath, "--rules", invalidRulesDir.absolutePath)
        assertEquals(1, resInvalidRule.exitCode)
        assertTrue(resInvalidRule.stderr.contains("Error loading rules"))

        // Exit Code 2: usage error (--pretty without json)
        val resPrettyUsage = runCli(validApk.absolutePath, "--format", "text", "--pretty")
        assertEquals(2, resPrettyUsage.exitCode)
        assertTrue(resPrettyUsage.stderr.contains("--pretty is only valid with --format json"))

        // Exit Code 2: usage error (--dump-manifest with --format)
        val resDumpFormatUsage = runCli(validApk.absolutePath, "--dump-manifest", "--format", "json")
        assertEquals(2, resDumpFormatUsage.exitCode)
        assertTrue(resDumpFormatUsage.stderr.contains("--dump-manifest is mutually exclusive"))

        // Exit Code 2: usage error (missing apk path argument)
        val resNoArgs = runCli()
        assertEquals(2, resNoArgs.exitCode)
    }

    @Test
    fun `test text renderer format layout and honest uncertainty footer`(@TempDir tempDir: Path) {
        val axml = buildGoldenAxml()
        val apkFile = tempDir.resolve("layout_test.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to axml))

        val result = runCli(apkFile.absolutePath, "--format", "text")
        assertEquals(0, result.exitCode)

        assertTrue(result.stdout.contains("File: layout_test.apk"))
        assertTrue(result.stdout.contains("SHA-256:"))
        assertTrue(result.stdout.contains("Package: io.github.arshxm.separ.golden"))
        assertTrue(result.stdout.contains("--- Info ---"))
        assertTrue(result.stdout.contains("App has debugging turned on"))
        assertTrue(result.stdout.contains("Severity: Info | Confidence: High"))
        assertTrue(result.stdout.contains("Location: AndroidManifest.xml:"))
        assertTrue(result.stdout.contains("Author: Separ"))
        assertTrue(result.stdout.contains("Severity describes the rule, not the app."))

        // Clean APK with zero findings prints exact disclaimer
        val cleanDoc = ResXmlDocument()
        val cleanManifest = cleanDoc.newElement("manifest")
        cleanManifest.getOrCreateAttribute("package", 0).valueAsString = "io.github.arshxm.separ.clean"
        val cleanUsesSdk = cleanManifest.newElement("uses-sdk")
        cleanUsesSdk.getOrCreateAttribute("android:minSdkVersion", 0).valueAsString = "28"
        cleanUsesSdk.getOrCreateAttribute("android:targetSdkVersion", 0).valueAsString = "30"
        val cleanApp = cleanManifest.newElement("application")
        cleanApp.getOrCreateAttribute("android:allowBackup", 0).valueAsString = "false"
        cleanDoc.refreshFull()
        val cleanApk = tempDir.resolve("clean_app.apk").toFile()
        createStandardZip(cleanApk, listOf("AndroidManifest.xml" to cleanDoc.bytes))

        val cleanResult = runCli(cleanApk.absolutePath, "--format", "text")
        assertEquals(0, cleanResult.exitCode)
        assertTrue(
            cleanResult.stdout.contains("No rules matched. This does not mean the app is safe. Packed or encrypted code can hide from static rules.")
        )
    }

    @Test
    fun `test multi-rule trigger sample report output`(@TempDir tempDir: Path) {
        val doc = ResXmlDocument()
        val manifest = doc.newElement("manifest")
        manifest.getOrCreateAttribute("package", 0).valueAsString = "org.example.triage"
        manifest.getOrCreateAttribute("android:versionName", 0).valueAsString = "1.2.0"
        manifest.getOrCreateAttribute("android:versionCode", 0).valueAsString = "12"

        val usesSdk = manifest.newElement("uses-sdk")
        usesSdk.getOrCreateAttribute("android:minSdkVersion", 0).valueAsString = "21"
        usesSdk.getOrCreateAttribute("android:targetSdkVersion", 0).valueAsString = "26"

        val usesPerm = manifest.newElement("uses-permission")
        usesPerm.getOrCreateAttribute("android:name", 0).valueAsString = "android.permission.SYSTEM_ALERT_WINDOW"

        val app = manifest.newElement("application")
        app.getOrCreateAttribute("android:debuggable", 0).valueAsString = "true"
        app.getOrCreateAttribute("android:allowBackup", 0).valueAsString = "true"
        app.getOrCreateAttribute("android:usesCleartextTraffic", 0).valueAsString = "true"

        val srv = app.newElement("service")
        srv.getOrCreateAttribute("android:name", 0).valueAsString = ".AssistService"
        srv.getOrCreateAttribute("android:permission", 0).valueAsString = "android.permission.BIND_ACCESSIBILITY_SERVICE"

        val act = app.newElement("activity")
        act.getOrCreateAttribute("android:name", 0).valueAsString = ".ExposedShareActivity"
        act.getOrCreateAttribute("android:exported", 0).valueAsString = "true"

        doc.refreshFull()
        val axml = doc.bytes

        val apkFile = tempDir.resolve("sample_triage.apk").toFile()
        createStandardZip(
            apkFile,
            listOf(
                "AndroidManifest.xml" to axml,
                "classes.dex" to "synthetic dex bytecode".toByteArray()
            )
        )

        val textResult = runCli(apkFile.absolutePath, "--format", "text")
        assertEquals(0, textResult.exitCode)
        println("=== SAMPLE MULTI-RULE TEXT OUTPUT ===")
        println(textResult.stdout)

        val jsonResult = runCli(apkFile.absolutePath, "--format", "json", "--pretty")
        assertEquals(0, jsonResult.exitCode)
        println("=== SAMPLE MULTI-RULE JSON OUTPUT ===")
        println(jsonResult.stdout)
    }

    @Test
    fun `test CLI --yara-rules with injected fake emits findings in text and json with null timeout and threads`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("yara_cli.apk").toFile()
        createStandardZip(
            apkFile,
            listOf(
                "AndroidManifest.xml" to buildGoldenAxml(),
                "classes.dex" to "dex payload".toByteArray()
            )
        )
        val yaraRulesDir = tempDir.resolve("yara_rules").toFile().apply { mkdirs() }

        var capturedConfig: YrScannerConfig? = null
        val factory: (YrScannerConfig) -> YaraScanner = { cfg ->
            capturedConfig = cfg
            object : YaraScanner {
                override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
                    entries.toList()
                    return YaraRunResult.Completed(
                        matches = listOf(
                            RawYaraMatch(
                                ruleId = "Yara_Cli_Test_Rule",
                                entryName = "classes.dex",
                                tags = emptyList(),
                                meta = listOf(
                                    YaraMetaEntry("title", YaraMetaValue.StringValue("YARA probe hit")),
                                    YaraMetaEntry("explanation", YaraMetaValue.StringValue("Matched synthetic marker. This is a reason to look, not a conclusion.")),
                                    YaraMetaEntry("severity", YaraMetaValue.StringValue("suspicious")),
                                    YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
                                ),
                                strings = listOf(RawPatternMatch("\$p", 0L, "dex"))
                            )
                        )
                    )
                }
            }
        }

        val jsonRes = runCliWithYaraFactory(
            factory,
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath,
            "--format",
            "json"
        )
        assertEquals(0, jsonRes.exitCode, "stderr=${jsonRes.stderr}")
        assertNull(capturedConfig?.timeoutSeconds)
        assertNull(capturedConfig?.requestedThreads)
        val report = SeparJson.compact.decodeFromString<ScanReport>(jsonRes.stdout.trim())
        val yaraFinding = report.findings.firstOrNull { it.id == "Yara_Cli_Test_Rule" }
        assertNotNull(yaraFinding)
        assertEquals(Source.YARA, yaraFinding!!.source)

        val textRes = runCliWithYaraFactory(
            factory,
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath,
            "--format",
            "text"
        )
        assertEquals(0, textRes.exitCode)
        assertTrue(textRes.stdout.contains("YARA probe hit"))
        assertTrue(textRes.stdout.contains("classes.dex"))
    }

    @Test
    fun `test CLI --yr with missing path exits 1 naming the path`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("yr_missing.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to buildGoldenAxml()))
        val yaraRulesDir = tempDir.resolve("yara_rules").toFile().apply { mkdirs() }
        val missingYrPath = tempDir.resolve("nonexistent_yr.exe").toFile().absolutePath

        val res = runCli(
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath,
            "--yr",
            missingYrPath
        )
        assertEquals(1, res.exitCode)
        assertTrue(res.stderr.contains(missingYrPath), "stderr must name the missing --yr path: ${res.stderr}")
    }

    @Test
    fun `test CLI RulesRejected exits 1 naming rule file and line`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("yara_bad_rule.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to buildGoldenAxml()))
        val yaraRulesDir = tempDir.resolve("yara_rules").toFile().apply { mkdirs() }

        val res = runCliWithYaraFactory(
            {
                object : YaraScanner {
                    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
                        return YaraRunResult.RulesRejected(
                            message = "error[E001]: syntax error",
                            file = "broken_rule.yar",
                            line = 12
                        )
                    }
                }
            },
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath
        )

        assertEquals(1, res.exitCode)
        assertTrue(res.stderr.contains("broken_rule.yar"), "stderr must name rule file: ${res.stderr}")
        assertTrue(res.stderr.contains("12"), "stderr must name rule line: ${res.stderr}")
    }

    @Test
    fun `test CLI --yr without --yara-rules exits 2`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("yr_only.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to buildGoldenAxml()))

        val res = runCli(apkFile.absolutePath, "--yr", "yr")
        assertEquals(2, res.exitCode)
        assertTrue(res.stderr.contains("--yr requires --yara-rules"))
    }

    @Test
    fun `test CLI --dump-manifest with --yara-rules or --yr exits 2`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("dump_conflict.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to buildGoldenAxml()))
        val yaraRulesDir = tempDir.resolve("yara_rules").toFile().apply { mkdirs() }

        val resYaraRules = runCli(
            apkFile.absolutePath,
            "--dump-manifest",
            "--yara-rules",
            yaraRulesDir.absolutePath
        )
        assertEquals(2, resYaraRules.exitCode)
        assertTrue(resYaraRules.stderr.contains("--dump-manifest is mutually exclusive"))

        val resYr = runCli(
            apkFile.absolutePath,
            "--dump-manifest",
            "--yr",
            "yr"
        )
        assertEquals(2, resYr.exitCode)
        assertTrue(resYr.stderr.contains("--dump-manifest is mutually exclusive"))
    }

    @Test
    fun `test CLI yr absent without --yr emits yara-unavailable finding and exits 0`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("yr_absent.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to buildGoldenAxml()))
        val yaraRulesDir = tempDir.resolve("yara_rules").toFile().apply { mkdirs() }

        val res = runCliWithYaraFactory(
            {
                object : YaraScanner {
                    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
                        return YaraRunResult.Unavailable("Cannot run program \"yr\"")
                    }
                }
            },
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath,
            "--format",
            "json"
        )

        assertEquals(0, res.exitCode, "stderr=${res.stderr}")
        val report = SeparJson.compact.decodeFromString<ScanReport>(res.stdout.trim())
        assertTrue(report.findings.any { it.id == "yara-unavailable" })
    }

    @Test
    fun `test CLI IncompatibleVersion and Failed exit 1 with sanitized stderr`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("yr_fail_outcomes.apk").toFile()
        createStandardZip(apkFile, listOf("AndroidManifest.xml" to buildGoldenAxml()))
        val yaraRulesDir = tempDir.resolve("yara_rules").toFile().apply { mkdirs() }

        val resIncompatible = runCliWithYaraFactory(
            {
                object : YaraScanner {
                    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult =
                        YaraRunResult.IncompatibleVersion("1.22.0", "1.23.0")
                }
            },
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath
        )
        assertEquals(1, resIncompatible.exitCode)
        assertTrue(resIncompatible.stderr.contains("1.22.0"))
        assertTrue(resIncompatible.stderr.contains("1.23.0"))

        val resFailed = runCliWithYaraFactory(
            {
                object : YaraScanner {
                    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult =
                        YaraRunResult.Failed("YARA scan failed", "exitCode=1")
                }
            },
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath
        )
        assertEquals(1, resFailed.exitCode)
        assertTrue(resFailed.stderr.contains("YARA scan failed"))
    }

    @Test
    fun `test CLI text and json output renders Author when present and omits Author when null`(@TempDir tempDir: Path) {
        val apkFile = tempDir.resolve("author_cli.apk").toFile()
        createStandardZip(
            apkFile,
            listOf(
                "AndroidManifest.xml" to buildGoldenAxml(),
                "classes.dex" to "dex payload".toByteArray()
            )
        )
        val yaraRulesDir = tempDir.resolve("yara_rules").toFile().apply { mkdirs() }

        val factoryWithMixedAuthors: (YrScannerConfig) -> YaraScanner = {
            object : YaraScanner {
                override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
                    entries.toList()
                    return YaraRunResult.Completed(
                        matches = listOf(
                            RawYaraMatch(
                                ruleId = "Yara_With_Author",
                                entryName = "classes.dex",
                                tags = emptyList(),
                                meta = listOf(
                                    YaraMetaEntry("author", YaraMetaValue.StringValue("Rule Researcher")),
                                    YaraMetaEntry("title", YaraMetaValue.StringValue("Authored YARA hit")),
                                    YaraMetaEntry("explanation", YaraMetaValue.StringValue("Explained.")),
                                    YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                                    YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
                                ),
                                strings = emptyList()
                            ),
                            RawYaraMatch(
                                ruleId = "Yara_No_Author",
                                entryName = "classes.dex",
                                tags = emptyList(),
                                meta = listOf(
                                    YaraMetaEntry("title", YaraMetaValue.StringValue("Unauthored YARA hit")),
                                    YaraMetaEntry("explanation", YaraMetaValue.StringValue("Explained.")),
                                    YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                                    YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
                                ),
                                strings = emptyList()
                            )
                        )
                    )
                }
            }
        }

        // JSON includes "author" on all findings (non-null and null)
        val jsonRes = runCliWithYaraFactory(
            factoryWithMixedAuthors,
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath,
            "--format",
            "json"
        )
        assertEquals(0, jsonRes.exitCode, "stderr=${jsonRes.stderr}")
        assertTrue(jsonRes.stdout.contains("\"author\":\"Separ\""))
        assertTrue(jsonRes.stdout.contains("\"author\":\"Rule Researcher\""))
        assertTrue(jsonRes.stdout.contains("\"author\":null"))

        // Text mode shows Author: for authored findings and omits Author: for unauthored findings
        val textRes = runCliWithYaraFactory(
            factoryWithMixedAuthors,
            apkFile.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath,
            "--format",
            "text"
        )
        assertEquals(0, textRes.exitCode)
        assertTrue(textRes.stdout.contains("Author: Rule Researcher"))
        assertTrue(textRes.stdout.contains("Author: Separ"))

        // Isolate the Unauthored YARA hit block and verify no Author: line is printed in it
        val unauthoredBlock = textRes.stdout.substringAfter("Unauthored YARA hit").substringBefore("\n\n")
        assertFalse(unauthoredBlock.contains("Author:"), "Author line must be omitted when author is null: $unauthoredBlock")

        // Synthetic yara-unavailable (author == null) also omits Author: in text mode when no YAML findings trigger
        val cleanDoc = ResXmlDocument()
        val cleanManifest = cleanDoc.newElement("manifest")
        cleanManifest.getOrCreateAttribute("package", 0).valueAsString = "io.github.arshxm.separ.clean"
        val cleanUsesSdk = cleanManifest.newElement("uses-sdk")
        cleanUsesSdk.getOrCreateAttribute("android:minSdkVersion", 0).valueAsString = "28"
        cleanUsesSdk.getOrCreateAttribute("android:targetSdkVersion", 0).valueAsString = "30"
        val cleanApp = cleanManifest.newElement("application")
        cleanApp.getOrCreateAttribute("android:allowBackup", 0).valueAsString = "false"
        cleanDoc.refreshFull()
        val cleanApk = tempDir.resolve("clean_unavail.apk").toFile()
        createStandardZip(cleanApk, listOf("AndroidManifest.xml" to cleanDoc.bytes))

        val unavailTextRes = runCliWithYaraFactory(
            {
                object : YaraScanner {
                    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult =
                        YaraRunResult.Unavailable("yr missing")
                }
            },
            cleanApk.absolutePath,
            "--yara-rules",
            yaraRulesDir.absolutePath,
            "--format",
            "text"
        )
        assertEquals(0, unavailTextRes.exitCode)
        assertTrue(unavailTextRes.stdout.contains("YARA rules did not run"))
        assertFalse(unavailTextRes.stdout.contains("Author:"))
    }
}

