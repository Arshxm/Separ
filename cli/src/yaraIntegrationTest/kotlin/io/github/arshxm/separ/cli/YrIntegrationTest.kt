package io.github.arshxm.separ.cli

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Integration test verifying end-to-end execution against a live `yr` 1.23.0 binary on PATH.
 * Decoupled from default `test`; run explicitly via `.\gradlew.bat yaraIntegrationTest`.
 */
class YrIntegrationTest {

    private fun requireYr1230OnPath() {
        val process = try {
            ProcessBuilder("yr", "--version").redirectErrorStream(true).start()
        } catch (e: IOException) {
            assumeTrue(false, "Skipping yaraIntegrationTest: 'yr' binary not found on PATH (${e.message}).")
            return
        }

        val finished = process.waitFor(10, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
            assumeTrue(false, "Skipping yaraIntegrationTest: 'yr --version' timed out.")
            return
        }

        val output = process.inputStream.bufferedReader(StandardCharsets.UTF_8).readText().trim()
        assumeTrue(
            process.exitValue() == 0 && output == "yara-x-cli 1.23.0",
            "Skipping yaraIntegrationTest: expected 'yara-x-cli 1.23.0', got exit=${process.exitValue()} output='$output'."
        )
    }

    @Test
    fun `test CLI end-to-end YARA scan against synthetic dex fixture with yr 1_23_0`(@TempDir tempDir: Path) {
        requireYr1230OnPath()

        val yaraRulesDir = tempDir.resolve("yara_rules")
        Files.createDirectories(yaraRulesDir)
        val ruleFile = yaraRulesDir.resolve("synthetic_probe.yar")
        Files.writeString(
            ruleFile,
            """
            rule Synthetic_Dex_Probe {
                meta:
                    author = "Separ Test"
                    date = "2026-11-28"
                    title = "Synthetic probe matched"
                    description = "Matches synthetic test marker bytes"
                    explanation = "Synthetic test rule matched probe bytes. This is a reason to look, not a conclusion."
                    severity = "info"
                    confidence = "high"
                strings:
                    ${'$'}marker = "SeparSyntheticDexProbeV1" ascii
                condition:
                    uint32(0) == 0x0A786564 and ${'$'}marker
            }
            """.trimIndent() + "\n",
            StandardCharsets.UTF_8
        )

        // Tiny synthetic DEX-like byte piece ("dex\n035\0" header magic + marker)
        val syntheticDex = "dex\n035\u0000SeparSyntheticDexProbeV1".toByteArray(StandardCharsets.UTF_8)
        val apkFile = tempDir.resolve("synthetic_probe.apk").toFile()
        createZip(apkFile, listOf("classes.dex" to syntheticDex))

        val outBytes = ByteArrayOutputStream()
        val errBytes = ByteArrayOutputStream()
        val exitCode = executeCli(
            arrayOf(apkFile.absolutePath, "--yara-rules", yaraRulesDir.toString(), "--format", "json"),
            PrintStream(outBytes, true, StandardCharsets.UTF_8),
            PrintStream(errBytes, true, StandardCharsets.UTF_8)
        )

        val stdout = outBytes.toString(StandardCharsets.UTF_8)
        val stderr = errBytes.toString(StandardCharsets.UTF_8)
        assertEquals(0, exitCode, "CLI scan should exit 0. stderr=$stderr")

        val diag = "stdout=$stdout stderr=$stderr"
        val report = SeparJson.compact.decodeFromString<ScanReport>(stdout.trim())
        val finding = report.findings.firstOrNull { it.id == "Synthetic_Dex_Probe" }
        assertNotNull(finding, "Expected Synthetic_Dex_Probe finding in report. $diag")
        assertEquals(Source.YARA, finding!!.source, "Unexpected source. $diag")
        assertEquals(Severity.INFO, finding.severity, "Unexpected severity. $diag")
        assertEquals(Confidence.HIGH, finding.confidence, "Unexpected confidence. $diag")
        assertEquals("Synthetic probe matched", finding.title, "Unexpected title. $diag")
        assertEquals(
            "Synthetic test rule matched probe bytes. This is a reason to look, not a conclusion.",
            finding.explanation,
            "Unexpected explanation. $diag"
        )
        assertEquals("classes.dex", finding.location, "Unexpected location. $diag")
        assertTrue(finding.evidence.contains("SeparSyntheticDexProbeV1"), "Expected marker in evidence. $diag")
    }

    private fun createZip(file: File, entries: List<Pair<String, ByteArray>>) {
        ZipOutputStream(file.outputStream()).use { zos ->
            for ((name, data) in entries) {
                val entry = ZipEntry(name).apply {
                    time = 1700000000000L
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
    }
}
