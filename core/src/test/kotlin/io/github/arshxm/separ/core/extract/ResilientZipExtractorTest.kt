package io.github.arshxm.separ.core.extract

import io.github.arshxm.separ.core.fixtures.SyntheticEntry
import io.github.arshxm.separ.core.fixtures.ZipFixtureBuilder
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.charset.StandardCharsets

class ResilientZipExtractorTest {

    @Test
    fun `test standard benign archive extraction`() {
        val zipBytes = ZipFixtureBuilder.createStandardZip(
            listOf(
                "AndroidManifest.xml" to "manifest data".toByteArray(StandardCharsets.UTF_8),
                "classes.dex" to "dex bytecode".toByteArray(StandardCharsets.UTF_8),
                "assets/config.json" to "{}".toByteArray(StandardCharsets.UTF_8)
            )
        )

        val result = ResilientZipExtractor.extract(zipBytes)
        assertEquals(3, result.entries.size)
        assertEquals("manifest data", result.getEntryData("AndroidManifest.xml")?.let { String(it) })
        assertEquals("dex bytecode", result.getEntryData("classes.dex")?.let { String(it) })
        assertEquals(0, result.unreadableEntries.size)
        assertEquals(0, result.anomalies.size)
    }

    @Test
    fun `test local-central header mismatch tolerance`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(
                SyntheticEntry(
                    name = "AndroidManifest.xml",
                    data = "real manifest payload".toByteArray(StandardCharsets.UTF_8),
                    lfhNameOverride = "mismatched_header.bin"
                )
            )
        )

        val result = ResilientZipExtractor.extract(zipBytes)
        assertNotNull(result.getEntry("AndroidManifest.xml"))
        assertEquals("real manifest payload", String(result.getEntryData("AndroidManifest.xml")!!))
        assertTrue(result.anomalies.any { it is ExtractionAnomaly.HeaderMismatch })
    }

    @Test
    fun `test fake-encrypted stored entry extraction`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(
                SyntheticEntry(
                    name = "classes.dex",
                    data = "dex payload with fake encryption".toByteArray(StandardCharsets.UTF_8),
                    compressed = false,
                    fakeEncrypted = true
                )
            )
        )

        val result = ResilientZipExtractor.extract(zipBytes)
        assertNotNull(result.getEntry("classes.dex"))
        assertEquals("dex payload with fake encryption", String(result.getEntryData("classes.dex")!!))
        assertTrue(result.anomalies.any { it is ExtractionAnomaly.FakeEncryption })
    }

    @Test
    fun `test truncated central directory fallback to local headers`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            entries = listOf(
                SyntheticEntry(
                    name = "AndroidManifest.xml",
                    data = "manifest bytes".toByteArray(StandardCharsets.UTF_8),
                    compressed = false
                ),
                SyntheticEntry(
                    name = "classes.dex",
                    data = "dex bytes".toByteArray(StandardCharsets.UTF_8),
                    compressed = false
                )
            ),
            truncateCentralDirectoryBytes = 40
        )

        val result = ResilientZipExtractor.extract(zipBytes)
        assertNotNull(result.getEntry("AndroidManifest.xml"))
        assertNotNull(result.getEntry("classes.dex"))
        assertTrue(result.warnings.any { it.contains("sequential local header scan") })
    }

    @Test
    fun `test duplicate central directory entries keeps both`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            entries = listOf(
                SyntheticEntry(
                    name = "classes.dex",
                    data = "first dex data".toByteArray(StandardCharsets.UTF_8)
                )
            ),
            duplicateCentralEntries = true
        )

        val result = ResilientZipExtractor.extract(zipBytes)
        // Ambiguity recorded as structured anomaly
        assertTrue(result.anomalies.any { it is ExtractionAnomaly.DuplicateEntry })
        // Both entries kept
        val dexList = result.entriesByName["classes.dex"]
        assertNotNull(dexList)
        assertEquals(2, dexList!!.size)
    }

    @Test
    fun `test path traversal rejection`() {
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            entries = listOf(
                SyntheticEntry(
                    name = "../../etc/shadow",
                    data = "malicious payload".toByteArray(StandardCharsets.UTF_8)
                ),
                SyntheticEntry(
                    name = "classes.dex",
                    data = "safe dex payload".toByteArray(StandardCharsets.UTF_8)
                )
            )
        )

        val result = ResilientZipExtractor.extract(zipBytes)
        assertNull(result.getEntry("../../etc/shadow"))
        assertNotNull(result.getEntry("classes.dex"))
        assertTrue(result.anomalies.any { it is ExtractionAnomaly.PathTraversal })
        assertTrue(result.unreadableEntries.any { it.reason.contains("Path traversal detected") })
    }

    @Test
    fun `test zip-bomb limits on entry count`() {
        val entries = (1..50).map { i ->
            "entry_$i.bin" to "content $i".toByteArray()
        }
        val zipBytes = ZipFixtureBuilder.createStandardZip(entries)

        val tightLimits = ExtractionLimits(maxEntryCount = 10)
        val result = ResilientZipExtractor.extract(zipBytes, tightLimits)

        assertEquals(10, result.entries.size)
        assertTrue(result.warnings.any { it.contains("max entry count") })
    }

    @Test
    fun `test zip-bomb limits on per-entry uncompressed size`() {
        val largeData = ByteArray(5000) { 0x41 }
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(
                SyntheticEntry(
                    name = "large.bin",
                    data = largeData,
                    compressed = false
                )
            )
        )

        val tightLimits = ExtractionLimits(maxPerEntryBytes = 1000)
        val result = ResilientZipExtractor.extract(zipBytes, tightLimits)

        assertNull(result.getEntry("large.bin"))
        assertTrue(result.unreadableEntries.any { it.reason.contains("exceeds limit") })
    }

    @Test
    fun `test zip-bomb high compression ratio records anomaly and keeps entry`() {
        val repetitive = ByteArray(10000) { 'A'.code.toByte() }
        val zipBytes = ZipFixtureBuilder.buildCustomZip(
            listOf(
                SyntheticEntry(
                    name = "bomb.bin",
                    data = repetitive,
                    compressed = true
                )
            )
        )

        val lowRatioLimit = ExtractionLimits(maxCompressionRatio = 10.0)
        val result = ResilientZipExtractor.extract(zipBytes, lowRatioLimit)

        // As per tweak: record warning/anomaly, but keep the entry
        assertNotNull(result.getEntry("bomb.bin"))
        assertTrue(result.anomalies.any { it is ExtractionAnomaly.CompressionRatioExceeded })
        assertTrue(result.warnings.any { it.contains("High compression ratio") })
    }

    @Test
    fun `test non-existent file returns unreadable entry rather than throwing`() {
        val nonExistent = File("non_existent_archive_file.apk")
        val result = ResilientZipExtractor.extract(nonExistent)
        assertEquals(0, result.entries.size)
        assertEquals(1, result.unreadableEntries.size)
        assertTrue(result.unreadableEntries[0].reason.contains("does not exist"))
    }
}
