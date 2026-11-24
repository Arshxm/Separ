package io.github.arshxm.separ.core.yara

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream

class FakeYaraScannerTest {

    @Test
    fun `test fake scanner returns canned completed result`() {
        val canned = YaraRunResult.Completed(
            matches = listOf(
                RawYaraMatch(
                    ruleId = "Rule1",
                    entryName = "classes.dex",
                    tags = listOf("tag1"),
                    meta = listOf(YaraMetaEntry("severity", YaraMetaValue.StringValue("info"))),
                    strings = emptyList()
                )
            ),
            unscannedEntries = emptyList()
        )
        val scanner = FakeYaraScanner(canned)

        val entries = sequenceOf(
            YaraEntrySource("classes.dex") { ByteArrayInputStream("content".toByteArray()) }
        )
        val result = scanner.scan(entries)

        assertEquals(1, scanner.scanCount)
        assertEquals(1, scanner.lastScannedEntries.size)
        assertEquals("classes.dex", scanner.lastScannedEntries[0].name)
        assertTrue(result is YaraRunResult.Completed)
        assertEquals(1, (result as YaraRunResult.Completed).matches.size)
        assertEquals("Rule1", result.matches[0].ruleId)
    }

    @Test
    fun `test fake scanner returns canned unavailable result`() {
        val scanner = FakeYaraScanner(YaraRunResult.Unavailable("Executable not found"))
        val result = scanner.scan(emptySequence())

        assertTrue(result is YaraRunResult.Unavailable)
        assertEquals("Executable not found", (result as YaraRunResult.Unavailable).reason)
    }
}
