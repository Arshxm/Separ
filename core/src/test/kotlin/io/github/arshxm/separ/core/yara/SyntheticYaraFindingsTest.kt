package io.github.arshxm.separ.core.yara

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class SyntheticYaraFindingsTest {

    @Test
    fun `test synthetic yara-unavailable finding exact text and fields`() {
        val finding = SyntheticYaraFindings.buildUnavailableFinding()

        assertEquals("yara-unavailable", finding.id)
        assertEquals("YARA rules did not run", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location)
        assertEquals("YARA engine ('yr') was not found on PATH or via --yr", finding.evidence)
        assertEquals(
            "The pattern-matching engine was not available, so YARA rules were not checked. Results cover the manifest, signing and archive checks only.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
        assertNull(finding.author)
    }

    @Test
    fun `test synthetic yara-scan-timeout location with 1 named entry and requestedThreads 1`() {
        val finding = SyntheticYaraFindings.buildTimeoutFinding(
            elapsedSeconds = 30,
            namedEntries = listOf("classes2.dex"),
            requestedThreads = 1
        )

        assertEquals("yara-scan-timeout", finding.id)
        assertEquals("YARA scan timed out", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("classes2.dex", finding.location)
        assertEquals(
            "Scan timed out within the time limit of about 30 seconds; at least: classes2.dex; matches before timeout retained.",
            finding.evidence
        )
        assertEquals(
            "The pattern-matching scan exceeded its allocated time limit and stopped while scanning. Subsequent archive entries may not have been scanned. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
        assertNull(finding.author)
    }

    @Test
    fun `test synthetic yara-scan-timeout location with 1 named entry and null requestedThreads`() {
        val finding = SyntheticYaraFindings.buildTimeoutFinding(
            elapsedSeconds = 30,
            namedEntries = listOf("classes2.dex"),
            requestedThreads = null
        )

        assertEquals("yara-scan-timeout", finding.id)
        assertEquals("YARA scan timed out", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location, "Location must be empty string when requestedThreads is null (default pool)")
        assertEquals(
            "Scan timed out within the time limit of about 30 seconds; at least: classes2.dex; matches before timeout retained.",
            finding.evidence
        )
        assertEquals(
            "The pattern-matching scan exceeded its allocated time limit and stopped while scanning. Subsequent archive entries may not have been scanned. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
    }

    @Test
    fun `test synthetic yara-scan-timeout location with 0 named entries`() {
        val finding = SyntheticYaraFindings.buildTimeoutFinding(
            elapsedSeconds = 15,
            namedEntries = emptyList(),
            requestedThreads = 1
        )

        assertEquals("yara-scan-timeout", finding.id)
        assertEquals("YARA scan timed out", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location, "Location must be empty string when 0 entries named")
        assertEquals(
            "Scan timed out within the time limit of about 15 seconds; no entries named on stderr; matches before timeout retained.",
            finding.evidence
        )
        assertEquals(
            "The pattern-matching scan exceeded its allocated time limit and stopped while scanning. Subsequent archive entries may not have been scanned. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
    }

    @Test
    fun `test synthetic yara-scan-timeout location with 2 named entries`() {
        val finding = SyntheticYaraFindings.buildTimeoutFinding(
            elapsedSeconds = 30,
            namedEntries = listOf("classes.dex", "classes2.dex"),
            requestedThreads = 1
        )

        assertEquals("yara-scan-timeout", finding.id)
        assertEquals("YARA scan timed out", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location, "Location must be empty string when multiple entries named")
        assertEquals(
            "Scan timed out within the time limit of about 30 seconds; at least: classes.dex, classes2.dex; matches before timeout retained.",
            finding.evidence
        )
        assertEquals(
            "The pattern-matching scan exceeded its allocated time limit and stopped while scanning. Subsequent archive entries may not have been scanned. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
    }

    @Test
    fun `test synthetic yara-scan-timeout evidence capping at 5 named entries`() {
        val entries = listOf("e1.bin", "e2.bin", "e3.bin", "e4.bin", "e5.bin", "e6.bin", "e7.bin")
        val finding = SyntheticYaraFindings.buildTimeoutFinding(
            elapsedSeconds = 45,
            namedEntries = entries,
            requestedThreads = 2
        )

        assertEquals("", finding.location)
        assertEquals(
            "Scan timed out within the time limit of about 45 seconds; at least: e1.bin, e2.bin, e3.bin, e4.bin, e5.bin, ...; matches before timeout retained.",
            finding.evidence
        )
    }

    @Test
    fun `test buildUnscannedEntriesFinding rejects empty list`() {
        assertThrows<IllegalArgumentException> {
            SyntheticYaraFindings.buildUnscannedEntriesFinding(emptyList())
        }
    }

    @Test
    fun `test buildUnscannedEntriesFinding singular 1 entry asserts all fields`() {
        val finding = SyntheticYaraFindings.buildUnscannedEntriesFinding(listOf("classes2.dex"))

        assertEquals("yara-unscanned-entries", finding.id)
        assertEquals("Some files were not checked by YARA rules", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location)
        assertEquals("1 unscanned file: classes2.dex", finding.evidence)
        assertEquals(
            "YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
        assertNull(finding.author)
    }

    @Test
    fun `test buildUnscannedEntriesFinding 5 entries exact cap without and N more`() {
        val finding = SyntheticYaraFindings.buildUnscannedEntriesFinding(
            listOf("e5.dex", "e2.dex", "e4.dex", "e1.dex", "e3.dex")
        )

        assertEquals("yara-unscanned-entries", finding.id)
        assertEquals("Some files were not checked by YARA rules", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location)
        assertEquals("5 unscanned files: e1.dex, e2.dex, e3.dex, e4.dex, e5.dex", finding.evidence)
        assertFalse(finding.evidence.contains("more"))
        assertEquals(
            "YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
    }

    @Test
    fun `test buildUnscannedEntriesFinding 6 plus entries capped at 5 with deterministic order`() {
        val finding = SyntheticYaraFindings.buildUnscannedEntriesFinding(
            listOf("g.dex", "b.dex", "f.dex", "a.dex", "e.dex", "c.dex", "d.dex")
        )

        assertEquals("yara-unscanned-entries", finding.id)
        assertEquals("Some files were not checked by YARA rules", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location)
        assertEquals("7 unscanned files: a.dex, b.dex, c.dex, d.dex, e.dex, and 2 more", finding.evidence)
        assertEquals(
            "YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
    }

    @Test
    fun `test buildUnscannedEntriesFinding deduplicates entries before counting and sorting`() {
        val finding = SyntheticYaraFindings.buildUnscannedEntriesFinding(
            listOf("b.dex", "a.dex", "b.dex", "a.dex", "c.dex")
        )

        assertEquals("yara-unscanned-entries", finding.id)
        assertEquals("Some files were not checked by YARA rules", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location)
        assertEquals("3 unscanned files: a.dex, b.dex, c.dex", finding.evidence)
        assertEquals(
            "YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
    }

    @Test
    fun `test buildUnscannedEntriesFinding sanitizes hostile entry names with ESC bidi and newlines`() {
        val finding = SyntheticYaraFindings.buildUnscannedEntriesFinding(
            listOf("assets/evil\u001B[31m\u202E\n\r.bin")
        )

        assertEquals("yara-unscanned-entries", finding.id)
        assertEquals("Some files were not checked by YARA rules", finding.title)
        assertEquals(Source.HEURISTIC, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertEquals("", finding.location)
        assertEquals("1 unscanned file: assets/evil\\u001b[31m\\u202e\\n\\r.bin", finding.evidence)
        assertEquals(
            "YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion.",
            finding.explanation
        )
        assertTrue(finding.references.isEmpty())
    }

    @Test
    fun `test buildTimeoutFinding sanitizes hostile entry names in location and evidence`() {
        val singleHostile = SyntheticYaraFindings.buildTimeoutFinding(
            elapsedSeconds = 12,
            namedEntries = listOf("classes\u001B[31m\u202E\n\r.dex"),
            requestedThreads = 1
        )

        assertEquals("classes\\u001b[31m\\u202e\\n\\r.dex", singleHostile.location)
        assertEquals(
            "Scan timed out within the time limit of about 12 seconds; at least: classes\\u001b[31m\\u202e\\n\\r.dex; matches before timeout retained.",
            singleHostile.evidence
        )

        val multiHostile = SyntheticYaraFindings.buildTimeoutFinding(
            elapsedSeconds = 20,
            namedEntries = listOf("a\u001B.dex", "b\u202E\r\n.dex"),
            requestedThreads = 2
        )

        assertEquals("", multiHostile.location)
        assertEquals(
            "Scan timed out within the time limit of about 20 seconds; at least: a\\u001b.dex, b\\u202e\\r\\n.dex; matches before timeout retained.",
            multiHostile.evidence
        )
    }

    @Test
    fun `test buildUnavailableFinding sanitizes hostile reason in evidence`() {
        val finding = SyntheticYaraFindings.buildUnavailableFinding(
            evidence = "Failed \u001B[31m\u202E\n\rreason"
        )

        assertEquals("yara-unavailable", finding.id)
        assertEquals("", finding.location)
        assertEquals("Failed \\u001b[31m\\u202e\\n\\rreason", finding.evidence)
    }
}
