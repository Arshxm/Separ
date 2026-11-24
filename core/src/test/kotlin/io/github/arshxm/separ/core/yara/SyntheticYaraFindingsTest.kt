package io.github.arshxm.separ.core.yara

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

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
}
