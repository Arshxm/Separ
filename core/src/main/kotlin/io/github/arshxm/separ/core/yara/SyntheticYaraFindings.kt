package io.github.arshxm.separ.core.yara

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.util.EvidenceSanitizer

object SyntheticYaraFindings {

    private const val MAX_DISPLAYED_ENTRIES = 5

    // Draft wording from ADR 0017 section 5 (unapproved)
    const val YARA_UNAVAILABLE_EXPLANATION =
        "The pattern-matching engine was not available, so YARA rules were not checked. Results cover the manifest, signing and archive checks only."

    // Draft wording from ADR 0017 section 5 (unapproved)
    const val YARA_TIMEOUT_EXPLANATION =
        "The pattern-matching scan exceeded its allocated time limit and stopped while scanning. Subsequent archive entries may not have been scanned. This is a reason to look, not a conclusion."

    // Draft wording (Reviewer recommendation, not a decision)
    const val YARA_UNSCANNED_EXPLANATION =
        "YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion."

    /**
     * Builds the synthetic finding emitted when the YARA pattern-matching engine is not available.
     * Defined in ADR 0017 section 5 lines 925-935.
     */
    fun buildUnavailableFinding(
        evidence: String = "YARA engine ('yr') was not found on PATH or via --yr"
    ): Finding {
        return Finding(
            id = "yara-unavailable",
            title = "YARA rules did not run",
            source = Source.HEURISTIC,
            severity = Severity.INFO,
            confidence = Confidence.MEDIUM,
            location = "",
            evidence = EvidenceSanitizer.sanitizeSingleLine(evidence),
            explanation = YARA_UNAVAILABLE_EXPLANATION,
            references = emptyList()
        )
    }

    /**
     * Builds the synthetic finding emitted when a YARA scan times out.
     * Defined in ADR 0017 section 4 lines 860-870 and section 5 lines 937-947.
     *
     * Timeout location rule:
     * [location] is set to the interrupted entry name ONLY IF exactly one entry was named on stderr
     * AND single-threaded execution was explicitly requested ([requestedThreads] == 1).
     * In all other cases (multiple entries, zero entries, or [requestedThreads] != 1 including null),
     * [location] is set to "" (empty string).
     */
    fun buildTimeoutFinding(
        elapsedSeconds: Int,
        namedEntries: List<String>,
        requestedThreads: Int?
    ): Finding {
        val location = if (namedEntries.size == 1 && requestedThreads == 1) {
            EvidenceSanitizer.sanitizeSingleLine(namedEntries.first())
        } else {
            ""
        }

        val evidence = if (namedEntries.isEmpty()) {
            "Scan timed out within the time limit of about $elapsedSeconds seconds; no entries named on stderr; matches before timeout retained."
        } else {
            val cappedEntries = namedEntries.take(MAX_DISPLAYED_ENTRIES)
                .map { EvidenceSanitizer.sanitizeSingleLine(it) }
            val entriesStr = if (namedEntries.size > MAX_DISPLAYED_ENTRIES) {
                cappedEntries.joinToString(", ") + ", ..."
            } else {
                cappedEntries.joinToString(", ")
            }
            "Scan timed out within the time limit of about $elapsedSeconds seconds; at least: $entriesStr; matches before timeout retained."
        }

        return Finding(
            id = "yara-scan-timeout",
            title = "YARA scan timed out",
            source = Source.HEURISTIC,
            severity = Severity.INFO,
            confidence = Confidence.MEDIUM,
            location = location,
            evidence = evidence,
            explanation = YARA_TIMEOUT_EXPLANATION,
            references = emptyList()
        )
    }

    /**
     * Builds the synthetic finding emitted when one or more eligible entries could not be scanned
     * by YARA rules (ADR 0017 Step 2e Part B item 4, draft wording).
     */
    fun buildUnscannedEntriesFinding(unscannedEntries: List<String>): Finding {
        require(unscannedEntries.isNotEmpty()) { "unscannedEntries must not be empty" }

        val uniqueSortedSanitized = unscannedEntries
            .distinct()
            .sorted()
            .map { EvidenceSanitizer.sanitizeSingleLine(it) }

        val total = uniqueSortedSanitized.size
        val evidence = when {
            total == 1 -> "1 unscanned file: ${uniqueSortedSanitized.first()}"
            total <= MAX_DISPLAYED_ENTRIES -> "$total unscanned files: ${uniqueSortedSanitized.joinToString(", ")}"
            else -> {
                val displayed = uniqueSortedSanitized.take(MAX_DISPLAYED_ENTRIES).joinToString(", ")
                val remaining = total - MAX_DISPLAYED_ENTRIES
                "$total unscanned files: $displayed, and $remaining more"
            }
        }

        return Finding(
            id = "yara-unscanned-entries",
            title = "Some files were not checked by YARA rules",
            source = Source.HEURISTIC,
            severity = Severity.INFO,
            confidence = Confidence.MEDIUM,
            location = "",
            evidence = evidence,
            explanation = YARA_UNSCANNED_EXPLANATION,
            references = emptyList()
        )
    }
}
