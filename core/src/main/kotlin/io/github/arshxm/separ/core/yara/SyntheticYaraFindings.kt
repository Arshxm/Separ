package io.github.arshxm.separ.core.yara

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source

object SyntheticYaraFindings {

    // Draft wording from ADR 0017 section 5 (unapproved)
    const val YARA_UNAVAILABLE_EXPLANATION =
        "The pattern-matching engine was not available, so YARA rules were not checked. Results cover the manifest, signing and archive checks only."

    // Draft wording from ADR 0017 section 5 (unapproved)
    const val YARA_TIMEOUT_EXPLANATION =
        "The pattern-matching scan exceeded its allocated time limit and stopped while scanning. Subsequent archive entries may not have been scanned. This is a reason to look, not a conclusion."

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
            evidence = evidence,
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
            namedEntries.first()
        } else {
            ""
        }

        val evidence = if (namedEntries.isEmpty()) {
            "Scan timed out within the time limit of about $elapsedSeconds seconds; no entries named on stderr; matches before timeout retained."
        } else {
            val cappedEntries = namedEntries.take(5)
            val entriesStr = if (namedEntries.size > 5) {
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
}
