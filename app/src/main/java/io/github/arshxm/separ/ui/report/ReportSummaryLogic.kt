package io.github.arshxm.separ.ui.report

import io.github.arshxm.separ.core.model.Severity
import java.text.DateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

/**
 * Pure-Kotlin presentation helpers for Stitch v2-r2 report headers and recent-report summaries.
 * Reviewer recommendation (not a decision).
 */
object ReportSummaryLogic {

    /**
     * Extracts an uppercase single-character monogram initial from [label], falling back to "S".
     */
    fun extractMonogramInitial(label: String): String {
        val trimmed = label.trim()
        val firstAlnum = trimmed.firstOrNull { it.isLetterOrDigit() }
            ?: return "S"
        return firstAlnum.uppercaseChar().toString()
    }

    /**
     * Formats a calm, plain-language summary of finding counts without risk scores or "safe" claims.
     */
    fun formatPlainFindingSummary(counts: Map<Severity, Int>): String {
        val malicious = counts[Severity.MALICIOUS] ?: 0
        val suspicious = counts[Severity.SUSPICIOUS] ?: 0
        val info = counts[Severity.INFO] ?: 0
        if (malicious == 0 && suspicious == 0 && info == 0) {
            return "No rules matched in static checks."
        }
        val parts = buildList {
            if (malicious > 0) {
                add("$malicious malicious")
            }
            if (suspicious > 0) {
                add(if (suspicious == 1) "1 finding worth a look" else "$suspicious findings worth a look")
            }
            if (info > 0) {
                add("$info for information")
            }
        }
        return parts.joinToString(separator = " · ")
    }

    /**
     * Truncates a hex digest for compact chip display while keeping the full value copyable.
     */
    fun formatTruncatedSha256(sha256: String): String {
        val clean = sha256.trim()
        return if (clean.length > 14) {
            "${clean.take(6)}...${clean.takeLast(4)}"
        } else {
            clean
        }
    }

    /**
     * Formats [epochMs] as "Today", "Yesterday", or a locale short date relative to [nowMs].
     */
    fun formatRelativeDayLabel(
        epochMs: Long,
        nowMs: Long = System.currentTimeMillis()
    ): String {
        val targetCal = Calendar.getInstance().apply { timeInMillis = epochMs }
        val nowCal = Calendar.getInstance().apply { timeInMillis = nowMs }
        if (targetCal.get(Calendar.YEAR) == nowCal.get(Calendar.YEAR) &&
            targetCal.get(Calendar.DAY_OF_YEAR) == nowCal.get(Calendar.DAY_OF_YEAR)
        ) {
            return "Today"
        }
        val yesterdayCal = Calendar.getInstance().apply {
            timeInMillis = nowMs
            add(Calendar.DAY_OF_YEAR, -1)
        }
        if (targetCal.get(Calendar.YEAR) == yesterdayCal.get(Calendar.YEAR) &&
            targetCal.get(Calendar.DAY_OF_YEAR) == yesterdayCal.get(Calendar.DAY_OF_YEAR)
        ) {
            return "Yesterday"
        }
        return DateFormat.getDateInstance(DateFormat.MEDIUM, Locale.getDefault())
            .format(Date(epochMs))
    }
}
