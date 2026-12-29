package io.github.arshxm.separ.ui.report

import io.github.arshxm.separ.core.model.Severity
import java.util.Calendar
import org.junit.Assert.assertEquals
import org.junit.Test

class ReportSummaryLogicTest {

    @Test
    fun `extractMonogramInitial extracts first alphanumeric uppercase or falls back to S`() {
        assertEquals("N", ReportSummaryLogic.extractMonogramInitial("Northwind Pay"))
        assertEquals("F", ReportSummaryLogic.extractMonogramInitial("  fieldnotes"))
        assertEquals("2", ReportSummaryLogic.extractMonogramInitial("2fa-helper.apk"))
        assertEquals("S", ReportSummaryLogic.extractMonogramInitial("..."))
        assertEquals("S", ReportSummaryLogic.extractMonogramInitial(""))
    }

    @Test
    fun `formatPlainFindingSummary formats honest plain-language counts`() {
        assertEquals(
            "No rules matched in static checks.",
            ReportSummaryLogic.formatPlainFindingSummary(
                mapOf(Severity.MALICIOUS to 0, Severity.SUSPICIOUS to 0, Severity.INFO to 0)
            )
        )
        assertEquals(
            "1 finding worth a look · 2 for information",
            ReportSummaryLogic.formatPlainFindingSummary(
                mapOf(Severity.MALICIOUS to 0, Severity.SUSPICIOUS to 1, Severity.INFO to 2)
            )
        )
        assertEquals(
            "1 malicious · 2 findings worth a look · 5 for information",
            ReportSummaryLogic.formatPlainFindingSummary(
                mapOf(Severity.MALICIOUS to 1, Severity.SUSPICIOUS to 2, Severity.INFO to 5)
            )
        )
    }

    @Test
    fun `formatTruncatedSha256 truncates long hashes cleanly`() {
        val full = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assertEquals("e3b0c4...b855", ReportSummaryLogic.formatTruncatedSha256(full))
        assertEquals("abcd1234", ReportSummaryLogic.formatTruncatedSha256("abcd1234"))
    }

    @Test
    fun `formatRelativeDayLabel returns Today and Yesterday for matching days`() {
        val nowCal = Calendar.getInstance().apply {
            set(2026, Calendar.DECEMBER, 29, 15, 0, 0)
            set(Calendar.MILLISECOND, 0)
        }
        val todayEarlier = (nowCal.clone() as Calendar).apply { set(Calendar.HOUR_OF_DAY, 8) }
        val yesterday = (nowCal.clone() as Calendar).apply { add(Calendar.DAY_OF_YEAR, -1) }

        assertEquals("Today", ReportSummaryLogic.formatRelativeDayLabel(todayEarlier.timeInMillis, nowCal.timeInMillis))
        assertEquals("Yesterday", ReportSummaryLogic.formatRelativeDayLabel(yesterday.timeInMillis, nowCal.timeInMillis))
    }
}
