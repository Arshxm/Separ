package io.github.arshxm.separ.core.util

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class EvidenceSanitizerTest {

    @Test
    fun `test strips ANSI escape sequences`() {
        val coloredText = "\u001B[31mRed text\u001B[0m and \u001B[1;32mBold Green\u001B[0m"
        val sanitized = EvidenceSanitizer.sanitize(coloredText)
        assertEquals("Red text and Bold Green", sanitized)
    }

    @Test
    fun `test escapes unprintable control characters`() {
        val textWithNullAndBell = "Hello\u0000World\u0007Alert\u001BText"
        val sanitized = EvidenceSanitizer.sanitize(textWithNullAndBell)
        assertEquals("Hello\\u0000World\\u0007Alert\\u001bText", sanitized)
    }

    @Test
    fun `test preserves newlines and tabs in multiline sanitize`() {
        val multiline = "Line 1\n\tIndented Line 2\r\nLine 3"
        val sanitized = EvidenceSanitizer.sanitize(multiline)
        assertEquals("Line 1\n\tIndented Line 2\r\nLine 3", sanitized)
    }

    @Test
    fun `test single line sanitization escapes newlines`() {
        val multiline = "Line 1\nLine 2\r\nLine 3\tTabbed"
        val sanitized = EvidenceSanitizer.sanitizeSingleLine(multiline)
        assertEquals("Line 1\\nLine 2\\r\\nLine 3\\tTabbed", sanitized)
    }

    @Test
    fun `test null and empty inputs`() {
        assertEquals("", EvidenceSanitizer.sanitize(null))
        assertEquals("", EvidenceSanitizer.sanitize(""))
        assertEquals("", EvidenceSanitizer.sanitizeSingleLine(null))
        assertEquals("", EvidenceSanitizer.sanitizeSingleLine(""))
    }
}
