package io.github.arshxm.separ.core.util

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class EvidenceSanitizerTest {

    @Test
    fun `test CSI color sequence escapes ESC and leaves sequence visible`() {
        val coloredText = "\u001B[31mRed text\u001B[0m"
        val sanitized = EvidenceSanitizer.sanitize(coloredText)
        assertEquals("\\u001b[31mRed text\\u001b[0m", sanitized)
    }

    @Test
    fun `test OSC sequence escapes ESC and BEL`() {
        val oscSequence = "\u001B]0;Injected Title\u0007"
        val sanitized = EvidenceSanitizer.sanitize(oscSequence)
        assertEquals("\\u001b]0;Injected Title\\u0007", sanitized)
    }

    @Test
    fun `test RLO inside a package-like string`() {
        val spoofedPackage = "com.example.\u202Ecod.app"
        val sanitized = EvidenceSanitizer.sanitize(spoofedPackage)
        assertEquals("com.example.\\u202ecod.app", sanitized)
    }

    @Test
    fun `test zero-width characters and invisible format characters`() {
        val zeroWidth = "a\u200Bb\u200Cc\u200Dd\u200Ee\u200Ff\uFEFFg"
        val sanitized = EvidenceSanitizer.sanitize(zeroWidth)
        assertEquals("a\\u200bb\\u200cc\\u200dd\\u200ee\\u200ff\\ufeffg", sanitized)
    }

    @Test
    fun `test C1 control characters`() {
        val c1Text = "Control\u0080Test\u009FEnd"
        val sanitized = EvidenceSanitizer.sanitize(c1Text)
        assertEquals("Control\\u0080Test\\u009fEnd", sanitized)
    }

    @Test
    fun `test bidi isolates and line separators`() {
        val text = "Isolate\u2066Strong\u2069Line\u2028Sep\u2029Par"
        val sanitized = EvidenceSanitizer.sanitize(text)
        assertEquals("Isolate\\u2066Strong\\u2069Line\\u2028Sep\\u2029Par", sanitized)
    }

    @Test
    fun `test literal backslash-u text is left as is`() {
        val literalText = "Contains literal \\u001b and \\u202e text"
        val sanitized = EvidenceSanitizer.sanitize(literalText)
        assertEquals("Contains literal \\u001b and \\u202e text", sanitized)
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

