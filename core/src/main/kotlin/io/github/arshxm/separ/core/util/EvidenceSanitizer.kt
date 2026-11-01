package io.github.arshxm.separ.core.util

/**
 * Utility for sanitizing text against ANSI terminal injection, unprintable control characters,
 * bidirectional overrides, and invisible Unicode format characters.
 *
 * Ensures evidence strings, synthesized XML attributes, and CLI console outputs cannot hijack
 * terminal state, spoof file names, or obfuscate findings.
 */
object EvidenceSanitizer {

    /**
     * Determines whether a Unicode code point must be escaped as \uXXXX.
     * Escapes:
     * - C0 controls (0x00..0x1F), including ESC (0x1B) and BEL (0x07)
     * - DEL and C1 controls (0x7F..0x9F)
     * - Zero-width and bidi marks: U+200B..U+200F
     * - Line and paragraph separators: U+2028, U+2029
     * - Bidi embeddings and overrides: U+202A..U+202E (including RLO U+202E)
     * - Bidi isolates: U+2066..U+2069
     * - Zero-width no-break space / BOM: U+FEFF
     */
    private fun shouldEscape(code: Int): Boolean {
        return (code in 0x00..0x1F) ||
            (code in 0x7F..0x9F) ||
            (code in 0x200B..0x200F) ||
            code == 0x2028 ||
            code == 0x2029 ||
            (code in 0x202A..0x202E) ||
            (code in 0x2066..0x2069) ||
            code == 0xFEFF
    }

    /**
     * Escapes ESC, unprintable control characters, bidi overrides, and invisible format characters.
     * Leaves literal text (including existing literal backslash-u) intact.
     * Preserves standard formatting whitespaces (\n, \r, \t).
     */
    fun sanitize(input: String?): String {
        if (input == null) return ""
        val sb = StringBuilder(input.length)
        for (ch in input) {
            when {
                ch == '\n' || ch == '\r' || ch == '\t' -> sb.append(ch)
                shouldEscape(ch.code) -> sb.append(String.format("\\u%04x", ch.code))
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    /**
     * Escapes ESC, control characters, bidi overrides, and invisible format characters.
     * Also escapes newlines and tabs (\n, \r, \t) so the result is strictly on a single line.
     */
    fun sanitizeSingleLine(input: String?): String {
        if (input == null) return ""
        val sb = StringBuilder(input.length)
        for (ch in input) {
            when (ch) {
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (shouldEscape(ch.code)) {
                        sb.append(String.format("\\u%04x", ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        return sb.toString()
    }
}

