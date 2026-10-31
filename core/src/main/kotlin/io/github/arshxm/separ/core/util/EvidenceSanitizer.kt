package io.github.arshxm.separ.core.util

/**
 * Utility for sanitizing text against ANSI terminal injection and unprintable control characters.
 * Ensures evidence strings, synthesized XML attributes, and CLI console outputs cannot hijack
 * terminal state or obfuscate findings.
 */
object EvidenceSanitizer {

    private val ANSI_REGEX = Regex("\u001B\\[[0-?]*[ -/]*[@-~]")

    /**
     * Strips ANSI escape sequences and escapes non-whitespace control characters (\u0000..\u001F, \u007F..\u009F).
     * Preserves standard formatting whitespaces (\n, \r, \t).
     */
    fun sanitize(input: String?): String {
        if (input == null) return ""
        val noAnsi = input.replace(ANSI_REGEX, "")
        val sb = StringBuilder(noAnsi.length)
        for (ch in noAnsi) {
            when {
                ch == '\n' || ch == '\r' || ch == '\t' -> sb.append(ch)
                ch.code in 0x00..0x1F || ch.code in 0x7F..0x9F -> {
                    sb.append("\\u%04x".format(ch.code))
                }
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    /**
     * Strips ANSI escape sequences and escapes ALL control characters including newlines and carriage returns,
     * ensuring the result is strictly a single line.
     */
    fun sanitizeSingleLine(input: String?): String {
        if (input == null) return ""
        val noAnsi = input.replace(ANSI_REGEX, "")
        val sb = StringBuilder(noAnsi.length)
        for (ch in noAnsi) {
            when (ch) {
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code in 0x00..0x1F || ch.code in 0x7F..0x9F) {
                        sb.append("\\u%04x".format(ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        return sb.toString()
    }
}
