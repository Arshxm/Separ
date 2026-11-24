package io.github.arshxm.separ.core.yara

import java.io.ByteArrayOutputStream

/**
 * Pure decoder for YARA-X pattern match strings emitted via Rust's `std::ascii::escape_default`.
 *
 * Rust `escape_default` rules (ADR 0017 section 4, lines 680-684):
 * - Control characters: `\t` -> 0x09, `\n` -> 0x0A, `\r` -> 0x0D.
 * - Printable ASCII (`0x20..0x7E`): emitted literally, except `"` -> `\"`, `'` -> `\'`, and `\` -> `\\`.
 * - Control and non-ASCII bytes: emitted as `\xHH` with two hex digits.
 *
 * Because backslash is always escaped as `\\`, literal byte sequences like `\x41` serialize as `\\x41`,
 * ensuring deterministic and unambiguous round-trip decoding across all 256 byte values.
 */
object YrMatchDecoder {

    fun decodeBytes(escaped: String): ByteArray {
        val out = ByteArrayOutputStream(escaped.length)
        var i = 0
        val len = escaped.length
        while (i < len) {
            val c = escaped[i]
            if (c == '\\' && i + 1 < len) {
                when (val next = escaped[i + 1]) {
                    't' -> {
                        out.write(0x09)
                        i += 2
                    }
                    'n' -> {
                        out.write(0x0A)
                        i += 2
                    }
                    'r' -> {
                        out.write(0x0D)
                        i += 2
                    }
                    '\\' -> {
                        out.write(0x5C)
                        i += 2
                    }
                    '\'' -> {
                        out.write(0x27)
                        i += 2
                    }
                    '"' -> {
                        out.write(0x22)
                        i += 2
                    }
                    'x' -> {
                        if (i + 3 < len) {
                            val hex = escaped.substring(i + 2, i + 4)
                            val byteVal = hex.toIntOrNull(16)
                            if (byteVal != null) {
                                out.write(byteVal)
                                i += 4
                            } else {
                                out.write(c.code)
                                i++
                            }
                        } else {
                            out.write(c.code)
                            i++
                        }
                    }
                    else -> {
                        out.write(c.code)
                        i++
                    }
                }
            } else {
                out.write(c.code)
                i++
            }
        }
        return out.toByteArray()
    }

    fun decodeText(escaped: String): String {
        val bytes = decodeBytes(escaped)
        return String(bytes, Charsets.UTF_8)
    }
}
