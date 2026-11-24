package io.github.arshxm.separ.core.yara

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class YrMatchDecoderTest {

    @Test
    fun `test round trip decoding of all 256 byte values against rust escape_default`() {
        for (b in 0..255) {
            val escaped = rustEscapeDefault(b)
            val decoded = YrMatchDecoder.decodeBytes(escaped)
            assertEquals(1, decoded.size, "Decoded byte count for byte 0x${b.toString(16)}")
            assertEquals(b.toByte(), decoded[0], "Decoded byte value for byte 0x${b.toString(16)}")
        }

        // Test contiguous stream of all 256 bytes in sequence
        val allBytes = (0..255).map { it.toByte() }.toByteArray()
        val allEscaped = (0..255).joinToString("") { rustEscapeDefault(it) }
        val decodedAll = YrMatchDecoder.decodeBytes(allEscaped)
        assertArrayEquals(allBytes, decodedAll, "Round-trip contiguous 256 byte array decoding")
    }

    @Test
    fun `test decode escaped control characters`() {
        val input = "\\t\\n\\r\\\\\\\"\\\'"
        val expected = byteArrayOf(0x09, 0x0A, 0x0D, 0x5C, 0x22, 0x27)
        val actual = YrMatchDecoder.decodeBytes(input)
        assertArrayEquals(expected, actual)
    }

    @Test
    fun `test decode hex byte escapes`() {
        val input = "\\x00\\x7f\\x80\\xff\\x41"
        val expected = byteArrayOf(0x00.toByte(), 0x7F.toByte(), 0x80.toByte(), 0xFF.toByte(), 0x41.toByte())
        val actual = YrMatchDecoder.decodeBytes(input)
        assertArrayEquals(expected, actual)
    }

    @Test
    fun `test decode text with valid and invalid UTF-8 byte sequences`() {
        val validUtf8Escaped = "hello \\x77\\x6f\\x72\\x6c\\x64" // "hello world"
        assertEquals("hello world", YrMatchDecoder.decodeText(validUtf8Escaped))

        // 0xFF and 0xFE are invalid UTF-8 bytes and should decode to replacement char U+FFFD
        val invalidUtf8Escaped = "bad\\xff\\xfe"
        val decoded = YrMatchDecoder.decodeText(invalidUtf8Escaped)
        assertEquals("bad\uFFFD\uFFFD", decoded)
    }

    private fun rustEscapeDefault(b: Int): String = when (b) {
        0x09 -> "\\t"
        0x0A -> "\\n"
        0x0D -> "\\r"
        0x22 -> "\\\""
        0x27 -> "\\\'"
        0x5C -> "\\\\"
        in 0x20..0x7E -> b.toChar().toString()
        else -> String.format("\\x%02x", b)
    }
}
