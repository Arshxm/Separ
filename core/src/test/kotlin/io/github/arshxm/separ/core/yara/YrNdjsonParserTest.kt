package io.github.arshxm.separ.core.yara

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class YrNdjsonParserTest {

    @Test
    fun `test ndjson parses strings meta byte arrays tags and condition only rules`() {
        val ndjson = """
            {"path":"C:\\Users\\Temp\\separ-yara-1\\piece-0001.bin","rules":[{"identifier":"Android_Test","tags":["dex","loader"],"meta":[["title","Test title"],["count",42],["ratio",3.5],["enabled",true],["escaped",[72,101,108,108,111]]],"strings":[{"identifier":"${'$'}a","offset":256,"match":"hello"}]}]}
            {"path":"/tmp/separ-yara-1/piece-0002.bin","rules":[{"identifier":"Cond_Only","tags":[],"meta":[["severity","info"]],"strings":[]}]}
        """.trimIndent()

        val pieceMap = mapOf(
            "piece-0001.bin" to "classes.dex",
            "piece-0002.bin" to "lib/arm64-v8a/libnative.so"
        )

        val parsed = YrNdjsonParser.parse(ndjson, pieceMap)
        assertEquals(2, parsed.matches.size)

        val m1 = parsed.matches[0]
        assertEquals("Android_Test", m1.ruleId)
        assertEquals("classes.dex", m1.entryName)
        assertEquals(listOf("dex", "loader"), m1.tags)
        assertEquals(
            listOf(
                YaraMetaEntry("title", YaraMetaValue.StringValue("Test title")),
                YaraMetaEntry("count", YaraMetaValue.IntValue(42L)),
                YaraMetaEntry("ratio", YaraMetaValue.FloatValue(3.5)),
                YaraMetaEntry("enabled", YaraMetaValue.BoolValue(true)),
                YaraMetaEntry("escaped", YaraMetaValue.BytesValue(listOf(72, 101, 108, 108, 111)))
            ),
            m1.meta
        )
        assertEquals(listOf(RawPatternMatch("\$a", 256L, "hello")), m1.strings)

        val m2 = parsed.matches[1]
        assertEquals("Cond_Only", m2.ruleId)
        assertEquals("lib/arm64-v8a/libnative.so", m2.entryName)
        assertTrue(m2.strings.isEmpty())
    }

    @Test
    fun `test ndjson maps windows backslash paths and posix paths to piece names`() {
        val ndjson = """
            {"path":"C:\\temp\\separ-yara-abc\\piece-0001.bin","rules":[{"identifier":"R1","tags":[],"meta":[],"strings":[]},{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}
        """.trimIndent()

        val parsed = YrNdjsonParser.parse(ndjson, mapOf("piece-0001.bin" to "assets/config.bin"))
        assertEquals(1, parsed.matches.size)
        assertEquals("assets/config.bin", parsed.matches[0].entryName)
        assertEquals(setOf("piece-0001.bin"), parsed.sentinelCompletedPieces)
    }

    @Test
    fun `test ndjson drops separ_sentinel from matches and records completed pieces`() {
        val ndjson = """
            {"path":"/tmp/separ-yara-1/piece-0001.bin","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}
            {"path":"/tmp/separ-yara-1/piece-0002.bin","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]},{"identifier":"RealRule","tags":[],"meta":[],"strings":[]}]}
        """.trimIndent()

        val parsed = YrNdjsonParser.parse(
            ndjson,
            mapOf("piece-0001.bin" to "a.dex", "piece-0002.bin" to "b.dex")
        )
        assertEquals(1, parsed.matches.size)
        assertEquals("RealRule", parsed.matches[0].ruleId)
        assertEquals("b.dex", parsed.matches[0].entryName)
        assertEquals(setOf("piece-0001.bin", "piece-0002.bin"), parsed.sentinelCompletedPieces)
    }

    @Test
    fun `test ndjson decodes once with no double decode on literal backslash x41 and escaped 0x41`() {
        // Bytes 5C 78 34 31 (literal "\x41") appear in ndjson JSON string as "\\\\x41"
        // Escaped byte 0x41 ("\x41" in Rust escape_default) appears in ndjson JSON string as "\\x41"
        val ndjson = """
            {"path":"C:\\temp\\piece-0001.bin","rules":[{"identifier":"LiteralBackslashRule","tags":[],"meta":[["severity","info"],["confidence","low"]],"strings":[{"identifier":"${'$'}s","offset":0,"match":"\\\\x41"}]},{"identifier":"EscapedByteRule","tags":[],"meta":[["severity","info"],["confidence","low"]],"strings":[{"identifier":"${'$'}b","offset":4,"match":"\\x41"}]}]}
        """.trimIndent()

        val parsed = YrNdjsonParser.parse(ndjson, mapOf("piece-0001.bin" to "classes.dex"))
        assertEquals(2, parsed.matches.size)

        val literalMatch = parsed.matches[0]
        assertEquals("\\x41", literalMatch.strings[0].match)
        assertEquals(4, literalMatch.strings[0].match.length)

        val escapedByteMatch = parsed.matches[1]
        assertEquals("A", escapedByteMatch.strings[0].match)

        // Verify YaraFindingMapper keeps the literal 4-char "\x41" intact rather than double-decoding to "A"
        val findings = YaraFindingMapper.map(parsed.matches)
        assertEquals("\$s at 0x0: \\x41", findings[1].evidence)
        assertEquals("\$b at 0x4: A", findings[0].evidence)
    }
}
