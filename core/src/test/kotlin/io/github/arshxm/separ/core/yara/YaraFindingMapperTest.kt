package io.github.arshxm.separ.core.yara

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.pipeline.FindingOrder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class YaraFindingMapperTest {

    @Test
    fun `test mapper maps every field with full string assertions`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Android_Example_Loader",
            entryName = "classes2.dex",
            tags = listOf("loader"),
            meta = listOf(
                YaraMetaEntry("title", YaraMetaValue.StringValue("Loads code at runtime")),
                YaraMetaEntry("explanation", YaraMetaValue.StringValue("This file references DexClassLoader, which lets an app load and run code that was not part of the original install. This is a reason to look, not a conclusion.")),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("suspicious")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("high")),
                YaraMetaEntry("reference", YaraMetaValue.StringValue("https://attack.mitre.org/techniques/T1407/"))
            ),
            strings = listOf(
                RawPatternMatch(
                    identifier = "\$loader",
                    offset = 6720L, // 0x1A40
                    match = "Ldalvik/system/DexClassLoader;"
                )
            )
        )

        val findings = YaraFindingMapper.map(listOf(rawMatch))
        assertEquals(1, findings.size)

        val f = findings[0]
        assertEquals("Android_Example_Loader", f.id)
        assertEquals("Loads code at runtime", f.title)
        assertEquals(Source.YARA, f.source)
        assertEquals(Severity.SUSPICIOUS, f.severity)
        assertEquals(Confidence.HIGH, f.confidence)
        assertEquals("classes2.dex", f.location)
        assertEquals("\$loader at 0x1A40: Ldalvik/system/DexClassLoader;", f.evidence)
        assertEquals(
            "This file references DexClassLoader, which lets an app load and run code that was not part of the original install. This is a reason to look, not a conclusion.",
            f.explanation
        )
        assertEquals(listOf("https://attack.mitre.org/techniques/T1407/"), f.references)
    }

    @Test
    fun `test mapper title fallback to rule id when missing or non-string`() {
        // Missing title
        val rawMissing = RawYaraMatch(
            ruleId = "Fallback_Title_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )
        val fMissing = YaraFindingMapper.map(listOf(rawMissing))[0]
        assertEquals("Fallback_Title_Rule", fMissing.title)

        // Non-string title (e.g. integer)
        val rawNonString = RawYaraMatch(
            ruleId = "Int_Title_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("title", YaraMetaValue.IntValue(12345L)),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )
        val fNonString = YaraFindingMapper.map(listOf(rawNonString))[0]
        assertEquals("Int_Title_Rule", fNonString.title)
    }

    @Test
    fun `test mapper explanation fallback to generic text when missing or non-string`() {
        // Missing explanation
        val rawMissing = RawYaraMatch(
            ruleId = "Missing_Expl_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )
        val fMissing = YaraFindingMapper.map(listOf(rawMissing))[0]
        assertEquals(
            "This rule matched pattern indicators in the file, but no detailed explanation was provided with the rule definition. This is a reason to look, not a conclusion.",
            fMissing.explanation
        )

        // Non-string explanation (e.g. boolean)
        val rawNonString = RawYaraMatch(
            ruleId = "Bool_Expl_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("explanation", YaraMetaValue.BoolValue(true)),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )
        val fNonString = YaraFindingMapper.map(listOf(rawNonString))[0]
        assertEquals(
            "This rule matched pattern indicators in the file, but no detailed explanation was provided with the rule definition. This is a reason to look, not a conclusion.",
            fNonString.explanation
        )
    }

    @Test
    fun `test mapper severity and confidence fallback to INFO and LOW with evidence note on invalid metadata`() {
        // Unrecognized severity string and non-string confidence
        val rawInvalid = RawYaraMatch(
            ruleId = "Invalid_Meta_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("critical")), // Unrecognized
                YaraMetaEntry("confidence", YaraMetaValue.IntValue(99L)) // Non-string/non-bytes
            ),
            strings = emptyList()
        )

        val findings = YaraFindingMapper.map(listOf(rawInvalid))
        val f = findings[0]

        assertEquals(Severity.INFO, f.severity)
        assertEquals(Confidence.LOW, f.confidence)
        assertEquals(
            "Rule matched on file conditions [Invalid severity/confidence in rule metadata; defaulted to INFO/LOW]",
            f.evidence
        )
    }

    @Test
    fun `test mapper severity and confidence case insensitivity`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Case_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("MaLiCiOuS")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("MeDiUm"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch))[0]
        assertEquals(Severity.MALICIOUS, f.severity)
        assertEquals(Confidence.MEDIUM, f.confidence)
        assertEquals("Rule matched on file conditions", f.evidence)
    }

    @Test
    fun `test mapper byte array metadata decoding for string fields`() {
        // YARA-X serializes metadata with escape sequences as integer byte arrays [u8]
        val titleBytes = "Decoded Title".toByteArray(Charsets.UTF_8).map { it.toInt() }
        val explBytes = "Decoded Explanation. This is a reason to look, not a conclusion.".toByteArray(Charsets.UTF_8).map { it.toInt() }
        val sevBytes = "suspicious".toByteArray(Charsets.UTF_8).map { it.toInt() }
        val confBytes = "medium".toByteArray(Charsets.UTF_8).map { it.toInt() }
        val refBytes = "https://example.com/ref".toByteArray(Charsets.UTF_8).map { it.toInt() }

        val rawMatch = RawYaraMatch(
            ruleId = "Bytes_Meta_Rule",
            entryName = "lib/arm64-v8a/libtest.so",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("title", YaraMetaValue.BytesValue(titleBytes)),
                YaraMetaEntry("explanation", YaraMetaValue.BytesValue(explBytes)),
                YaraMetaEntry("severity", YaraMetaValue.BytesValue(sevBytes)),
                YaraMetaEntry("confidence", YaraMetaValue.BytesValue(confBytes)),
                YaraMetaEntry("reference", YaraMetaValue.BytesValue(refBytes))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch))[0]
        assertEquals("Decoded Title", f.title)
        assertEquals("Decoded Explanation. This is a reason to look, not a conclusion.", f.explanation)
        assertEquals(Severity.SUSPICIOUS, f.severity)
        assertEquals(Confidence.MEDIUM, f.confidence)
        assertEquals(listOf("https://example.com/ref"), f.references)
    }

    @Test
    fun `test mapper invalid UTF-8 in byte array metadata replaced with replacement character`() {
        // Byte 0xFF and 0xFE are invalid UTF-8 bytes
        val invalidBytes = listOf('t'.code, 'e'.code, 's'.code, 't'.code, 0xFF, 0xFE)
        val rawMatch = RawYaraMatch(
            ruleId = "Invalid_Utf8_Meta_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("title", YaraMetaValue.BytesValue(invalidBytes)),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch))[0]
        assertEquals("test\uFFFD\uFFFD", f.title)
    }

    @Test
    fun `test mapper references with repeated entries, single entry, and delimited string`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Ref_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("reference", YaraMetaValue.StringValue("https://first.com, https://second.com")),
                YaraMetaEntry("reference", YaraMetaValue.StringValue("https://third.com https://fourth.com")),
                YaraMetaEntry("reference", YaraMetaValue.IntValue(12345L)), // ignored non-string
                YaraMetaEntry("reference", YaraMetaValue.StringValue("https://fifth.com"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch))[0]
        assertEquals(
            listOf(
                "https://first.com",
                "https://second.com",
                "https://third.com",
                "https://fourth.com",
                "https://fifth.com"
            ),
            f.references
        )
    }

    @Test
    fun `test mapper condition-only rule emits condition-only evidence`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Condition_Only_Rule",
            entryName = "assets/config.bin",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("medium"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch))[0]
        assertEquals("Rule matched on file conditions", f.evidence)
    }

    @Test
    fun `test mapper evidence offset cap at first 5 offsets followed by and N more`() {
        // Pattern with 7 matches
        val patternMatches = (1..7).map { i ->
            RawPatternMatch(
                identifier = "\$str",
                offset = (i * 16).toLong(), // 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70
                match = "hit_$i"
            )
        }

        val rawMatch = RawYaraMatch(
            ruleId = "Capped_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = patternMatches
        )

        val f = YaraFindingMapper.map(listOf(rawMatch))[0]
        assertEquals(
            "\$str at 0x10: hit_1, \$str at 0x20: hit_2, \$str at 0x30: hit_3, \$str at 0x40: hit_4, \$str at 0x50: hit_5, and 2 more",
            f.evidence
        )
    }

    @Test
    fun `test mapper drops reserved rule id separ_sentinel`() {
        val sentinelMatch = RawYaraMatch(
            ruleId = "separ_sentinel",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = emptyList(),
            strings = emptyList()
        )
        val normalMatch = RawYaraMatch(
            ruleId = "Real_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val findings = YaraFindingMapper.map(listOf(sentinelMatch, normalMatch))
        assertEquals(1, findings.size)
        assertEquals("Real_Rule", findings[0].id)
    }

    @Test
    fun `test mapper hostile characters in match text are sanitized in evidence`() {
        // Hostile match text (already decoded) with ANSI ESC sequence, bidi override (RLO \u202E), and null byte
        val hostileMatchDecoded = "prefix\u001b[31mred\u202ereversed\u0000suffix"
        val rawMatch = RawYaraMatch(
            ruleId = "Hostile_Match_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = listOf(
                RawPatternMatch(
                    identifier = "\$hostile",
                    offset = 255L, // 0xFF
                    match = hostileMatchDecoded
                )
            )
        )

        val f = YaraFindingMapper.map(listOf(rawMatch))[0]
        assertEquals(
            "\$hostile at 0xFF: prefix\\u001b[31mred\\u202ereversed\\u0000suffix",
            f.evidence
        )
    }

    @Test
    fun `test mapper preview text capped at 120 characters before sanitization`() {
        // Long pattern match of 150 characters
        val longString = "A".repeat(150)
        val rawMatch = RawYaraMatch(
            ruleId = "Long_Match_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = listOf(
                RawPatternMatch(
                    identifier = "\$long",
                    offset = 0L,
                    match = longString
                )
            )
        )

        val f = YaraFindingMapper.map(listOf(rawMatch))[0]
        val expectedPreview = "A".repeat(120)
        assertEquals("\$long at 0x0: $expectedPreview", f.evidence)
    }

    @Test
    fun `test mapper produces deterministic order across shuffled inputs`() {
        val match1 = RawYaraMatch(
            ruleId = "Rule_A",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = listOf(
                RawPatternMatch("\$p1", 100L, "match1"),
                RawPatternMatch("\$p1", 50L, "match0")
            )
        )

        val match2 = RawYaraMatch(
            ruleId = "Rule_A",
            entryName = "classes2.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val match3 = RawYaraMatch(
            ruleId = "Rule_B",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val listA = listOf(match3, match1, match2)
        val listB = listOf(match2, match3, match1)

        val findingsA = YaraFindingMapper.map(listA)
        val findingsB = YaraFindingMapper.map(listB)

        assertEquals(findingsA, findingsB)
        assertEquals("Rule_A", findingsA[0].id)
        assertEquals("classes.dex", findingsA[0].location)
        // Offset 50 (0x32) must precede offset 100 (0x64)
        assertEquals("\$p1 at 0x32: match0, \$p1 at 0x64: match1", findingsA[0].evidence)

        assertEquals("Rule_A", findingsA[1].id)
        assertEquals("classes2.dex", findingsA[1].location)

        assertEquals("Rule_B", findingsA[2].id)
        assertEquals("classes.dex", findingsA[2].location)
    }

    @Test
    fun `test mapper resulting findings sort order through ADR 0016 comparator`() {
        val rawMatches = listOf(
            RawYaraMatch(
                ruleId = "Info_Rule",
                entryName = "classes2.dex",
                tags = emptyList(),
                meta = listOf(
                    YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                    YaraMetaEntry("confidence", YaraMetaValue.StringValue("medium"))
                ),
                strings = emptyList()
            ),
            RawYaraMatch(
                ruleId = "Malicious_Rule",
                entryName = "classes.dex",
                tags = emptyList(),
                meta = listOf(
                    YaraMetaEntry("severity", YaraMetaValue.StringValue("malicious")),
                    YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
                ),
                strings = emptyList()
            ),
            RawYaraMatch(
                ruleId = "Suspicious_Rule",
                entryName = "classes.dex",
                tags = emptyList(),
                meta = listOf(
                    YaraMetaEntry("severity", YaraMetaValue.StringValue("suspicious")),
                    YaraMetaEntry("confidence", YaraMetaValue.StringValue("medium"))
                ),
                strings = emptyList()
            )
        )

        val mapped = YaraFindingMapper.map(rawMatches)
        val sorted = FindingOrder.sort(mapped)

        // ADR 0016: Severity (MALICIOUS > SUSPICIOUS > INFO), then Confidence, location, id
        assertEquals(3, sorted.size)
        assertEquals("Malicious_Rule", sorted[0].id)
        assertEquals(Severity.MALICIOUS, sorted[0].severity)

        assertEquals("Suspicious_Rule", sorted[1].id)
        assertEquals(Severity.SUSPICIOUS, sorted[1].severity)

        assertEquals("Info_Rule", sorted[2].id)
        assertEquals(Severity.INFO, sorted[2].severity)
    }

    @Test
    fun `test mapper hostile characters in title and ruleId fallback are sanitized`() {
        val explicitMatch = RawYaraMatch(
            ruleId = "Title_Sanitize_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("title", YaraMetaValue.StringValue("Title\u001B[31m\u202Eevil\u200B")),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )
        val fallbackId = "Rule\u001B\u202E\u200B_Fallback"
        val fallbackMatch = RawYaraMatch(
            ruleId = fallbackId,
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val findings = YaraFindingMapper.map(listOf(explicitMatch, fallbackMatch))
        val explicitFinding = findings.first { it.id == "Title_Sanitize_Rule" }
        assertEquals("Title\\u001b[31m\\u202eevil\\u200b", explicitFinding.title)

        val fallbackFinding = findings.first { it.id == fallbackId }
        assertEquals(fallbackId, fallbackFinding.id)
        assertEquals("Rule\\u001b\\u202e\\u200b_Fallback", fallbackFinding.title)
    }

    @Test
    fun `test mapper hostile characters in explanation are sanitized while preserving newlines`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Explanation_Sanitize_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry(
                    "explanation",
                    YaraMetaValue.StringValue("Line 1\u001B[31m\n\tLine 2\u202Eevil\u200B")
                ),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch)).single()
        assertEquals("Line 1\\u001b[31m\n\tLine 2\\u202eevil\\u200b", f.explanation)
    }

    @Test
    fun `test mapper hostile characters in reference are sanitized`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Reference_Sanitize_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry(
                    "reference",
                    YaraMetaValue.StringValue("https://example.com/a\u001B[31m\u202E\u200B")
                ),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch)).single()
        assertEquals(listOf("https://example.com/a\\u001b[31m\\u202e\\u200b"), f.references)
    }

    @Test
    fun `test mapper hostile characters in entryName are sanitized in location`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Location_Sanitize_Rule",
            entryName = "assets/evil\u001B[31m\u202E\u200B.bin",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch)).single()
        assertEquals("assets/evil\\u001b[31m\\u202e\\u200b.bin", f.location)
    }

    @Test
    fun `test mapper delimited references containing newline split first then sanitize each item`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Newline_Ref_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry(
                    "reference",
                    YaraMetaValue.StringValue("https://one.example/a\nhttps://two.example/b, https://three.example/c\u202E\u001B")
                ),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("low"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch)).single()
        assertEquals(
            listOf(
                "https://one.example/a",
                "https://two.example/b",
                "https://three.example/c\\u202e\\u001b"
            ),
            f.references
        )
    }

    @Test
    fun `test mapper plain text fields remain unchanged after sanitization`() {
        val rawMatch = RawYaraMatch(
            ruleId = "Plain_Text_Rule",
            entryName = "lib/arm64-v8a/libnative.so",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("title", YaraMetaValue.StringValue("Loads native helper library")),
                YaraMetaEntry("explanation", YaraMetaValue.StringValue("Plain multi-line text.\nSecond sentence. This is a reason to look, not a conclusion.")),
                YaraMetaEntry("reference", YaraMetaValue.StringValue("https://example.org/doc")),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("suspicious")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("medium"))
            ),
            strings = emptyList()
        )

        val f = YaraFindingMapper.map(listOf(rawMatch)).single()
        assertEquals("Loads native helper library", f.title)
        assertEquals("lib/arm64-v8a/libnative.so", f.location)
        assertEquals("Plain multi-line text.\nSecond sentence. This is a reason to look, not a conclusion.", f.explanation)
        assertEquals(listOf("https://example.org/doc"), f.references)
        assertNull(f.author)
    }

    @Test
    fun `test mapper propagates sanitized author and leaves missing or blank author null`() {
        val withAuthor = RawYaraMatch(
            ruleId = "Author_Present_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("author", YaraMetaValue.StringValue("Analyst\u001B[31m\u202E\n\r")),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
            ),
            strings = emptyList()
        )
        val withBytesAuthor = RawYaraMatch(
            ruleId = "Author_Bytes_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry(
                    "author",
                    YaraMetaValue.BytesValue("BytesAuthor".toByteArray(Charsets.UTF_8).map { it.toInt() })
                ),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
            ),
            strings = emptyList()
        )
        val withBlankAuthor = RawYaraMatch(
            ruleId = "Author_Blank_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("author", YaraMetaValue.StringValue("   ")),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
            ),
            strings = emptyList()
        )
        val withNonStringAuthor = RawYaraMatch(
            ruleId = "Author_Int_Rule",
            entryName = "classes.dex",
            tags = emptyList(),
            meta = listOf(
                YaraMetaEntry("author", YaraMetaValue.IntValue(42L)),
                YaraMetaEntry("severity", YaraMetaValue.StringValue("info")),
                YaraMetaEntry("confidence", YaraMetaValue.StringValue("high"))
            ),
            strings = emptyList()
        )

        val findings = YaraFindingMapper.map(listOf(withAuthor, withBytesAuthor, withBlankAuthor, withNonStringAuthor))
            .associateBy { it.id }

        assertEquals("Analyst\\u001b[31m\\u202e\\n\\r", findings.getValue("Author_Present_Rule").author)
        assertEquals("BytesAuthor", findings.getValue("Author_Bytes_Rule").author)
        assertNull(findings.getValue("Author_Blank_Rule").author)
        assertNull(findings.getValue("Author_Int_Rule").author)
    }
}
