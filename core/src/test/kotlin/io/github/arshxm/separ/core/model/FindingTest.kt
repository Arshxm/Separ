package io.github.arshxm.separ.core.model

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class FindingTest {

    @Test
    fun `test Finding serialization and deserialization roundtrip`() {
        val original = Finding(
            id = "perm-overlay-accessibility",
            title = "Overlay and accessibility service detected",
            source = Source.YAML,
            severity = Severity.SUSPICIOUS,
            confidence = Confidence.HIGH,
            location = "AndroidManifest.xml",
            evidence = "SYSTEM_ALERT_WINDOW with BIND_ACCESSIBILITY_SERVICE",
            explanation = "Overlay combined with an accessibility service is a common banking-trojan pattern.",
            references = listOf("https://cwe.mitre.org/data/definitions/200.html"),
            author = "Separ"
        )

        val encoded = SeparJson.pretty.encodeToString(original)
        assertTrue(encoded.contains("\"id\": \"perm-overlay-accessibility\""))
        assertTrue(encoded.contains("\"severity\": \"SUSPICIOUS\""))
        assertTrue(encoded.contains("\"confidence\": \"HIGH\""))
        assertTrue(encoded.contains("\"source\": \"YAML\""))
        assertTrue(encoded.contains("\"author\": \"Separ\""))

        val decoded = SeparJson.pretty.decodeFromString<Finding>(encoded)
        assertEquals(original, decoded)
        assertEquals("Separ", decoded.author)
    }

    @Test
    fun `test Finding serialization and deserialization with null author and absent author key`() {
        val withNullAuthor = Finding(
            id = "yara-unavailable",
            title = "YARA rules did not run",
            source = Source.HEURISTIC,
            severity = Severity.INFO,
            confidence = Confidence.MEDIUM,
            location = "",
            evidence = "yr not found",
            explanation = "Engine unavailable.",
            references = emptyList(),
            author = null
        )

        val encoded = SeparJson.compact.encodeToString(withNullAuthor)
        val jsonObj = SeparJson.compact.parseToJsonElement(encoded) as JsonObject
        assertEquals(JsonNull, jsonObj["author"])
        val decodedNull = SeparJson.compact.decodeFromString<Finding>(encoded)
        assertNull(decodedNull.author)
        assertEquals(withNullAuthor, decodedNull)

        // Backwards compatibility: older JSON omitting "author" key
        val legacyJson = """
            {
                "id": "legacy-rule",
                "title": "Legacy Title",
                "source": "YAML",
                "severity": "INFO",
                "confidence": "HIGH",
                "location": "AndroidManifest.xml",
                "evidence": "ev",
                "explanation": "exp",
                "references": []
            }
        """.trimIndent()
        val decodedLegacy = SeparJson.compact.decodeFromString<Finding>(legacyJson)
        assertNull(decodedLegacy.author)
    }

    @Test
    fun `test public JSON contract asserts all Finding fields are present in JSON`() {
        val finding = Finding(
            id = "test-rule",
            title = "Test Title",
            source = Source.HEURISTIC,
            severity = Severity.INFO,
            confidence = Confidence.LOW,
            location = "classes.dex",
            evidence = "sample evidence",
            explanation = "sample explanation",
            references = emptyList()
        )

        for (jsonInstance in listOf(SeparJson.compact, SeparJson.pretty)) {
            val encoded = jsonInstance.encodeToString(finding)
            val jsonElement = jsonInstance.parseToJsonElement(encoded)
            assertTrue(jsonElement is JsonObject, "Serialized finding must be a JSON object")
            val jsonObject = jsonElement as JsonObject

            val expectedFields = setOf(
                "id",
                "title",
                "source",
                "severity",
                "confidence",
                "location",
                "evidence",
                "explanation",
                "references",
                "author"
            )

            assertEquals(
                expectedFields,
                jsonObject.keys,
                "Public JSON contract violated: all Finding fields must be serialized explicitly"
            )
            assertEquals(JsonNull, jsonObject["author"])
        }
    }

    @Test
    fun `test compact JSON serializes non-null author field`() {
        val finding = Finding(
            id = "test-rule",
            title = "Test Title",
            source = Source.YARA,
            severity = Severity.INFO,
            confidence = Confidence.LOW,
            location = "classes.dex",
            evidence = "ev",
            explanation = "exp",
            references = emptyList(),
            author = "Analyst"
        )
        val jsonObj = SeparJson.compact.parseToJsonElement(
            SeparJson.compact.encodeToString(finding)
        ) as JsonObject
        assertEquals(JsonPrimitive("Analyst"), jsonObj["author"])
    }

    @Test
    fun `test compact JSON emits single line without formatting newlines`() {
        val finding = Finding(
            id = "test-rule",
            title = "Test Title",
            source = Source.HEURISTIC,
            severity = Severity.INFO,
            confidence = Confidence.LOW,
            location = "classes.dex",
            evidence = "sample evidence",
            explanation = "sample explanation",
            references = emptyList()
        )

        val compactJson = SeparJson.compact.encodeToString(finding)
        assertFalse(compactJson.contains("\n"), "Compact JSON must not contain newline characters")
        assertTrue(compactJson.startsWith("{") && compactJson.endsWith("}"))

        val decoded = SeparJson.compact.decodeFromString<Finding>(compactJson)
        assertEquals(finding, decoded)
    }

    @Test
    fun `test Finding deserialization ignores unknown keys`() {
        val jsonWithUnknownFields = """
            {
                "id": "vuln-debuggable",
                "title": "Application is debuggable",
                "source": "YAML",
                "severity": "SUSPICIOUS",
                "confidence": "HIGH",
                "location": "AndroidManifest.xml",
                "evidence": "android:debuggable=\"true\"",
                "explanation": "Debuggable apps allow memory inspection.",
                "references": [],
                "unknownField": "futureValue",
                "extraMetadata": { "score": 9.5 }
            }
        """.trimIndent()

        val decoded = SeparJson.compact.decodeFromString<Finding>(jsonWithUnknownFields)
        assertEquals("vuln-debuggable", decoded.id)
        assertEquals("Application is debuggable", decoded.title)
    }

    @Test
    fun `test enum values`() {
        assertEquals(listOf("YARA", "YAML", "HEURISTIC"), Source.entries.map { it.name })
        assertEquals(listOf("INFO", "SUSPICIOUS", "MALICIOUS"), Severity.entries.map { it.name })
        assertEquals(listOf("LOW", "MEDIUM", "HIGH"), Confidence.entries.map { it.name })
    }
}
