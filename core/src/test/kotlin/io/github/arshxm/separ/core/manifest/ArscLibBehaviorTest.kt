package io.github.arshxm.separ.core.manifest

import com.reandroid.arsc.chunk.xml.ResXmlDocument
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class ArscLibBehaviorTest {

    private fun createValidAxmlBytes(): ByteArray {
        val doc = ResXmlDocument()
        val manifest = doc.newElement("manifest")
        manifest.getOrCreateAttribute("package", 0).valueAsString = "io.github.arshxm.separ.test"
        val app = manifest.newElement("application")
        app.getOrCreateAttribute("android:debuggable", 0).valueAsString = "true"
        doc.refreshFull()
        return doc.bytes
    }

    private fun testArscLibParse(bytes: ByteArray, testName: String): String {
        return try {
            val doc = ResXmlDocument()
            doc.readBytes(ByteArrayInputStream(bytes))
            val root = doc.documentElement
            val rootName = root?.name ?: "null"
            val childCount = root?.elementsCount ?: 0
            val pkgAttr = root?.searchAttributeByName("package")?.valueAsString
            "SUCCESS. Root: $rootName, Children: $childCount, Package: $pkgAttr"
        } catch (t: Throwable) {
            "CAUGHT_EXCEPTION: ${t::class.qualifiedName}: ${t.message}"
        }
    }

    @Test
    fun `test valid AXML parsing`() {
        val validBytes = createValidAxmlBytes()
        val result = testArscLibParse(validBytes, "valid-axml")
        println("[valid-axml] $result")
        assertNotNull(result)
        assertTrue(result.startsWith("SUCCESS"))
    }

    @Test
    fun `test bad chunk sizes`() {
        val validBytes = createValidAxmlBytes()
        val tampered = validBytes.copyOf()
        val bb = ByteBuffer.wrap(tampered).order(ByteOrder.LITTLE_ENDIAN)
        // Offset 4 is the chunk size in the 8-byte chunk header
        bb.putInt(4, 0x7FFFFFFF)

        val result = testArscLibParse(tampered, "bad-chunk-size")
        println("[bad-chunk-size] $result")
        assertNotNull(result)
    }

    @Test
    fun `test corrupted string pool`() {
        val validBytes = createValidAxmlBytes()
        val tampered = validBytes.copyOf()
        val bb = ByteBuffer.wrap(tampered).order(ByteOrder.LITTLE_ENDIAN)
        // String pool chunk: header type at offset 8 (4 bytes), size at offset 12 (4 bytes), stringCount at offset 16 (4 bytes)
        bb.putInt(16, 50000)

        val result = testArscLibParse(tampered, "corrupted-string-pool")
        println("[corrupted-string-pool] $result")
        assertNotNull(result)
    }

    @Test
    fun `test invalid attribute types`() {
        val validBytes = createValidAxmlBytes()
        val tampered = validBytes.copyOf()
        // Corrupt attribute data in the element chunk
        val offset = tampered.size - 10
        tampered[offset] = 0xFF.toByte()
        tampered[offset - 1] = 0xFF.toByte()

        val result = testArscLibParse(tampered, "invalid-attribute-types")
        println("[invalid-attribute-types] $result")
        assertNotNull(result)
    }

    @Test
    fun `test truncated file`() {
        val validBytes = createValidAxmlBytes()
        val truncated = validBytes.copyOfRange(0, (validBytes.size / 2).coerceAtLeast(8))

        val result = testArscLibParse(truncated, "truncated-file")
        println("[truncated-file] $result")
        assertNotNull(result)
    }
}
