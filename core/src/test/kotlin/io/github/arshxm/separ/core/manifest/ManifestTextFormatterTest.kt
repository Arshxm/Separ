package io.github.arshxm.separ.core.manifest

import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.value.ValueType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ManifestTextFormatterTest {

    private fun createSampleAxmlDoc(): ResXmlDocument {
        val doc = ResXmlDocument()
        val manifest = doc.newElement("manifest")
        manifest.getOrCreateAttribute("package", 0).valueAsString = "io.github.arshxm.separ.test"

        val usesSdk = manifest.newElement("uses-sdk")
        usesSdk.getOrCreateAttribute("android:minSdkVersion", 0x0101020c).setTypeAndData(ValueType.DEC, 21)
        usesSdk.getOrCreateAttribute("android:targetSdkVersion", 0x01010270).setTypeAndData(ValueType.DEC, 34)

        val perm1 = manifest.newElement("uses-permission")
        perm1.getOrCreateAttribute("android:name", 0x01010003).valueAsString = "android.permission.INTERNET"

        val perm2 = manifest.newElement("uses-permission")
        perm2.getOrCreateAttribute("android:name", 0x01010003).valueAsString = "android.permission.SYSTEM_ALERT_WINDOW"

        val app = manifest.newElement("application")
        app.getOrCreateAttribute("android:debuggable", 0x0101000f).setTypeAndData(ValueType.BOOLEAN, 1)
        app.getOrCreateAttribute("android:allowBackup", 0x01010280).setTypeAndData(ValueType.BOOLEAN, 1)
        app.getOrCreateAttribute("android:icon", 0x01010002).setTypeAndData(ValueType.REFERENCE, 0x7f080001)
        // Unmodeled attribute
        app.getOrCreateAttribute("android:customUnmodeledAttribute", 0).valueAsString = "customValue"

        val act = app.newElement("activity")
        act.getOrCreateAttribute("android:name", 0x01010003).valueAsString = ".MainActivity"
        act.getOrCreateAttribute("android:exported", 0x01010010).setTypeAndData(ValueType.BOOLEAN, 1)

        doc.refreshFull()
        return doc
    }

    @Test
    fun `test format produces reconstructed comment and version`() {
        val doc = createSampleAxmlDoc()
        val result = ManifestTextFormatter.format(doc)
        assertNotNull(result)

        val lines = result!!.text.lines()
        assertEquals("<!-- Reconstructed AndroidManifest.xml (Separ Manifest Synthesizer v1) -->", lines[0])
        assertEquals("<?xml version=\"1.0\" encoding=\"utf-8\"?>", lines[1])
        assertTrue(lines[2].startsWith("<manifest"))
    }

    @Test
    fun `test format preserves unmodeled attributes and reference format`() {
        val doc = createSampleAxmlDoc()
        val result = ManifestTextFormatter.format(doc)
        assertNotNull(result)

        assertTrue(result!!.text.contains("android:customUnmodeledAttribute=\"customValue\""))
        assertTrue(result.text.contains("android:icon=\"@0x7f080001\""))
    }

    @Test
    fun `test line number tracking accuracy`() {
        val doc = createSampleAxmlDoc()
        val result = ManifestTextFormatter.format(doc)
        assertNotNull(result)

        val lineNumbers = result!!.lineNumbers
        val lines = result.text.lines()

        val alertPermLine = lineNumbers.permissionLines["android.permission.SYSTEM_ALERT_WINDOW"]
        assertNotNull(alertPermLine)
        assertTrue(lines[alertPermLine!! - 1].contains("android.permission.SYSTEM_ALERT_WINDOW"))

        val debuggableLine = lineNumbers.applicationFlagLines["debuggable"]
        assertNotNull(debuggableLine)
        assertTrue(lines[debuggableLine!! - 1].contains("debuggable"))

        val actLine = lineNumbers.componentLines["io.github.arshxm.separ.test.MainActivity"]
        assertNotNull(actLine)
        assertTrue(lines[actLine!! - 1].contains("MainActivity"))

        val targetSdkLine = lineNumbers.targetSdkLine
        assertNotNull(targetSdkLine)
        assertTrue(lines[targetSdkLine!! - 1].contains("targetSdkVersion") || lines[targetSdkLine - 1].contains("<uses-sdk"))
    }

    @Test
    fun `test attribute sanitization against ANSI and control characters`() {
        val doc = ResXmlDocument()
        val manifest = doc.newElement("manifest")
        manifest.getOrCreateAttribute("package", 0).valueAsString = "io.github.arshxm.separ.test"

        val app = manifest.newElement("application")
        val maliciousAttr = app.getOrCreateAttribute("android:malicious", 0)
        maliciousAttr.valueAsString = "\u001B[31mInjected\u001B[0m\u0000Control"

        val result = ManifestTextFormatter.format(doc)
        assertNotNull(result)
        assertTrue(result!!.text.contains("android:malicious=\"\\u001b[31mInjected\\u001b[0m\\u0000Control\""))
    }

    @Test
    fun `test null and empty handling`() {
        assertNull(ManifestTextFormatter.format(null as ByteArray?))
        assertNull(ManifestTextFormatter.format(ByteArray(0)))
    }
}
