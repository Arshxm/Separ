package io.github.arshxm.separ.core.manifest

import com.reandroid.arsc.chunk.xml.ResXmlAttribute
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.value.ValueType
import io.github.arshxm.separ.core.util.EvidenceSanitizer
import java.io.ByteArrayInputStream

/**
 * Line numbers mapped during manifest text synthesis.
 * All line numbers are 1-based line indices into the synthesized XML text.
 */
data class ManifestLineNumbers(
    val manifestLine: Int = 1,
    val permissionLines: Map<String, Int> = emptyMap(),
    val applicationFlagLines: Map<String, Int> = emptyMap(),
    val componentLines: Map<String, Int> = emptyMap(),
    val usesSdkLine: Int? = null,
    val targetSdkLine: Int? = null
)

/**
 * Result of manifest text reconstruction.
 */
data class SynthesizedManifestResult(
    val text: String,
    val lineNumbers: ManifestLineNumbers
)

/**
 * Formats a binary AndroidManifest.xml XML tree into canonical, human-readable XML text.
 * Markedly annotated as reconstructed and decoupled from binary chunk header line numbers.
 */
object ManifestTextFormatter {

    fun format(manifestBytes: ByteArray?): SynthesizedManifestResult? {
        if (manifestBytes == null || manifestBytes.isEmpty()) return null
        return try {
            val doc = ResXmlDocument()
            doc.readBytes(ByteArrayInputStream(manifestBytes))
            format(doc)
        } catch (_: Throwable) {
            null
        }
    }

    fun format(doc: ResXmlDocument): SynthesizedManifestResult? {
        val root = doc.documentElement ?: return null
        return format(root)
    }

    fun format(root: ResXmlElement): SynthesizedManifestResult {
        val sb = StringBuilder()
        var currentLine = 1

        val permissionLines = mutableMapOf<String, Int>()
        val applicationFlagLines = mutableMapOf<String, Int>()
        val componentLines = mutableMapOf<String, Int>()
        var usesSdkLine: Int? = null
        var targetSdkLine: Int? = null

        fun appendLine(str: String) {
            sb.append(str).append("\n")
            currentLine++
        }

        // Header comments marking reconstructed status and synthesizer version
        appendLine("<!-- Reconstructed AndroidManifest.xml (Separ Manifest Synthesizer v1) -->")
        appendLine("<?xml version=\"1.0\" encoding=\"utf-8\"?>")

        val manifestLine = currentLine
        val packageName = root.attrValue("package") ?: ""

        fun formatElement(elem: ResXmlElement, indent: Int) {
            val indentStr = "  ".repeat(indent)
            val tag = elem.name ?: "unknown"
            val elemStartLine = currentLine

            if (tag == "uses-sdk") {
                usesSdkLine = elemStartLine
            }
            if (tag in listOf("activity", "activity-alias", "service", "receiver", "provider")) {
                val rawName = elem.attrValue("name")
                if (rawName != null) {
                    val resolvedName = ManifestParser.resolveComponentName(packageName, rawName)
                    componentLines[resolvedName] = elemStartLine
                }
            }
            if (tag == "uses-permission") {
                val permName = elem.attrValue("name")
                if (permName != null) {
                    permissionLines[permName] = elemStartLine
                }
            }

            val attrs = mutableListOf<ResXmlAttribute>()
            for (a in elem.attributes) {
                attrs.add(a)
            }

            val sortedAttrs = attrs.sortedWith(Comparator { a1, a2 ->
                val n1 = a1.getName(true) ?: ""
                val n2 = a2.getName(true) ?: ""
                val p1 = attrPriority(n1)
                val p2 = attrPriority(n2)
                if (p1 != p2) p1.compareTo(p2) else n1.compareTo(n2)
            })

            val childElements = elem.elements.asSequence().toList()
            val attrFormatted = sortedAttrs.map { a ->
                val attrName = (a.getName(false) ?: a.name ?: "").substringAfter(":")
                Pair(attrName, formatAttribute(a))
            }

            fun recordAttrLine(attrName: String, line: Int) {
                when (tag) {
                    "uses-permission" -> {
                        if (attrName == "name") {
                            val permName = elem.attrValue("name")
                            if (permName != null) permissionLines[permName] = line
                        }
                    }
                    "uses-sdk" -> {
                        if (attrName == "targetSdkVersion") {
                            targetSdkLine = line
                        }
                    }
                    "application" -> {
                        if (attrName in listOf("debuggable", "allowBackup", "usesCleartextTraffic")) {
                            applicationFlagLines[attrName] = line
                        }
                    }
                    "activity", "activity-alias", "service", "receiver", "provider" -> {
                        if (attrName == "name") {
                            val rawName = elem.attrValue("name")
                            if (rawName != null) {
                                val resolvedName = ManifestParser.resolveComponentName(packageName, rawName)
                                componentLines[resolvedName] = line
                            }
                        }
                    }
                }
            }

            val nameAttrIndex = attrFormatted.indexOfFirst { it.first == "name" }

            if (nameAttrIndex != -1) {
                // Decision B: android:name is printed on the same line as the opening tag (<activity android:name="..."
                // with remaining attributes on following lines), and component findings point at that line.
                val nameAttr = attrFormatted[nameAttrIndex]
                val otherAttrs = attrFormatted.filterIndexed { idx, _ -> idx != nameAttrIndex }

                recordAttrLine("name", currentLine)

                if (otherAttrs.isEmpty()) {
                    if (childElements.isEmpty()) {
                        appendLine("$indentStr<$tag ${nameAttr.second} />")
                    } else {
                        appendLine("$indentStr<$tag ${nameAttr.second}>")
                        for (child in childElements) {
                            formatElement(child, indent + 1)
                        }
                        appendLine("$indentStr</$tag>")
                    }
                } else {
                    appendLine("$indentStr<$tag ${nameAttr.second}")
                    for ((attrName, attrStr) in otherAttrs) {
                        val line = currentLine
                        recordAttrLine(attrName, line)
                        appendLine("$indentStr    $attrStr")
                    }
                    if (childElements.isEmpty()) {
                        appendLine("$indentStr/>")
                    } else {
                        appendLine("$indentStr>")
                        for (child in childElements) {
                            formatElement(child, indent + 1)
                        }
                        appendLine("$indentStr</$tag>")
                    }
                }
            } else {
                if (childElements.isEmpty()) {
                    if (attrFormatted.isEmpty()) {
                        appendLine("$indentStr<$tag />")
                    } else if (attrFormatted.size == 1 && attrFormatted[0].second.length < 60) {
                        val line = currentLine
                        for ((attrName, _) in attrFormatted) {
                            recordAttrLine(attrName, line)
                        }
                        appendLine("$indentStr<$tag ${attrFormatted[0].second} />")
                    } else {
                        appendLine("$indentStr<$tag")
                        for ((attrName, attrStr) in attrFormatted) {
                            val line = currentLine
                            recordAttrLine(attrName, line)
                            appendLine("$indentStr    $attrStr")
                        }
                        appendLine("$indentStr/>")
                    }
                } else {
                    if (attrFormatted.isEmpty()) {
                        appendLine("$indentStr<$tag>")
                    } else if (attrFormatted.size == 1 && attrFormatted[0].second.length < 60) {
                        val line = currentLine
                        for ((attrName, _) in attrFormatted) {
                            recordAttrLine(attrName, line)
                        }
                        appendLine("$indentStr<$tag ${attrFormatted[0].second}>")
                    } else {
                        appendLine("$indentStr<$tag")
                        for ((attrName, attrStr) in attrFormatted) {
                            val line = currentLine
                            recordAttrLine(attrName, line)
                            appendLine("$indentStr    $attrStr")
                        }
                        appendLine("$indentStr>")
                    }

                    for (child in childElements) {
                        formatElement(child, indent + 1)
                    }
                    appendLine("$indentStr</$tag>")
                }
            }
        }

        formatElement(root, 0)

        val lineNumbers = ManifestLineNumbers(
            manifestLine = manifestLine,
            permissionLines = permissionLines,
            applicationFlagLines = applicationFlagLines,
            componentLines = componentLines,
            usesSdkLine = usesSdkLine,
            targetSdkLine = targetSdkLine
        )

        return SynthesizedManifestResult(
            text = sb.toString(),
            lineNumbers = lineNumbers
        )
    }

    private fun attrPriority(name: String): Int {
        return when {
            name == "package" || name == "android:name" -> 1
            name == "android:exported" -> 2
            name == "android:permission" || name == "android:readPermission" || name == "android:writePermission" -> 3
            else -> 10
        }
    }

    private fun formatAttribute(attr: ResXmlAttribute): String {
        val rawName = attr.getName(true) ?: attr.name ?: "unknown"
        val name = EvidenceSanitizer.sanitize(rawName)
        val value = formatAttributeValue(attr)
        val sanitizedValue = EvidenceSanitizer.sanitize(value)
        val xmlEscaped = xmlEscape(sanitizedValue)
        return "$name=\"$xmlEscaped\""
    }

    private fun formatAttributeValue(attr: ResXmlAttribute): String {
        val vt = attr.valueType ?: return attr.valueAsString ?: ""
        return when {
            vt == ValueType.STRING -> attr.valueAsString ?: ""
            vt == ValueType.BOOLEAN -> attr.valueAsBoolean.toString()
            vt == ValueType.DEC -> attr.data.toString()
            vt == ValueType.HEX -> "0x%x".format(attr.data)
            vt.isReference -> {
                val data = attr.data
                if (data == 0) "@null" else "@0x%08x".format(data)
            }
            else -> attr.valueAsString ?: attr.data.toString()
        }
    }

    private fun ResXmlElement.attrValue(targetName: String): String? {
        val cleanTarget = targetName.substringAfter(":")
        val a = attributes.asSequence().firstOrNull {
            val attrName = it.name ?: ""
            attrName == targetName || attrName == "android:$targetName" || attrName.substringAfter(":") == cleanTarget
        } ?: return null
        return a.valueAsString ?: if (a.valueType == ValueType.BOOLEAN) {
            a.valueAsBoolean.toString()
        } else if (a.valueType == ValueType.DEC || a.valueType == ValueType.HEX) {
            a.data.toString()
        } else {
            null
        }
    }

    private fun xmlEscape(str: String): String {
        val sb = StringBuilder(str.length)
        for (ch in str) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&apos;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }
}
