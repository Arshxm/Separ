package io.github.arshxm.separ.core.manifest

import com.reandroid.arsc.chunk.xml.ResXmlElement
import com.reandroid.arsc.chunk.xml.ResXmlDocument
import com.reandroid.arsc.value.ValueType
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import java.io.ByteArrayInputStream

object ManifestParser {

    fun parse(manifestBytes: ByteArray?): ParsedManifest {
        if (manifestBytes == null || manifestBytes.isEmpty()) {
            return ParsedManifest(
                packageName = "",
                isMalformed = true,
                malformedReason = "AndroidManifest.xml is missing from the archive"
            )
        }

        return try {
            val doc = ResXmlDocument()
            doc.readBytes(ByteArrayInputStream(manifestBytes))
            val manifestElement = doc.documentElement
                ?: return ParsedManifest(
                    packageName = "",
                    isMalformed = true,
                    malformedReason = "No root <manifest> element found in binary XML"
                )

            val packageName = manifestElement.attr("package") ?: ""
            val versionName = manifestElement.attr("versionName")
            val versionCode = manifestElement.attrLong("versionCode")

            val usesSdkElement = manifestElement.childElement("uses-sdk")
            val minSdkVersion = usesSdkElement?.attrInt("minSdkVersion")
            val targetSdkVersion = usesSdkElement?.attrInt("targetSdkVersion")

            val permissions = manifestElement.childElements("uses-permission").mapNotNull {
                it.attr("name")
            }

            val appElement = manifestElement.childElement("application")
            val appFlags = if (appElement != null) {
                ApplicationFlags(
                    debuggable = appElement.attrBoolean("debuggable") ?: false,
                    allowBackup = appElement.attrBoolean("allowBackup") ?: true,
                    usesCleartextTraffic = appElement.attrBoolean("usesCleartextTraffic")
                )
            } else {
                ApplicationFlags()
            }

            val components = mutableListOf<ManifestComponent>()
            if (appElement != null) {
                extractComponents(appElement, ComponentType.ACTIVITY, "activity", packageName, targetSdkVersion, components)
                extractComponents(appElement, ComponentType.ACTIVITY_ALIAS, "activity-alias", packageName, targetSdkVersion, components)
                extractComponents(appElement, ComponentType.SERVICE, "service", packageName, targetSdkVersion, components)
                extractComponents(appElement, ComponentType.RECEIVER, "receiver", packageName, targetSdkVersion, components)
                extractComponents(appElement, ComponentType.PROVIDER, "provider", packageName, targetSdkVersion, components)
            }

            ParsedManifest(
                packageName = packageName,
                versionName = versionName,
                versionCode = versionCode,
                minSdkVersion = minSdkVersion,
                targetSdkVersion = targetSdkVersion,
                permissions = permissions,
                applicationFlags = appFlags,
                components = components,
                isMalformed = false,
                malformedReason = null
            )
        } catch (t: Throwable) {
            ParsedManifest(
                packageName = "",
                isMalformed = true,
                malformedReason = "Failed decoding binary XML: ${t::class.qualifiedName}: ${t.message}"
            )
        }
    }

    private fun extractComponents(
        appElement: ResXmlElement,
        type: ComponentType,
        tagName: String,
        packageName: String,
        targetSdkVersion: Int?,
        outComponents: MutableList<ManifestComponent>
    ) {
        val elements = appElement.childElements(tagName)
        for (elem in elements) {
            val rawName = elem.attr("name") ?: continue
            val resolvedName = resolveComponentName(packageName, rawName)
            val rawTargetActivity = if (type == ComponentType.ACTIVITY_ALIAS) elem.attr("targetActivity") else null
            val targetActivity = rawTargetActivity?.let { resolveComponentName(packageName, it) }
            val permission = elem.attr("permission")
            val readPermission = if (type == ComponentType.PROVIDER) elem.attr("readPermission") else null
            val writePermission = if (type == ComponentType.PROVIDER) elem.attr("writePermission") else null
            val explicitExported = elem.attrBoolean("exported")

            val intentFilters = mutableListOf<IntentFilter>()
            val filterElements = elem.childElements("intent-filter")
            for (filterElem in filterElements) {
                val actions = filterElem.childElements("action").mapNotNull { it.attr("name") }
                val categories = filterElem.childElements("category").mapNotNull { it.attr("name") }
                val priority = filterElem.attrInt("priority") ?: 0
                intentFilters.add(IntentFilter(actions = actions, categories = categories, priority = priority))
            }

            // Android export default resolution:
            // 1. Explicit declaration is authoritative.
            // 2. <provider>: defaults to true only on API <= 16; defaults to false on API 17+.
            //    Intent filters do NOT default a provider to exported on API 17+.
            // 3. <activity>, <activity-alias>, <service>, <receiver>:
            //    defaults to true if intent filters exist, false if absent.
            val effectiveExported = if (explicitExported != null) {
                explicitExported
            } else {
                when (type) {
                    ComponentType.PROVIDER -> {
                        targetSdkVersion != null && targetSdkVersion <= 16
                    }
                    ComponentType.ACTIVITY,
                    ComponentType.ACTIVITY_ALIAS,
                    ComponentType.SERVICE,
                    ComponentType.RECEIVER -> {
                        intentFilters.isNotEmpty()
                    }
                }
            }

            outComponents.add(
                ManifestComponent(
                    type = type,
                    name = resolvedName,
                    targetActivity = targetActivity,
                    permission = permission,
                    readPermission = readPermission,
                    writePermission = writePermission,
                    explicitExported = explicitExported,
                    effectiveExported = effectiveExported,
                    intentFilters = intentFilters
                )
            )
        }
    }

    fun resolveComponentName(packageName: String, name: String): String {
        return when {
            name.startsWith(".") -> "$packageName$name"
            !name.contains(".") -> "$packageName.$name"
            else -> name
        }
    }

    fun toFinding(manifest: ParsedManifest): Finding? {
        if (!manifest.isMalformed) return null
        return Finding(
            id = "manifest-malformed",
            title = "AndroidManifest.xml could not be parsed",
            source = Source.HEURISTIC,
            severity = Severity.SUSPICIOUS,
            confidence = Confidence.MEDIUM,
            location = "AndroidManifest.xml",
            evidence = manifest.malformedReason ?: "Corrupted or unreadable binary XML",
            explanation = "The manifest could not be read because the file is damaged, malformed, or intentionally tampered with. This is a reason to look, not a conclusion.",
            references = emptyList()
        )
    }

    private fun ResXmlElement.childElement(name: String): ResXmlElement? {
        val clean = name.substringAfter(":")
        return elements.asSequence().firstOrNull { it.name.substringAfter(":") == clean }
    }

    private fun ResXmlElement.childElements(name: String): List<ResXmlElement> {
        val clean = name.substringAfter(":")
        return elements.asSequence().filter { it.name.substringAfter(":") == clean }.toList()
    }

    private fun ResXmlElement.attr(targetName: String): String? {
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

    private fun ResXmlElement.attrBoolean(name: String): Boolean? {
        val str = attr(name) ?: return null
        return str.toBooleanStrictOrNull()
    }

    private fun ResXmlElement.attrInt(name: String): Int? {
        val str = attr(name) ?: return null
        return str.toIntOrNull()
    }

    private fun ResXmlElement.attrLong(name: String): Long? {
        val str = attr(name) ?: return null
        return str.toLongOrNull()
    }
}
