package io.github.arshxm.separ.ui.report

import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.pipeline.FindingOrder
import io.github.arshxm.separ.core.signing.SignatureInfo
import io.github.arshxm.separ.core.signing.SignatureSchemeStatus
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/**
 * Pure-Kotlin snapshot of an Android component for the Manifest inspector tab.
 */
data class ReportComponentSnapshot(
    val type: ComponentType,
    val name: String,
    val effectiveExported: Boolean,
    val permission: String? = null,
    val readPermission: String? = null,
    val writePermission: String? = null,
    val hasLauncherIntent: Boolean = false
)

/**
 * Pure-Kotlin snapshot of [ParsedManifest] persisted alongside saved reports.
 */
data class ReportManifestSnapshot(
    val packageName: String,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdkVersion: Int? = null,
    val targetSdkVersion: Int? = null,
    val debuggable: Boolean = false,
    val allowBackup: Boolean = true,
    val usesCleartextTraffic: Boolean? = null,
    val permissions: List<String> = emptyList(),
    val components: List<ReportComponentSnapshot> = emptyList()
) {
    companion object {
        fun fromParsedManifest(manifest: ParsedManifest): ReportManifestSnapshot {
            return ReportManifestSnapshot(
                packageName = manifest.packageName,
                versionName = manifest.versionName,
                versionCode = manifest.versionCode,
                minSdkVersion = manifest.minSdkVersion,
                targetSdkVersion = manifest.targetSdkVersion,
                debuggable = manifest.applicationFlags.debuggable,
                allowBackup = manifest.applicationFlags.allowBackup,
                usesCleartextTraffic = manifest.applicationFlags.usesCleartextTraffic,
                permissions = manifest.permissions,
                components = manifest.components.map { component ->
                    ReportComponentSnapshot(
                        type = component.type,
                        name = component.name,
                        effectiveExported = component.effectiveExported,
                        permission = component.permission,
                        readPermission = component.readPermission,
                        writePermission = component.writePermission,
                        hasLauncherIntent = component.hasLauncherIntent
                    )
                }
            )
        }

        fun encodeToJson(snapshot: ReportManifestSnapshot): String {
            val jsonObject = buildJsonObject {
                put("packageName", snapshot.packageName)
                putNullableString("versionName", snapshot.versionName)
                putNullableLong("versionCode", snapshot.versionCode)
                putNullableInt("minSdkVersion", snapshot.minSdkVersion)
                putNullableInt("targetSdkVersion", snapshot.targetSdkVersion)
                put("debuggable", snapshot.debuggable)
                put("allowBackup", snapshot.allowBackup)
                putNullableBoolean("usesCleartextTraffic", snapshot.usesCleartextTraffic)
                put(
                    "permissions",
                    buildJsonArray {
                        snapshot.permissions.forEach { add(JsonPrimitive(it)) }
                    }
                )
                put(
                    "components",
                    buildJsonArray {
                        snapshot.components.forEach { component ->
                            add(
                                buildJsonObject {
                                    put("type", component.type.name)
                                    put("name", component.name)
                                    put("effectiveExported", component.effectiveExported)
                                    putNullableString("permission", component.permission)
                                    putNullableString("readPermission", component.readPermission)
                                    putNullableString("writePermission", component.writePermission)
                                    put("hasLauncherIntent", component.hasLauncherIntent)
                                }
                            )
                        }
                    }
                )
            }
            return SeparJson.compact.encodeToString(JsonObject.serializer(), jsonObject)
        }

        fun decodeFromJson(json: String): ReportManifestSnapshot? {
            return runCatching {
                val obj = SeparJson.compact.parseToJsonElement(json).jsonObject
                val permissions = (obj["permissions"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.content }
                    ?: emptyList()
                val components = (obj["components"] as? JsonArray)
                    ?.map { element ->
                        val item = element.jsonObject
                        val typeName = item.getValue("type").jsonPrimitive.content
                        ReportComponentSnapshot(
                            type = ComponentType.valueOf(typeName),
                            name = item.getValue("name").jsonPrimitive.content,
                            effectiveExported = item.getValue("effectiveExported").jsonPrimitive.boolean,
                            permission = item.optString("permission"),
                            readPermission = item.optString("readPermission"),
                            writePermission = item.optString("writePermission"),
                            hasLauncherIntent = (item["hasLauncherIntent"] as? JsonPrimitive)?.booleanOrNull ?: false
                        )
                    }
                    ?: emptyList()
                ReportManifestSnapshot(
                    packageName = obj.getValue("packageName").jsonPrimitive.content,
                    versionName = obj.optString("versionName"),
                    versionCode = obj.optLong("versionCode"),
                    minSdkVersion = obj.optInt("minSdkVersion"),
                    targetSdkVersion = obj.optInt("targetSdkVersion"),
                    debuggable = (obj["debuggable"] as? JsonPrimitive)?.booleanOrNull ?: false,
                    allowBackup = (obj["allowBackup"] as? JsonPrimitive)?.booleanOrNull ?: true,
                    usesCleartextTraffic = (obj["usesCleartextTraffic"] as? JsonPrimitive)?.booleanOrNull,
                    permissions = permissions,
                    components = components
                )
            }.getOrNull()
        }
    }
}

/**
 * Pure-Kotlin snapshot of a signing certificate for the Signing inspector tab.
 */
data class ReportCertificateSnapshot(
    val subject: String,
    val issuer: String,
    val validFrom: String,
    val validTo: String,
    val signatureAlgorithm: String,
    val sha256Fingerprint: String,
    val sha1Fingerprint: String,
    val isDebugCertificate: Boolean
)

/**
 * Pure-Kotlin snapshot of [SignatureInfo] persisted alongside saved reports.
 */
data class ReportSigningSnapshot(
    val v1Status: SignatureSchemeStatus,
    val v2Status: SignatureSchemeStatus,
    val v3Status: SignatureSchemeStatus,
    val v4Status: SignatureSchemeStatus,
    val isVerified: Boolean,
    val isUnreadable: Boolean = false,
    val unreadableReason: String? = null,
    val hasDebugCertificate: Boolean = false,
    val certificates: List<ReportCertificateSnapshot> = emptyList(),
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList()
) {
    companion object {
        fun fromSignatureInfo(info: SignatureInfo): ReportSigningSnapshot {
            return ReportSigningSnapshot(
                v1Status = info.v1Status,
                v2Status = info.v2Status,
                v3Status = info.v3Status,
                v4Status = info.v4Status,
                isVerified = info.isVerified,
                isUnreadable = info.isUnreadable,
                unreadableReason = info.unreadableReason,
                hasDebugCertificate = info.hasDebugCertificate,
                certificates = info.certificates.map { cert ->
                    ReportCertificateSnapshot(
                        subject = cert.subject,
                        issuer = cert.issuer,
                        validFrom = cert.validFrom,
                        validTo = cert.validTo,
                        signatureAlgorithm = cert.signatureAlgorithm,
                        sha256Fingerprint = cert.sha256Fingerprint,
                        sha1Fingerprint = cert.sha1Fingerprint,
                        isDebugCertificate = cert.isDebugCertificate
                    )
                },
                warnings = info.warnings,
                errors = info.errors
            )
        }

        fun encodeToJson(snapshot: ReportSigningSnapshot): String {
            val jsonObject = buildJsonObject {
                put("v1Status", snapshot.v1Status.name)
                put("v2Status", snapshot.v2Status.name)
                put("v3Status", snapshot.v3Status.name)
                put("v4Status", snapshot.v4Status.name)
                put("isVerified", snapshot.isVerified)
                put("isUnreadable", snapshot.isUnreadable)
                putNullableString("unreadableReason", snapshot.unreadableReason)
                put("hasDebugCertificate", snapshot.hasDebugCertificate)
                put(
                    "certificates",
                    buildJsonArray {
                        snapshot.certificates.forEach { cert ->
                            add(
                                buildJsonObject {
                                    put("subject", cert.subject)
                                    put("issuer", cert.issuer)
                                    put("validFrom", cert.validFrom)
                                    put("validTo", cert.validTo)
                                    put("signatureAlgorithm", cert.signatureAlgorithm)
                                    put("sha256Fingerprint", cert.sha256Fingerprint)
                                    put("sha1Fingerprint", cert.sha1Fingerprint)
                                    put("isDebugCertificate", cert.isDebugCertificate)
                                }
                            )
                        }
                    }
                )
                put(
                    "warnings",
                    buildJsonArray {
                        snapshot.warnings.forEach { add(JsonPrimitive(it)) }
                    }
                )
                put(
                    "errors",
                    buildJsonArray {
                        snapshot.errors.forEach { add(JsonPrimitive(it)) }
                    }
                )
            }
            return SeparJson.compact.encodeToString(JsonObject.serializer(), jsonObject)
        }

        fun decodeFromJson(json: String): ReportSigningSnapshot? {
            return runCatching {
                val obj = SeparJson.compact.parseToJsonElement(json).jsonObject
                val certificates = (obj["certificates"] as? JsonArray)
                    ?.map { element ->
                        val item = element.jsonObject
                        ReportCertificateSnapshot(
                            subject = item.getValue("subject").jsonPrimitive.content,
                            issuer = item.getValue("issuer").jsonPrimitive.content,
                            validFrom = item.getValue("validFrom").jsonPrimitive.content,
                            validTo = item.getValue("validTo").jsonPrimitive.content,
                            signatureAlgorithm = item.getValue("signatureAlgorithm").jsonPrimitive.content,
                            sha256Fingerprint = item.getValue("sha256Fingerprint").jsonPrimitive.content,
                            sha1Fingerprint = item.getValue("sha1Fingerprint").jsonPrimitive.content,
                            isDebugCertificate = (item["isDebugCertificate"] as? JsonPrimitive)?.booleanOrNull ?: false
                        )
                    }
                    ?: emptyList()
                val warnings = (obj["warnings"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.content }
                    ?: emptyList()
                val errors = (obj["errors"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.content }
                    ?: emptyList()
                ReportSigningSnapshot(
                    v1Status = SignatureSchemeStatus.valueOf(obj.getValue("v1Status").jsonPrimitive.content),
                    v2Status = SignatureSchemeStatus.valueOf(obj.getValue("v2Status").jsonPrimitive.content),
                    v3Status = SignatureSchemeStatus.valueOf(obj.getValue("v3Status").jsonPrimitive.content),
                    v4Status = SignatureSchemeStatus.valueOf(obj.getValue("v4Status").jsonPrimitive.content),
                    isVerified = obj.getValue("isVerified").jsonPrimitive.boolean,
                    isUnreadable = (obj["isUnreadable"] as? JsonPrimitive)?.booleanOrNull ?: false,
                    unreadableReason = obj.optString("unreadableReason"),
                    hasDebugCertificate = (obj["hasDebugCertificate"] as? JsonPrimitive)?.booleanOrNull ?: false,
                    certificates = certificates,
                    warnings = warnings,
                    errors = errors
                )
            }.getOrNull()
        }
    }
}

/**
 * Display/copy-only evidence excerpt extracted from a scan finding.
 * Treat [location] and [evidence] strictly as literal strings, never as archive paths.
 */
data class ReportEvidenceItem(
    val id: String,
    val title: String,
    val severity: Severity,
    val confidence: Confidence,
    val source: Source,
    val location: String,
    val evidence: String,
    val author: String? = null
)

/**
 * Returns findings with non-blank evidence or location in canonical [FindingOrder].
 */
fun extractEvidenceItems(findings: List<Finding>): List<ReportEvidenceItem> {
    return FindingOrder.sort(findings)
        .filter { it.evidence.isNotBlank() || it.location.isNotBlank() }
        .map { finding ->
            ReportEvidenceItem(
                id = finding.id,
                title = finding.title,
                severity = finding.severity,
                confidence = finding.confidence,
                source = finding.source,
                location = finding.location,
                evidence = finding.evidence,
                author = finding.author
            )
        }
}

fun findFindingForEvidenceItem(findings: List<Finding>, item: ReportEvidenceItem): Finding? {
    return findings.firstOrNull {
        it.id == item.id &&
            it.location == item.location &&
            it.evidence == item.evidence &&
            it.severity == item.severity &&
            it.title == item.title
    }
}

private fun kotlinx.serialization.json.JsonObjectBuilder.putNullableString(key: String, value: String?) {
    if (value != null) put(key, value) else put(key, JsonNull)
}

private fun kotlinx.serialization.json.JsonObjectBuilder.putNullableLong(key: String, value: Long?) {
    if (value != null) put(key, value) else put(key, JsonNull)
}

private fun kotlinx.serialization.json.JsonObjectBuilder.putNullableInt(key: String, value: Int?) {
    if (value != null) put(key, value) else put(key, JsonNull)
}

private fun kotlinx.serialization.json.JsonObjectBuilder.putNullableBoolean(key: String, value: Boolean?) {
    if (value != null) put(key, value) else put(key, JsonNull)
}

private fun JsonObject.optString(key: String): String? {
    val primitive = this[key] as? JsonPrimitive ?: return null
    return if (primitive is JsonNull) null else primitive.content
}

private fun JsonObject.optLong(key: String): Long? {
    val primitive = this[key] as? JsonPrimitive ?: return null
    return if (primitive is JsonNull) null else primitive.longOrNull
}

private fun JsonObject.optInt(key: String): Int? {
    val primitive = this[key] as? JsonPrimitive ?: return null
    return if (primitive is JsonNull) null else primitive.intOrNull
}
