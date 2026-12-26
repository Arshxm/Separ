package io.github.arshxm.separ.scan

import io.github.arshxm.separ.core.manifest.ApplicationFlags
import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.core.manifest.IntentFilter
import io.github.arshxm.separ.core.manifest.ManifestComponent
import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.signing.CertificateDetails
import io.github.arshxm.separ.core.signing.SignatureInfo
import io.github.arshxm.separ.core.signing.SignatureInspector
import io.github.arshxm.separ.core.signing.SignatureSchemeStatus
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Pure-Kotlin mappers converting installed-app snapshots into :core manifest and signing models.
 */
object InstalledPackageMapper {

    private val LAUNCHER_INTENT_FILTER = IntentFilter(
        actions = listOf("android.intent.action.MAIN"),
        categories = listOf("android.intent.category.LAUNCHER")
    )

    fun toParsedManifest(metadata: InstalledPackageMetadata): ParsedManifest {
        val components = buildList {
            metadata.activities.mapTo(this) { toManifestComponent(ComponentType.ACTIVITY, it) }
            metadata.services.mapTo(this) { toManifestComponent(ComponentType.SERVICE, it) }
            metadata.receivers.mapTo(this) { toManifestComponent(ComponentType.RECEIVER, it) }
            metadata.providers.mapTo(this) { toManifestComponent(ComponentType.PROVIDER, it) }
        }

        return ParsedManifest(
            packageName = metadata.packageName,
            versionName = metadata.versionName,
            versionCode = metadata.versionCode,
            minSdkVersion = metadata.minSdkVersion,
            targetSdkVersion = metadata.targetSdkVersion,
            permissions = metadata.requestedPermissions,
            applicationFlags = ApplicationFlags(
                debuggable = metadata.applicationFlags.debuggable,
                allowBackup = metadata.applicationFlags.allowBackup,
                usesCleartextTraffic = metadata.applicationFlags.usesCleartextTraffic
            ),
            components = components
        )
    }

    /**
     * Maps raw X.509 DER certificate bytes from PackageManager into a :core [SignatureInfo].
     *
     * PackageManager does not expose APK Signing Block scheme presence or run Separ's own
     * cryptographic verification, so v1-v4 scheme statuses are marked [SignatureSchemeStatus.NOT_CHECKED]
     * and [SignatureInfo.isVerified] stays `false`.
     */
    fun toSignatureInfo(certificateDerBytes: List<ByteArray>): SignatureInfo {
        if (certificateDerBytes.isEmpty()) {
            return SignatureInfo(
                v1Status = SignatureSchemeStatus.NOT_CHECKED,
                v2Status = SignatureSchemeStatus.NOT_CHECKED,
                v3Status = SignatureSchemeStatus.NOT_CHECKED,
                v4Status = SignatureSchemeStatus.NOT_CHECKED,
                isVerified = false,
                isUnreadable = true,
                unreadableReason = "No signing certificates reported by PackageManager",
                warnings = listOf("PackageManager reported no signing certificates")
            )
        }

        val factory = CertificateFactory.getInstance("X.509")
        val seenSha256 = HashSet<String>()
        val certificates = mutableListOf<CertificateDetails>()
        val errors = mutableListOf<String>()

        certificateDerBytes.forEachIndexed { index, derBytes ->
            try {
                val parsed = factory.generateCertificate(ByteArrayInputStream(derBytes)) as? X509Certificate
                if (parsed == null) {
                    errors.add("Signing certificate #$index is not an X.509 certificate")
                } else {
                    val details = toCertificateDetails(parsed)
                    if (seenSha256.add(details.sha256Fingerprint)) {
                        certificates.add(details)
                    }
                }
            } catch (e: Exception) {
                errors.add("Signing certificate #$index could not be parsed: ${e.message ?: e::class.simpleName}")
            }
        }

        val unreadable = certificates.isEmpty() && errors.isNotEmpty()
        return SignatureInfo(
            v1Status = SignatureSchemeStatus.NOT_CHECKED,
            v2Status = SignatureSchemeStatus.NOT_CHECKED,
            v3Status = SignatureSchemeStatus.NOT_CHECKED,
            v4Status = SignatureSchemeStatus.NOT_CHECKED,
            isVerified = false,
            isUnreadable = unreadable,
            unreadableReason = if (unreadable) errors.first() else null,
            certificates = certificates,
            hasDebugCertificate = certificates.any { it.isDebugCertificate },
            warnings = listOf("APK Signing Block scheme presence is not exposed via PackageManager"),
            errors = errors
        )
    }

    private fun toManifestComponent(
        type: ComponentType,
        component: InstalledComponentMetadata
    ): ManifestComponent {
        return ManifestComponent(
            type = type,
            name = component.name,
            permission = component.permission,
            readPermission = component.readPermission,
            writePermission = component.writePermission,
            explicitExported = null,
            effectiveExported = component.exported,
            intentFilters = if (component.isLauncher) listOf(LAUNCHER_INTENT_FILTER) else emptyList()
        )
    }

    private fun toCertificateDetails(cert: X509Certificate): CertificateDetails {
        val subject = cert.subjectX500Principal.name
        val issuer = cert.issuerX500Principal.name
        val sha256 = formatFingerprint(digest("SHA-256", cert.encoded))
        val sha1 = formatFingerprint(digest("SHA-1", cert.encoded))
        return CertificateDetails(
            subject = subject,
            issuer = issuer,
            validFrom = cert.notBefore.toInstant().toString(),
            validTo = cert.notAfter.toInstant().toString(),
            signatureAlgorithm = cert.sigAlgName,
            sha256Fingerprint = sha256,
            sha1Fingerprint = sha1,
            isDebugCertificate = SignatureInspector.isDebugCert(subject, issuer)
        )
    }

    private fun digest(algorithm: String, bytes: ByteArray): ByteArray {
        return MessageDigest.getInstance(algorithm).digest(bytes)
    }

    private fun formatFingerprint(bytes: ByteArray): String {
        return bytes.joinToString(":") { "%02X".format(it) }
    }
}
