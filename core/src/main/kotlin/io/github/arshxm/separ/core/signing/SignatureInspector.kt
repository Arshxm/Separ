package io.github.arshxm.separ.core.signing

import com.android.apksig.ApkVerifier
import com.android.apksig.apk.ApkUtils
import com.android.apksig.util.DataSources
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteOrder
import java.nio.file.Files
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

object SignatureInspector {

    private const val APK_SIGNATURE_SCHEME_V2_BLOCK_ID = 0x7109871a
    private val APK_SIGNATURE_SCHEME_V3_BLOCK_ID = 0xf05368c0.toInt()
    private const val APK_SIGNATURE_SCHEME_V31_BLOCK_ID = 0x1b93ad61

    fun inspect(file: File, minCheckedPlatformVersion: Int = 21): SignatureInfo {
        if (!file.exists()) {
            return SignatureInfo(
                v1Status = SignatureSchemeStatus.NOT_PRESENT,
                v2Status = SignatureSchemeStatus.NOT_PRESENT,
                v3Status = SignatureSchemeStatus.NOT_PRESENT,
                v4Status = SignatureSchemeStatus.NOT_CHECKED,
                isVerified = false,
                isUnreadable = true,
                unreadableReason = "File not found: ${file.absolutePath}",
                errors = listOf("File not found: ${file.absolutePath}")
            )
        }

        return try {
            val verifier = ApkVerifier.Builder(file)
                .setMinCheckedPlatformVersion(minCheckedPlatformVersion)
                .build()
            val result = verifier.verify()
            mapVerifierResult(file, result)
        } catch (t: Throwable) {
            SignatureInfo(
                v1Status = SignatureSchemeStatus.NOT_PRESENT,
                v2Status = SignatureSchemeStatus.NOT_PRESENT,
                v3Status = SignatureSchemeStatus.NOT_PRESENT,
                v4Status = SignatureSchemeStatus.NOT_CHECKED,
                isVerified = false,
                isUnreadable = true,
                unreadableReason = "Signing information could not be read: ${t::class.simpleName ?: "Exception"}: ${t.message}",
                errors = listOf("Failed analyzing signature: ${t::class.qualifiedName}: ${t.message}")
            )
        }
    }

    fun inspect(bytes: ByteArray, minCheckedPlatformVersion: Int = 21): SignatureInfo {
        val tempFile = Files.createTempFile("separ-signing-", ".apk").toFile()
        return try {
            tempFile.writeBytes(bytes)
            inspect(tempFile, minCheckedPlatformVersion)
        } finally {
            tempFile.delete()
        }
    }

    private fun mapVerifierResult(file: File, result: ApkVerifier.Result): SignatureInfo {
        // Physical scheme block presence detection
        val physicalBlocks = inspectSigningBlockIds(file)
        val hasV1JarEntries = hasV1JarSignatureEntries(file)

        val v1Present = result.isVerifiedUsingV1Scheme ||
                result.v1SchemeSigners.isNotEmpty() ||
                result.v1SchemeIgnoredSigners.isNotEmpty() ||
                hasV1JarEntries

        val v2Present = result.isVerifiedUsingV2Scheme ||
                result.v2SchemeSigners.isNotEmpty() ||
                physicalBlocks.contains(APK_SIGNATURE_SCHEME_V2_BLOCK_ID)

        val v3Present = result.isVerifiedUsingV3Scheme ||
                result.v3SchemeSigners.isNotEmpty() ||
                result.v31SchemeSigners.isNotEmpty() ||
                physicalBlocks.contains(APK_SIGNATURE_SCHEME_V3_BLOCK_ID) ||
                physicalBlocks.contains(APK_SIGNATURE_SCHEME_V31_BLOCK_ID)

        val allCerts = mutableListOf<X509Certificate>()
        allCerts.addAll(result.signerCertificates)
        result.v3SchemeSigners.forEach { s -> s.certificate?.let { allCerts.add(it) } }
        result.v31SchemeSigners.forEach { s -> s.certificate?.let { allCerts.add(it) } }
        result.v2SchemeSigners.forEach { s -> s.certificate?.let { allCerts.add(it) } }
        result.v1SchemeSigners.forEach { s -> s.certificate?.let { allCerts.add(it) } }
        result.v1SchemeIgnoredSigners.forEach { s -> s.certificate?.let { allCerts.add(it) } }

        // Deduplicate certificates by encoded bytes
        val uniqueCerts = allCerts.distinctBy { it.encoded.contentHashCode() }
        val certDetailsList = uniqueCerts.map { toCertificateDetails(it) }

        val hasDebug = certDetailsList.any { it.isDebugCertificate }
        val warnings = result.warnings.map { "${it.issue}: ${it.params.joinToString()}" }
        val errors = result.allErrors.map { "${it.issue}: ${it.params.joinToString()}" }

        val hasCorruptedSigningBlock = result.allErrors.any { error ->
            val issue = error.issue.name
            issue == "JAR_SIG_MISSING_APK_SIG_REFERENCED" ||
                    issue.contains("MALFORMED") ||
                    issue.contains("CORRUPT")
        }
        val isUnreadable = hasCorruptedSigningBlock
        val unreadableReason = if (hasCorruptedSigningBlock) {
            "Signing information could not be read: ${result.allErrors.first().issue}"
        } else {
            null
        }

        return SignatureInfo(
            v1Status = if (v1Present) SignatureSchemeStatus.PRESENT else SignatureSchemeStatus.NOT_PRESENT,
            v2Status = if (v2Present) SignatureSchemeStatus.PRESENT else SignatureSchemeStatus.NOT_PRESENT,
            v3Status = if (v3Present) SignatureSchemeStatus.PRESENT else SignatureSchemeStatus.NOT_PRESENT,
            v4Status = SignatureSchemeStatus.NOT_CHECKED,
            isVerified = result.isVerified,
            isUnreadable = isUnreadable,
            unreadableReason = unreadableReason,
            certificates = certDetailsList,
            hasDebugCertificate = hasDebug,
            warnings = warnings,
            errors = errors
        )
    }

    private fun inspectSigningBlockIds(file: File): Set<Int> {
        return try {
            RandomAccessFile(file, "r").use { raf ->
                val ds = DataSources.asDataSource(raf)
                val block = ApkUtils.findApkSigningBlock(ds)
                val blocks = com.android.apksig.internal.apk.ApkSigningBlockUtils.getApkSignatureBlocks(block.contents)
                blocks.map { it.second }.toSet()
            }
        } catch (_: Throwable) {
            emptySet()
        }
    }

    private fun hasV1JarSignatureEntries(file: File): Boolean {
        return try {
            ZipFile(file).use { zip ->
                val entries = zip.entries()
                var hasManifest = false
                var hasSignatureFile = false
                while (entries.hasMoreElements()) {
                    val name = entries.nextElement().name
                    if (name.equals("META-INF/MANIFEST.MF", ignoreCase = true)) {
                        hasManifest = true
                    } else if (name.startsWith("META-INF/", ignoreCase = true) && name.endsWith(".SF", ignoreCase = true)) {
                        hasSignatureFile = true
                    }
                }
                hasManifest && hasSignatureFile
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun toCertificateDetails(cert: X509Certificate): CertificateDetails {
        val subject = cert.subjectX500Principal.name
        val issuer = cert.issuerX500Principal.name
        val sha256 = formatFingerprint(computeDigest("SHA-256", cert.encoded))
        val sha1 = formatFingerprint(computeDigest("SHA-1", cert.encoded))
        val isDebug = isDebugCert(subject, issuer)

        return CertificateDetails(
            subject = subject,
            issuer = issuer,
            validFrom = cert.notBefore.toInstant().toString(),
            validTo = cert.notAfter.toInstant().toString(),
            signatureAlgorithm = cert.sigAlgName,
            sha256Fingerprint = sha256,
            sha1Fingerprint = sha1,
            isDebugCertificate = isDebug
        )
    }

    fun isDebugCert(subject: String, issuer: String): Boolean {
        val upperSubject = subject.uppercase()
        val upperIssuer = issuer.uppercase()
        return (upperSubject.contains("CN=ANDROID DEBUG") || upperIssuer.contains("CN=ANDROID DEBUG")) &&
                (upperSubject.contains("O=ANDROID") || upperIssuer.contains("O=ANDROID"))
    }

    private fun computeDigest(algorithm: String, data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance(algorithm)
        return md.digest(data)
    }

    private fun formatFingerprint(bytes: ByteArray): String {
        return bytes.joinToString(":") { "%02X".format(it) }
    }
}
