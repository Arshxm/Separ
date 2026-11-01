package io.github.arshxm.separ.core.signing

import com.android.apksig.ApkVerifier
import com.android.apksig.apk.ApkUtils
import com.android.apksig.util.DataSources
import io.github.arshxm.separ.core.extract.ExtractedEntry
import io.github.arshxm.separ.core.extract.ResilientZipExtractor
import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

object SignatureInspector {

    private const val APK_SIGNATURE_SCHEME_V2_BLOCK_ID = 0x7109871a
    private val APK_SIGNATURE_SCHEME_V3_BLOCK_ID = 0xf05368c0.toInt()
    private const val APK_SIGNATURE_SCHEME_V31_BLOCK_ID = 0x1b93ad61

    fun inspect(
        file: File,
        minCheckedPlatformVersion: Int = 21,
        archiveEntries: List<ExtractedEntry>? = null
    ): SignatureInfo {
        if (!file.exists()) {
            return SignatureInfo(
                v1Status = SignatureSchemeStatus.NOT_PRESENT,
                v2Status = SignatureSchemeStatus.NOT_CHECKED,
                v3Status = SignatureSchemeStatus.NOT_CHECKED,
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
        } catch (e: Exception) {
            runFallback(file, e, archiveEntries)
        }
    }

    fun inspect(
        bytes: ByteArray,
        minCheckedPlatformVersion: Int = 21,
        archiveEntries: List<ExtractedEntry>? = null
    ): SignatureInfo {
        val tempFile = Files.createTempFile("separ-signing-", ".apk").toFile()
        return try {
            tempFile.writeBytes(bytes)
            inspect(tempFile, minCheckedPlatformVersion, archiveEntries)
        } finally {
            tempFile.delete()
        }
    }

    private fun runFallback(
        file: File,
        apksigException: Exception,
        archiveEntries: List<ExtractedEntry>?
    ): SignatureInfo {
        val entries = getOrExtractEntries(file, archiveEntries)
        val (certs, certWarnings) = extractCertificates(file, entries)

        // Physical scheme block presence detection
        val physicalBlocks = inspectSigningBlockIds(file)
        val hasSf = entries.any {
            val name = it.name.uppercase()
            name.startsWith("META-INF/") && name.endsWith(".SF")
        } || hasV1JarSignatureEntries(file)

        // v1 is PRESENT only if a META-INF/*.SF entry exists, per Step 3 physical check
        val v1Status = if (hasSf) SignatureSchemeStatus.PRESENT else SignatureSchemeStatus.NOT_PRESENT

        // v2 and v3 must NEVER be NOT_PRESENT in fallback result.
        // Use physical block inspection if found; otherwise set to NOT_CHECKED.
        val v2Status = if (physicalBlocks.contains(APK_SIGNATURE_SCHEME_V2_BLOCK_ID)) {
            SignatureSchemeStatus.PRESENT
        } else {
            SignatureSchemeStatus.NOT_CHECKED
        }

        val v3Status = if (physicalBlocks.contains(APK_SIGNATURE_SCHEME_V3_BLOCK_ID) ||
            physicalBlocks.contains(APK_SIGNATURE_SCHEME_V31_BLOCK_ID)
        ) {
            SignatureSchemeStatus.PRESENT
        } else {
            SignatureSchemeStatus.NOT_CHECKED
        }

        val v4Status = SignatureSchemeStatus.NOT_CHECKED

        val allWarnings = mutableListOf<String>()
        allWarnings.add("Signature verification incomplete: ${apksigException.message}")
        allWarnings.addAll(certWarnings)

        return if (certs.isNotEmpty()) {
            val certDetailsList = certs.distinctBy { it.encoded.contentHashCode() }.map { toCertificateDetails(it) }
            val hasDebug = certDetailsList.any { it.isDebugCertificate }
            SignatureInfo(
                v1Status = v1Status,
                v2Status = v2Status,
                v3Status = v3Status,
                v4Status = v4Status,
                isVerified = false,
                isUnreadable = false,
                unreadableReason = null,
                certificates = certDetailsList,
                hasDebugCertificate = hasDebug,
                warnings = allWarnings,
                errors = emptyList()
            )
        } else {
            SignatureInfo(
                v1Status = v1Status,
                v2Status = v2Status,
                v3Status = v3Status,
                v4Status = v4Status,
                isVerified = false,
                isUnreadable = true,
                unreadableReason = "Signing information could not be read: ${apksigException::class.simpleName ?: "Exception"}: ${apksigException.message}",
                certificates = emptyList(),
                hasDebugCertificate = false,
                warnings = allWarnings,
                errors = listOf("Failed analyzing signature: ${apksigException::class.qualifiedName}: ${apksigException.message}")
            )
        }
    }

    private fun getOrExtractEntries(file: File, archiveEntries: List<ExtractedEntry>?): List<ExtractedEntry> {
        if (archiveEntries != null) return archiveEntries
        return try {
            ResilientZipExtractor.extract(file).entries
        } catch (_: Exception) {
            emptyList()
        }
    }

    private data class CertificateExtractionResult(
        val certificates: List<X509Certificate>,
        val warnings: List<String>
    )

    private fun extractCertificates(
        file: File,
        entries: List<ExtractedEntry>
    ): CertificateExtractionResult {
        val certs = mutableListOf<X509Certificate>()
        val warnings = mutableListOf<String>()

        val certEntries = entries.filter {
            val name = it.name.uppercase()
            name.startsWith("META-INF/") && (name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC"))
        }

        if (certEntries.isNotEmpty()) {
            try {
                val cf = CertificateFactory.getInstance("X.509")
                for (entry in certEntries) {
                    try {
                        ByteArrayInputStream(entry.data).use { stream ->
                            val parsed = cf.generateCertificates(stream)
                            for (c in parsed) {
                                if (c is X509Certificate) {
                                    certs.add(c)
                                }
                            }
                        }
                    } catch (e: Exception) {
                        warnings.add("Failed to parse certificate entry '${entry.name}': ${e.message}")
                    }
                }
            } catch (e: Exception) {
                warnings.add("Failed to initialize X.509 CertificateFactory: ${e.message}")
            }
        } else {
            // Fallback to java.util.zip.ZipFile if no in-memory entries were found
            try {
                val cf = CertificateFactory.getInstance("X.509")
                ZipFile(file).use { zip ->
                    val enum = zip.entries()
                    while (enum.hasMoreElements()) {
                        val entry = enum.nextElement()
                        val name = entry.name.uppercase()
                        if (name.startsWith("META-INF/") && (name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC"))) {
                            try {
                                zip.getInputStream(entry).use { stream ->
                                    val parsed = cf.generateCertificates(stream)
                                    for (c in parsed) {
                                        if (c is X509Certificate) {
                                            certs.add(c)
                                        }
                                    }
                                }
                            } catch (e: Exception) {
                                warnings.add("Failed to parse certificate entry '${entry.name}': ${e.message}")
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                // Ignore ZipFile failure
            }
        }

        return CertificateExtractionResult(certs, warnings)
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
        } catch (_: Exception) {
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
        } catch (_: Exception) {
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
