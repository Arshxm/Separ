package io.github.arshxm.separ.core.signing

import kotlinx.serialization.Serializable

@Serializable
enum class SignatureSchemeStatus {
    PRESENT,
    NOT_PRESENT,
    NOT_CHECKED
}

@Serializable
data class CertificateDetails(
    val subject: String,
    val issuer: String,
    val validFrom: String,
    val validTo: String,
    val signatureAlgorithm: String,
    val sha256Fingerprint: String,
    val sha1Fingerprint: String,
    val isDebugCertificate: Boolean
)

@Serializable
data class SignatureInfo(
    val v1Status: SignatureSchemeStatus,
    val v2Status: SignatureSchemeStatus,
    val v3Status: SignatureSchemeStatus,
    val v4Status: SignatureSchemeStatus = SignatureSchemeStatus.NOT_CHECKED,
    val isVerified: Boolean,
    val isUnreadable: Boolean = false,
    val unreadableReason: String? = null,
    val certificates: List<CertificateDetails> = emptyList(),
    val hasDebugCertificate: Boolean = false,
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList()
)
