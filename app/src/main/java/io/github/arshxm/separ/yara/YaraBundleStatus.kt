package io.github.arshxm.separ.yara

/**
 * Result of verifying the bundled signed YARA-X rule bundle on-device.
 */
sealed interface YaraBundleStatus {
    data class Verified(
        val bundleVersion: String,
        val ruleCount: Int,
        val engineVersion: String
    ) : YaraBundleStatus

    data class Unavailable(
        val reason: String
    ) : YaraBundleStatus

    data class VerificationFailed(
        val code: String,
        val message: String
    ) : YaraBundleStatus
}

/**
 * Calm, honest single-line summary of [YaraBundleStatus] for Rules and Settings UI.
 */
fun formatYaraBundleSummary(status: YaraBundleStatus?): String = when (status) {
    null -> "Checking on-device YARA rule bundle..."
    is YaraBundleStatus.Verified ->
        "YARA bundle ${status.bundleVersion} · ${status.ruleCount} rules · Ed25519 verified (YARA-X ${status.engineVersion})"
    is YaraBundleStatus.Unavailable ->
        "On-device YARA bundle unavailable: ${status.reason}"
    is YaraBundleStatus.VerificationFailed ->
        "YARA bundle verification failed (${status.code}): ${status.message}"
}
