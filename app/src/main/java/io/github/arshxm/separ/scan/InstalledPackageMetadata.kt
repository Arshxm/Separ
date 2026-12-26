package io.github.arshxm.separ.scan

/**
 * Pure-Kotlin snapshot of application flags extracted from an installed package.
 */
data class InstalledApplicationFlags(
    val debuggable: Boolean = false,
    val allowBackup: Boolean = true,
    val usesCleartextTraffic: Boolean? = null
)

/**
 * Pure-Kotlin snapshot of a declared component extracted from an installed package.
 */
data class InstalledComponentMetadata(
    val name: String,
    val exported: Boolean,
    val permission: String? = null,
    val readPermission: String? = null,
    val writePermission: String? = null,
    val isLauncher: Boolean = false
)

/**
 * Pure-Kotlin snapshot of installed-app metadata extracted from Android's PackageInfo,
 * kept free of Android framework classes so mapping and rule evaluation stay JVM-testable.
 */
data class InstalledPackageMetadata(
    val packageName: String,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdkVersion: Int? = null,
    val targetSdkVersion: Int? = null,
    val requestedPermissions: List<String> = emptyList(),
    val applicationFlags: InstalledApplicationFlags = InstalledApplicationFlags(),
    val activities: List<InstalledComponentMetadata> = emptyList(),
    val services: List<InstalledComponentMetadata> = emptyList(),
    val receivers: List<InstalledComponentMetadata> = emptyList(),
    val providers: List<InstalledComponentMetadata> = emptyList(),
    val signingCertificateDerBytes: List<ByteArray> = emptyList()
)
