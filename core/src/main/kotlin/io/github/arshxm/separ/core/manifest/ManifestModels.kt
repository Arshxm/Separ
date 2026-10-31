package io.github.arshxm.separ.core.manifest

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class ComponentType {
    @SerialName("activity")
    ACTIVITY,
    @SerialName("activity-alias")
    ACTIVITY_ALIAS,
    @SerialName("service")
    SERVICE,
    @SerialName("receiver")
    RECEIVER,
    @SerialName("provider")
    PROVIDER
}

@Serializable
data class IntentFilter(
    val actions: List<String> = emptyList(),
    val categories: List<String> = emptyList(),
    val priority: Int = 0
) {
    val isLauncher: Boolean
        get() = actions.contains("android.intent.action.MAIN") &&
                categories.contains("android.intent.category.LAUNCHER")
}

@Serializable
data class ManifestComponent(
    val type: ComponentType,
    val name: String,
    val targetActivity: String? = null,
    val permission: String? = null,
    val readPermission: String? = null,
    val writePermission: String? = null,
    val explicitExported: Boolean? = null,
    val effectiveExported: Boolean,
    val intentFilters: List<IntentFilter> = emptyList()
) {
    val isExported: Boolean
        get() = effectiveExported

    val hasLauncherIntent: Boolean
        get() = intentFilters.any { it.isLauncher }
}

@Serializable
data class ApplicationFlags(
    val debuggable: Boolean = false,
    val allowBackup: Boolean = true, // Android default is true unless explicitly false
    val usesCleartextTraffic: Boolean? = null // default depends on targetSdk (false for API 28+)
)

@Serializable
data class ParsedManifest(
    val packageName: String,
    val versionName: String? = null,
    val versionCode: Long? = null,
    val minSdkVersion: Int? = null,
    val targetSdkVersion: Int? = null,
    val permissions: List<String> = emptyList(),
    val applicationFlags: ApplicationFlags = ApplicationFlags(),
    val components: List<ManifestComponent> = emptyList(),
    val isMalformed: Boolean = false,
    val malformedReason: String? = null
) {
    val activities: List<ManifestComponent>
        get() = components.filter { it.type == ComponentType.ACTIVITY }

    val activityAliases: List<ManifestComponent>
        get() = components.filter { it.type == ComponentType.ACTIVITY_ALIAS }

    val services: List<ManifestComponent>
        get() = components.filter { it.type == ComponentType.SERVICE }

    val receivers: List<ManifestComponent>
        get() = components.filter { it.type == ComponentType.RECEIVER }

    val providers: List<ManifestComponent>
        get() = components.filter { it.type == ComponentType.PROVIDER }
}
