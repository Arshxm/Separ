package io.github.arshxm.separ.scan

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.content.res.AssetManager
import android.os.Build
import io.github.arshxm.separ.core.rules.YamlRule
import io.github.arshxm.separ.core.rules.YamlRuleLoader
import java.util.Locale

/**
 * Thin Android framework bridge for extracting installed-app metadata via [PackageManager]
 * and loading bundled YAML rules from APK [AssetManager].
 */
object AndroidInstalledAppProvider {

    private const val PACKAGE_QUERY_FLAGS: Long = (
        PackageManager.GET_PERMISSIONS.toLong() or
            PackageManager.GET_ACTIVITIES.toLong() or
            PackageManager.GET_SERVICES.toLong() or
            PackageManager.GET_RECEIVERS.toLong() or
            PackageManager.GET_PROVIDERS.toLong() or
            PackageManager.GET_SIGNING_CERTIFICATES.toLong()
        )

    fun extractMetadata(
        packageInfo: PackageInfo,
        launcherActivities: Set<String> = emptySet()
    ): InstalledPackageMetadata {
        val appInfo = packageInfo.applicationInfo
        val appFlags = appInfo?.flags ?: 0
        val signingInfo = packageInfo.signingInfo
        val signatures = signingInfo?.let { info ->
            info.apkContentsSigners?.takeIf { it.isNotEmpty() }
                ?: info.signingCertificateHistory
        } ?: emptyArray()

        return InstalledPackageMetadata(
            packageName = packageInfo.packageName,
            versionName = packageInfo.versionName,
            versionCode = packageInfo.longVersionCode,
            minSdkVersion = appInfo?.minSdkVersion,
            targetSdkVersion = appInfo?.targetSdkVersion,
            requestedPermissions = packageInfo.requestedPermissions?.filterNotNull().orEmpty(),
            applicationFlags = InstalledApplicationFlags(
                debuggable = (appFlags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
                allowBackup = (appFlags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0,
                usesCleartextTraffic = appInfo?.let {
                    (it.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
                }
            ),
            activities = packageInfo.activities?.map { activity ->
                InstalledComponentMetadata(
                    name = activity.name,
                    exported = activity.exported,
                    permission = activity.permission,
                    isLauncher = activity.name in launcherActivities
                )
            }.orEmpty(),
            services = packageInfo.services?.map { service ->
                InstalledComponentMetadata(
                    name = service.name,
                    exported = service.exported,
                    permission = service.permission
                )
            }.orEmpty(),
            receivers = packageInfo.receivers?.map { receiver ->
                InstalledComponentMetadata(
                    name = receiver.name,
                    exported = receiver.exported,
                    permission = receiver.permission
                )
            }.orEmpty(),
            providers = packageInfo.providers?.map { provider ->
                InstalledComponentMetadata(
                    name = provider.name,
                    exported = provider.exported,
                    readPermission = provider.readPermission,
                    writePermission = provider.writePermission
                )
            }.orEmpty(),
            signingCertificateDerBytes = signatures.map { it.toByteArray() }
        )
    }

    fun loadInstalledApp(
        packageManager: PackageManager,
        packageName: String
    ): InstalledPackageMetadata {
        val packageInfo = getPackageInfoCompat(packageManager, packageName)
        val launcherActivities = queryLauncherActivityNames(packageManager, packageName)
        return extractMetadata(packageInfo, launcherActivities)
    }

    fun listInstalledAppSummaries(packageManager: PackageManager): List<InstalledAppSummary> {
        val packages = getInstalledPackagesWithFlags(packageManager, 0L)
        return packages
            .map { info ->
                val appInfo = info.applicationInfo
                val appFlags = appInfo?.flags ?: 0
                val rawLabel = appInfo?.loadLabel(packageManager)?.toString()?.trim()
                val appLabel = rawLabel?.takeIf { it.isNotEmpty() } ?: info.packageName
                InstalledAppSummary(
                    packageName = info.packageName,
                    appLabel = appLabel,
                    versionName = info.versionName,
                    versionCode = info.longVersionCode,
                    isSystemApp = (appFlags and ApplicationInfo.FLAG_SYSTEM) != 0
                )
            }
            .sortedWith(
                compareBy<InstalledAppSummary>(
                    { it.appLabel.lowercase(Locale.ROOT) },
                    { it.packageName }
                )
            )
    }

    fun listInstalledApps(
        packageManager: PackageManager,
        includeSystemApps: Boolean = false
    ): List<InstalledPackageMetadata> {
        val packages = getInstalledPackagesCompat(packageManager)
        return packages
            .asSequence()
            .filter { info ->
                if (includeSystemApps) {
                    true
                } else {
                    val flags = info.applicationInfo?.flags ?: 0
                    (flags and ApplicationInfo.FLAG_SYSTEM) == 0
                }
            }
            .map { info ->
                val launcherActivities = queryLauncherActivityNames(packageManager, info.packageName)
                extractMetadata(info, launcherActivities)
            }
            .sortedBy { it.packageName }
            .toList()
    }

    fun loadBundledYamlRules(
        assetManager: AssetManager,
        assetDir: String = "rules/yaml"
    ): List<YamlRule> {
        val fileNames = assetManager.list(assetDir)
            ?.filter { it.endsWith(".yaml") || it.endsWith(".yml") }
            ?.sorted()
            ?: emptyList()
        return fileNames.map { fileName ->
            val assetPath = "$assetDir/$fileName"
            val yamlText = assetManager.open(assetPath).bufferedReader(Charsets.UTF_8).use { it.readText() }
            YamlRuleLoader.loadRule(yamlText, sourceName = fileName)
        }
    }

    private fun queryLauncherActivityNames(
        packageManager: PackageManager,
        packageName: String
    ): Set<String> {
        val intent = Intent(Intent.ACTION_MAIN)
            .addCategory(Intent.CATEGORY_LAUNCHER)
            .setPackage(packageName)
        val resolved: List<ResolveInfo> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            packageManager.queryIntentActivities(intent, 0)
        }
        return resolved.mapNotNull { it.activityInfo?.name }.toSet()
    }

    private fun getPackageInfoCompat(
        packageManager: PackageManager,
        packageName: String
    ): PackageInfo {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PACKAGE_QUERY_FLAGS))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, PACKAGE_QUERY_FLAGS.toInt())
        }
    }

    private fun getInstalledPackagesCompat(packageManager: PackageManager): List<PackageInfo> {
        return getInstalledPackagesWithFlags(packageManager, PACKAGE_QUERY_FLAGS)
    }

    private fun getInstalledPackagesWithFlags(
        packageManager: PackageManager,
        flags: Long
    ): List<PackageInfo> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledPackages(flags.toInt())
        }
    }
}
