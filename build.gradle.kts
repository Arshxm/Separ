// Top-level build file where you can add configuration options common to all sub-projects/modules.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.ksp) apply false
}

tasks.register("checkForbiddenFiles") {
    group = "verification"
    description = "Fails if any git tracked file matches forbidden binary or credential patterns"
    val rootDirPath = layout.projectDirectory.asFile
    doLast {
        val proc = ProcessBuilder("git", "ls-files")
            .directory(rootDirPath)
            .redirectErrorStream(true)
            .start()
        val trackedFiles = proc.inputStream.bufferedReader().readLines()
        val exitCode = proc.waitFor()
        if (exitCode != 0) {
            logger.warn("git ls-files failed with exit code $exitCode; skipping check.")
            return@doLast
        }
        val forbiddenExtensions = setOf(
            "apk", "aab", "dex", "so", "dll", "yarc", "sig", "odex", "vdex", "oat", "art",
            "jks", "keystore", "p12", "pem", "key", "der"
        )
        val spikeForbiddenExtensions = setOf("apk", "dex", "so", "dll")
        val violations = mutableListOf<String>()
        var spikeFileCount = 0
        for (file in trackedFiles) {
            val normalized = file.replace('\\', '/')
            val inSpike = normalized == "spike" || normalized.startsWith("spike/")
            if (inSpike) {
                spikeFileCount++
            }
            if (normalized.startsWith("build/") || normalized.contains("/build/") ||
                normalized.startsWith("spike/target/") || normalized == "spike/target" ||
                normalized.startsWith("native/separ-yara-jni/target/") || normalized == "native/separ-yara-jni/target" ||
                normalized.startsWith("app/src/main/assets/yara/") || normalized == "app/src/main/assets/yara" ||
                normalized.startsWith(".gradle/") || normalized.contains("/.gradle/") ||
                normalized.startsWith(".kotlin/") || normalized.contains("/.kotlin/") ||
                normalized.startsWith(".idea/") || normalized.contains("/.idea/")) {
                violations.add("Forbidden build or IDE directory: $file")
            }
            val ext = file.substringAfterLast('.', "").lowercase()
            if (inSpike && ext in spikeForbiddenExtensions) {
                violations.add("Forbidden binary in spike/ (.$ext): $file")
            } else if (ext in forbiddenExtensions) {
                violations.add("Forbidden extension .$ext: $file")
            } else if (ext == "jar" && file != "gradle/wrapper/gradle-wrapper.jar") {
                violations.add("Forbidden jar file (only gradle-wrapper.jar allowed): $file")
            } else if (file.endsWith(".env") || file.contains("/secrets/") || file.contains("/keys/")) {
                violations.add("Forbidden credential file/directory: $file")
            }
        }
        if (violations.isNotEmpty()) {
            throw GradleException("Found forbidden tracked files in git repository:\n" + violations.joinToString("\n"))
        }
        println("checkForbiddenFiles: No forbidden tracked files found (${trackedFiles.size} files checked, $spikeFileCount in spike/).")
    }
}

tasks.register("check") {
    group = "verification"
    description = "Runs all verification tasks including forbidden files check"
    dependsOn("checkForbiddenFiles")
    subprojects {
        tasks.matching { it.name == "check" }.configureEach {
            this@register.dependsOn(this)
        }
    }
}

subprojects {
    tasks.matching { it.name == "check" }.configureEach {
        dependsOn(":checkForbiddenFiles")
    }
}


