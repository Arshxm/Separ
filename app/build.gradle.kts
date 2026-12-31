import java.io.File
import java.io.StringReader
import java.util.Properties
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

abstract class CopySeparRulesTask : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val rulesInputDir: DirectoryProperty

    @get:OutputDirectory
    abstract val assetsOutputDir: DirectoryProperty

    @TaskAction
    fun copyRules() {
        val srcDir = rulesInputDir.get().asFile
        val outRoot = assetsOutputDir.get().asFile
        val targetDir = File(outRoot, "rules/yaml")
        targetDir.deleteRecursively()
        targetDir.mkdirs()
        val yamlFiles = srcDir
            .listFiles { file -> file.isFile && (file.extension == "yaml" || file.extension == "yml") }
            ?.sortedBy { it.name }
            ?: emptyList()
        for (file in yamlFiles) {
            file.copyTo(File(targetDir, file.name), overwrite = true)
        }
    }
}

android {
    namespace = "io.github.arshxm.separ"
    compileSdk {
        version = release(37)
    }

    val localPropsText = providers.fileContents(
        rootProject.layout.projectDirectory.file("local.properties")
    ).asText.orNull
    val rawPubKeyHex = if (!localPropsText.isNullOrBlank()) {
        val props = Properties()
        props.load(StringReader(localPropsText))
        props.getProperty("separ.ruleBundlePubKeyHex", "").trim()
    } else {
        ""
    }
    val ruleBundlePubKeyHex = if (rawPubKeyHex.matches(Regex("^[0-9a-fA-F]{64}$"))) {
        rawPubKeyHex.lowercase()
    } else {
        ""
    }

    defaultConfig {
        applicationId = "io.github.arshxm.separ"
        minSdk = 31
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("String", "RULE_BUNDLE_PUBKEY_HEX", "\"$ruleBundlePubKeyHex\"")
    }

    buildTypes {
        release {
            optimization {
                enable = false
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }

    // Opt-in per-ABI splits (-Psepar.abiSplits=true) preserve default universal APK builds
    // for connectedAndroidTest while letting release/packaging produce per-ABI APKs.
    val enableAbiSplits = providers.gradleProperty("separ.abiSplits")
        .map { it.toBoolean() }
        .getOrElse(false)

    splits {
        abi {
            isEnable = enableAbiSplits
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = true
        }
    }

    // Store .so files uncompressed and page-aligned in the APK for 16 KB page-size compatibility.
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

val sourceYamlRulesDir = rootProject.layout.projectDirectory.dir("rules/yaml")
androidComponents {
    onVariants { variant ->
        val taskName = "copy${variant.name.replaceFirstChar { it.uppercase() }}YamlRulesAssets"
        val copyTask = tasks.register<CopySeparRulesTask>(taskName) {
            rulesInputDir.set(sourceYamlRulesDir)
        }
        variant.sources.assets?.addGeneratedSourceDirectory(
            copyTask,
            CopySeparRulesTask::assetsOutputDir
        )
    }
}

dependencies {
    implementation(project(":core"))
    implementation(libs.kotlinx.serialization.json)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}