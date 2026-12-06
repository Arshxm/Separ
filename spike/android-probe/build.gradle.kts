plugins {
    id("com.android.application") version "9.4.1"
}

val tempBase = System.getenv("TEMP") ?: System.getProperty("java.io.tmpdir")
val probeRoot = file("$tempBase/separ-spike-2dd")

android {
    namespace = "io.github.arshxm.separ.probe"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "io.github.arshxm.separ.probe"
        minSdk = 31
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
    }

    buildFeatures {
        buildConfig = true
    }

    flavorDimensions += "nativeLib"
    productFlavors {
        create("withNative") {
            dimension = "nativeLib"
            buildConfigField("boolean", "HAS_NATIVE", "true")
        }
        create("noNative") {
            dimension = "nativeLib"
            buildConfigField("boolean", "HAS_NATIVE", "false")
        }
    }

    sourceSets {
        getByName("main") {
            assets.directories.add("$probeRoot/assets")
        }
        getByName("withNative") {
            jniLibs.directories.add("$probeRoot/jniLibs")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}
