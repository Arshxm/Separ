plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

val generateVersionFile = tasks.register("generateVersionFile") {
    val ver = rootProject.findProperty("version")?.toString()
        ?.takeIf { it.isNotEmpty() && it != "unspecified" }
        ?: "0.1.0"
    val outDir = layout.buildDirectory.dir("generated/resources/separ")
    inputs.property("version", ver)
    outputs.dir(outDir)
    doLast {
        val f = outDir.get().file("separ-version.txt").asFile
        f.parentFile.mkdirs()
        f.writeText(ver)
    }
}

sourceSets.main {
    resources.srcDir(layout.buildDirectory.dir("generated/resources/separ"))
}

tasks.processResources {
    dependsOn(generateVersionFile)
}

dependencies {
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kaml)
    implementation(libs.arsc.lib)
    implementation(libs.apksig)

    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
}
