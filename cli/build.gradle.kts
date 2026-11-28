plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    application
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

application {
    mainClass.set("io.github.arshxm.separ.cli.MainKt")
}

val copyRules = tasks.register("copyRules") {
    val rulesDir = rootProject.file("rules/yaml")
    inputs.dir(rulesDir)
    val outputDir = layout.buildDirectory.dir("generated/rules-resources/rules/yaml")
    outputs.dir(outputDir)
    doLast {
        val out = outputDir.get().asFile
        out.mkdirs()
        val yamlFiles = rulesDir.listFiles { f -> f.extension == "yaml" || f.extension == "yml" }?.sortedBy { it.name } ?: emptyList()
        for (f in yamlFiles) {
            f.copyTo(File(out, f.name), overwrite = true)
        }
        val names = yamlFiles.joinToString("\n") { it.name }
        File(out, "rules.list").writeText(names)
    }
}

sourceSets.main {
    resources.srcDir(layout.buildDirectory.dir("generated/rules-resources"))
}

val yaraIntegrationTestSourceSet = sourceSets.create("yaraIntegrationTest") {
    kotlin.srcDir("src/yaraIntegrationTest/kotlin")
    resources.srcDir("src/yaraIntegrationTest/resources")
    compileClasspath += sourceSets.main.get().output + configurations.testRuntimeClasspath.get()
    runtimeClasspath += output + compileClasspath
}

tasks.processResources {
    dependsOn(copyRules)
}

dependencies {
    implementation(project(":core"))
    implementation(libs.clikt)
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.arsc.lib)
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.jupiter.engine)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.test {
    useJUnitPlatform()
}

tasks.register<Test>("yaraIntegrationTest") {
    description = "Runs integration tests against a local yr 1.23.0 binary (decoupled from default test)."
    group = "verification"
    testClassesDirs = yaraIntegrationTestSourceSet.output.classesDirs
    classpath = yaraIntegrationTestSourceSet.runtimeClasspath
    useJUnitPlatform()
    shouldRunAfter(tasks.test)
}
