package io.github.arshxm.separ.ui.settings

/**
 * Immutable licensing or attribution notice shown on the in-app Licenses & notices screen.
 */
data class NoticeItem(
    val name: String,
    val license: String,
    val scope: String,
    val details: String
)

/**
 * Pure-Kotlin catalog of licenses and notices for Separ, its bundled rules, and shipped dependencies.
 */
object SeparNotices {

    private val notices = listOf(
        NoticeItem(
            name = "Separ (Application & Core Engine)",
            license = "Apache-2.0",
            scope = ":app and :core source code",
            details = "Separ's Android application and Kotlin/JVM analysis engine are licensed under the Apache License, Version 2.0 (ADR 0003). Scans run locally on-device with no network calls, telemetry, or file uploads."
        ),
        NoticeItem(
            name = "Separ Bundled Detection Rules",
            license = "DRL 1.1",
            scope = "Bundled YAML and YARA detection rules",
            details = "Separ's bundled YAML and YARA detection rules are licensed separately from the Apache-2.0 source code under Detection Rule License (DRL) 1.1 (ADR 0018, rules/LICENSE.Detection.Rules.md). When sharing rules or match messages, retain rule author attribution and the DRL 1.1 notice."
        ),
        NoticeItem(
            name = "ARSCLib",
            license = "Apache-2.0",
            scope = ":core (io.github.reandroid:ARSCLib:1.4.0)",
            details = "Used by :core to decode binary AndroidManifest.xml (AXML) payloads extracted from APK archives."
        ),
        NoticeItem(
            name = "Android apksig",
            license = "Apache-2.0",
            scope = ":core (com.android.tools.build:apksig:8.11.1)",
            details = "Used by :core to inspect APK signature schemes (v1, v2, v3) and extract X.509 signing certificates."
        ),
        NoticeItem(
            name = "kaml",
            license = "Apache-2.0",
            scope = ":core (com.charleskorn.kaml:kaml:0.72.0)",
            details = "Strict YAML deserialization over kotlinx.serialization used to load and validate YAML detection rules."
        ),
        NoticeItem(
            name = "SnakeYAML Engine KMP",
            license = "Apache-2.0",
            scope = ":core transitive via kaml (it.krzeminski:snakeyaml-engine-kmp:3.1.1)",
            details = "Pure-Kotlin YAML 1.2 parser used internally by kaml alongside Okio (com.squareup.okio:okio:3.10.2) and urlencoder-lib (net.thauvin.erik.urlencoder:urlencoder-lib:1.6.0)."
        ),
        NoticeItem(
            name = "kotlinx.serialization",
            license = "Apache-2.0",
            scope = ":core and :app (org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.0)",
            details = "Compile-time JSON serialization used for Separ's ScanReport contract, Room inspector snapshots, and report export."
        ),
        NoticeItem(
            name = "Kotlin Standard Library & Coroutines",
            license = "Apache-2.0",
            scope = ":core and :app (kotlin-stdlib 2.2.10, kotlinx-coroutines 1.9.0)",
            details = "Provides the Kotlin runtime and structured concurrency for off-main-thread scanning and UI state."
        ),
        NoticeItem(
            name = "Jetpack Compose & Material 3",
            license = "Apache-2.0",
            scope = ":app (androidx.compose:compose-bom:2026.02.01)",
            details = "Provides Compose UI, Foundation, Runtime, Animation, and Material 3 components for the Android app."
        ),
        NoticeItem(
            name = "AndroidX Activity, Core & Lifecycle",
            license = "Apache-2.0",
            scope = ":app (activity-compose, core-ktx, lifecycle-runtime-ktx)",
            details = "Provides edge-to-edge Activity hosting, SAF document picking, FileProvider sharing, and lifecycle integration."
        ),
        NoticeItem(
            name = "AndroidX Room",
            license = "Apache-2.0",
            scope = ":app (androidx.room:room-runtime:2.7.0, room-ktx:2.7.0)",
            details = "Local SQLite persistence for saved scan reports on the device."
        ),
        NoticeItem(
            name = "AndroidX WorkManager",
            license = "Apache-2.0",
            scope = ":app (androidx.work:work-runtime-ktx:2.11.2)",
            details = "Runs cancellable background APK scans with stage progress updates."
        ),
        NoticeItem(
            name = "Atkinson Hyperlegible Next",
            license = "SIL OFL 1.1",
            scope = ":app UI typography (res/font/atkinson_hyperlegible_next_*.ttf)",
            details = "Bundled static TTF weights (Regular, Medium, SemiBold, Bold) used for Separ's Material 3 UI typography. Licensed under the SIL Open Font License, Version 1.1; full license text is packaged at assets/licenses/OFL-Atkinson-Hyperlegible-Next.txt."
        ),
        NoticeItem(
            name = "JetBrains Mono",
            license = "SIL OFL 1.1",
            scope = ":app monospace typography (res/font/jetbrains_mono_*.ttf)",
            details = "Bundled static TTF weights (Regular, Medium) used strictly for literal, copyable evidence values, hashes, file paths, and matched strings. Licensed under the SIL Open Font License, Version 1.1; full license text is packaged at assets/licenses/OFL-JetBrains-Mono.txt."
        )
    )

    fun allNotices(): List<NoticeItem> = notices
}
