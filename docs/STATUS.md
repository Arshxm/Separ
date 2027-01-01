# Project Status: Separ

This is a living status document tracking the current progress of `Separ`. It is rewritten at the end of every step.

---

## Current Milestone & Step

- **Milestone:** **M3 Public-Readiness Docs & Pre-Release Polish (In Progress)** *(M4/M5/M6 core complete; pre-release & external blockers stay tracked under Open Decisions & TODOs)*
- **Current Step:** **Pre-v0.1 Polish Step 2: Live PAGE_SIZE = 16384 kernel verification & x86_64 pulley fix (2027-01-01)**
- **Next Step:** **Pre-v0.1 Polish Step 3: YAML rule references audit (3 rules with empty `references: []`)** *(followed by Android 17 `SM-S721B` verification of `espresso-core:3.7.0`, seed YARA sample hashes/corpus tests, and GitHub Actions billing hold)*

---

## What Is Done

### Pre-v0.1 Polish Step 2: Live PAGE_SIZE = 16384 kernel verification & x86_64 pulley fix (2027-01-01)
- **Decided by developer, 2027-01-01:** After initial `PAGE_SIZE = 16384` testing revealed a `wasmtime-48.0.12` panic (`mmap.rs:310`, `"changing of protections isn't page-aligned"`) on `x86_64` due to 4 KB JIT `.text` alignment (`0x1000`), enabled `yara-x` feature `"pulley"` strictly for Android `x86_64` via `[target.'cfg(all(target_os = "android", target_arch = "x86_64"))'.dependencies]` in `native/separ-yara-jni/Cargo.toml`, leaving `arm64-v8a` (64 KB-aligned in Wasmtime) and host builds on Variant B and keeping `.yarc` header v14 portable (`ADR 0017 Addendum (2027-01-01)`).
- **Native artifacts & verification (`Observed (agent-run, 2027-01-01)`):**
  - Host Cargo tests (`Push-Location native\separ-yara-jni ; cargo test -- --nocapture ; Pop-Location`): **6 passed, 0 failed**.
  - `.\native\separ-yara-jni\build-android.ps1`: rebuilt `app/src/main/jniLibs/arm64-v8a/libsepar_yara_jni.so` (`10,741,848` bytes) and `app/src/main/jniLibs/x86_64/libsepar_yara_jni.so` (`14,614,536` bytes); NDK `28.1.13356709` `llvm-readelf.exe -lW` confirmed all 4 `LOAD` segments in both `.so` binaries report `Align 0x4000`.
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks`: passed (`55` tasks).
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks`: passed (**274 JVM unit tests across 31 suites**, `0` failures, `0` errors, `0` skipped; `lintYaraRules`: `3 file(s) checked, 0 violations.`; `checkForbiddenFiles`: `221 files checked, 12 in spike/`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks`: passed (`1` test, `0` failures, `0` errors, `0` skipped).
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` on API 35 `x86_64` 16 KB emulator (`Pixel_8-16KB(AVD) - 15`, `getconf PAGE_SIZE = 16384`, `ro.build.version.sdk = 35`, `ro.product.cpu.abi = x86_64`): **9/9 connected Android tests passing across 3 suites (`AndroidYaraBridgeInstrumentedTest`: 2, `SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; `0` failures, `0` errors, `0` skipped)**. Physical `arm64-v8a` 16 KB hardware remains untested (`arm64-v8a` Wasmtime 64 KB code alignment, ELF `0x4000` `LOAD` alignment, and `zipalign -c -P 16 -v 4` are verified).

### Pre-v0.1 Polish Step 1: Android 17 espresso-core 3.7.0 test-dependency update (2027-01-01)
- **Reviewer recommendation (not a decision):** updated `espressoCore` from `"3.5.1"` to `"3.7.0"` in `gradle/libs.versions.toml` while keeping all runtime dependencies, `:app` runtime code, `:core`, `:cli`, `native/`, `spike/`, `DESIGN.md`, `AGENTS.md`, `Context.md`, `README.md`, `CONTRIBUTING.md`, `docs/decision-log.md`, Room v2 schema, and `ScanReport` JSON schema unchanged.
- **Dependency resolution (`Observed (agent-run, 2027-01-01)`):** `.\gradlew.bat :app:dependencies --configuration debugAndroidTestRuntimeClasspath --no-configuration-cache` confirmed `app/build.gradle.kts`'s explicit `androidTestImplementation(libs.androidx.espresso.core)` promotes transitive `androidx.test.espresso:espresso-core:3.5.0` and `androidx.test.espresso:espresso-idling-resource:3.5.0` from `compose-bom:2026.02.01` (`ui-test-android:1.10.4`) to `3.7.0`.
- **Verification (`Observed (agent-run, 2027-01-01)`):**
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks`: passed (`BUILD SUCCESSFUL in 30s`, `55` tasks).
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks`: passed (**274 JVM unit tests across 31 suites**, `0` failures, `0` errors, `0` skipped; `lintYaraRules`: `3 file(s) checked, 0 violations.`; `checkForbiddenFiles`: `221 files checked, 12 in spike/`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks`: passed (`1` test, `0` failures, `0` errors, `0` skipped).
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` on API 34 emulator (`Pixel_8(AVD) - 14`): **9/9 connected Android tests passing across 3 suites (`AndroidYaraBridgeInstrumentedTest`: 2, `SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; `0` failures, `0` errors, `0` skipped)**. Physical `arm64-v8a` Android 17 device (`SM-S721B`) was **not connected** during this run, so live Android 17 verification of `SeparAppUiTest` with `espresso-core:3.7.0` remains pending.

### M3 Public-Readiness Step 2: Full git-history privacy and binary audit (2026-12-31)
- **Observed (agent-run, 2026-12-31)** (read-only history audit + docs-only update to `docs/STATUS.md`; zero code, build, schema, rule, workflow, or other doc changes):
  - **Scope:** HEAD `98e7dd2` (`98e7dd2e2db167f066c7dbcfd6029b4c5c2251e5`), `61` commits, single root commit `8468489` (`8468489807bb836b7ff327d8f9eb1c23ec5cd060`), `2` refs (`refs/heads/main`, `refs/remotes/origin/main`), `228` unique historical file paths, `515` reachable git blobs.
  - **Results:**
    - `0` forbidden extensions or paths across all `228` historical paths (checked against `checkForbiddenFiles` rules plus `.exe`, `.env`, `local.properties`, `target/`, and credential/private-note patterns).
    - Author & committer identity across all `61` commits: exclusively `arshxm@users.noreply.github.com|arshxm@users.noreply.github.com`.
    - `0` privacy-pattern hits and `0` secret/key-pattern hits across full patch history (`git log --all -p`) and all commit messages (`git log --all --format="%H %s%n%b"`).
    - Top 10 largest reachable blobs: `app/src/main/res/font/jetbrains_mono_regular.ttf` (`273,900` B), `app/src/main/res/font/jetbrains_mono_medium.ttf` (`273,860` B), and 8 historical versions of `docs/decision-log.md` (`173,353`–`190,937` B) — no `.so`, `.apk`, `.yarc`, or sample binaries.
  - Gradle JVM unit suite remains unchanged at **274 tests across 31 suites** (docs-only update).

### M3 Pre-Public Docs Cleanup (2026-12-31)
- Docs-only public-readiness cleanup keeping `DESIGN.md`, `Context.md`, `docs/decision-log.md`, `spike/`, `:core`, `:cli`, `:app`, `native/`, Room v2 schema, `ScanReport` JSON schema, and all non-Rule-6 sections of `AGENTS.md` unedited:
  1. **`README.md`:** Replaced the 7-line stub with a concise public README covering what Separ is and is not (offline-only, static triage only, no score/verdict), `:core` / `:cli` / `:app` capabilities, JDK 17 and optional Rust/`cargo-ndk`/NDK build instructions (including fail-closed `:app` behavior without local native build artifacts and `-Psepar.abiSplits=true`), repository layout, dual/font licensing (`Apache-2.0`, `DRL 1.1`, `SIL OFL 1.1`), and current pre-v0.1 limitations.
  2. **`CONTRIBUTING.md`:** Retained all DRL 1.1 / Apache-2.0 and rule metadata requirements, replaced the outdated `## Not yet available` claim with the existing `.github/` templates, seed rules, `:core:lintYaraRules`, and `.github/workflows/rules.yml`, and listed only the genuinely open CI corpus/hash/billing items.
  3. **`AGENTS.md` (Rule 6 only):** Updated Rule 6 to reflect that `:app` is active alongside `:core` and `:cli` while `:core` remains pure JVM with zero Android dependencies.

### M6 Step 3: Governance sign-off (ADR 0017, ADR 0020, yara-unscanned-entries, packaging) (2026-12-31)
- **Decided by developer, 2026-12-31** (docs-only governance sign-off; zero Kotlin, Rust, Gradle, XML, YAML, YARA, GitHub Actions, Room v2 schema, `ScanReport` JSON schema, `DESIGN.md`, `AGENTS.md`, or `spike/` changes):
  1. **ADR 0017 accepted:** Updated `Status: Proposed` -> `Status: Accepted` (`Decided by developer, 2026-12-31`) and appended a closing addendum recording production `native/separ-yara-jni/` (`yara-x = "=1.25.0"`, Variant B `dex-module` + `elf-module`, `separ-rule-bundle-v1` Ed25519 + SHA-256 verification, 16 KB ELF `LOAD` alignment + `zipalign -c -P 16 -v 4`, and panic containment on API 34 emulator + physical `arm64-v8a` device), keeping historical sections 6.6 and 6.7 unedited and keeping live `PAGE_SIZE = 16384` runtime verification as an explicit pre-release check.
  2. **ADR 0020 accepted:** Updated `Status: Proposed` -> `Status: Accepted` (`Decided by developer, 2026-12-31`) with an acceptance note confirming end-to-end verification across `Finding.author: String? = null`, required `author` on all 9 YAML rules, CLI `Author:` metadata output, Android Level 2 display, `.yarc` metadata round-trip, and JNI forwarding on API 34 emulator + physical `arm64-v8a` device.
  3. **`yara-unscanned-entries` wording approved as-is:** Resolved ADR 0017 Step 2e Part B item 4 draft marker (`id = "yara-unscanned-entries"`, title `"Some files were not checked by YARA rules"`, explanation, `location = ""`, and capped sanitized evidence format; zero code changes).
  4. **Android packaging decision recorded:** Resolved ADR 0017 Step 2e Part B item 2 (`packaging { jniLibs { useLegacyPackaging = false } }` plus opt-in per-ABI splits via `-Psepar.abiSplits=true` for releases, universal APK default for local and instrumented builds).

### M6 Step 2: Per-ABI APK splits & 16 KB alignment verification (2026-12-31)
- **Reviewer recommendation (not a decision):** added opt-in per-ABI APK splits and explicit 16 KB uncompressed native library packaging in `app/build.gradle.kts`, keeping `DESIGN.md`, `AGENTS.md`, `spike/`, ADR 0017 (`Status: Proposed`), ADR 0020 (`Status: Proposed`), `:core`, `:cli`, Room v2 schema, `ScanReport` JSON schema, and Gradle dependencies unchanged:
  - Added configuration-cache-safe `enableAbiSplits` (`providers.gradleProperty("separ.abiSplits").map { it.toBoolean() }.getOrElse(false)`), `splits { abi { isEnable = enableAbiSplits; reset(); include("arm64-v8a", "x86_64"); isUniversalApk = true } }`, and explicit `packaging { jniLibs { useLegacyPackaging = false } }`.
- Packaging & 16 KB alignment verification (`Observed (agent-run, 2026-12-31)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks`: passed (`BUILD SUCCESSFUL in 20s`, `55 actionable tasks`).
  - `.\gradlew.bat :app:assembleDebug "-Psepar.abiSplits=true" --rerun-tasks` (quoted in PowerShell 5.1 so `-Psepar.abiSplits=true` is not tokenized at `.`): passed (`BUILD SUCCESSFUL in 18s`, `44 actionable tasks`).
  - Generated APK byte sizes (`app/build/outputs/apk/debug/`):
    - `app-arm64-v8a-debug.apk`: `50,517,649` bytes
    - `app-x86_64-debug.apk`: `54,281,627` bytes
    - `app-universal-debug.apk`: `65,079,023` bytes
  - Android SDK build-tools `36.0.0` `zipalign -c -P 16 -v 4` exited `0` (`Verification successful`) on `app-arm64-v8a-debug.apk`, `app-x86_64-debug.apk`, and `app-universal-debug.apk` (with 16 KB-aligned `.so` offsets such as `36372480` and `47169536`).
  - ZIP entry inspection of `app-arm64-v8a-debug.apk`: `lib/arm64-v8a/libsepar_yara_jni.so` present and stored uncompressed (`Length=10741848`, `CompressedLength=10741848`), `lib/x86_64/` absent (`0` entries), and `assets/yara/bundle-manifest.json`, `assets/yara/bundle-manifest.sig`, and `assets/yara/bundled-rules.yarc` present.
  - 16 KB runtime status: only `Pixel_8` AVD (`API 34`) is installed locally and both the API 34 emulator and physical Android 17 device report `getconf PAGE_SIZE = 4096`; 16 KB runtime verification (`PAGE_SIZE = 16384`) remains open until a 16 KB emulator image or physical device is available.
- Automated verification (`Observed (agent-run, 2026-12-31)`):
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks`: passed (`lintYaraRules`: `3 file(s) checked, 0 violations.`; `checkForbiddenFiles`: `221 files checked, 12 in spike/`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks`: passed (`1` test, `0` skipped, `0` failures, `0` errors).
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` on API 34 emulator (`Pixel_8(AVD) - 14`): **9/9 connected Android tests passing across 3 suites (`AndroidYaraBridgeInstrumentedTest`: 2, `SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; 0 skipped, 0 failures, 0 errors).**
  - Automated test suite: **274 Gradle unit tests passing across 31 test suites (`:core`: 212 across 19 suites [`ResilientZipExtractorTest`: 10, `ArscLibBehaviorTest`: 5, `ManifestParserTest`: 9, `ManifestTextFormatterTest`: 5, `FindingTest`: 7, `ScanPipelineTest`: 25, `RuleEvaluatorTest`: 26, `RuleLintTest`: 2, `YamlRuleLoaderTest`: 10, `YaraRuleLinterTest`: 22, `ApkSigBehaviorTest`: 4, `SignatureInspectorTest`: 9, `EvidenceSanitizerTest`: 10, `FakeYaraScannerTest`: 2, `SyntheticYaraFindingsTest`: 14, `YaraFindingMapperTest`: 22, `YrMatchDecoderTest`: 4, `YrNdjsonParserTest`: 4, `YrProcessScannerTest`: 22], `:cli`: 16 in `SeparCliTest`, `:app`: 46 across 11 suites [`CoreLinkageTest`: 1, `SavedReportMapperTest`: 3, `ApkScanProgressModelTest`: 4, `InstalledPackageMapperTest`: 5, `ReportInspectorModelsTest`: 5, `ReportSummaryLogicTest`: 4, `RulesUiLogicTest`: 4, `InstalledAppUiLogicTest`: 3, `SeparNoticesTest`: 2, `SeparThemeTokensTest`: 5, `AndroidYaraScannerTest`: 10]) + 9 connected Android tests across 3 suites on API 34 emulator + 1 `:cli:yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M6 Step 1: Signed YARA bundle status UI & release bundle workflow (2026-12-31)
- **Reviewer recommendation (not a decision):** surfaced verified YARA bundle status in `:app` UI and added a manual CI release-bundle signing workflow while keeping `DESIGN.md`, `AGENTS.md`, `spike/`, ADR 0017 (`Status: Proposed`), ADR 0020 (`Status: Proposed`), `:core`, `:cli`, Room v2 schema, `ScanReport` JSON schema, and Gradle dependencies unchanged:
  - Added `YaraBundleStatus.kt` (`YaraBundleStatus` sealed interface: `Verified(bundleVersion, ruleCount, engineVersion)`, `Unavailable(reason)`, `VerificationFailed(code, message)`, plus `formatYaraBundleSummary`) and `AndroidYaraScanner.inspectBundleStatus()` reusing a shared fail-closed `loadVerifiedBundle()` helper and always freeing the native handle in `finally`.
  - Updated `RulesScreen.kt` (showing live `YaraBundleStatus` summary while preserving `"9 bundled YAML rules"` for `SeparAppUiTest`) and `SettingsScreen` in `SeparApp.kt` (added dedicated `16.dp` `"Rule bundle"` card displaying `formatYaraBundleSummary`).
  - Added `.github/workflows/release-rule-bundle.yml` (`workflow_dispatch` with `bundle_version` input; runs `./gradlew lintYaraRules checkForbiddenFiles`, `cargo test`, validates secret `SEPAR_RULE_BUNDLE_SIGNING_KEY_HEX` without echoing it, writes `$RUNNER_TEMP/signing.key` with `chmod 600` and removes it in `if: always()`, runs `compile_yarc` without `--create-key-if-missing`, and uploads `bundle-manifest.json`, `bundle-manifest.sig`, and `bundled-rules.yarc`).
  - Added `3` JVM unit tests in `AndroidYaraScannerTest.kt` (now `10` tests) covering `inspectBundleStatus()` (`Verified` + immediate `freeRules`, `VerificationFailed` on `signature_invalid` / `digest_mismatch`, `Unavailable` on blank key / missing assets / missing native lib) and added `inspectBundleStatus()` assertions (`YaraBundleStatus.Verified`, `ruleCount == 3`, non-blank `bundleVersion`) to `AndroidYaraBridgeInstrumentedTest.kt`.
- Verification (`Observed (agent-run, 2026-12-31)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks`: passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks`: passed (`lintYaraRules`: `3 file(s) checked, 0 violations.`; `checkForbiddenFiles`: `219 files checked, 12 in spike/`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks`: ran `1` test (`0` skipped, `0` failures, `0` errors).
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` on API 34 emulator (`Pixel_8(AVD) - 14`): **9/9 connected Android tests passing across 3 suites (`AndroidYaraBridgeInstrumentedTest`: 2, `SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; 0 skipped, 0 failures, 0 errors).**
  - Physical `arm64-v8a` device (`SM-S721B`, Android 17): `AndroidYaraBridgeInstrumentedTest` (`2/2`) and `SeparRuntimePersistenceTest` (`4/4`) passed on real `arm64` hardware; `SeparAppUiTest` (`3/3`) failed before assertions with `java.lang.NoSuchMethodException: android.hardware.input.InputManager.getInstance []` inside pinned `androidx.test.espresso:espresso-core` on Android 17 (tracked as a future test-dependency update).
- Automated test suite: **274 Gradle unit tests passing across 31 test suites (`:core`: 212 across 19 suites [`ResilientZipExtractorTest`: 10, `ArscLibBehaviorTest`: 5, `ManifestParserTest`: 9, `ManifestTextFormatterTest`: 5, `FindingTest`: 7, `ScanPipelineTest`: 25, `RuleEvaluatorTest`: 26, `RuleLintTest`: 2, `YamlRuleLoaderTest`: 10, `YaraRuleLinterTest`: 22, `ApkSigBehaviorTest`: 4, `SignatureInspectorTest`: 9, `EvidenceSanitizerTest`: 10, `FakeYaraScannerTest`: 2, `SyntheticYaraFindingsTest`: 14, `YaraFindingMapperTest`: 22, `YrMatchDecoderTest`: 4, `YrNdjsonParserTest`: 4, `YrProcessScannerTest`: 22], `:cli`: 16 in `SeparCliTest`, `:app`: 46 across 11 suites [`CoreLinkageTest`: 1, `SavedReportMapperTest`: 3, `ApkScanProgressModelTest`: 4, `InstalledPackageMapperTest`: 5, `ReportInspectorModelsTest`: 5, `ReportSummaryLogicTest`: 4, `RulesUiLogicTest`: 4, `InstalledAppUiLogicTest`: 3, `SeparNoticesTest`: 2, `SeparThemeTokensTest`: 5, `AndroidYaraScannerTest`: 10]) + 9 connected Android tests across 3 suites on API 34 emulator + 1 `:cli:yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M5 Step 3: Versioned Ed25519 signed rule bundles (2026-12-31)
- **Reviewer recommendation (not a decision):** replaced unsigned `.yarc` loading with fail-closed Ed25519 + SHA-256 verified signed rule bundles (`separ-rule-bundle-v1`) across `native/separ-yara-jni/` and `:app`, keeping `DESIGN.md`, `AGENTS.md`, `spike/`, ADR 0017 (`Status: Proposed`), ADR 0020 (`Status: Proposed`), `:core`, `:cli`, Room v2 schema, `ScanReport` JSON schema, and Gradle dependencies unchanged:
  - Updated `native/separ-yara-jni/Cargo.toml` (`ed25519-dalek = "2"`, `sha2 = "0.10"`, `hex = "0.4"`, `rand = "0.8"`) and `src/lib.rs`:
    - Defined `BUNDLE_SIGNING_DOMAIN = b"separ-rule-bundle-v1\n"` and `BundleManifest` (`schemaVersion = 1`, `bundleVersion`, `yaraXVersion = "1.25.0"`, `yarcHeaderVersion = 14`, `ruleCount > 0`, `yarcSha256`).
    - Implemented `verify_and_load_signed_bundle` (Ed25519 `verify_strict` before manifest parsing, manifest validation, SHA-256 digest check before `Rules::deserialize`), `sign_bundle_manifest`, and `nativeLoadSignedRules` (removing unsigned `nativeLoadRules`), plus 6 Rust unit tests.
    - Updated `src/bin/compile_yarc.rs` and `build-android.ps1` to generate/load a dev Ed25519 key strictly outside the repo (`$env:TEMP\separ-dev-signing\dev-ed25519.key`), emit signed `app/src/main/assets/yara/{bundle-manifest.json,bundle-manifest.sig,bundled-rules.yarc}`, self-verify before exit, and write `separ.ruleBundlePubKeyHex` into gitignored `local.properties`.
  - Updated `app/build.gradle.kts` (`buildConfig = true`, `BuildConfig.RULE_BUNDLE_PUBKEY_HEX` from `local.properties`, defaulting to `""` when absent), `.gitignore` (`app/src/main/assets/yara/`, `*.sig`), and root `build.gradle.kts` (`checkForbiddenFiles` blocking `app/src/main/assets/yara/` and `*.sig`).
  - Updated `YaraBridge.kt` and `AndroidYaraScanner.kt` (`SignedYaraBundle`, `decodePublicKeyHex`, fail-closed `Unavailable` on missing/malformed key or assets, mapping `signature_invalid` / `digest_mismatch` / `invalid_manifest` / `invalid_rules` / `panic` to `YaraRunResult.Failed`), plus `AndroidYaraScannerTest.kt` (`7` unit tests) and `AndroidYaraBridgeInstrumentedTest.kt` (`2` emulator tests verifying valid signed bundle, `digest_mismatch` on tampered `.yarc`, `signature_invalid` on tampered `.sig`, and `-99` deliberate panic).
- Native artifact observations (`Observed (agent-run, 2026-12-31)`):
  - `app/src/main/jniLibs/arm64-v8a/libsepar_yara_jni.so`: `10,741,848` bytes; NDK `28.1.13356709` `llvm-readelf.exe -lW` shows all 4 `LOAD` segments `Align 0x4000` (16 KB aligned).
  - `app/src/main/jniLibs/x86_64/libsepar_yara_jni.so`: `14,505,832` bytes; `llvm-readelf.exe -lW` shows all 4 `LOAD` segments `Align 0x4000` (16 KB aligned).
  - `app/src/main/assets/yara/`: `bundle-manifest.json` (`218` bytes), `bundle-manifest.sig` (`64` bytes), `bundled-rules.yarc` (`70,959` bytes; `version=2026.12.31-dev`, `rules=3`, `header_version=14`).
- Verification (`Observed (agent-run, 2026-12-31)`):
  - `Push-Location native\separ-yara-jni ; cargo test -- --nocapture ; Pop-Location`: **6 tests passed, 0 failed**.
  - `.\native\separ-yara-jni\build-android.ps1`: passed.
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks`: passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks`: passed (`3 file(s) checked, 0 violations.`; `219 files checked, 12 in spike/.`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks`: ran `1` test (`0` skipped, `0` failures, `0` errors).
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` (`Pixel_8(AVD) - 14`): passed (**9 connected Android tests passing across 3 suites**: `AndroidYaraBridgeInstrumentedTest`: 2, `SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; 0 skipped, 0 failures, 0 errors).
- Automated test suite: **271 Gradle unit tests passing across 31 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 43 across 11 suites) + 9 connected Android tests across 3 suites + 1 `:cli:yaraIntegrationTest` + 6 Rust unit tests in `native/separ-yara-jni` with 0 failures, 0 errors, and 0 skipped.**

### M5 Step 2: Production Rust-JNI YARA-X bridge (`AndroidYaraScanner`) (2026-12-31)
- **Reviewer recommendation (not a decision):** built the production Rust-JNI YARA-X bridge crate under `native/separ-yara-jni/` and wired `AndroidYaraScanner` into `:app` without modifying `DESIGN.md`, `AGENTS.md`, `spike/`, ADR 0017 (`Status: Proposed`), ADR 0020 (`Status: Proposed`), `:core`, `:cli`, Room v2 schema, `ScanReport` JSON schema, or Gradle dependencies:
  - Added `native/separ-yara-jni/` (`Cargo.toml` pinning `yara-x = "=1.25.0"` with Variant B features `dex-module` + `elf-module`, `jni = "0.21"`, `serde`, `serde_json`, release `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "unwind"`):
    - `src/lib.rs`: pure-Rust `load_rules_from_yarc`, `scan_buffer` (with per-entry timeout and 256-byte capped match strings), and `compile_yara_dir_to_yarc`, plus `std::panic::catch_unwind`-wrapped JNI entry points `nativeLoadRules`, `nativeScanBytes`, `nativeFreeRules`, and `nativeDeliberatePanic` (`-99`), plus 3 Rust unit tests.
    - `src/bin/compile_yarc.rs` and `build-android.ps1`: builds `arm64-v8a` and `x86_64` `libsepar_yara_jni.so` into `app/src/main/jniLibs/` and compiles `rules/yara/` into `app/src/main/assets/yara/bundled-rules.yarc` (ignored by Git).
  - Updated `.gitignore` (`native/separ-yara-jni/target/`, `*.yarc`) and root `build.gradle.kts` (`checkForbiddenFiles` blocking `.yarc` and `native/separ-yara-jni/target/`).
  - Added `YaraBridge.kt` (`YaraBridge` + `NativeYaraBridge` catching `UnsatisfiedLinkError` safely) and `AndroidYaraScanner.kt` (`YaraScanner` implementation parsing bridge JSON via `SeparJson.compact.parseToJsonElement`, always calling `freeRules` in `finally`, mapping `Completed`, `Timeout`, `IncompatibleVersion`, `Failed`, `Unavailable`, and `UnscannedEntry`), and wired `AndroidYaraScanner.fromAssets(applicationContext.assets)` into `ApkScanWorker.kt`, `ApkScanProgressScreen.kt`, and `SeparReportModel.kt`.
  - Added `AndroidYaraScannerTest.kt` (`6` JVM unit tests using a fake `YaraBridge`), `ApkScanProgressModelTest.kt` (`+1` test for `yaraEnabled = true`, now `4`), and `AndroidYaraBridgeInstrumentedTest.kt` (real JNI `.so` + `.yarc` scan and `-99` deliberate panic test; verified live on API 34 emulator).
- Native artifact observations (`Observed (agent-run, 2026-12-31)`):
  - `app/src/main/jniLibs/arm64-v8a/libsepar_yara_jni.so`: `10,655,576` bytes; NDK `28.1.13356709` `llvm-readelf.exe -lW` shows all 4 `LOAD` segments `Align 0x4000` (16 KB aligned).
  - `app/src/main/jniLibs/x86_64/libsepar_yara_jni.so`: `14,370,688` bytes; `llvm-readelf.exe -lW` shows all 4 `LOAD` segments `Align 0x4000` (16 KB aligned).
  - `app/src/main/assets/yara/bundled-rules.yarc`: `70,959` bytes (`COMPILED_YARC rules=3 header_version=14`).
- Verification (`Observed (agent-run, 2026-12-31)`):
  - `Push-Location native\separ-yara-jni ; cargo test -- --nocapture ; Pop-Location`: **3 tests passed, 0 failed**.
  - `.\native\separ-yara-jni\build-android.ps1`: passed.
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks`: passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks`: passed (`3 file(s) checked, 0 violations.`; `210 files checked, 12 in spike/.`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks`: ran `1` test (`0` skipped, `0` failures, `0` errors).
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` (`Pixel_8(AVD) - 14`): passed (**8 connected Android tests passing across 3 suites**: `AndroidYaraBridgeInstrumentedTest`: 1, `SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; 0 skipped, 0 failures, 0 errors).
- Automated test suite: **270 Gradle unit tests passing across 31 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 42 across 11 suites) + 8 connected Android tests across 3 suites + 1 `:cli:yaraIntegrationTest` + 3 Rust unit tests in `native/separ-yara-jni` with 0 failures, 0 errors, and 0 skipped.**

### M5 Step 1: Pre-M5 yara-x 1.25.0 .yarc header & metadata verification (2026-12-31)
- **Reviewer recommendation (not a decision):** added 3 pre-M5 `.yarc` verification tests in `spike/src/lib.rs` (`#[cfg(test)] mod tests`) without changing `spike/Cargo.toml` (`yara-x = "=1.25.0"`, `modules-dex-elf`), `DESIGN.md`, `AGENTS.md`, `ADR 0017`, or `ADR 0020`:
  - `repo_yara_rules_compile_serialize_header_version_and_deserialize`: compiles all 3 `.yar` files from `rules/yara/dex/`, serializes to `.yarc`, verifies magic `b"YARA-X\0\0"`, prints and asserts non-zero little-endian `u32` serialization version at bytes `8..11`, and deserializes via `Rules::deserialize`.
  - `yarc_round_trip_preserves_synthetic_separ_metadata_on_scan`: compiles a synthetic rule with full Separ metadata (`author`, `severity`, `confidence`, `title`, `explanation`, `reference`, `references`, `date`, `description`) and `$s = "SEPAR_META_PROBE"`, serializes to `.yarc`, deserializes, scans a matching buffer, and verifies every metadata key-value pair survives intact as `MetaValue::String`.
  - `yarc_round_trip_preserves_real_rules_author_and_required_metadata`: verifies all 3 real rules under `rules/yara/dex/` preserve `author = "Arshxm"` and all 8 `YaraRuleLinter.REQUIRED_META_KEYS` via `rules.iter()` and on scanning a synthetic DEX-header buffer matching `Android_Runs_Shell_Commands` after `.yarc` round-trip.
- Recorded observed `yara-x 1.25.0` `.yarc` header version (`14`, `bytes_8_11=[14, 0, 0, 0]`) and metadata preservation findings in `docs/decision-log.md`.
- Verification (`Observed (agent-run, 2026-12-31)`): `Push-Location spike ; cargo test --no-default-features --features modules-dex-elf -- --nocapture ; Pop-Location` passed (**7 tests passed, 0 failed** in `spike/src/lib.rs`, observing `YARC_HEADER_SERIALIZATION_VERSION=14 bytes_8_11=[14, 0, 0, 0]`).

### M4 Step 9: Material 3 Expressive UI polish (Stitch v2-r2) (2026-12-29)
- **Reviewer recommendation (not a decision):** ported the approved `v2-r2` Material 3 Expressive polish into `:app` using zero new Gradle dependencies, keeping `:core`, `:cli`, `ScanReport` JSON schema, Room v2 schema, `DESIGN.md`, `AGENTS.md`, ADR 0017, and ADR 0020 unchanged:
  - Added theme/shape tokens and shared Expressive components (`Theme.kt`, `Shape.kt`, `SeparExpressiveComponents.kt`, `SeverityDisplay.kt`, plus 3 RTL-mirrored/vector icons `ic_arrow_forward_24.xml`, `ic_chevron_right_24.xml`, `ic_verified_user_24.xml`): exposed `SeparTheme.isDark` and `SeparTheme.cardContainerColor()` so Dark cards cleanly separate (`surfaceContainer` `#1A2224` on `#111719` `surface`) without hardcoding hex values inside screens, alongside `OfflineStatusPill`, `MonogramAvatar`, `TonalBadgePill`, `SeverityIconTile`, and `SeverityCountPill`.
  - Updated `SeparApp.kt` (`ScanHomeScreen`, `SeparMainScaffold`, `SettingsScreen`): added bold `"Separ"` top bar title + `• Offline` pill, `24.dp` featured `"Pick an APK file"` card (`primary`/`onPrimary` in Light; `primaryContainer`/`onPrimaryContainer` in Dark) and `"Scan installed apps"` tonal card (`surfaceContainerHigh`), live-counted `"9 bundled rules active"` status bar linking to `Rules`, `"Recent reports"` `20.dp` grouped container backed by `SavedReportDao` with `MonogramAvatar`s and severity pills, `secondaryContainer` active indicator on `NavigationBar`/`NavigationRail`, and `16.dp` tonal cards in `SettingsScreen`.
  - Updated `ReportScreen.kt`, `FindingDetailSheet.kt`, and `ReportSummaryLogic.kt`: added tonal circular `Share JSON` action, `20.dp` Summary Header Card (`44.dp` monogram, monospace package/file subtitle, version + `"APK file"` / `"Installed app"` pill, copyable truncated `SHA-256` chip, calm finding summary via `ReportSummaryLogic.formatPlainFindingSummary`, and honest scope note), severity-grouped `16.dp` finding cards with `SeverityIconTile` and full-pill confidence badges, and polished `FindingDetailSheet` with full-pill severity/confidence chips and hairline-divided metadata rows.
  - Applied cohesive `16.dp`/`20.dp` container and Dark surface parity across `ReportsScreen.kt`, `RulesScreen.kt`, `RuleDetailSheet.kt`, `InstalledAppsScreen.kt`, `ApkScanProgressScreen.kt`, `NoticesScreen.kt`, `ReportManifestTab.kt`, `ReportSigningTab.kt`, and `ReportEvidenceTab.kt`.
  - Added `ReportSummaryLogicTest.kt` (`4` pure JVM unit tests covering `extractMonogramInitial`, `formatPlainFindingSummary`, `formatTruncatedSha256`, and `formatRelativeDayLabel`).
- Verification (`Observed (agent-run, 2026-12-29)`, Android emulator API 34):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed (`3 file(s) checked, 0 violations.`; `204 files checked, 12 in spike/.`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` passed: **7 connected Android tests passing across 2 suites (`SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; 0 skipped, 0 failures, 0 errors).**
- Automated Gradle test suite: **263 unit tests passing across 30 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 35 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, `InstalledAppUiLogicTest`, `ApkScanProgressModelTest`, `SavedReportMapperTest`, `RulesUiLogicTest`, `ReportInspectorModelsTest`, `ReportSummaryLogicTest`, and `SeparNoticesTest`) + 7 connected Android tests across 2 suites + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 8: Instrumented UI and runtime persistence verification on Android emulator (2026-12-29)
- **Reviewer recommendation (not a decision):** replaced template `ExampleInstrumentedTest.kt` with real Compose UI and Android runtime persistence instrumented tests under `app/src/androidTest/java/io/github/arshxm/separ/` using zero new Gradle dependencies:
  - Added `SeparAppUiTest.kt` (`3` Compose UI tests via `createAndroidComposeRule<MainActivity>()`): verifies top-level `Scan` / `Reports` / `Rules` navigation, loading of the `9` bundled YAML rules + `RuleDetailSheet`, `Settings` persistence of `"Expand technical details by default"` via `SeparPreferences`, `NoticesScreen` (`Apache-2.0`, `DRL 1.1`, `Atkinson Hyperlegible Next`, `JetBrains Mono`), and scanning `io.github.arshxm.separ` from `InstalledAppsScreen` through all `4` Report tabs (`Findings`, `Manifest`, `Signing`, `Evidence`) and `FindingDetailSheet`.
  - Added `SeparRuntimePersistenceTest.kt` (`4` runtime tests): verifies `Room.inMemoryDatabaseBuilder` insert / newest-first observation / `deleteById`, `SeparDatabase.MIGRATION_1_2` on a real SQLite v1 schema preserving legacy rows with `null` snapshots, `ReportJsonSharer.writeExportFile` + `FileProvider.getUriForFile` stream readability, and `AndroidInstalledAppProvider` + `InstalledAppRuleRunner` finding `vuln-debuggable` and `sign-debug-cert` on the debug APK.
- Verification (`Observed (agent-run, 2026-12-29)`, Android emulator API 34, `x86_64`):
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` passed: **7 connected Android tests passing across 2 suites (`SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; 0 skipped, 0 failures, 0 errors).**
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **259 unit tests passing across 29 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 31 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, `InstalledAppUiLogicTest`, `ApkScanProgressModelTest`, `SavedReportMapperTest`, `RulesUiLogicTest`, `ReportInspectorModelsTest`, and `SeparNoticesTest`) + 7 connected Android tests across 2 suites + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 7b: Bundled Atkinson Hyperlegible Next & JetBrains Mono fonts + SIL OFL 1.1 licenses (2026-12-29)
- **Reviewer recommendation (not a decision):** bundled verified upstream static `.ttf` font weights and SIL Open Font License (OFL) 1.1 texts in `:app` with zero new Gradle dependencies:
  - Added official static `.ttf` binaries under `app/src/main/res/font/`: `atkinson_hyperlegible_next_regular.ttf` (`65,068` B), `atkinson_hyperlegible_next_medium.ttf` (`67,080` B), `atkinson_hyperlegible_next_semibold.ttf` (`66,680` B), `atkinson_hyperlegible_next_bold.ttf` (`66,792` B) from `googlefonts/atkinson-hyperlegible-next`, and `jetbrains_mono_regular.ttf` (`273,900` B), `jetbrains_mono_medium.ttf` (`273,860` B) from `JetBrains/JetBrainsMono` release `v2.304` (all verified with `00 01 00 00` TrueType headers).
  - Packaged both SIL OFL 1.1 texts under `app/src/main/assets/licenses/` (`OFL-Atkinson-Hyperlegible-Next.txt`, `OFL-JetBrains-Mono.txt`) rather than `res/font/` so AAPT2 accepts them cleanly.
  - Wired `AtkinsonHyperlegibleNextFontFamily` and `JetBrainsMonoFontFamily` in `app/src/main/java/io/github/arshxm/separ/ui/theme/Type.kt`, replacing the `FontFamily.Default` and `FontFamily.Monospace` placeholders across `SeparTypography` and `SeparEvidenceTextStyle` while keeping all sizes `>= 12.sp`.
  - Updated `SeparNotices.kt` and `NoticesScreen.kt` to replace `"Typography (Pending Step 7b)"` with dedicated `SIL OFL 1.1` notice entries for **Atkinson Hyperlegible Next** and **JetBrains Mono**, and updated `SeparThemeTokensTest.kt` and `SeparNoticesTest.kt`.
- Verification (`Observed (agent-run, 2026-12-29)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - Zip inspection of `app/build/outputs/apk/debug/app-debug.apk` confirmed all 6 `res/font/*.ttf` resources and both `assets/licenses/OFL-*.txt` files are packaged in the APK.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **259 unit tests passing across 29 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 31 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, `InstalledAppUiLogicTest`, `ApkScanProgressModelTest`, `SavedReportMapperTest`, `RulesUiLogicTest`, `ReportInspectorModelsTest`, and `SeparNoticesTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 7a: Persistent Settings and in-app Licenses & Notices screen (2026-12-28)
- **Reviewer recommendation (not a decision):** added `SharedPreferences`-backed Settings persistence and an in-app Licenses & Notices screen in `:app` with zero new Gradle dependencies and no `.ttf` font downloads (fonts remain scheduled for Step 7b):
  - Added `SeparPreferences.kt` (`app/src/main/java/io/github/arshxm/separ/data/SeparPreferences.kt`) backed by `"separ_settings"` persisting `expandTechnicalDetailsByDefault` (default `true`).
  - Wired `SeparApp.kt` to load `expandTechnicalDetailsByDefault` from `SeparPreferences` and persist switch toggles immediately, keeping `SettingsScreen` clean with `SeparVersion.CURRENT`, offline statement, and a clickable `"Licenses & notices"` row.
  - Added pure-Kotlin `SeparNotices.kt` (`app/src/main/java/io/github/arshxm/separ/ui/settings/SeparNotices.kt`) defining `NoticeItem(name, license, scope, details)` and `SeparNotices.allNotices()` covering Separ (`Apache-2.0`, ADR 0003), Separ Bundled Detection Rules (`DRL 1.1`, ADR 0018, noting rules are licensed separately from the source code), shipped dependencies verified from `gradle/libs.versions.toml` and `releaseRuntimeClasspath` (`ARSCLib`, `Android apksig`, `kaml`, `SnakeYAML Engine KMP`, `kotlinx.serialization`, `Kotlin Standard Library & Coroutines`, `Jetpack Compose & Material 3`, `AndroidX Activity, Core & Lifecycle`, `AndroidX Room`, `AndroidX WorkManager`), and an honest typography note (system default & monospace active; Atkinson Hyperlegible Next and JetBrains Mono OFL 1.1 fonts scheduled for Step 7b).
  - Added `NoticesScreen.kt` (`app/src/main/java/io/github/arshxm/separ/ui/settings/NoticesScreen.kt`) with `TopAppBar` back navigation + `BackHandler` returning cleanly to `SettingsScreen`, `LazyColumn` (`widthIn(max = 700.dp)`), About section showing `SeparVersion.CURRENT`, and expandable Material 3 notice cards.
  - Added `SeparNoticesTest.kt` (`app/src/test/java/io/github/arshxm/separ/ui/settings/SeparNoticesTest.kt`, 2 pure JVM unit tests) verifying non-blank fields, unique names, Apache-2.0, DRL 1.1, typography note, and key shipped libraries.
- Verification (`Observed (agent-run, 2026-12-28)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **258 unit tests passing across 29 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 30 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, `InstalledAppUiLogicTest`, `ApkScanProgressModelTest`, `SavedReportMapperTest`, `RulesUiLogicTest`, `ReportInspectorModelsTest`, and `SeparNoticesTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 6b: Report Manifest, Signing, and Evidence viewer tabs (2026-12-28)
- **Reviewer recommendation (not a decision):** replaced the single-list `ReportScreen` with a tabbed Material 3 inspector (`Findings`, `Manifest`, `Signing`, `Evidence`) without adding Gradle dependencies or changing `:core`'s `ScanReport` JSON schema:
  - Added pure-Kotlin `ReportInspectorModels.kt` (`app/src/main/java/io/github/arshxm/separ/ui/report/ReportInspectorModels.kt`) defining `ReportManifestSnapshot`, `ReportComponentSnapshot`, `ReportSigningSnapshot`, `ReportCertificateSnapshot`, and `ReportEvidenceItem` + `extractEvidenceItems` (`FindingOrder` preserved, blank location/evidence filtered; `location`/`evidence` kept strictly as display/copy literals).
  - Updated `ApkScanWorker.kt` and `ApkScanProgressScreen.kt` to compute APK `SignatureInfo` (`ResilientZipExtractor` + `SignatureInspector`), persist companion `manifest-$id.json` / `signing-$id.json` files under `cacheDir/separ-scans/` (cleaned up on read, error, or cancel), and populate `SeparReportUiModel.manifest` and `.signing` (skipping `manifest` snapshot when `ParsedManifest.isMalformed` is true).
  - Updated Room persistence (`SavedReportEntity.kt`, `SavedReportMapper.kt`, `SeparDatabase.kt`): bumped `SeparDatabase` from `version = 1` to `version = 2` with explicit non-destructive `MIGRATION_1_2` adding nullable `manifestSnapshotJson` and `signingSnapshotJson` columns (handling legacy `null` v1 rows cleanly).
  - Added `ReportManifestTab.kt`, `ReportSigningTab.kt`, and `ReportEvidenceTab.kt` under `app/src/main/java/io/github/arshxm/separ/ui/report/` and wired a 4-tab `PrimaryScrollableTabRow` into `ReportScreen.kt` preserving all existing `Findings` behavior and opening `FindingDetailSheet` from both `Findings` and `Evidence`.
  - Added `ReportInspectorModelsTest.kt` (5 pure JVM unit tests covering `ReportManifestSnapshot` and `ReportSigningSnapshot` mapping + JSON round-trips, `extractEvidenceItems`, and `SavedReportMapper` round-trips including legacy `null` v1 columns).
- Verification (`Observed (agent-run, 2026-12-28)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **256 unit tests passing across 28 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 28 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, `InstalledAppUiLogicTest`, `ApkScanProgressModelTest`, `SavedReportMapperTest`, `RulesUiLogicTest`, and `ReportInspectorModelsTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 6a: Live Rules browser tab (2026-12-27)
- **Reviewer recommendation (not a decision):** replaced `RulesPlaceholderScreen` with a live, searchable, filterable Rules browser tab in `:app` with zero new Gradle dependencies:
  - Added pure-Kotlin `RulesUiLogic.kt` (`app/src/main/java/io/github/arshxm/separ/ui/rules/RulesUiLogic.kt`) providing deterministic `sortRulesForDisplay` (severity -> confidence -> id), `filterRules` (case-insensitive query across `id`, `title`, `explanation`, `author` + severity filter set), `countRulesBySeverity`, and `summarizeRuleMatch` covering all `RuleConditionItem` criteria (`permissions_all`, `permissions_any`, `components_any`, `application`, `target_sdk`, `signing`).
  - Added `RulesScreen.kt` and `RuleDetailSheet.kt` (`app/src/main/java/io/github/arshxm/separ/ui/rules/`): loads bundled YAML rules off the main thread (`Dispatchers.IO`) via `AndroidInstalledAppProvider.loadBundledYamlRules(context.assets)`, displays dynamic rule-count scope + DRL 1.1 license note + M5/M6 on-device YARA note, search bar + severity filter chips (`SeparTheme.severityColors`), rule cards, honest empty-filter state, and a `ModalBottomSheet` displaying plain explanation, match criteria bullets, Rule ID, Source (`YAML`), optional CWE, Author (ADR 0020), and References.
  - Wired `RulesScreen` directly into `SeparMainScaffold` in `SeparApp.kt` (owning its own `LazyColumn` scroll without an outer `.verticalScroll(...)`).
  - Added `RulesUiLogicTest.kt` (4 pure JVM unit tests loading the 9 real `rules/yaml/*.yaml` rules and verifying sorting, filtering, severity counts, and non-blank match summaries).
- Verification (`Observed (agent-run, 2026-12-27)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **251 unit tests passing across 27 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 23 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, `InstalledAppUiLogicTest`, `ApkScanProgressModelTest`, `SavedReportMapperTest`, and `RulesUiLogicTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 5: Reports persistence (Room) and JSON share/export (2026-12-27)
- **Reviewer recommendation (not a decision):** implemented Room-backed report history and FileProvider JSON share/export in `:app`:
  - Added KSP (`2.3.6`, compatible with AGP `9.4.1` and Kotlin `2.2.10`) and Room `2.7.0` (`room-runtime`, `room-ktx`, `ksp(room-compiler)`) to `gradle/libs.versions.toml`, root `build.gradle.kts`, and `app/build.gradle.kts`.
  - Added `app/src/main/java/io/github/arshxm/separ/data/`:
    - `SavedReportEntity.kt`, `SavedReportDao.kt`, and `SeparDatabase.kt` (`separ-reports.db`, `version = 1`, `exportSchema = false`) persisting saved reports with `FindingOrder` findings JSON, severity counts, and canonical export JSON.
    - Pure-Kotlin `SavedReportMapper.kt`: maps `APK_FILE` scans with exact `:core` `ScanReport` JSON and `INSTALLED_APP` scans with an honest `InstalledAppExportPayload` (`mode = "installed_app"`, no synthetic `ApkMetadata`), plus `toUiModel`, `formatPrettyExportJson`, and `buildExportFileName`.
    - `ReportJsonSharer.kt` + `app/src/main/res/xml/file_paths.xml` + `androidx.core.content.FileProvider` in `AndroidManifest.xml` (`${applicationId}.fileprovider`) sharing pretty-printed `.json` files from `cacheDir/separ-exports/` via `Intent.ACTION_SEND`.
  - Added live `ReportsScreen.kt` (`app/src/main/java/io/github/arshxm/separ/ui/report/ReportsScreen.kt`) replacing `ReportsPlaceholderScreen`, observing `observeAllOrderedByNewest()`, rendering newest-first cards with severity count chips (`SeparTheme.severityColors`) and delete confirmation `AlertDialog`, and wiring tap-to-reopen in `ReportScreen`.
  - Wired auto-save on `Dispatchers.IO` after both installed-app and APK scans in `SeparApp.kt`, added `Share JSON` (`ic_share_24.xml`) to `ReportScreen`'s `TopAppBar` when `exportJson != null`, and updated `ReportReturnTarget` (`SCAN`, `INSTALLED_APPS`, `REPORTS`).
  - Added `SavedReportMapperTest.kt` (3 pure JVM unit tests covering APK `ScanReport` round-trip, installed-app `InstalledAppExportPayload` round-trip with `author` preservation, and `buildExportFileName` sanitization).
- Verification (`Observed (agent-run, 2026-12-27)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **247 unit tests passing across 26 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 19 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, `InstalledAppUiLogicTest`, `ApkScanProgressModelTest`, and `SavedReportMapperTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 4: APK file picker, ScanPipeline + WorkManager integration, and unified Report screen (2026-12-27)
- **Reviewer recommendation (not a decision):** implemented SAF APK picking, background `:core` `ScanPipeline` execution via WorkManager, stage-progress UI, and a unified report model/screen in `:app`:
  - Step 3b polish: added `finding.evidence` to the `remember(...)` key for `technicalExpanded` in `FindingDetailSheet.kt` and removed the no-op `Spacer(Modifier.height(0.dp))` in `InstalledAppsScreen.kt`.
  - Added `androidx.work:work-runtime-ktx:2.11.2` to `gradle/libs.versions.toml` and `app/build.gradle.kts` (no other new dependencies).
  - Added pure-Kotlin `ApkScanProgressModel` (`app/src/main/java/io/github/arshxm/separ/scan/ApkScanProgressModel.kt`) mapping `:core` `ScanStage` updates to ordered checklist states (`WAITING`, `RUNNING`, `DONE`, `SKIPPED`, marking `Running YARA rules` as `SKIPPED` while `yaraScanner = null`).
  - Added `ApkScanWorker` (`CoroutineWorker` in `app/src/main/java/io/github/arshxm/separ/scan/ApkScanWorker.kt`): copies the SAF `content://` stream into a private `cacheDir/separ-scans/` `.apk` file (respecting cancellation and deleting the temp `.apk` in `finally`), loads bundled YAML rules from assets, runs `ScanPipeline.scan(..., yaraScanner = null)`, writes `SeparJson.compact` output to a private cache JSON path (avoiding WorkManager's 10 KB `Data` limit), and passes parsed package/version metadata in output `Data`.
  - Generalized `ReportScreen` via pure-Kotlin `SeparReportUiModel` (`app/src/main/java/io/github/arshxm/separ/ui/report/SeparReportModel.kt`) to display both installed-app reports and APK file reports (with SHA-256, `FindingOrder`, severity filter chips, honest scope notes, and `FindingDetailSheet` wired to Settings `expandTechnicalDetailsByDefault`).
  - Added `ApkScanProgressScreen.kt` (observing `WorkManager.getWorkInfoByIdFlow(workId)`, showing stage checklist, `LinearProgressIndicator`, Cancel + `BackHandler`, error recovery, and report transition) plus `ic_check_24` / `ic_radio_button_unchecked_24` vector drawables, and wired `"Pick an APK file"` via `ActivityResultContracts.OpenDocument()` in `SeparApp.kt`.
  - Added `ApkScanProgressModelTest.kt` (3 pure JVM unit tests covering stage checklist transitions, progress fractions, parsed APK `ScanReport` mapping, and malformed-manifest APK `ScanReport` mapping).
- Verification (`Observed (agent-run, 2026-12-27)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **244 unit tests passing across 25 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 16 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, `InstalledAppUiLogicTest`, and `ApkScanProgressModelTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 3b: Installed-apps list UI, Report screen, and Finding detail sheet (2026-12-26)
- **Reviewer recommendation (not a decision):** implemented the installed-apps picker, report view, and finding detail sheet in `:app` with zero new Gradle dependencies:
  - Added pure-Kotlin `InstalledAppSummary` (`app/src/main/java/io/github/arshxm/separ/scan/InstalledAppSummary.kt`) and `AndroidInstalledAppProvider.listInstalledAppSummaries(packageManager)` using `getInstalledPackages` with flags `0L` (sorted by `appLabel.lowercase(Locale.ROOT)`, then `packageName`), loading full `PackageInfo` only for the selected package on scan.
  - Added pure-Kotlin UI filtering/counting helpers in `app/src/main/java/io/github/arshxm/separ/ui/scan/InstalledAppUiLogic.kt` (`filterInstalledApps`, `filterFindingsBySeverity`, `countFindingsBySeverity`, `formatVersionSummary`) and 7 Material vector drawables under `app/src/main/res/drawable/` (`ic_info_24`, `ic_warning_24`, `ic_error_24`, `ic_expand_more_24`, `ic_expand_less_24`, `ic_close_24`, `ic_copy_24`).
  - Added `InstalledAppsScreen.kt`: off-main-thread summary loading (`Dispatchers.IO`), search by app or package name, "Show system apps" toggle (off by default), subtle "System" tag, and off-main-thread single-app scan (`InstalledAppRuleRunner.scan`).
  - Added `ReportScreen.kt` + `SeverityDisplay.kt` + `FindingDetailSheet.kt`: calm header with honest installed-app scope note, severity filter chips (`All`, `Malicious`, `Suspicious`, `Info`) with `SeparTheme.severityColors`, findings in `FindingOrder` order, honest empty states, footer `"Severity describes the rule, not the app."`, and a `ModalBottomSheet` showing Level 1 (`title`, `explanation`, severity + confidence badges) and collapsible Level 2 (`Technical details` initialized from Settings `expandTechnicalDetailsByDefault`, showing Rule ID, Source, Confidence, Location, monospace Evidence with copy button, `Author` only when non-null per ADR 0020, and References).
  - Wired Scan -> InstalledApps -> Report -> Settings navigation and `BackHandler` in `SeparApp.kt` while keeping "Pick an APK file" as the calm stub for M4 Step 4.
  - Added `InstalledAppUiLogicTest.kt` (3 pure JVM unit tests covering `filterInstalledApps`, `filterFindingsBySeverity`, and `countFindingsBySeverity`).
- Verification (`Observed (agent-run, 2026-12-26)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **241 unit tests passing across 24 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 13 across `CoreLinkageTest`, `SeparThemeTokensTest`, `InstalledPackageMapperTest`, and `InstalledAppUiLogicTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 3a: Installed-app scan plumbing and Step 2 polish (2026-12-26)
- **Reviewer recommendation (not a decision):** completed Step 2 UI polish and implemented pure-Kotlin + thin-Android installed-app scan plumbing in `:app`:
  - Step 2 polish: added `DarkOnError = Color(0xFF690005)` in `Color.kt` and wired `DarkSeparColorScheme.onError` in `Theme.kt`; added `BackHandler(onBack = onBack)` inside `SettingsScreen` in `SeparApp.kt`; added contrast-token assertion in `SeparThemeTokensTest.kt`.
  - Declared `android.permission.QUERY_ALL_PACKAGES` in `app/src/main/AndroidManifest.xml` for installed-app triage scanning (offline/GitHub-only distribution per `DESIGN.md`).
  - Added configuration-cache-safe `CopySeparRulesTask` in `app/build.gradle.kts` via `androidComponents` (`variant.sources.assets?.addGeneratedSourceDirectory`) copying root `rules/yaml/*.yaml` into `assets/rules/yaml/` inside the APK (single source of truth; no duplicate `.yaml` committed under `app/src/main/assets/`).
  - Added `app/src/main/java/io/github/arshxm/separ/scan/`:
    - `InstalledPackageMetadata.kt` and `InstalledPackageMapper.kt` (`toParsedManifest`, `toSignatureInfo` reusing `SignatureInspector.isDebugCert` with colon-separated uppercase SHA-256/SHA-1, `SignatureSchemeStatus.NOT_CHECKED` for v1–v4, `isVerified = false`, graceful empty/malformed cert handling).
    - `AndroidInstalledAppProvider.kt` (thin API 31+ `PackageManager` extractor including launcher-activity lookup and `AssetManager` YAML loader via `YamlRuleLoader`) and `InstalledAppRuleRunner.kt` (evaluates `RuleEvaluator` and sorts via `FindingOrder`).
  - Added `InstalledPackageMapperTest.kt` (5 pure JVM JUnit 4 tests covering manifest mapping, debug/release X.509 cert parsing, empty/malformed certs, and end-to-end `InstalledAppRuleRunner` against the 9 repo `rules/yaml/*.yaml` files).
- Verification (`Observed (agent-run, 2026-12-26)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - Zip inspection of `app/build/outputs/apk/debug/app-debug.apk` listed all 9 `assets/rules/yaml/*.yaml` entries.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed.
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **238 unit tests passing across 23 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 10 across `CoreLinkageTest`, `SeparThemeTokensTest`, and `InstalledPackageMapperTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 2: Material 3 theme tokens and adaptive navigation shell (2026-12-26)
- **Reviewer recommendation (not a decision):** implemented Separ's Material 3 theme tokens and adaptive navigation shell in `:app` with zero new Gradle dependencies:
  - `Color.kt`, `SeverityColors.kt`, `Shape.kt`, `Type.kt`, `Theme.kt`: `#2F6B7A` light/dark color schemes (`DESIGN.md` section 6.1), immutable `SeparSeverityColors` via `LocalSeparSeverityColors` and `SeparTheme.severityColors` (fixed `info`, `suspicious`, `malicious` roles even when dynamic color is enabled; `dynamicColor = false` by default), `SeparShapes` (`DESIGN.md` section 6.4), and `SeparTypography` + `SeparEvidenceTextStyle` (`DESIGN.md` section 6.2; minimum `12.sp`, using `FontFamily.Default` and `FontFamily.Monospace` placeholders pending verified Atkinson Hyperlegible Next and JetBrains Mono `.ttf` binaries + OFL licenses in `app/src/main/res/font/`).
  - `SeparDestination.kt`, `SeparApp.kt`, `MainActivity.kt`, and 7 Material vector drawables under `app/src/main/res/drawable/`: `SCAN`, `REPORTS`, `RULES` destinations (`"Scan"`, `"Reports"`, `"Rules"`), compact `NavigationBar` (`< 600.dp`) / medium-expanded `NavigationRail` (`>= 600.dp`) via `BoxWithConstraints`, `TopAppBar` with Settings action opening a Settings screen with Back button (`"Expand technical details by default"` preview switch, offline statement, app/core version), and calm anti-slop placeholder bodies.
  - `SeparThemeTokensTest.kt`: 3 JVM unit tests verifying distinct light/dark severity `container`/`onContainer`/`color`, all typography roles `>= 12.sp`, and the 3 `SeparDestination` labels in order; `CoreLinkageTest.kt` remains passing.
- Verification (`Observed (agent-run, 2026-12-26)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed.
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed (`3 file(s) checked, 0 violations.`; `146 files checked, 12 in spike/.`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **232 unit tests passing across 22 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 4 across `CoreLinkageTest` and `SeparThemeTokensTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### M4 Step 1: Re-enable :app and wire :core (2026-12-26)
- **Reviewer recommendation (not a decision):** enabled `:app` in the root Gradle build and wired `:core` for M4 without adding Compose UI libraries, navigation, or screens yet:
  - Uncommented `include(":app")` in `settings.gradle.kts` (`AGENTS.md` Rule 6 notes `:app` isolation until M4; left `AGENTS.md` unedited).
  - Updated `app/build.gradle.kts`: set `compileOptions` (`sourceCompatibility` / `targetCompatibility`) to `JavaVersion.VERSION_17` matching `:core`, and added `implementation(project(":core"))` plus `implementation(libs.kotlinx.serialization.json)` (because `core/build.gradle.kts` uses `kotlin.jvm` without `java-library`, so `SeparJson.compact`'s `Json` return type is not exposed transitively by `implementation(libs.kotlinx.serialization.json)` in `:core`).
  - Added `app/src/test/java/io/github/arshxm/separ/CoreLinkageTest.kt` (JUnit 4) instantiating a `:core` `Finding` and round-tripping it through `SeparJson.compact`.
- Verification (`Observed (agent-run, 2026-12-26)`):
  - `.\gradlew.bat :app:assembleDebug :app:compileDebugAndroidTestKotlin --rerun-tasks` passed (0 `META-INF/*` packaging conflicts).
  - `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed (`3 file(s) checked, 0 violations.`; `134 files checked, 12 in spike/.`).
  - `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **229 unit tests passing across 21 test suites (`:core`: 212 across 19 suites, `:cli`: 16 in `SeparCliTest`, `:app`: 1 in `CoreLinkageTest`) + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### app/ package migration to io.github.arshxm.separ (2026-12-26)
- Migrated `app/` package from `com.not.separ` to `io.github.arshxm.separ` (`:app` Kotlin compilation was not run because `include(":app")` remains commented out in `settings.gradle.kts` per `AGENTS.md` Rule 6 and `ADR 0001`, and will be verified when `:app` is re-enabled at M4):
  - Updated `namespace` and `applicationId` in `app/build.gradle.kts` to `"io.github.arshxm.separ"` (SDK versions and dependencies untouched).
  - Moved `MainActivity.kt` and `ui/theme/{Color,Theme,Type}.kt` from `app/src/main/java/com/not/separ/` to `app/src/main/java/io/github/arshxm/separ/` and updated `package` / `import` declarations (`AndroidManifest.xml` already uses relative `.MainActivity`).
  - **Reviewer recommendation (not a decision):** removed template `app/src/test/java/com/not/separ/ExampleUnitTest.kt` and migrated `ExampleInstrumentedTest.kt` to `app/src/androidTest/java/io/github/arshxm/separ/` (`package io.github.arshxm.separ`, `assertEquals("io.github.arshxm.separ", appContext.packageName)`).
  - Verified zero remaining `com.not.separ` references in `app/` or anywhere outside historical `docs/` notes (and untracked `.idea/workspace.xml`).
- Verification (`Observed (agent-run, 2026-12-26)`): `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed (`3 file(s) checked, 0 violations.`; `133 files checked, 12 in spike/.`); `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite (`:core` and `:cli`): **228 tests passing across 20 test suites + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped.**

### Author-display ADR (Proposed) and YAML `author` schema support (2026-12-26)
- **Reviewer recommendation (not a decision, pending developer approval):** drafted **ADR 0020: Rule Author Attribution and Display** (`Status: Proposed`; numbered ADR 0020 because ADR 0019 is already `Rule-Validation CI Approach`) in `docs/decision-log.md` and implemented the proposed changes:
  - `Finding.author: String? = null` (`core/model/Finding.kt`), serialized as an additive JSON field under `SeparJson.compact` (`encodeDefaults = true`; backwards-compatible when absent in older JSON).
  - Required non-blank `author: String` in `YamlRule` (`RuleModels.kt`), `YamlRuleLoader.kt`, and `RuleLintTest.kt`; backfilled `author: "Separ"` across all 9 rules under `rules/yaml/`; `RuleEvaluator.kt` sets `author = EvidenceSanitizer.sanitizeSingleLine(rule.author)`.
  - `YaraFindingMapper.kt` reads `meta.author` (string or UTF-8 bytes, non-blank) and sanitizes with `EvidenceSanitizer.sanitizeSingleLine` (leaving `null` when absent/blank/non-string); `SyntheticYaraFindings` and heuristic findings keep `author = null`.
  - `TextReportRenderer.kt` prints `Author: <sanitized>` in the metadata block when `finding.author != null` and omits it when `null` (never in Level 1 `title` or `explanation`).
  - Updated `Context.md` (sections 2 and 5), `CONTRIBUTING.md`, and `cli/src/test/resources/golden_report.json`; added unit tests in `FindingTest`, `YamlRuleLoaderTest`, `RuleLintTest`, `RuleEvaluatorTest`, `YaraFindingMapperTest`, `SyntheticYaraFindingsTest`, and `SeparCliTest`.
- Verification (`Observed (agent-run, 2026-12-26)`): `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed (`3 file(s) checked, 0 violations.`; `134 files checked, 12 in spike/.`); `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **228 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 16 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 7 tests
  - `ScanPipelineTest`: 25 tests
  - `RuleEvaluatorTest`: 26 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 10 tests
  - `YaraRuleLinterTest`: 22 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests
  - `FakeYaraScannerTest`: 2 tests
  - `SyntheticYaraFindingsTest`: 14 tests
  - `YaraFindingMapperTest`: 22 tests
  - `YrMatchDecoderTest`: 4 tests
  - `YrNdjsonParserTest`: 4 tests
  - `YrProcessScannerTest`: 22 tests

### Offset-convention note (2026-12-26)
- Docs-only note in `docs/decision-log.md` (`Implementation notes (ADR 0017): YARA match offset convention and M4 evidence-viewer notes (2026-12-26)`, labeled `Reviewer recommendation (not a decision)`, keeping ADR 0017 `Status: Proposed` and sections 6.6/6.7 unchanged):
  - Verified from `ScanPipeline.buildYaraEntries`, `ManifestTextFormatter.format`, `YaraFindingMapper.formatStringsEvidence`, and `cli/Main.kt` (`--dump-manifest`) that `Source.YARA` offsets on `AndroidManifest.xml` (`0x` uppercase hex in `Finding.evidence`) index the UTF-8 bytes of `ScanReport.synthesizedManifest` (LF line endings, reconstructed header comments)—not raw binary AXML and not byte-identical to CLI `--dump-manifest` stdout (`println` platform line ending, full-text `EvidenceSanitizer.sanitize`, `outStream` charset).
  - Documented that `classes*.dex`, `lib/*/*.so`, and `assets/*` YARA offsets index extracted raw entry bytes, and recorded the two M4 evidence-viewer implications (index `synthesizedManifest` UTF-8 bytes for manifest matches; do not use sanitized `Finding.location` directly as an archive entry key).
- No code changed; Gradle suite unchanged at **222 tests across 20 suites + 1 `yaraIntegrationTest` with 0 failures, 0 errors, and 0 skipped** (not re-run, docs-only).

### unscannedEntries finding and SyntheticYaraFindings sanitization (2026-12-26)
- **Decided by developer, 2026-12-12 (Step 2e Part B item 4):** surface `unscannedEntries` as `Source.HEURISTIC`, `Severity.INFO`, `Confidence.MEDIUM`, with no JSON schema change (`ScanReport` / `Finding` JSON unchanged), sanitized entry names capped at `5`, and detection keyed on exception types / error codes rather than localized text.
- **Reviewer recommendation (not a decision):**
  - Added `SyntheticYaraFindings.buildUnscannedEntriesFinding(unscannedEntries: List<String>)` (`core/yara/SyntheticYaraFindings.kt`) requiring non-empty input:
    - `id = "yara-unscanned-entries"`, `title = "Some files were not checked by YARA rules"`, `source = Source.HEURISTIC`, `severity = Severity.INFO`, `confidence = Confidence.MEDIUM`, `location = ""`, `references = emptyList()`.
    - Draft `explanation`: `"YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion."`
    - Draft `evidence`: deduplicates and sorts entry names deterministically (ADR 0016), sanitizes each with `EvidenceSanitizer.sanitizeSingleLine`, caps displayed names at `5` (`"1 unscanned file: <name1>"`, `"<N> unscanned files: <name1>, ..."`, or `"<N> unscanned files: <name1>, ..., <name5>, and <N-5> more"`).
  - Added `unscannedEntries: List<UnscannedEntry> = emptyList()` to `YaraRunResult.Timeout` (`YaraTypes.kt`) and passed `allUnscanned` in `YrProcessScanner.kt` so unscanned entries are preserved when a scan also times out.
  - Wired `ScanPipeline.kt` to emit `yara-unscanned-entries` when `unscannedEntries` is non-empty on `YaraRunResult.Completed` and `YaraRunResult.Timeout` (alongside `yara-scan-timeout`), participating in `FindingOrder.sort(...)`.
  - Sanitized existing `SyntheticYaraFindings`: `buildTimeoutFinding` (`location` and interpolated entry names in `evidence`) and `buildUnavailableFinding` (`evidence`) via `EvidenceSanitizer.sanitizeSingleLine`.
  - Verified error-code/exception-type detection in `YrProcessScanner.kt` (`IOException`, `SecurityException`) and `YrStderrParser.kt` (`(os error \d+)` / `error: can't open <path>: ...` with `knownPieces`); no localized OS error text matching exists.
- Added 8 tests in `SyntheticYaraFindingsTest` (now 14), 3 tests in `ScanPipelineTest` (now 25), and 2 tests in `YrProcessScannerTest` (now 22).
- Verification (`Observed (agent-run, 2026-12-26)`): `.\gradlew.bat test lintYaraRules checkForbiddenFiles` passed (`3 file(s) checked, 0 violations.`; `134 files checked, 12 in spike/.`); `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **222 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 15 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 25 tests
  - `RuleEvaluatorTest`: 25 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 9 tests
  - `YaraRuleLinterTest`: 22 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests
  - `FakeYaraScannerTest`: 2 tests
  - `SyntheticYaraFindingsTest`: 14 tests
  - `YaraFindingMapperTest`: 21 tests
  - `YrMatchDecoderTest`: 4 tests
  - `YrNdjsonParserTest`: 4 tests
  - `YrProcessScannerTest`: 22 tests

### YARA field sanitization in :core (2026-12-26)
- Implemented Step 2e Part B item 3 (`Decided by developer, 2026-12-12`) in `YaraFindingMapper` (`core/yara/YaraFindingMapper.kt`):
  - Sanitized `title` (including `ruleId` fallback), `location` (`EvidenceSanitizer.sanitizeSingleLine`, matching `ScanPipeline`), and each `reference` token after splitting on `[,\s]+` (`EvidenceSanitizer.sanitizeSingleLine`).
  - Sanitized `explanation` with `EvidenceSanitizer.sanitize` (preserves `\n`, `\r`, `\t`; escapes ESC, C0/C1, bidi, zero-width). Kept `:cli` stdout sanitizer (`EvidenceSanitizer` is idempotent).
  - Left `id`, `evidence`, `severity`/`confidence`, match ordering, and `SyntheticYaraFindings` untouched (`SyntheticYaraFindings.buildTimeoutFinding` / `buildUnavailableFinding` reported in `decision-log.md`).
- Updated 2 `SeparCliTest` decoded `ScanReport` assertions (`assets/evil\u202e\u001b.bin`, `Hostile \u202e\u001b hit`) and added 6 tests in `YaraFindingMapperTest` (now 21 tests).
- Reviewer recommendation doc fixes: added `title` and `explanation` to `Context.md` section 5 required `meta` list and YARA example (`lintYaraRules` on extracted example: `1 file(s) checked, 0 violations.`); updated `How to Resume`.
- Verification (`Observed (agent-run, 2026-12-26)`): `.\gradlew.bat lintYaraRules checkForbiddenFiles` passed (`3 file(s) checked, 0 violations.`; `134 files checked, 12 in spike/.`); `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).
- Automated Gradle test suite: **209 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 15 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 22 tests
  - `RuleEvaluatorTest`: 25 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 9 tests
  - `YaraRuleLinterTest`: 22 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests
  - `FakeYaraScannerTest`: 2 tests
  - `SyntheticYaraFindingsTest`: 6 tests
  - `YaraFindingMapperTest`: 21 tests
  - `YrMatchDecoderTest`: 4 tests
  - `YrNdjsonParserTest`: 4 tests
  - `YrProcessScannerTest`: 20 tests

### Docs aligned on optional hash (2026-12-26)
- Aligned contributor docs with the 2026-12-13 and 2026-12-23 decisions (reviewer recommendation, not a decision; see ADR 0019 Addendum 2026-12-26):
  - `Context.md` (section 5): moved `hash` from required to optional (`hash` added when available) and annotated `hash = "<sha256>"` in the YARA example as optional.
  - `CONTRIBUTING.md`: added explicit sentence listing `YaraRuleLinter.REQUIRED_META_KEYS` (`author`, `title`, `explanation`, `severity`, `confidence`, `date`, `description`, `reference`) and marking `hash` optional.
  - Left `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/rule_request.md`, `Context.md` section 6, and historical entries in `docs/decision-log.md` and `docs/STATUS.md` as is.
- Verification (`Observed (agent-run, 2026-12-26)`): all edited files kept `CR=0` and `BOM=0`; `Select-String -Pattern 'hash'` over `Context.md` and `CONTRIBUTING.md` matched only the updated optional-hash / section-6 lines.
- Still open: real sample hashes when the Android app is ready, true-positive CI check (`Context.md` section 6) not built, no corpus or false-positive testing.
- Gradle test suite unchanged at **203 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run; docs-only step).

### Seed rule placeholder hashes dropped (2026-12-23)
- Removed the placeholder `hash = "..."` line (and its trailing comment) from all 3 seed rules under `rules/yara/dex/` (`android_loads_code_at_runtime.yar`, `android_loads_dex_from_memory.yar`, `android_runs_shell_commands.yar`) per developer decision (2026-12-23); no other lines changed.
- Verification (`Observed (agent-run, 2026-12-23)`): `YaraRuleLinter.REQUIRED_META_KEYS` does not include `"hash"`; `yr check` returned `[ PASS ]` on each of the 3 files (`exit 0`); `.\gradlew.bat lintYaraRules checkForbiddenFiles` exited `0` (`3 file(s) checked, 0 violations.`; `134 files checked, 12 in spike/.`).
- Open doc inconsistencies (not edited): `Context.md` (`104`, `114`), `CONTRIBUTING.md` (`11`), `.github/PULL_REQUEST_TEMPLATE.md` (`15`), `.github/ISSUE_TEMPLATE/rule_request.md` (`12`, `14`), and earlier entries in `docs/decision-log.md` and `docs/STATUS.md` still mention `hash` as required or note placeholder hashes.
- Still open: real sample hashes when the Android app is ready, no corpus or false-positive testing, and the true-positive CI check (`Context.md` section 6) has no hashes yet.
- Gradle test suite unchanged at **203 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run).

### Seed rule revision (2026-12-23)
- Revised `rules/yara/dex/android_runs_shell_commands.yar` (reviewer recommendation, not a decision; kept rule ID `Android_Runs_Shell_Commands`, `author = "Arshxm"`, labeled placeholder `hash`, `severity = "info"`, `confidence = "low"`, `reference = "https://attack.mitre.org/techniques/T1623/"`, and `uint32(0) == 0x0A786564 and $rt and $exec`): rewrote `title` (`"References Runtime and exec strings"`, 35 chars), `description`, and `explanation` so the rule claims only matching DEX magic plus `"Ljava/lang/Runtime;"` and `"exec"`, noting matching both strings does not prove a call occurs and many legitimate apps run commands.
- Verification (`Observed (agent-run, 2026-12-23)`):
  - `yr --version` printed `yara-x-cli 1.23.0`; upstream `v1.23.0` `dex.md` verified (`dex.contains_method` searches method names without binding a class); `https://attack.mitre.org/techniques/T1623/` fetched (`Command and Scripting Interpreter`, mentions Java's `Runtime` package on Android).
  - `yr check rules\yara\dex\android_runs_shell_commands.yar` returned `[ PASS ]` (exit `0`); `.\gradlew.bat lintYaraRules checkForbiddenFiles` exited `0` (`3 file(s) checked, 0 violations.`; `134 files checked, 12 in spike/.`).
  - Synthetic `yr scan` in temp dir (removed afterwards): repo rule returned 0 matches on non-DEX byte fixtures (`uint32(0) == 0x0A786564` excludes non-DEX bytes); temp copy without the magic condition matched `"Ljava/lang/Runtime; exec"` (`both.bin`) and skipped `"exec"` (`exec_only.bin`). Proves string logic only, not detection quality.
- Still open: real sample hashes, no corpus or false-positive testing, and the other two seed rules remain untested on any APK.
- Gradle test suite unchanged at **203 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run).

### yr check CI workflow (2026-12-19)
- Added `.github/workflows/rules.yml` (UTF-8 no BOM, LF endings; `name: rule-validation`; `permissions: contents: read`; `ubuntu-24.04`; `timeout-minutes: 15`; triggers `pull_request`, `push` to `main`, `workflow_dispatch`; `actions/checkout@v4` and `actions/setup-java@v4` by major tag, not SHA-pinned).
- Downloads pinned `yara-x-v1.23.0-x86_64-unknown-linux-gnu.tar.gz`, verifies SHA-256 `da0c17f23fc743dcd44ad6d3135c906a4c0d197685b661c4cdc923c2f8967a64` via `sha256sum -c -`, extracts `yr`, asserts `yr --version` equals `yara-x-cli 1.23.0`, loops `yr check` over all `*.yar`/`*.yara` files under `rules/yara` (fails if none found), and runs `sh ./gradlew :core:lintYaraRules`. No secrets, cache, artifacts, `./gradlew test`, `cargo`, Android build, or `yr scan`.
- Verification (`Observed (agent-run, 2026-12-19)`):
  - Tarball SHA-256 matched (`DA0C17F23FC743DCD44AD6D3135C906A4C0D197685B661C4CDC923C2F8967A64`, `MATCH=True`); `tar -tzf` listed single entry `yr`; temp dir removed.
  - Local `yr --version` printed `yara-x-cli 1.23.0` (exit `0`). `yr check rules\yara` printed nothing and exited `0`; a temp parent dir with a broken rule in a subdirectory also printed nothing and exited `0`, while `yr check` on the subdirectory directly exited `1` (`error[E001]`), confirming `yr check` does not recurse. Single-file `yr check rules\yara\dex\android_loads_code_at_runtime.yar` printed `[ PASS ]` (exit `0`).
  - `git ls-files -s gradlew` reported mode `100644` (not executable), so the workflow calls `sh ./gradlew`.
  - `.gitattributes` covers `*.yaml`, not `*.yml` (not edited).
  - Workflow YAML parsed cleanly via Python PyYAML; it has **not** been run on GitHub.
- Gradle test suite unchanged at **203 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run; docs/config-only step).

### Linter hardening (2026-12-19)
- Hardened `YaraRuleLinter` and `YaraRuleLinterMain` (reviewer recommendation, not a decision; see ADR 0019 Addendum 2026-12-19):
  - Added `severity-value` (`info`, `suspicious`, `malicious`) and `confidence-value` (`low`, `medium`, `high`) checks (trim, case-insensitive; non-string or disallowed present values reported; missing/blank keys stay with `required-meta`).
  - Extended rule header regex for leading `private`/`global` modifiers (any number, any order) so `unique-id` and `reserved-id` apply; added additive `rule-modifier` violation (`"private/global rules are not supported in Separ rule bundles"`).
  - Added `no-rule` violation when a file parses to zero rules (reports both `bom` and `no-rule` when a BOM is also present).
  - Updated `YaraRuleLinterMain.lintDirectory` to print sanitized `"No .yar or .yara files found in <dir>"` and return `1` when the directory contains zero `.yar`/`.yara` files.
- Added 9 tests in `YaraRuleLinterTest` (now 22 tests; existing 13 tests unchanged except exact `assertEquals(4, order1.size)` in deterministic-order test).
- Verification (`Observed (agent-run, 2026-12-19)`): `lintYaraRules` exited `0` (`3 file(s) checked, 0 violations.`); `checkForbiddenFiles` exited `0` (`133 files checked, 12 in spike/.`); negative checks on temp bad `.yar` (`private rule` + `severity = "suspicous"`) and empty temp dir each exited `1` (temp dirs removed). `yr` was not run.
- Still not covered: YARA syntax (`yr check` in future CI), one-rule-per-file check, placeholder hash detection, reference URL check, performance/false-positive checks, YAML rule `author` validation, how CI installs `yr` 1.23.0, and workflow layout.
- Automated Gradle test suite: **203 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 15 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 22 tests
  - `RuleEvaluatorTest`: 25 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 9 tests
  - `YaraRuleLinterTest`: 22 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests
  - `FakeYaraScannerTest`: 2 tests
  - `SyntheticYaraFindingsTest`: 6 tests
  - `YaraFindingMapperTest`: 15 tests
  - `YrMatchDecoderTest`: 4 tests
  - `YrNdjsonParserTest`: 4 tests
  - `YrProcessScannerTest`: 20 tests

### Kotlin YARA rule linter and lintYaraRules task (2026-12-13)
- Added pure-Kotlin `YaraRuleLinter` (`core/src/main/kotlin/io/github/arshxm/separ/core/rules/YaraRuleLinter.kt`), sanitized CLI entry point `YaraRuleLinterMain` (`YaraRuleLinterMain.kt`), `lintYaraRules` `JavaExec` task in `core/build.gradle.kts` (default `rules/yara`, `-PyaraRulesDir=<dir>` override; not wired into `test` or `check`), and `YaraRuleLinterTest` (`13` tests).
- Checks implemented: `bom`, `required-meta` (`author`, `title`, `explanation`, `severity`, `confidence`, `date`, `description`, `reference`; `hash` not required), `title-length` (`< 60`), `forbidden-words` (exact `RuleLintTest` list on lowercase `title + " " + explanation`), `suspicious-wording`, `unique-id`, and `reserved-id` (`separ_sentinel`).
- Verification: `.\gradlew.bat lintYaraRules` exited `0` (`3 file(s) checked, 0 violations.`); negative check on temp bad `.yar` exited `1` reporting 8 violations (temp dir removed); `checkForbiddenFiles` exited `0` (`130 files checked, 12 in spike/`); `yr` is never run by Gradle or tests.
- Not covered by linter: YARA syntax (`yr check` in future CI), severity/confidence value validation, one-rule-per-file check, reference URL checks, placeholder `hash` detection, performance/false-positive checks, and YAML rule `author` validation.
- Automated Gradle test suite: **194 tests passing across 20 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 15 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 22 tests
  - `RuleEvaluatorTest`: 25 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 9 tests
  - `YaraRuleLinterTest`: 13 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests
  - `FakeYaraScannerTest`: 2 tests
  - `SyntheticYaraFindingsTest`: 6 tests
  - `YaraFindingMapperTest`: 15 tests
  - `YrMatchDecoderTest`: 4 tests
  - `YrNdjsonParserTest`: 4 tests
  - `YrProcessScannerTest`: 20 tests

### Docs/config: .gitattributes eol=lf for YARA rule files (2026-12-13)
- Added `*.yar text eol=lf` and `*.yara text eol=lf` directly after `*.md text eol=lf` in `.gitattributes` so YARA rule files stay LF on Windows checkouts.
- The three committed `.yar` blobs under `rules/yara/dex/` were already LF (`i/lf w/lf`) and are unchanged (`attr/text eol=lf`, `git add --dry-run` silent).
- No code changed; Gradle suite unchanged at **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run).

### Seed YARA rules drafted (3 generic rules, placeholder hashes) (2026-12-13)
- Added 3 generic DEX rules under `rules/yara/dex/`: `Android_Loads_Code_At_Runtime` (`android_loads_code_at_runtime.yar`), `Android_Loads_Dex_From_Memory` (`android_loads_dex_from_memory.yar`), and `Android_Runs_Shell_Commands` (`android_runs_shell_commands.yar`).
- `hash` in all 3 rules is a labeled placeholder (empty-input SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`); real sample hashes are still needed.
- Wording and detection logic are draft, untested against any APK or corpus (`yr check` with `yara-x-cli 1.23.0` returned `[ PASS ]` for all 3; no BOM, LF endings, unique IDs, no forbidden words/`!`, titles 21–22 chars).
- No code changed; Gradle suite unchanged at **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run).

### Docs: ADR 0019 rule-validation CI approach recorded (2026-12-13)
- Recorded `ADR 0019: Rule-Validation CI Approach` (`Status: Accepted (approach) / Open (details)`) in `docs/decision-log.md`.
- Decisions recorded: validate YARA rules with both `yr check` (pinned `yr` 1.23.0) and a Kotlin linter in `:core` (next to `RuleLintTest`, with a Gradle task and tests), built after 2-3 seed rules; open details remain how CI installs `yr`, workflow layout, `1.23.0` vs crate `1.25.0` sufficiency, performance/false-positive checks, and YAML rule validation.
- No code changed; Gradle suite unchanged at **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run, docs-only).

### Docs: PR and issue templates added (2026-12-13)
- Added `.github/PULL_REQUEST_TEMPLATE.md` and `.github/ISSUE_TEMPLATE/` (`rule_request.md`, `false_positive.md`, `bug_report.md`).
- Template wording is draft (reviewer recommendation, not a decision); front-matter labels (`rule-request`, `false-positive`, `bug`) are named in the templates only.
- No code changed; Gradle suite unchanged at **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run, docs-only).

### Docs: CONTRIBUTING.md and author-required decision (2026-12-13)
- Recorded developer decision (2026-12-13) in `docs/decision-log.md` (`ADR 0018` Addendum): contributed rules must carry an `author` field (YARA `meta`), while author display in output (separate ADR before M4), YAML schema `author` support, and CI enforcement remain open.
- Added `CONTRIBUTING.md` covering DRL 1.1 rule licensing (`rules/LICENSE.Detection.Rules.md`), Apache-2.0 code licensing (`LICENSE`), required YARA rule metadata, YAML schema `author` status, and planned M3 items not yet in the repository.
- No code changed; Gradle suite unchanged at **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run, docs-only).

### Docs: DRL notice location, license file, and README stub (2026-12-13)
- Recorded developer decision (2026-12-13) in `docs/decision-log.md` (`ADR 0018` Addendum): DRL 1.1 text and notices live at `rules/LICENSE.Detection.Rules.md` with a license note in `README.md`.
- Added verbatim official DRL 1.1 text (`1,896` B, SHA-256 `D5F4C36A0528E01CFDD9E4FC60879201D3AF49B41C520200643D321FE53DA5F9`, from `SigmaHQ/Detection-Rule-License` commit `9900a183487aa09e4ec2cacfbd0efd5afb2ee5c7`) at `rules/LICENSE.Detection.Rules.md` and created minimal `README.md` stub.
- Still open: CLI jar packaging of the notice (`copyRules` packages `rules/yaml/` only), in-app notices screen, `author` meta requirement for contributions, attribution display, and legal review.
- No code changed; Gradle suite unchanged at **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run, docs-only).

### Docs: forbidden-file history scan (2026-12-13)
- Scope: `24` commits across all refs (`main` and `remotes/origin/main` only, no tags; `120` unique paths; `HEAD 15ae56f`).
- Results: no forbidden extensions or paths from the `checkForbiddenFiles` list, no credential paths, only `arshxm@users.noreply.github.com` as author/committer email, and `0` privacy-pattern hits across `git log --all -p` (top 10 largest blobs are all `docs/decision-log.md`, max `163,199` B). Point-in-time: `checkForbiddenFiles` itself only inspects tracked files (`git ls-files`), so re-run the history scan right before the repo is made public.
- Not covered: commit-message trailers, unreachable objects, and secret strings in file content outside the privacy regex.
- No code changed; Gradle suite unchanged at **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped** (not re-run, docs-only).

### Docs: Context.md rule-license wording (2026-12-13)
- `Context.md` sections 13 and 14 now match ADR 0018.
- No code changed; Gradle suite unchanged at 181 tests / 19 suites (not re-run, docs-only).
- Still open: DRL text/notice location (reviewer recommendation only: `rules/LICENSE.Detection.Rules.md` plus a README note, not decided, file not created), the author-display ADR, and the full-history `checkForbiddenFiles` scan.

### ADR 0018: Rule License (DRL 1.1) and Rule Attribution
- Decided by developer (2026-12-12) in `docs/decision-log.md` (`ADR 0018: Rule License (DRL 1.1) and Rule Attribution`): code remains Apache-2.0 (ADR 0003), Separ's own and community-contributed rules use DRL 1.1, and GPL-2.0 / GPL-3.0 / CC-BY-SA / non-commercial rule sets are excluded from imports.
- Rule-match attribution display (`Proposed`), `.yarc` `author` meta preservation verification before M5, and YAML schema `author` support remain open for a separate ADR before M4.
- Automated Gradle test suite unchanged: **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**

### Step 2e: ADR 0017 Addendum and Decisions (2026-12-12)
- Recorded the ADR 0017 addendum (observations from Steps 2d-2b, 2d-2d, and 2e-1; comparability notes; unverified/untested items) and developer decisions in `docs/decision-log.md` (`Step 2e: ADR 0017 addendum and decisions (2026-12-12)`).
- ADR 0017 stays `Status: Proposed` with sections 6.6 and 6.7 unedited; open deferred items (ADR 0018 rule license, `app/` package migration, optional `extractNativeLibs="true"` APK measurement) recorded in Part C.
- Automated Gradle test suite unchanged: **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**

### Step 2e-1: JNI-Entry Panic Probe (Throwaway Android Probe, Observations Only)
- `Observed (agent-run, single device, 2026-12-12)` (`SM-S721B`, `arm64-v8a`, Android 17/API 37, `PAGE_SIZE 4096`): Added `nativePanicInEnv` (panics inside `unowned_env.with_env(...)`; `Outcome::Panic(_)` returns `-98`) and `nativePanicInWrapper` (panics outside `with_env`, inside `panic::catch_unwind`; `.unwrap_or(-99)` returns `-99`) inside `mod jni_probe` in `spike/src/lib.rs`, without modifying the five existing JNI functions. Wired both in `spike/android-probe/.../Native.kt` and `MainActivity.kt` after `nativePanic()`.
- `cargo test` (default and `modules-dex-elf,jni-probe`) passed (`4 passed; 0 failed`); `llvm-nm -D` on built `libsepar_yara_spike.so` (`12,855,384` B) confirmed all 7 `Java_` symbols.
- Cold start (`LaunchState: COLD`, `pid=31072`) logged `PANIC_ENV_BEFORE pid=31072` -> `PANIC_ENV_RC=-98 pid=31072`, `PANIC_WRAPPER_BEFORE pid=31072` -> `PANIC_WRAPPER_RC=-99 pid=31072`, followed by `FREE_OK`, `MEM after_free`, `HOLD_START`, and `PROBE_DONE` in the same process (`pid=31072`), then uninstalled and verified absent via `pm list packages`.
- Limitations: single device, single run; still not tested: panic in an unguarded `extern "system"` fn, or fatal process faults (stack overflow, OOM abort, segfault). No decisions recorded; ADR 0017 sections 6.6/6.7 unchanged and ADR 0017 stays `Status: Proposed`.
- Automated Gradle test suite unchanged: **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**

### Step 2d-2d: JNI Load and App-Process Measurement (Throwaway Android Probe)
- `Observed (agent-run, single device, 2026-12-06)` (`SM-S721B`, Android 17/API 37): Built and measured the Variant B (`modules-dex-elf`, `jni-probe`) bridge inside the throwaway Gradle project `spike/android-probe/` (location decided by developer 2026-12-05; excluded from root `settings.gradle.kts`, `./gradlew test` unchanged at 181 tests across 19 suites). Probe inputs are read from `$TEMP\separ-spike-2dd` (`assets/separ-148.yarc`, `jniLibs/arm64-v8a`).
- Probe `.so` (`12,854,848` B) vs Step 2d-2c Variant B `.so` (`12,588,736` B) differs by `+266,112` B (cause not established); the `4,953,623` B deflate figure from Step 2d-2c was not measured inside an APK. APK delta (`withNative` `15,378,316` B minus `noNative` `2,512,102` B) is `12,866,214` B (`2,866,214` B above `10,000,000` B), with `lib/arm64-v8a/libsepar_yara_spike.so` packaged `Stored`, `android:extractNativeLibs="false"`, `zipalign -c -P 16 -v 4` exit `0`, and ELF `LOAD Align 0x4000`.
- Across 3 cold starts, `LOAD_LIB_MS` was `3.430`–`6.824` ms, `ASSET_INIT_MS` `21.473`–`59.011` ms, `FIRST_SCAN_MS` `9.649`–`22.637` ms (combined cold init + first scan `34.552`–`76.884` ms), steady scan median `6.098`–`8.084` ms (including 10 MiB `ByteArray` JNI copy), `nativePanic` returned `-99` with PID unchanged before/after (`PANIC_BEFORE` / `PANIC_RC=-99`) and later log lines (`FREE_OK`, `MEM after_free`, `PROBE_DONE`) printed (`alive=true` is a hardcoded log string, and panic directly inside a JNI entry point is not observed because `nativePanic` delegates to `separ_yara_deliberate_panic()`), and Run 3 hold `dumpsys meminfo` reported `TOTAL PSS: 87482` kB (`TOTAL RSS: 174193` kB).

### Step 2d-2b: Physical arm64 On-Device Measurements (Native Binaries)
- Added `synthetic_bench_buffer` (deterministic 10 MiB LCG bytes with `dex\n035\0` header and embedded loader marker; not a valid DEX) and Linux/Android `mem_snapshot` (`/proc/self/status` `VmRSS`/`VmHWM`, `/proc/self/smaps_rollup` `Pss`) in `spike/src/lib.rs`, plus `bench` mode in `spike/src/bin/bundle.rs` (`cargo test`: 4 passed).
- Verified bidirectional cross-architecture `.yarc` bundle compatibility (`yara-x = "=1.25.0"`, `modules-dex-elf`, host x86_64 <-> physical arm64 `SM-S721B` Android 17 / API 37): both bundles are `102,542` bytes with identical SHA-256 (`D2F4C904E71B6E24F5564D4F7C0CAE4CA7561F80E388D73049CAFCBADDC48C2F`), and Variant C arm64 (`opt-level="z"`) also loads and scans the host bundle cleanly.
- Observed on `SM-S721B` (Android 17 / API 37, `2026-12-05`; standalone `adb shell` processes only, not `System.loadLibrary`/JNI, app-process PSS, or APK delta): Variant B (`bundle` `12,374,272` B) `deserialize` `16.291–25.388 ms`, `first_scan` `11.440–13.037 ms`, steady-state 10 MiB scan medians `6.052–6.085 ms`, `VmHWM` growth `18,784–19,348 kB`, peak `PSS` `21,141 kB`; Variant C (`bundle` `7,858,400` B) `deserialize` `25.781–50.039 ms`, `first_scan` `9.290–13.884 ms`, steady-state 10 MiB scan medians `7.999–8.196 ms`, `VmHWM` growth `17,468–17,632 kB`, peak `PSS` `19,380 kB` (`dumpsys meminfo` hold run `TOTAL PSS 19,361 kB`).
- Follow-up decision (2026-12-05): Variant B (`modules-dex-elf`, default `opt-level`) selected as the Android bridge baseline; see `docs/decision-log.md` (`Implementation notes (Step 2d-2b follow-up)`).
- Automated Gradle test suite unchanged: **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**

### Step 2d-2c: Footprint Variants & 148-Rule Synthetic Bundle
- Added feature plumbing in `spike/Cargo.toml` (`modules-all` default matching 2d-2a defaults; `modules-dex-elf` enabling `dex-module` + `elf-module` while preserving non-module defaults `constant-folding`, `exact-atoms`, `fast-regexp`, `generate-proto-code`).
- Measured Android `.so` footprint variants (`Observed (agent-run, Windows host / x86_64 emulator, 2026-12-04)`, all `LOAD Align 0x4000`): Variant A (`modules-all`, default opt) `17,602,768` B (`arm64-v8a`, deflate `6,626,867` B) / `21,855,312` B (`x86_64`, deflate `7,631,863` B); Variant B (`modules-dex-elf`, default opt) `12,588,736` B (`arm64-v8a`, deflate `4,953,623` B) / `16,781,608` B (`x86_64`, deflate `5,919,065` B); Variant C (`modules-dex-elf`, `CARGO_PROFILE_RELEASE_OPT_LEVEL=z`) `10,361,256` B (`arm64-v8a`, deflate `4,359,554` B) / `13,521,944` B (`x86_64`, deflate `4,680,728` B).
- Added deterministic 148-rule synthetic generator (`generate_synthetic_rules_148` in `spike/src/lib.rs`) and `spike/src/bin/bundle.rs` (`modules-dex-elf`); compiled and serialized `102,542`-byte bundle on host (`18.079 ms`), then ran `bundle load` x10 on host (`10.607`–`11.463 ms`, median `10.845 ms`) and on `emulator-5554` (`x86_64`, first `119.747 ms`, min `20.041 ms`, median `20.613 ms`, max `119.747 ms`, all `PASS`, exit `0`; proves `x86_64` `libc` deserialization/scan only, not arm64/JNI).
- Automated Gradle test suite unchanged: **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**

### Step 2d-2a: Host Build & x86_64 Emulator Smoke Test
- Pinned `yara-x = "=1.25.0"` (default features; `Cargo.lock` added under `spike/`) in `spike/Cargo.toml` with `crate-type = ["cdylib", "rlib"]` and release profile (`lto = true`, `codegen-units = 1`, `strip = true`, `panic = "unwind"`).
- Implemented minimal C ABI surface in `spike/src/lib.rs` (`separ_yara_compile`, `separ_yara_scan`, `separ_yara_free`, `separ_yara_deliberate_panic` guarded by `std::panic::catch_unwind`) and functional smoke binary `spike/src/bin/smoke.rs`.
- Observed on Windows host (`separ_yara_spike.dll` `22,370,304` bytes; `cargo test` 4/4 passed; `smoke.exe` exit `0`), `x86_64` emulator (`emulator-5554` smoke run exit `0` over `x86_64` Android `libc`; does not test JNI or arm64), and cross-compiled `.so` outputs (`arm64-v8a` `17,602,656` bytes, `x86_64` `21,855,312` bytes, both `LOAD Align 0x4000` via NDK r28 `llvm-readelf.exe`).
- Automated Gradle test suite unchanged: **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**

### Step 2d-1: Rust Spike Isolation Scaffolding
- Added standalone `spike/` workspace excluded from Gradle (`settings.gradle.kts` still includes `:core` and `:cli` only): `spike/README.md` (ADR 0017 section 6.1 checklist and unverified threshold disclaimer), `spike/Cargo.toml` (`separ_yara_spike` `cdylib` crate with zero dependencies and `crates.io` TODO comment), and `spike/src/lib.rs` minimal stub.
- Updated `.gitignore` additively with `spike/target/` and `*.dll` (`**/build/` and `*.so` already ignored).
- Extended `checkForbiddenFiles` (`build.gradle.kts`) to block tracked `.dll` files, `spike/target/`, and committed APK/DEX/`.so`/`.dll` binaries under `spike/`.
- Automated test suite unchanged: **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**

### Step 2c-2: Pipeline YARA Stage, CLI Wiring, & `yaraIntegrationTest` Task
- Extended `ScanReport` (`core/model/ScanReport.kt`) with a single `@Transient val yaraOutcome: YaraRunResult? = null` field, leaving the ADR 0016 JSON contract completely unchanged.
- Added `ScanStage.YARA` after `RULES` and optional `yaraScanner: YaraScanner? = null` to `ScanPipeline.scan(...)` (`core/pipeline/ScanPipeline.kt`):
  - When `yaraScanner == null`, the YARA stage does not run and output stays byte-identical to Step 2c-1.
  - Streams YARA-eligible pieces lazily from the already-extracted archive (`classes*.dex`, `lib/*/*.so`, `assets/*`) plus the synthesized manifest as `AndroidManifest.xml`.
  - Maps `Completed` (`YaraFindingMapper.map`, `unscannedEntries` not yet surfaced), `Unavailable` (`yara-unavailable`), and `Timeout` (`yara-scan-timeout` + partial matches); merges into `FindingOrder.sort(...)`; stores `IncompatibleVersion`/`RulesRejected`/`Failed` on `ScanReport.yaraOutcome` with no YARA findings.
- Wired CLI flags in `cli/main`: `--yara-rules <dir>` (YARA text rules; `--rules <dir>` remains YAML-only) and `--yr <path>`, with internal `yaraScannerFactory` injection for fake-backed CLI tests and `EvidenceSanitizer` across stdout/stderr:
  - Passes `timeoutSeconds = null` and `requestedThreads = null` to `YrScannerConfig` (no `-a` or `-p` flags).
  - Exit 2 (usage error): `--yr` without `--yara-rules`, or `--dump-manifest` combined with `--yara-rules` or `--yr`.
  - Exit 1: missing `--yara-rules` directory, missing/non-executable explicit `--yr <path>`, explicit `--yr` returning `Unavailable`, `RulesRejected` (stderr names rule file and line), `IncompatibleVersion`, or `Failed`.
  - Exit 0: `yr` absent from PATH without `--yr` (`yara-unavailable` finding emitted).
- Added decoupled Gradle source set and task `yaraIntegrationTest` (`cli/build.gradle.kts`, `cli/src/yaraIntegrationTest/kotlin/io/github/arshxm/separ/cli/YrIntegrationTest.kt`) skipping with `Assumptions.assumeTrue` if `yr` is absent or not `yara-x-cli 1.23.0` and using synthetic DEX-like fixtures only; live `yaraIntegrationTest` caught missing `-m` on `yr scan`, so `-m` was added in `YrProcessScanner.buildScanCommand` to emit rule metadata.
- Closed the two untested malformed-NDJSON branches in `YrProcessScannerTest` (Task 0).
- Automated test suite: **181 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 15 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 22 tests
  - `RuleEvaluatorTest`: 25 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 9 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests
  - `FakeYaraScannerTest`: 2 tests
  - `SyntheticYaraFindingsTest`: 6 tests
  - `YaraFindingMapperTest`: 15 tests
  - `YrMatchDecoderTest`: 4 tests
  - `YrNdjsonParserTest`: 4 tests
  - `YrProcessScannerTest`: 20 tests

### Step 2c-1: Core `yr` Process Runner & NDJSON/Stderr Parsers
- Implemented `ProcessRunner`, `ManagedProcess`, and `ProcessBuilderProcessRunner` in `core/yara/ProcessRunner.kt` (capturing stdout/stderr concurrently on daemon threads, waiting with/without timeout, `destroyForcibly()`).
- Implemented `YrScannerConfig` and `YrProcessScanner : YaraScanner` in `core/yara/`:
  - Checks engine availability and minimum version (`1.23.0`) via `yr --version` (`Unavailable`, `IncompatibleVersion`, or `Failed`).
  - Streams entries lazily into a private temp directory (`java.io.tmpdir`, prefix `separ-yara-`, POSIX `0700` when supported) under synthetic lowercase names (`piece-0001.bin`, ...), maintaining bidirectional maps and recording extraction `IOException`/`SecurityException` as `UnscannedEntry`.
  - Appends a temporary `separ_sentinel` rule file (`rule separ_sentinel { condition: true }`) as an extra rules path; cleans up both temp dir and sentinel file in `try/finally` via `Files.walkFileTree` plus a JVM shutdown hook.
  - Builds `yr scan --output-format ndjson -s=4096 [-p N] [-a SECS] <rules...> <tempdir>` (omitting `-p` and `-a` when null).
  - Applies JVM-side `waitFor(timeoutSeconds + grace)` using unverified heuristic `grace = max(2, 1 + ceil(largestPieceBytes / 50 MiB))` seconds when `timeoutSeconds != null`, calling `destroyForcibly()` on expiration; waits without timeout when `timeoutSeconds == null`.
- Implemented `YrNdjsonParser` (`core/yara/YrNdjsonParser.kt`) parsing `ndjson` lines into `RawYaraMatch` (preserving `StringValue`, `IntValue`, `FloatValue`, `BoolValue`, `BytesValue`, `Unknown`), splitting Windows/POSIX paths on `/` and `\`, dropping `separ_sentinel` while tracking completed pieces, and decoding `strings[*].match` once via `YrMatchDecoder.decodeText` (updated `YaraFindingMapper` to consume decoded `m.match` directly without double-decoding).
- Implemented `YrStderrParser` (`core/yara/YrStderrParser.kt`) enforcing ADR 0017 diagnostic precedence: `error[E...` (`RulesRejected`) > timeout signals / JVM kill / missing sentinels excluding `UnscannedEntry` (`Timeout` when `timeoutSeconds != null`, else `Failed` with unfinished piece count) > generic non-zero exit (`Failed`); per-file `os error` lines become `UnscannedEntry`; `warning[...]` lines ignored.
- Built `FakeProcessRunner`, `YrNdjsonParserTest`, and `YrProcessScannerTest` (100% fake-backed; default `.\gradlew.bat test` never runs `yr`).
- Automated test suite: **163 tests passing across 19 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 7 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 15 tests
  - `RuleEvaluatorTest`: 25 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 9 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests
  - `FakeYaraScannerTest`: 2 tests
  - `SyntheticYaraFindingsTest`: 6 tests
  - `YaraFindingMapperTest`: 15 tests
  - `YrMatchDecoderTest`: 4 tests
  - `YrNdjsonParserTest`: 4 tests
  - `YrProcessScannerTest`: 17 tests

### Step 2b: Core YARA Interface, RawYaraMatch Mapper & Fake Scanner
- Implemented core YARA interface and domain types in `core/yara/YaraTypes.kt` exactly per ADR 0017 section 4 Alternative A: `YaraScanner`, `YaraEntrySource`, `YaraRunResult` (`Completed`, `Unavailable`, `IncompatibleVersion`, `RulesRejected`, `Timeout`, `Failed`), `UnscannedEntry`, `RawYaraMatch`, `YaraMetaEntry`, `YaraMetaValue` (`StringValue`, `IntValue`, `FloatValue`, `BoolValue`, `BytesValue`, `Unknown`), and `RawPatternMatch`.
- Built pure YARA-X match string decoder `YrMatchDecoder` in `core/yara` decoding Rust `std::ascii::escape_default` escapes (`\t`, `\n`, `\r`, `\"`, `\'`, `\\`, `\xHH`) to byte arrays and UTF-8 text with 256-byte round-trip test verification.
- Built synthetic finding generators in `SyntheticYaraFindings` for `yara-unavailable` and `yara-scan-timeout` with draft wording marked and timeout location rule: attributed to entry name ONLY IF exactly 1 entry was named and `requestedThreads == 1`, else empty string.
- Built `YaraFindingMapper` in `core/yara` mapping `RawYaraMatch` to `Finding`:
  - One finding per rule per entry; `source = Source.YARA`; `location = entryName`.
  - Drops reserved rule identifier `separ_sentinel`.
  - Deterministically sorts raw matches (`ruleId`, `entryName`, `offset`, `identifier`, declaration order) before mapping (ADR 0017 section 3.1.8).
  - Extracts `title` and `explanation` from string or byte-array metadata with fallbacks to `ruleId` and standard caution text.
  - Case-insensitive `severity` and `confidence` with safe fallback to `Severity.INFO` and `Confidence.LOW` plus diagnostic note `[Invalid severity/confidence in rule metadata; defaulted to INFO/LOW]` on invalid metadata.
  - Extracts references from single, delimited, or repeated entries.
  - Formats condition-only evidence as `"Rule matched on file conditions"`, and pattern matches as `"$id at 0xOFFSET: <preview>"` capped at first 5 offsets per pattern then `"and N more"`, with preview text capped at 120 characters and sanitized via `EvidenceSanitizer`.
- Built `FakeYaraScanner` in test sources returning canned `YaraRunResult` objects, ensuring default `./gradlew test` never invokes native `yr`.
- Automated test suite: **142 tests passing across 17 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 7 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 15 tests
  - `RuleEvaluatorTest`: 25 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 9 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests
  - `FakeYaraScannerTest`: 2 tests
  - `SyntheticYaraFindingsTest`: 6 tests
  - `YaraFindingMapperTest`: 15 tests
  - `YrMatchDecoderTest`: 4 tests

### Step 2a: Wording Golden Tests
- Aligned `manifest-malformed` finding explanation with ADR 0017 Decision 9 by appending `" This is a reason to look, not a conclusion."` in `core/manifest/ManifestParser.kt`.
- Replaced substring assertions with full-string `assertEquals` across all 6 finding fields (`title`, `severity`, `confidence`, `source`, `location`, `explanation`) in `ManifestParserTest`.
- Added golden pipeline tests in `ScanPipelineTest` with full-string `assertEquals` for all ADR 0015 extraction anomaly findings (`archive-path-traversal`, `archive-compression-ratio`, `archive-fake-encryption`, `archive-duplicate-entry`, `archive-header-mismatch`, `signature-unreadable`) and `manifest-malformed`.
- Added hostile archive entry test in `ScanPipelineTest` verifying that bidi overrides (`\u202E`) and ESC bytes (`\u001B`) in entry names are properly sanitized in `Finding.location`.
- manifest-malformed location is "AndroidManifest.xml"; ADR 0011 does not specify a location (noted, no change).
- Automated test suite: **115 tests passing across 13 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 7 tests
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 15 tests (was 7)
  - `RuleEvaluatorTest`: 25 tests
  - `RuleLintTest`: 2 tests
  - `YamlRuleLoaderTest`: 9 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests
  - `EvidenceSanitizerTest`: 10 tests

### Step 1: Foundations, Finding Model, and Public Contracts
- Configured Gradle multi-project setup with `:core` (pure Kotlin/JVM) and `:cli` (Clikt). Excluded `:app` from M1 builds.
- Refactored project name to `Separ` and base package to `io.github.arshxm.separ` across all modules (ADR 0002).
- Confirmed code license as **Apache-2.0** (ADR 0003). `LICENSE` file committed at repository root.
- Implemented core domain models: `Finding`, `Source`, `Severity`, `Confidence` (ADR 0004).
- Established public JSON serialization contract via `SeparJson.compact` (machine contract: single-line, `encodeDefaults = true`, `ignoreUnknownKeys = true`) and `SeparJson.pretty` (human terminal display) with automated test verification for all fields (ADR 0006).

### Step 2: Resilient Extraction & Parsing Library Evaluation
- Built programmatic synthetic ZIP fixture generator (`ZipFixtureBuilder`) covering:
  - Local/central header mismatches
  - Fake encryption on stored entries
  - Truncated central directory headers
  - Duplicate central directory entry names (both copies retained in `ExtractedArchive.entries`)
  - Path traversal entry names (`../`)
- Tested and rejected `net.dongliu:apk-parser:2.6.10` due to fatal crashes on malformed archives and unmaintained status since September 2020.
- Evaluated and adopted `io.github.reandroid:ARSCLib:1.4.0` (active release July 1, 2026; Apache-2.0 license) solely for decoding raw binary `AndroidManifest.xml` bytes (ADR 0008). Tested on malformed AXML chunks.
- Built `ResilientZipExtractor` in `core/extract` with two-stage recovery (Central Directory walk + sequential Local File Header scan fallback) and configurable ZIP-bomb defenses (ADR 0007).
- Supported structured extraction anomalies (`ExtractionAnomaly`: `FakeEncryption`, `HeaderMismatch`, `DuplicateEntry`, `PathTraversal`, `CompressionRatioExceeded`) and duplicate entry retention in `ExtractedArchive`.
- Pinned `com.android.tools.build:apksig:8.11.1` (~495 KB jar, zero dependencies) for signature analysis (ADR 0009).

### Step 3: Manifest Model & Signing Verification
- Built programmatic APK signing and verification test harness (`ApkSigBehaviorTest`, `SignatureInspectorTest`) using test-generated throwaway RSA keys with debug subject attributes (`CN=Android Debug, O=Android, C=US`).
- Verified `apksig:8.11.1` behavior on tampered APKs: confirms that even when cryptographic verification fails due to payload tampering, signer blocks (`v3SchemeSigners`, `v2SchemeSigners`, `v1SchemeSigners`) and X.509 certificates are successfully extracted.
- Built structured manifest parser (`ManifestParser`) using ARSCLib:
  - Extracted package, `versionName`, `versionCode`, `minSdkVersion`, `targetSdkVersion`, `permissions`, `applicationFlags` (`debuggable`, `allowBackup`, `usesCleartextTraffic`), and components (`activity`, `activity-alias`, `service`, `receiver`, `provider`).
  - Added direct extraction and unit tests for `<provider>` `android:readPermission` and `android:writePermission`.
  - Implemented relative component name resolution (`.MainActivity` -> `com.example.app.MainActivity`).
  - Modeled `explicitExported` and computed `effectiveExported` with launcher activity detection.
  - Added Android platform default exported resolution rules for `<provider>` (API <= 16 defaults to true; API 17+ defaults to false, intent filters do not alter provider default) and `<activity-alias>` (presence of intent filters defaults to true, absence to false) citing Android documentation (ADR 0010).
  - Decoupled domain models completely from library internals: `ParsedManifest` and `SignatureInfo` expose zero ARSCLib or apksig types, allowing alternative producers (such as `PackageManager` in M4) to construct identical models.
  - Implemented error containment: malformed manifests produce a `manifest-malformed` finding (`confidence = MEDIUM`, explaining the file may simply be damaged or tampered with) while the overall scan continues (ADR 0011).
- Built signature inspector (`SignatureInspector`):
  - Reports scheme presence: v1, v2, v3 (`PRESENT` / `NOT_PRESENT`) and v4 (`NOT_CHECKED` for standalone APKs).
  - Physical inspection of APK Signing Block IDs (`0x7109871a` for v2, `0xf05368c0` for v3) and JAR signature entries (`META-INF/*.SF`).
  - Resilient error handling: corrupted APK Signing Blocks or archives that `core/extract` reads but `apksig` rejects are flagged as `isUnreadable = true` with a detailed reason, preventing any unhandled exception from escaping `core`.
  - Extracted certificate details: subject, issuer, validity window, algorithm, colon-separated uppercase SHA-256 and SHA-1 fingerprints.
  - Detected debug certificates matching `CN=Android Debug, O=Android, C=US` (ADR 0012).

### Step 4: YAML Rule Engine, Manifest Synthesis, & Evidence Sanitization
- Implemented `EvidenceSanitizer` in `core/util` (ADR 0014):
  - Escapes ESC bytes as `\u001b` while preserving visible sequence context (never silently stripping).
  - Escapes C0/C1 control characters (`\u0000..\u001F`, `\u007F..\u009F`), zero-width marks (`\u200B..\u200F`), bidi isolates (`\u2066..\u2069`), bidi embeddings/overrides (`\u202A..\u202E`, including RLO), line/paragraph separators (`\u2028`, `\u2029`), and BOM (`\uFEFF`) as `\uXXXX`.
  - Leaves literal backslash-u input text intact.
- Implemented canonical manifest text synthesizer (`ManifestTextFormatter`) in `core/manifest` (ADR 0014):
  - Prepends `<!-- Reconstructed AndroidManifest.xml (Separ Manifest Synthesizer v1) -->`.
  - Maps 1-based line numbers directly to the synthesized XML lines where the attributes/components are written.
  - Reconstructs unmodeled tags and attributes from ARSCLib's DOM so no manifest data is lost.
  - Formats unresolved resource references as `@0x%08x` without extraneous escaping.
  - Location convention: Formats evidence locations as `AndroidManifest.xml:<line>` (no "L" prefix) with zero new JSON fields on `Finding`.
- Authored the 9 seed YAML rules in `rules/yaml/` rewritten in calm Level-1 voice per DESIGN.md section 9:
  1. `perm-overlay-accessibility.yaml` (suspicious/medium): "Can draw over other apps and read the screen"
  2. `perm-sms-notification-listener.yaml` (suspicious/medium): "Can read text messages and see incoming notifications"
  3. `perm-install-query.yaml` (info/medium): "Can install new apps and see all installed apps"
  4. `sign-debug-cert.yaml` (info/high): "Signed with a test certificate"
  5. `vuln-debuggable.yaml` (info/high): "App has debugging turned on"
  6. `vuln-allow-backup.yaml` (info/high): "App data backup is enabled"
  7. `vuln-cleartext-traffic.yaml` (info/high): "Unencrypted network traffic is allowed"
  8. `vuln-exported-component-no-permission.yaml` (info/high): "Component open to other apps without a permission"
  9. `vuln-low-target-sdk.yaml` (info/medium): "Built for an older version of Android"
- Implemented `RuleEvaluator` in `core/rules` (ADR 0013):
  - Granularity: Component rules produce one `Finding` per matching component; other rules produce one per rule.
  - Component evidence explicitly states whether exported was explicit or implied by an intent filter or platform default.
  - `permission: none` semantics: For `<provider>`, requires absence of `permission`, `readPermission`, and `writePermission`. For other components, requires absence of `permission`.
  - `exclude_launcher: true`: Skips components declaring `MAIN` + `LAUNCHER` intent filters.
  - Target SDK resolution: If absent, defaults to `minSdkVersion`, or `1` if both are absent, evaluating `vuln-low-target-sdk` with evidence noting default resolution.
  - Error containment: If manifest is null or malformed, manifest-dependent rules are skipped cleanly, and signature rules (`sign-debug-cert`) evaluate normally.
- Built `RuleLintTest` in `core/rules` enforcing: title length under 60 characters, no forbidden/alarmist words (`critical`, `danger`, `safe`, `clean`, `infected`, `delete immediately`, `!`), no imperative fix words (`set`, `remove`, `disable`, `require`) in `perm-*` or `sign-*` rules, and suspicious rules ending with "This is a reason to look, not a conclusion."

### Step 5: Scan Orchestrator, CLI Integration, & End-to-End Reporting
- Built core analysis orchestrator `ScanPipeline` in `core/pipeline` (ADR 0016):
  - `ApkSource` abstraction supporting files, byte arrays, and future Android Content URIs.
  - Real scan stages (`EXTRACT`, `MANIFEST`, `SIGNING`, `RULES`) notifying an optional stage callback.
  - Maps archive extraction anomalies to `Source.HEURISTIC` findings (ADR 0015):
    - `archive-path-traversal` (suspicious/high)
    - `archive-compression-ratio` (info/low)
    - `archive-fake-encryption` (suspicious/medium)
    - `archive-duplicate-entry` (suspicious/medium)
    - `archive-header-mismatch` (info/medium)
    - `signature-unreadable` (info/medium)
  - Throws `UnreadableArchiveException` on non-ZIP input.
  - Computes lowercase SHA-256 hash across APK bytes.
  - Orders findings deterministically: Severity (`MALICIOUS`, `SUSPICIOUS`, `INFO`), then Confidence (`HIGH`, `MEDIUM`, `LOW`), then location, then rule id (ADR 0016).
- Built CLI application (`separ`) in `cli` using Clikt:
  - Options: `--format text|json` (default: text), `--pretty` (allowed only with json), `--dump-manifest` (mutually exclusive with `--format`/`--pretty`), `--rules <dir>`.
  - Bundled YAML rules packaged into CLI jar resources via `processResources` Gradle task (`copyRules`).
  - Exit codes: `0` (scan completed regardless of findings), `1` (scan could not complete: unreadable input, invalid rule file, missing manifest for `--dump-manifest`), `2` (usage error). Findings never alter the exit code.
  - Terminal text renderer: Clean header (file name, SHA-256, package, version); findings grouped by Malicious / Suspicious / Info; truncated evidence in text mode (full in JSON); honest uncertainty footer: "Severity describes the rule, not the app."; empty state disclaimer: "No rules matched. This does not mean the app is safe. Packed or encrypted code can hide from static rules."
  - Sanitization: All terminal stdout/stderr sanitized via `EvidenceSanitizer`.
- Automated test suite: **107 tests passing across 13 test suites with 0 failures, 0 errors, and 0 skipped.**
  - `SeparCliTest`: 7 tests (golden JSON matching with LF line endings, byte-identical repeat runs for text and json, hostile character sanitization in text and dump-manifest, component line N alignment, exit codes 0/1/2, text layout and honest empty state, sample multi-rule report)
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 9 tests (includes direct provider read/write permission extraction)
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `ScanPipelineTest`: 7 tests (stage execution, anomaly mapping, null-manifest path with sign-debug-cert and anomaly findings, unreadable archive, JSON serialization, numeric line number ordering)
  - `RuleEvaluatorTest`: 25 tests (includes multi-part evidence location on line of first part, unverified signature note)
  - `RuleLintTest`: 2 tests (includes banned phrases lint check for 'anyone can' and 'publicly known')
  - `YamlRuleLoaderTest`: 9 tests
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 9 tests (includes missing manifest fallback, unverified status with v2/v3 not NOT_PRESENT, corrupted RSA cert entry handling)
  - `EvidenceSanitizerTest`: 10 tests

---

## Open Decisions & TODOs

1. **Rule License:** Decided (2026-12-12, ADR 0018): DRL 1.1 for Separ's own and community-contributed rules; code stays Apache-2.0 (ADR 0003); attribution display Decided (2026-12-31, ADR 0020 Accepted).
2. **Rule References Audit (TODOs):**
   - [ ] `perm-install-query`: Needs verified reference mapping for package visibility enumeration (currently empty `references: []`).
   - [ ] `sign-debug-cert`: Needs verified reference mapping for debug signing key exposure (currently empty `references: []`).
   - [ ] `vuln-low-target-sdk`: Needs verified reference mapping for legacy targetSdk platform risks (currently empty `references: []`).
3. **Known-Good-Certificate Comparison Rule:** Deferred to a later milestone (requires external certificate trust store / hash data file).
4. **Default Compression Ratio:** 100:1 non-fatal tag, recalibrate in M2.
5. **YARA Engine (`ADR 0017`, `Status: Accepted`, Decided 2026-12-31 / Addendum 2027-01-01):** Decided: YARA-X (`=1.25.0`, Variant B `dex-module` + `elf-module`, with `pulley` enabled strictly for Android `x86_64`) reached through the production Rust-JNI bridge (`native/separ-yara-jni/`) with Ed25519 + SHA-256 signed rule bundles (`separ-rule-bundle-v1`), 16 KB ELF `LOAD` alignment, and panic containment verified on API 34 emulator (`4 KB`), API 35 `x86_64` 16 KB emulator (`PAGE_SIZE = 16384`, `2027-01-01`, `9/9` connected tests passing), and physical `arm64-v8a` device (`4 KB`). Prior Step 2b/2c CLI decisions (2026-11-24, 2026-11-28) remain in force. **Optional/untested hardware:** physical `arm64-v8a` 16 KB hardware (`arm64-v8a` Wasmtime 64 KB code alignment, ELF `0x4000` `LOAD` alignment, and `zipalign -c -P 16 -v 4` are verified).
6. **Activity Log (M7):** Baseline methodology and sampling intervals.
7. **SignerConfig Builder Deprecations (TODO):** Address `ApkSigner.SignerConfig.Builder` deprecation warnings in `ApkSigBehaviorTest` and `SignatureInspectorTest`.
8. **App Module Package (Completed 2026-12-26):** `app/` migrated from `com.not.separ` to `io.github.arshxm.separ`, template `ExampleUnitTest.kt` removed (reviewer recommendation), and `ExampleInstrumentedTest.kt` migrated; `:app` remains excluded in `settings.gradle.kts` until M4 (`AGENTS.md` / `ADR 0001`).
9. **YARA Title/Location Sanitization in `:core` (Implemented 2026-12-26; decided 2026-12-12):** `YaraFindingMapper` now sanitizes `title` (including `ruleId` fallback), `location`, `explanation`, and split `references` with `EvidenceSanitizer` while `:cli` stdout sanitization stays. `SyntheticYaraFindings` (`buildTimeoutFinding` / `buildUnavailableFinding`) sanitization was added as a reviewer recommendation on 2026-12-26 (`Implementation notes (ADR 0017): unscannedEntries finding and SyntheticYaraFindings sanitization (2026-12-26)`).
10. **`yara-unscanned-entries` Wording (Decided 2026-12-31; Implemented 2026-12-26):** Decided by developer, 2026-12-31 (`ADR 0017 Addendum (2026-12-31)`): draft wording (`id = "yara-unscanned-entries"`, title `"Some files were not checked by YARA rules"`, explanation, `location = ""`, and capped sanitized evidence format) approved as-is with zero code changes.
11. **Rule Author Attribution and Display (`ADR 0020`, `Status: Accepted`, Decided 2026-12-31):** Decided by developer, 2026-12-31: `ADR 0020` accepted after end-to-end verification across `Finding.author: String? = null`, YAML `author` schema requirement across all 9 rules, CLI `Author:` metadata output, Android Level 2 display, `.yarc` metadata round-trip (M5 Step 1), and JNI forwarding on API 34 emulator + physical `arm64-v8a` device.
12. **Android Packaging Strategy (Decided 2026-12-31):** Decided by developer, 2026-12-31 (`ADR 0017 Addendum (2026-12-31)`): `packaging { jniLibs { useLegacyPackaging = false } }` (uncompressed 16 KB-aligned `.so`) plus opt-in per-ABI splits (`-Psepar.abiSplits=true`) for releases, keeping universal APK as the default for local and instrumented builds.
13. **M2 External Blockers (Open / Deferred):** Check GitHub Actions billing and observe runs for `.github/workflows/rules.yml` and `.github/workflows/release-rule-bundle.yml`; add real sample hashes and corpus/FP tests for the 3 seed YARA rules.
14. **Android 17 Espresso Test Dependency Update (Updated to `3.7.0`, Pending Android 17 Run — 2027-01-01):** `espressoCore` was bumped from `"3.5.1"` to `"3.7.0"` in `gradle/libs.versions.toml` and verified on API 34 emulator (`Pixel_8(AVD) - 14`, `SeparAppUiTest`: `3/3` passing; `9/9` connected tests total). `SM-S721B` (Android 17) was not connected during the 2027-01-01 run, so verifying that `3.7.0` resolves the `NoSuchMethodException: android.hardware.input.InputManager.getInstance []` failure on Android 17 remains pending.

---

## Before the Repo Goes Public (M3 Checklist)

Before making the repository public or publishing to a public remote, complete each of the following:
- [x] Publish from a fresh repo (single root commit 8468489 created; history clean).
- [x] Ensure all commits use the GitHub noreply email address (`arshxm@users.noreply.github.com`).
- [x] Apache-2.0 `LICENSE` file committed to repository root.
- [x] Context.md and DESIGN.md stay public (decided by developer).
- [x] Confirm the rule license is decided.
- [x] Re-run forbidden-file checks across the whole commit history (read-only scans: earlier baseline `2026-12-13`, HEAD `15ae56f`, 24 commits; fresh scan `2026-12-31`, HEAD `98e7dd2`, `61` commits, `2` refs, `228` unique historical paths, `515` blobs: `0` forbidden extensions/paths, only `arshxm@users.noreply.github.com`, `0` privacy/secret hits across patches and commit messages, largest blobs only JetBrains Mono `.ttf` fonts and `docs/decision-log.md`). Point-in-time: the Gradle task itself only checks tracked files, so re-run the history scan right before the repo is made public.

---

## How to Resume

1. Ensure JDK 17, Rust/Cargo, `cargo-ndk`, and Android NDK (`ANDROID_NDK_HOME`) are active.
2. Run `.\native\separ-yara-jni\build-android.ps1` if native `.so` libraries, signed `app/src/main/assets/yara/` bundle assets, or `separ.ruleBundlePubKeyHex` in `local.properties` are not yet generated locally.
3. Verify Cargo tests (`Push-Location native\separ-yara-jni ; cargo test -- --nocapture ; Pop-Location`), Gradle checks (`.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks`, `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks`), and `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` against API 34 emulator (`Pixel_8(AVD) - 14`).
4. Review `docs/STATUS.md`, `DESIGN.md` (sections 6.1–6.4, 7), and `docs/decision-log.md` (including the 2026-12-31 governance sign-off addenda for ADR 0017 and ADR 0020).
5. Next: **Pre-v0.1 Polish Step 3: YAML rule references audit (`perm-install-query`, `sign-debug-cert`, `vuln-low-target-sdk`)** (repo is Public with `main` ruleset and issue labels active; GitHub Actions billing hold remains open), plus remaining open items tracked under Open Decisions & TODOs (Android 17 `SM-S721B` verification of `espresso-core:3.7.0`, `release-rule-bundle.yml` Actions verification, real sample hashes & corpus/FP tests for the 3 seed YARA rules, and optional physical `arm64-v8a` 16 KB hardware testing).
