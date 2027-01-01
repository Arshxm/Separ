# Separ

Separ is an offline, open-source static triage tool for Android APKs and installed apps. It provides a pure-JVM analysis library (`:core`), a command-line tool (`separ` in `:cli`), and an Android Jetpack Compose app (`:app`) backed by an on-device Rust-JNI YARA-X bridge (`native/separ-yara-jni/`).

Every finding reports what was matched, where it appeared, and why it matters in plain language.

## v1 Scope & Current Non-Goals

- **Offline only:** No cloud scanning, no file uploads, and no telemetry. Everything runs locally on your machine or device.
- **Static triage only (v1):** Dynamic analysis, sandboxing, a decompiler, and real-time/background protection are out of scope in v1 and planned for future releases after the v1 launch.
- **No risk score or verdict:** Separ never outputs a "% malicious" score, letter grade, or "safe" badge. Static rules cannot prove an app is safe; findings are evidence to inspect, not a conclusion.

## Current Capabilities

- **Pure-JVM `:core` + `:cli` (`separ`):**
  - Resilient ZIP/APK extraction with configurable ZIP-bomb limits and handling for malformed or fake-encrypted entries.
  - Binary `AndroidManifest.xml` decoding (`ARSCLib`) and deterministic synthesized manifest text output.
  - APK signature inspection (`apksig`) for v1, v2, and v3 schemes and certificate fingerprints (v4 is reported as `NOT_CHECKED` for standalone APKs).
  - Structural and archive anomaly heuristics.
  - 9 bundled YAML manifest/permission/signing rules (`rules/yaml/`).
  - YARA-X scanning (`yr` CLI) over extracted DEX, native `.so`, asset, and synthesized manifest entries (`rules/yara/`).
- **Android `:app`:**
  - Installed-app triage using bundled YAML rules via `PackageManager`.
  - Full APK file scanning via WorkManager + `:core` + Ed25519-verified signed `.yarc` YARA-X rule bundles (`separ-rule-bundle-v1` via `native/separ-yara-jni/`).
  - Room-backed report history, JSON export/share, Manifest/Signing/Evidence inspector tabs, Rules browser, and verified bundle status display.

## Building & Testing

### Prerequisites

- **JDK 17** for building and testing `:core`, `:cli`, and `:app`.
- **Rust / Cargo, `cargo-ndk`, and Android NDK** (`ANDROID_NDK_HOME`) only when building the native YARA-X JNI library (`libsepar_yara_jni.so`) and a locally signed development `.yarc` bundle.

### Commands

Run JVM unit tests, the YARA rule linter, and the tracked-file hygiene check:

```sh
./gradlew test lintYaraRules checkForbiddenFiles
```

On Windows PowerShell:

```powershell
.\gradlew.bat test lintYaraRules checkForbiddenFiles
```

Assemble the Android debug APK:

```sh
./gradlew :app:assembleDebug
```

Without running `native/separ-yara-jni/build-android.ps1` first, `:app` still builds and runs YAML and heuristic scans cleanly; on-device YARA fails closed as `Unavailable` until the native `.so` libraries (`app/src/main/jniLibs/`), signed bundle assets (`app/src/main/assets/yara/`), and `separ.ruleBundlePubKeyHex` in `local.properties` are generated locally. On Windows with Rust, `cargo-ndk`, and the Android NDK configured:

```powershell
.\native\separ-yara-jni\build-android.ps1
```

Optional per-ABI splits for release packaging (universal APK remains the default):

```sh
./gradlew :app:assembleDebug -Psepar.abiSplits=true
```

In Windows PowerShell 5.1, quote the Gradle property flag so it is not split at `.`:

```powershell
.\gradlew.bat :app:assembleDebug "-Psepar.abiSplits=true"
```

## Repository Layout

```text
Separ/
├── core/                   # Pure-JVM analysis library (no Android SDK dependencies)
├── cli/                    # JVM CLI wrapping :core (command: separ)
├── app/                    # Android Jetpack Compose app wrapping :core
├── native/separ-yara-jni/  # Production Rust-JNI YARA-X bridge and bundle compiler
├── rules/                  # Bundled YAML rules (rules/yaml/) and YARA rules (rules/yara/)
├── docs/                   # Project status (STATUS.md) and ADRs (decision-log.md)
└── spike/                  # Throwaway YARA-X/JNI evaluation harness (excluded from app builds)
```

## Licensing

Separ uses separate licenses for code, detection rules, and bundled fonts:

- **Source code:** [Apache License 2.0](LICENSE)
- **Detection rules (`rules/`):** [Detection Rule License (DRL) 1.1](rules/LICENSE.Detection.Rules.md)
- **Bundled fonts (`app/src/main/res/font/`):** SIL Open Font License (OFL) 1.1 (see `app/src/main/assets/licenses/`)

## Current Status & Known Limitations

- **Pre-v0.1 status:** Core JVM, CLI, Android app, signed YARA-X bridge, and 16 KB ELF alignment checks are implemented, with pre-release checks still open:
  - Live `PAGE_SIZE = 16384` kernel runtime verification passed on an Android 15 (API 35) `x86_64` 16 KB emulator (`9/9` connected tests, using `yara-x` `pulley` on Android `x86_64`); physical `arm64-v8a` 16 KB hardware remains untested (`arm64-v8a` ELF `0x4000` alignment, `zipalign -c -P 16 -v 4`, and Wasmtime 64 KB code alignment are verified).
  - Real sample hashes and benign-corpus / true-positive tests for the 3 seed YARA rules under `rules/yara/dex/`.
  - GitHub Actions billing activation to run `.github/workflows/rules.yml` and `.github/workflows/release-rule-bundle.yml`.
- **Further reading:**
  - [Project Status](docs/STATUS.md)
  - [Contributing Guide](CONTRIBUTING.md)
  - [Architecture & Scope Brief](Context.md)
  - [Material 3 Design Brief](DESIGN.md)
  - [Decision Log (ADRs)](docs/decision-log.md)
