# Separ YARA-X Rust `cdylib` Spike

Standalone Rust prototype workspace for evaluating an on-device YARA-X native bridge (`cdylib`) per [ADR 0017 Section 6](../docs/decision-log.md#6-spike-plan-for-the-next-step).

## Purpose

Step 2d evaluates whether wrapping `yara-x` in a small Rust `cdylib` library meets Separ's mobile constraints:
1. Build and exercise the `cdylib` on the Windows host first.
2. Cross-compile for `arm64-v8a` and measure binary size, cold-start load/deserialization time, steady-state DEX scan throughput, process PSS/RSS memory, and cross-architecture `.yarc` bundle compatibility on a physical 64-bit ARM Android device.

## Status

2d-2a to 2d-2d done; 16 KB device paging and an app-process measurement on a real Separ app module not yet done.

## Crate Features

`spike/Cargo.toml` pins `yara-x = "=1.25.0"` with `default-features = false` plus the four non-module defaults (`constant-folding`, `exact-atoms`, `fast-regexp`, `generate-proto-code`), exposing two feature flags: `modules-all` (the default, enabling `yara-x/default-modules` to match the Step 2d-2a baseline) and `modules-dex-elf` (enabling only `yara-x/dex-module` and `yara-x/elf-module` via `--no-default-features --features modules-dex-elf`). Variant B (`modules-dex-elf`, default `opt-level`) is the Android baseline per the developer decision of 2026-12-05.

An optional `jni-probe` feature (`jni = "=0.22.4"`) compiles the JNI bridge symbols (`Java_io_github_arshxm_separ_probe_Native_{nativeInit,nativeScan,nativeFree,nativeMem,nativePanic}`) used by the throwaway Android app-process probe under `spike/android-probe/`. That project is excluded from the root `settings.gradle.kts`, keeps `jniLibs/` and `assets/` generated outside git in `$TEMP\separ-spike-2dd` (`assets/separ-148.yarc`, `jniLibs/arm64-v8a/libsepar_yara_spike.so`), and does not affect `./gradlew test` or `:app`.

### Regenerating Probe Native & Asset Inputs (`Reviewer recommendation (not a decision)`)

From `spike/` in PowerShell (to populate `$TEMP\separ-spike-2dd` before building `spike/android-probe/`):

```powershell
New-Item -ItemType Directory -Force "$env:TEMP\separ-spike-2dd\assets" | Out-Null
cargo ndk -t arm64-v8a -P 31 -o "$env:TEMP\separ-spike-2dd\jniLibs" build --release --no-default-features --features modules-dex-elf,jni-probe
cargo run --release --bin bundle --no-default-features --features modules-dex-elf -- gen "$env:TEMP\separ-spike-2dd\assets\separ-148.yarc"
```

## Toolchain Prerequisites (Developer-Installed)

The developer installs all toolchain components locally before Step 2d-2; coding agents never run installers. See ADR 0017 Section 6.1:

- [x] `rustup` with toolchain `stable-x86_64-pc-windows-msvc`
- [x] Microsoft Visual C++ Build Tools (MSVC `link.exe`, Windows SDK)
- [x] Android NDK r28
- [x] `cargo-ndk` cargo extension
- [x] Rust Android targets (`aarch64-linux-android`, `x86_64-linux-android`)
- [ ] Physical 64-bit ARM Android test device

## Gradle & Repository Isolation

- `spike/` is **excluded from Gradle** (`settings.gradle.kts` includes only `:core` and `:cli`), so `./gradlew test` and `./gradlew build` ignore this directory completely.
- Build outputs (`spike/target/`, `**/build/`, `*.dll`, `*.so`) are excluded via `.gitignore`.
- `./gradlew checkForbiddenFiles` verifies that zero APK, DEX, or native `.so`/`.dll` binaries (and no `spike/target/` artifacts) are tracked in git.

## Measurement Disclaimer

All size, latency, footprint, and memory thresholds referenced in ADR 0017 Section 6 are **unverified proposals until measured** on physical arm64 hardware in Step 2d-2.
