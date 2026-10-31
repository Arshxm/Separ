# Project Status: Separ

This is a living status document tracking the current progress of `Separ`. It is rewritten at the end of every step.

---

## Current Milestone & Step

- **Milestone:** **M1: CLI Prototype**
- **Current Step:** **Step 4: YAML Rule Engine (9 Seed Rules & Evaluation) (Done)**
- **Next Step:** **Step 5: Scan Orchestrator, CLI Integration & End-to-End Reporting**

---

## What Is Done

### Step 1: Foundations, Finding Model, and Public Contracts
- Configured Gradle multi-project setup with `:core` (pure Kotlin/JVM) and `:cli` (Clikt). Excluded `:app` from M1 builds.
- Refactored project name to `Separ` and base package to `io.github.arshxm.separ` across all modules (ADR 0002).
- Confirmed code license as **Apache-2.0** (ADR 0003).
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
- Evaluated and adopted `io.github.reandroid:ARSCLib:1.4.0` (active release July 2, 2026; Apache-2.0 license) solely for decoding raw binary `AndroidManifest.xml` bytes (ADR 0008). Tested on malformed AXML chunks.
- Built `ResilientZipExtractor` in `core/extract` with two-stage recovery (Central Directory walk + sequential Local File Header scan fallback) and configurable ZIP-bomb defenses (ADR 0007).
- Supported structured extraction anomalies (`ExtractionAnomaly`: `FakeEncryption`, `HeaderMismatch`, `DuplicateEntry`, `PathTraversal`, `CompressionRatioExceeded`) and duplicate entry retention in `ExtractedArchive`.
- Pinned `com.android.tools.build:apksig:8.11.1` (~495 KB jar, zero dependencies) for signature analysis (ADR 0009).

### Step 3: Manifest Model & Signing Verification
- Built programmatic APK signing and verification test harness (`ApkSigBehaviorTest`, `SignatureInspectorTest`) using test-generated throwaway RSA keys with debug subject attributes (`CN=Android Debug, O=Android, C=US`).
- Verified `apksig:8.11.1` behavior on tampered APKs: confirms that even when cryptographic verification fails due to payload tampering, signer blocks (`v3SchemeSigners`, `v2SchemeSigners`, `v1SchemeSigners`) and X.509 certificates are successfully extracted.
- Built structured manifest parser (`ManifestParser`) using ARSCLib:
  - Extracted package, `versionName`, `versionCode`, `minSdkVersion`, `targetSdkVersion`, `permissions`, `applicationFlags` (`debuggable`, `allowBackup`, `usesCleartextTraffic`), and components (`activity`, `activity-alias`, `service`, `receiver`, `provider`).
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
- Implemented `EvidenceSanitizer` in `core/util`:
  - Strips ANSI terminal escape sequences (`\u001B\[[0-?]*[ -/]*[@-~]`).
  - Escapes unprintable ASCII and C1 control characters (`\u0000..\u001F`, `\u007F..\u009F`) to prevent terminal injection and log spoofing.
- Implemented canonical manifest text synthesizer (`ManifestTextFormatter`) in `core/manifest` (ADR 0014):
  - Prepends `<!-- Reconstructed AndroidManifest.xml (Separ Manifest Synthesizer v1) -->`.
  - Decoupled from fragile binary chunk header line numbers: computes deterministic 1-based line numbers directly in the synthesized text (`ManifestLineNumbers`).
  - Reconstructs unmodeled tags and attributes from ARSCLib's DOM so no manifest data is lost.
  - Formats unresolved resource references as `@0x%08x` without extraneous escaping.
  - Location convention: Formats evidence locations as `AndroidManifest.xml:<line>` (no "L" prefix) with zero new JSON fields on `Finding`.
- Added `ScanReport` model in `core/model/ScanReport.kt` holding `findings: List<Finding>` and nullable `synthesizedManifest: String?`. `ParsedManifest` remains lightweight and producible from Android `PackageManager`.
- Implemented safe YAML rule loader (`YamlRuleLoader`) using `kaml` (ADR 0013):
  - Enforced `schema_version: 1`, lowercase `severity: info | suspicious | malicious`, and lowercase `confidence: low | medium | high`.
  - Strict validation: Rejects unknown keys, duplicate keys, anchors and aliases (`AnchorsAndAliases.Forbidden`), and caps rule file size to 128 KB.
  - Enforced single root combinator `when: { all: [...] }` or `when: { any: [...] }` containing a list of single-key condition objects.
  - Validated that `application` flags accept only `true` in v1 (rejecting `false` with an error naming file and field).
- Authored the 9 seed YAML rules in `rules/yaml/`:
  1. `perm-overlay-accessibility.yaml` (suspicious/medium)
  2. `perm-sms-notification-listener.yaml` (suspicious/medium)
  3. `perm-install-query.yaml` (info/medium)
  4. `sign-debug-cert.yaml` (info/high)
  5. `vuln-debuggable.yaml` (info/high)
  6. `vuln-allow-backup.yaml` (info/high)
  7. `vuln-cleartext-traffic.yaml` (info/high)
  8. `vuln-exported-component-no-permission.yaml` (info/high)
  9. `vuln-low-target-sdk.yaml` (info/medium)
- Implemented `RuleEvaluator` in `core/rules`:
  - Granularity: Component rules produce one `Finding` per matching component; other rules produce one per rule.
  - `permission: none` semantics: For `<provider>`, requires absence of `permission`, `readPermission`, and `writePermission`. For other components, requires absence of `permission`.
  - `exclude_launcher: true`: Skips components declaring `MAIN` + `LAUNCHER` intent filters.
  - Target SDK resolution: If absent, defaults to `minSdkVersion`, or `1` if both are absent, following Android platform specifications and matching `less_than: 28`.
  - Error containment: If manifest is null or malformed, manifest-dependent rules are skipped without error, and `sign-debug-cert` still evaluates.
- Unit test suite: **81 tests passing across 10 test suites with 0 failures and 0 errors.**
  - `ResilientZipExtractorTest`: 10 tests
  - `ArscLibBehaviorTest`: 5 tests
  - `ManifestParserTest`: 8 tests
  - `ManifestTextFormatterTest`: 5 tests
  - `FindingTest`: 5 tests
  - `RuleEvaluatorTest`: 23 tests (matching and non-matching fixtures for all 9 rules, component granularity, launcher exclusion, provider read/write permissions, absent target SDK, and null/malformed manifest error containment)
  - `YamlRuleLoaderTest`: 9 tests (seed rules loading, strictMode unknown keys, duplicate keys, anchors/aliases, size cap, invalid severity, application false rejection, schema_version 2 rejection, multi-key item rejection)
  - `ApkSigBehaviorTest`: 4 tests
  - `SignatureInspectorTest`: 7 tests
  - `EvidenceSanitizerTest`: 5 tests

---

## What Is Next: Step 5

1. **Implement `core` scan orchestrator (`ScanPipeline`):**
   - Accept an APK file, run `ResilientZipExtractor`, decode manifest with `ManifestParser`, synthesize manifest text with `ManifestTextFormatter`, inspect signatures with `SignatureInspector`, load rules with `YamlRuleLoader`, and evaluate with `RuleEvaluator`.
   - Flow archive extraction anomalies into `ScanReport` as `Source.HEURISTIC` findings per ADR 0015.
2. **CLI Integration (`cli`):**
   - Implement `separ <path-to-apk>` CLI command with options:
     - `--format text` (human terminal display)
     - `--format json` (machine-readable single-line JSON via `SeparJson.compact`)
     - `--pretty` (formatted multi-line JSON via `SeparJson.pretty`)
     - `--dump-manifest` (prints synthesized manifest text)
   - Ensure CLI terminal renderer applies `EvidenceSanitizer`.
3. **End-to-end integration tests:**
   - Scan synthetic test APKs end-to-end and assert CLI stdout output and JSON contracts.
4. **Update docs and stop for user review.**

---

## Open Decisions & TODOs

1. **Rule License:** Separate license for community detection rules (e.g. Detection Rule License) remains open; code is Apache-2.0.
2. **Rule References Audit (TODOs):**
   - [ ] `perm-install-query`: Needs verified reference mapping for package visibility enumeration (currently empty `references: []`).
   - [ ] `sign-debug-cert`: Needs verified reference mapping for debug signing key exposure (currently empty `references: []`).
   - [ ] `vuln-low-target-sdk`: Needs verified reference mapping for legacy targetSdk platform risks (currently empty `references: []`).
3. **Known-Good-Certificate Comparison Rule:** Deferred to a later milestone (requires external certificate trust store / hash data file).
4. **Default Compression Ratio:** Empirically calibrate default compression ratio threshold once benign APK folder is provided.
5. **YARA Engine (M2/M4):** YARA-X via Rust/JNI bridge vs alternative engine.
6. **Activity Log (M7):** Baseline methodology and sampling intervals.
5. **Activity Log (M7):** Baseline methodology and sampling intervals.

---

## Before the Repo Goes Public (M3 Checklist)

Before making the repository public or publishing to a public remote, complete each of the following:
- [ ] Publish from a fresh repo (or rewrite history) before the repo goes public, because the initial commit (0ebe874) exposes a personal email address and tracked build/.idea artifacts.
- [ ] Ensure all commits use the GitHub noreply email address (`arshxm@users.noreply.github.com`).
- [ ] Review `Context.md`, `DESIGN.md`, and `docs/` for any personal or private references.
- [ ] Confirm the rule license is decided and `LICENSE` is present in the repository root.
- [ ] Re-run the `./gradlew checkForbiddenFiles` check across the whole commit history.

---

## How to Resume

1. Ensure the JDK 17 environment is active (`java -version`).
2. Run `./gradlew test` to verify all 39 existing tests pass cleanly.
3. Read `docs/STATUS.md` and review the proposals for Step 4 syntax and evidence.
4. Await developer approval before implementing the Step 4 evaluator.
