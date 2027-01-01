# Decision Log

This document records the architectural and design decisions for `Separ`, their context, evaluated alternatives, and tradeoffs.

---

## ADR 0001: Milestone 1 Scope and Architecture Isolation

- **Date:** 2026-10-29
- **Status:** Accepted
- **Context:**
  The project aims to build an open-source static APK triage tool. The overall roadmap includes CLI, Android App (Jetpack Compose), YARA rules, and heuristics. Scaffolding everything upfront introduces complexity and Android SDK entanglement.
- **Decision:**
  Scope M1 strictly to a JVM CLI tool. Structure the repository into:
  - `:core`: Pure Kotlin/JVM library with zero Android dependencies, ever. Exposes parsing, evaluation, and reporting APIs.
  - `:cli`: Thin CLI shell using Clikt (`separ` command).
  - `:app`: Android application module is excluded from M1 Gradle builds and kept untouched.
- **Consequences:**
  - Fast JVM build and test turnaround without emulator or Android SDK overhead.
  - Reusable core engine for future Android UI milestone (M4).

---

## ADR 0002: Base Package, Project Naming, and Repository

- **Date:** 2026-10-29 (Updated 2026-10-30)
- **Status:** Accepted
- **Context:**
  The project working title was originally `apktriage`, but the decided final project name is `Separ`. A consistent base package and CLI binary name are required from Step 1.
- **Decision:**
  - Project name: `Separ` (`rootProject.name = "Separ"` in `settings.gradle.kts`).
  - Base package: `io.github.arshxm.separ` (`io.github.arshxm.separ.core.*` and `io.github.arshxm.separ.cli.*`).
  - CLI command name: `separ`.
  - Upstream repository: `github.com/Arshxm/Separ`.
- **Consequences:**
  - Standard, idiomatic open-source packaging tied to the project repository.

---

## ADR 0003: Code License and Rule License

- **Date:** 2026-10-29 (Updated 2026-10-30)
- **Status:** Accepted (Code) / Pending (Rules)
- **Context:**
  The project is open source. A choice between permissive (Apache-2.0) and copyleft (GPL-3.0) was evaluated for the application and core code. Rule sets have different reuse dynamics.
- **Decision:**
  - Code license: **Apache-2.0** for all Kotlin/JVM source code.
  - Rule license: **Pending decision** (evaluating Detection Rule License or similar permissive rule licenses to encourage community contributions while clarifying reuse).
- **Consequences:**
  - Apache-2.0 allows wide developer adoption and tool integration without licensing friction.

---

## ADR 0004: Domain Finding Model

- **Date:** 2026-10-29
- **Status:** Accepted
- **Context:**
  The tool requires a unified data structure across YARA, YAML, and Heuristics. DESIGN.md requires specific fields for Level 1 (plain language summary) and Level 2/3 (technical details) without numeric scores or risk grades.
- **Decision:**
  Adopt the `Finding` model:
  - `id: String` (rule identifier)
  - `title: String` (short plain-language name shown in lists)
  - `source: Source` (`YARA`, `YAML`, `HEURISTIC`)
  - `severity: Severity` (`INFO`, `SUSPICIOUS`, `MALICIOUS`)
  - `confidence: Confidence` (`LOW`, `MEDIUM`, `HIGH`)
  - `location: String` (target file, manifest path, or offset)
  - `evidence: String` (matched strings or values)
  - `explanation: String` (plain language why it matters)
  - `references: List<String>` (documentation or CWE links)
  Severity describes the rule, not a verdict on the app.
- **Consequences:**
  - Model satisfies both machine-readable JSON export and future Compose UI detail views.
  - `advice` field is deferred until end-user targeting milestones.

---

## ADR 0005: Approved Libraries for Serialization, Rules, and CLI

- **Date:** 2026-10-29
- **Status:** Accepted
- **Context:**
  Need lightweight, reflection-free, maintainable libraries for JSON, YAML, and CLI argument parsing.
- **Decision:**
  - **JSON:** `kotlinx.serialization-json` (compile-time code generation, official multiplatform library, low footprint on Android later).
  - **YAML:** `kaml` (built directly on top of `kotlinx.serialization`; strictly schema-validated without SnakeYAML reflection).
  - **CLI:** `Clikt` (idiomatic Kotlin DSL, zero reflection, automatic help formatting).
  - **Testing:** `JUnit 5` (`junit-jupiter`) for modernized parameterized test capabilities.
- **Tradeoffs:**
  - `kaml` is stricter than loose YAML parsers, which enforces clean rule specifications.

---

## ADR 0006: JSON Serialization Contract

- **Date:** 2026-10-30
- **Status:** Accepted
- **Context:**
  The JSON output of `Separ` is a public contract for machine consumers, CI integrations, and external tooling. Serialized fields must remain stable, explicit, and backward-compatible.
- **Decision:**
  - Define `SeparJson.compact` as the official machine-to-machine contract (`prettyPrint = false`, single-line output, `encodeDefaults = true`, `ignoreUnknownKeys = true`).
  - `prettyPrint` is **not** part of the machine contract; `SeparJson.pretty` (`prettyPrint = true`) is provided strictly for human terminal display and inspection.
  - Pinning `encodeDefaults = true` guarantees optional/defaulted fields like `references` are always explicitly emitted as `[]` rather than omitted.
  - Enforce via automated unit tests that every property of `Finding` is present in JSON output to detect accidental field renaming or drops.
- **Consequences:**
  - Downstream consumers can rely on deterministic key presence across all rule types and sources without whitespace parsing ambiguity.

---

## ADR 0007: Resilient Archive Extraction and ZIP-Bomb Defenses

- **Date:** 2026-10-30
- **Status:** Accepted
- **Context:**
  Android malware loaders frequently tamper with ZIP headers (e.g. setting fake-encrypted bit on stored entries, mismatching local/central header names, or truncating central directory records) to cause conventional analysis tools to crash. Furthermore, archives must be guarded against decompression bombs.
- **Decision:**
  - Build `ResilientZipExtractor` in `core/extract` using a two-stage extraction algorithm:
    1. Primary stage: Central Directory walk, reading entry records and seeking to local file headers.
    2. Fallback stage: If Central Directory is missing, corrupted, or truncated before all declared entries are read, automatically fall back to sequential Local File Header scanning from offset 0.
  - Resilient error containment: The extractor never throws unhandled exceptions. Malformed headers, fake encryption, truncated entries, or path traversals (`../`) are captured as `UnreadableEntry` records or structured `ExtractionAnomaly` instances, while all valid entries are successfully extracted.
  - Retain duplicate entries in `entries` and record `ExtractionAnomaly.DuplicateEntry` for analysis.
  - Enforce configurable ZIP-bomb defenses via `ExtractionLimits`:
    - `maxEntryCount` (default: 10,000)
    - `maxTotalUncompressedBytes` (default: 500 MB)
    - `maxPerEntryBytes` (default: 100 MB)
    - `maxCompressionRatio` (default: 100.0:1): If tripped on legitimate entries, record `ExtractionAnomaly.CompressionRatioExceeded` and a warning, but keep the entry.
- **Consequences:**
  - Guaranteed robust archive handling against packing tricks without crash.

---

## ADR 0008: Manifest Parsing Library Selection (`ARSCLib`)

- **Date:** 2026-10-30
- **Status:** Accepted
- **Context:**
  `net.dongliu:apk-parser:2.6.10` was tested against malformed synthetic fixtures. Because it couples ZIP extraction with manifest parsing and delegates to standard `java.util.zip.ZipFile`, it crashed in constructors on fake-encrypted or truncated archives. In addition, the upstream repository was archived in September 2020.
- **Decision:**
  - Drop `net.dongliu:apk-parser`.
  - Adopt `io.github.reandroid:ARSCLib:1.4.0` (active release July 1, 2026; Apache-2.0 license).
  - Decouple extraction from manifest parsing: `core/extract` extracts the raw `AndroidManifest.xml` byte array, and passes those bytes directly to `ResXmlDocument` in `core/manifest`.
  - Error containment: If manifest parsing fails due to corrupt chunk sizes or corrupted string pools, emit a structured `Finding` with `id = "manifest-malformed"`, `confidence = Confidence.MEDIUM`, `severity = Severity.SUSPICIOUS`, and continue the scan pipeline without throwing.
- **Consequences:**
  - Pure in-memory AXML parsing without archive coupling; actively maintained codebase.

---

## ADR 0009: APK Signing Scheme Verification (`apksig`)

- **Date:** 2026-10-30
- **Status:** Accepted
- **Context:**
  Static APK triage requires reporting signature scheme presence (v1, v2, v3, v4) and certificate details.
- **Decision:**
  - Adopt Google's reference library `com.android.tools.build:apksig:8.11.1`.
  - Artifact size verified at ~495 KB with 0 transitive runtime dependencies.
  - Signature scheme reporting rules: For standalone APK files without an accompanying `.idsig` file, report v4 as `"not checked"`, never `"not present"`.
- **Consequences:**
  - Accurate, reference-grade signature extraction without Android SDK dependencies.

---

## ADR 0010: Effective Exported Component Resolution

- **Date:** 2026-10-30
- **Status:** Accepted (Updated with Provider and Activity-Alias Rules)
- **Context:**
  Android components (`activity`, `activity-alias`, `service`, `receiver`, `provider`) declare an `android:exported` attribute. When omitted, platform default behavior varies by component type and `targetSdkVersion`.
- **Decision:**
  In `ParsedManifest`:
  1. Capture explicit declaration in `explicitExported: Boolean?` (`true`, `false`, or `null` if omitted).
  2. Compute `effectiveExported: Boolean`:
     - If `explicitExported != null`: return `explicitExported`.
     - If `explicitExported == null`:
       - **`<provider>`**:
         - If `targetSdkVersion <= 16`: `effectiveExported = true` (legacy Android 4.1 default).
         - If `targetSdkVersion >= 17` (or null/modern): `effectiveExported = false`.
         - *Source:* Android Developer Documentation ([`<provider>` attribute `android:exported`](https://developer.android.com/guide/topics/manifest/provider-element#exported)): *"The default value depends on the android:targetSdkVersion: If it is 16 or lower, the default is 'true'. If it is 17 or higher, the default is 'false'."* Notably, declaring an `<intent-filter>` does **not** make a `<provider>` exported on API 17+.
       - **`<activity-alias>`**:
         - If `intentFilters.isNotEmpty()`: `effectiveExported = true`.
         - If `intentFilters.isEmpty()`: `effectiveExported = false`.
         - *Source:* Android Developer Documentation ([`<activity-alias>` attribute `android:exported`](https://developer.android.com/guide/topics/manifest/activity-alias-element#exported)): *"The default value depends on whether the activity-alias contains intent filters. The absence of any filters means that the alias can be invoked only by components of the same application (default is 'false'). If filters are present, the default value is 'true'."*
       - **`<activity>`, `<service>`, `<receiver>`**:
         - If `intentFilters.isNotEmpty()`: `effectiveExported = true`.
         - If `intentFilters.isEmpty()`: `effectiveExported = false`.
  3. In Android 12+ (targetSdkVersion >= 31), the OS enforces explicit `android:exported` declarations when intent filters exist. Omitting it is a manifest defect on API 31+, but for static security triage, it is still evaluated as effectively exported.
- **Consequences:**
  - Accurately models Android platform resolution rules without ambiguity in vulnerability rules (e.g. `vuln-exported-component-no-permission`) while preserving exact manifest attribute fidelity for UI inspectability.

---

## ADR 0011: Manifest Malformed Error Containment

- **Date:** 2026-10-30
- **Status:** Accepted
- **Context:**
  When APK files have corrupted, truncated, or tampered `AndroidManifest.xml` binary XML chunks, the parser must not crash the overall triage process.
- **Decision:**
  - `ManifestParser.parse(bytes)` catches all decoding exceptions (`IOException`, `EOFException`, `RuntimeException`).
  - Sets `ParsedManifest.isMalformed = true` with `malformedReason`.
  - Emits a structured `Finding`:
    - `id`: `manifest-malformed`
    - `title`: `AndroidManifest.xml could not be parsed`
    - `source`: `Source.HEURISTIC`
    - `severity`: `Severity.SUSPICIOUS`
    - `confidence`: `Confidence.MEDIUM`
    - `explanation`: `The manifest could not be read because the file is damaged, malformed, or intentionally tampered with.`
  - The scan pipeline continues inspecting DEX files, native code, and signing blocks.
- **Consequences:**
  - Isolates binary XML parsing failures while transparently surfacing them in report outputs.

---

## ADR 0012: Signing Scheme Presence and Certificate Inspection

- **Date:** 2026-10-30
- **Status:** Accepted
- **Context:**
  APK triage needs to report signature schemes (v1, v2, v3, v4) as Present / Not present / Not checked, and extract certificate details (subject, issuer, fingerprints, debug cert detection) even when digest verification fails due to payload tampering.
- **Decision:**
  - Implement `SignatureInspector` wrapping Google's `apksig:8.11.1`.
  - Separate cryptographic verification (`isVerified`) from scheme block presence (`v1Status`, `v2Status`, `v3Status`).
  - Extract certificates from signer blocks (`v3SchemeSigners`, `v2SchemeSigners`, `v1SchemeSigners`) even when `isVerified == false`.
  - Format fingerprints as uppercase colon-separated hex strings (SHA-256 and SHA-1).
  - Detect debug certificates by checking if subject or issuer matches `CN=Android Debug` and `O=Android`.
  - Always report v4 as `NOT_CHECKED` for lone APKs.
- **Consequences:**
  - Analysts receive complete signing details and certificate fingerprints even on tampered, repacked, or corrupted APKs.

### Addendum: Unverified Certificate Fallback (Missing Manifest / Extraction Failure)
- **Context & Purpose:**
  Triage tools frequently encounter damaged, packed, or partial APKs that lack a valid `AndroidManifest.xml` or have non-standard archive layouts. When Google's `ApkVerifier.verify()` fails on such archives (e.g. throwing `ApkFormatException: Missing AndroidManifest.xml`), aborting signature analysis would discard valuable threat intelligence (such as debug/test signing certificates).
- **Mechanism:**
  `SignatureInspector` falls back to extracting raw X.509 certificate data directly from archive entries (`META-INF/*.RSA`, `META-INF/*.DSA`, `META-INF/*.EC`) using standard Java `CertificateFactory.getInstance("X.509")`. Entries are read directly from `core/extract`'s already-extracted entries (falling back to resilient extraction or `ZipFile` if unsupplied), allowing certificate extraction on archives with corrupted central directories or fake encryption.
- **Unverified Status & Constraints:**
  - Because cryptographic whole-file verification did not succeed, `isVerified` is strictly set to `false`.
  - Scheme presence for v2 and v3 cannot be proven negative without whole-file verification; therefore, `v2Status` and `v3Status` are physically inspected (reporting `PRESENT` if corresponding signing blocks exist, otherwise `NOT_CHECKED`, never `NOT_PRESENT`). `v4Status` remains `NOT_CHECKED`. `v1Status` reports `PRESENT` only if a `META-INF/*.SF` entry exists per Step 3 physical check.
  - When parsing individual certificate entries, exceptions are caught per-entry and recorded as warnings naming the specific entry, preventing malformed certificate files from halting analysis.
  - Findings that trigger on fallback or unverified signatures (e.g. `sign-debug-cert`) explicitly append `[signature not verified]` to their evidence text without adding new finding fields.

---

## ADR 0013: YAML Rule Engine Schema, Condition Syntax, and Evaluation Semantics

- **Date:** 2026-10-31
- **Status:** Accepted
- **Context:**
  Static APK triage requires declarative, community-extensible, data-only detection rules for inspecting AndroidManifest configurations, permissions, and APK signing states without executing untrusted code or arbitrary scripting.
- **Decision:**
  - Adopt `schema_version: 1` using `kaml` (`YamlConfiguration(strictMode = true, anchorsAndAliases = AnchorsAndAliases.Forbidden)`).
  - Safety constraints:
    - Reject unknown properties (`UnknownPropertyException`).
    - Reject duplicate keys in maps (`DuplicateKeyException`).
    - Forbid YAML anchors and aliases (`ForbiddenAnchorOrAliasException`).
    - Enforce a strict file size cap of 128 KB per rule.
  - Lowercase enum contracts:
    - `severity: info | suspicious | malicious` mapping to `Severity.INFO`, `Severity.SUSPICIOUS`, `Severity.MALICIOUS`.
    - `confidence: low | medium | high` mapping to `Confidence.LOW`, `Confidence.MEDIUM`, `Confidence.HIGH`.
  - Condition syntax:
    - Root `when` combinator has exactly one combinator (`all:` or `any:`), whose value is a list of single-key condition objects.
    - Supported condition keys: `permissions_all`, `permissions_any`, `components_any`, `application`, `target_sdk`, `signing`.
    - `application` flags: Accept only `true` in v1 (`false` rejected at schema load time). Rules fire only on explicit `true`.
    - `permission: none`: For `<provider>`, requires absence of `android:permission`, `android:readPermission`, and `android:writePermission`. For other components, requires absence of `android:permission`.
    - `exclude_launcher: true`: Skips components declaring `MAIN` + `LAUNCHER` intent filters.
    - Absent `targetSdkVersion`: Follows Android platform specifications; if absent, defaults to `minSdkVersion`, or `1` if both are absent, evaluating `vuln-low-target-sdk` with evidence noting default resolution.
  - Granularity:
    - Component rules (`components_any`) emit one `Finding` per matching component with exact component evidence and location.
    - Non-component rules emit exactly one `Finding` per rule.
  - Error containment:
    - If `manifest` is null or malformed, manifest-dependent rules are skipped cleanly without throwing exceptions, while signature rules (`sign-debug-cert`) evaluate normally.
- **Consequences:**
  - Guaranteed deterministic, non-executable, safe rule evaluation with strict schema validation.

---

## ADR 0014: Manifest Text Synthesis, Evidence Line Numbering, and Evidence Sanitization

- **Date:** 2026-10-31
- **Status:** Accepted
- **Context:**
  Findings require exact source locations for human analysts and UI displays (DESIGN.md section 7). Binary XML chunk header line numbers (`getLineNumber()`) are unreliable because packers and compilers routinely zero or tamper with chunk headers. In addition, user input in manifests may contain malicious ANSI control codes designed to alter terminal states.
- **Decision:**
  - Synthesize canonical XML text (`ManifestTextFormatter`) from the parsed XML DOM (`ResXmlDocument`):
    - Prepend line 1 marker: `<!-- Reconstructed AndroidManifest.xml (Separ Manifest Synthesizer v1) -->`.
    - Decouple from binary chunk headers: All line numbers (`AndroidManifest.xml:<line>`) are 1-based indices pointing directly into this synthesized text.
    - Location convention: Always formatted as `path:line` (e.g. `AndroidManifest.xml:42`, no "L" prefix), preserving public `Finding` JSON compatibility. When a finding has several evidence parts, its location is the line of the first part.
    - Retain unmodeled attributes and elements (walking entire DOM).
    - Format unresolved resource references as `@0x%08x` without extraneous escaping.
  - Placement:
    - `synthesizedManifest: String?` is stored on `ScanReport` (nullable), NOT on `ParsedManifest`. `ParsedManifest` remains lightweight and producible from Android framework `PackageManager`.
  - Component Opening Line Formatting (Decision B):
    - `ManifestTextFormatter` formats `android:name` on the same line as the opening element tag (e.g. `<activity android:name="..."` with remaining attributes on subsequent indented lines).
    - Component finding locations point to this opening-tag line (1-based line number), ensuring the line referenced directly contains both the component tag name and the component name.
  - Evidence and Console Sanitization:
    - Implement `EvidenceSanitizer` escaping the ESC byte as `\u001b` (leaving the rest of escape sequences visible), unprintable control characters, bidi overrides (U+202A..U+202E), bidi isolates (U+2066..U+2069), and invisible format characters (U+200B..U+200F, U+2028, U+2029, U+FEFF) as `\uXXXX`.
    - Literal backslash-u text in input is left as is.
    - Applied during manifest synthesis, finding evidence generation, and CLI console output rendering.
- **Consequences:**
  - Prevents terminal injection attacks, guarantees line numbers match displayed text 1:1, and maintains strict separation between parser models and view synthesis.

---

## ADR 0015: Mapping Extraction Anomalies to Findings

- **Date:** 2026-10-30 (Updated 2026-11-01)
- **Status:** Accepted
- **Context:**
  `ResilientZipExtractor` collects archive-level abnormalities as structured instances of `ExtractionAnomaly` on `ExtractedArchive`. In Step 5, these anomalies must flow into `ScanReport` as `Source.HEURISTIC` findings without halting analysis.
- **Decision:**
  Map extraction anomalies and signature parsing failures to findings with plain-language titles, sanitized locations, and calm Level-1 explanations:
  1. `archive-path-traversal`:
     - **Title:** "Path traversal in archive entry name"
     - **Severity:** `Severity.SUSPICIOUS`, **Confidence:** `Confidence.HIGH`
     - **Location:** Sanitized raw entry name
     - **Explanation:** An entry in this archive contains directory traversal characters. Standard extractors may write files outside the target directory if they do not check entry paths. This is a reason to look, not a conclusion.
  2. `archive-compression-ratio`:
     - **Title:** "High compression ratio on archive entry"
     - **Severity:** `Severity.INFO`, **Confidence:** `Confidence.LOW`
     - **Location:** Sanitized entry name
     - **Explanation:** This entry expands to much more than its compressed size. Some files compress well naturally, and unusually high ratios can also appear in archive bombs designed to use up storage. This is a reason to look, not a conclusion.
  3. `archive-fake-encryption`:
     - **Title:** "Fake encryption flag on archive entry"
     - **Severity:** `Severity.SUSPICIOUS`, **Confidence:** `Confidence.MEDIUM`
     - **Location:** Sanitized entry name
     - **Explanation:** An entry in this archive has its encryption flag turned on, but the file is stored without encryption. Some packers do this to prevent standard analysis tools from reading the archive. This is a reason to look, not a conclusion.
  4. `archive-duplicate-entry`:
     - **Title:** "Duplicate archive entry name"
     - **Severity:** `Severity.SUSPICIOUS`, **Confidence:** `Confidence.MEDIUM`
     - **Location:** Sanitized entry name
     - **Explanation:** This archive contains more than one file with the same name. Different tools and Android versions may read different copies of the file. This is a reason to look, not a conclusion.
  5. `archive-header-mismatch`:
     - **Title:** "Archive header mismatch"
     - **Severity:** `Severity.INFO`, **Confidence:** `Confidence.MEDIUM`
     - **Location:** Sanitized entry name
     - **Explanation:** The header records for this entry differ between the central directory and the local file header. This can happen when an archive is damaged or when an entry is altered.
  6. `signature-unreadable`:
     - **Title:** "Signing information could not be read"
     - **Severity:** `Severity.INFO`, **Confidence:** `Confidence.MEDIUM`
     - **Location:** `META-INF/`
     - **Explanation:** The signature data could not be parsed completely. The signing block or certificate records in this file may be damaged, missing, or malformed.
  Keep `manifest-malformed` as defined in ADR 0011 (`Severity.SUSPICIOUS`, `Confidence.MEDIUM`).
- **Consequences:**
  - Surfaces packing, spoofing, and corruption tricks as transparent, non-fatal heuristic findings with sanitized locations.

---

## ADR 0016: ScanReport Public JSON Contract, Deterministic Finding Order, and CLI Interface

- **Date:** 2026-11-01
- **Status:** Accepted
- **Context:**
  A uniform pipeline output model and machine-readable JSON schema are required across the CLI (`separ`) and future Android UI (M4). Terminal output and exit codes must adhere to strict predictability and UNIX conventions.
- **Decision:**
  - Public JSON Schema Contract (`SeparJson.compact`):
    `{ "reportVersion": 1, "toolVersion": "0.1.0", "apk": { "fileName", "sizeBytes", "sha256" }, "findings": [...] }`
    - CamelCase property names, no timestamps, no absolute host file paths.
    - `synthesizedManifest` and `parsedManifest` reside on `ScanReport` but are marked `@Transient`, completely excluded from the JSON contract.
  - Deterministic Finding Order:
    - Findings are sorted deterministically: `Severity` (`MALICIOUS`, `SUSPICIOUS`, `INFO`), then `Confidence` (`HIGH`, `MEDIUM`, `LOW`), then `location` (ascending), then rule `id` (ascending).
    - Explicitly documented as an analyst reading order, not a score or risk grade.
  - CLI Interface (`separ <apk>`):
    - Arguments and Options: `--format text|json` (default: text), `--pretty` (allowed only with `--format json`; usage error otherwise), `--dump-manifest` (mutually exclusive with `--format`/`--pretty`), `--rules <dir>`.
    - Bundled Rules: Embedded in CLI jar via Gradle `processResources`. Custom `--rules <dir>` completely overrides bundled rules. Invalid rule definitions abort with exit code 1 naming file and field.
    - Exit Codes:
      - `0`: Scan completed cleanly regardless of findings count or severity. Findings never change the exit code.
      - `1`: Scan could not complete (unreadable file, not-a-ZIP input, rule load error, or missing manifest for `--dump-manifest`).
      - `2`: Usage error (invalid flag combinations, unrecognized options, missing apk argument).
    - Terminal Rendering: Header with file name, SHA-256, package, and version; findings grouped by Malicious / Suspicious / Info; truncated evidence in text mode (complete in JSON); footer: "Severity describes the rule, not the app."; zero findings prints honest disclaimer: "No rules matched. This does not mean the app is safe. Packed or encrypted code can hide from static rules."
    - Sanitization: All terminal stdout/stderr passes through `EvidenceSanitizer`.
- **Consequences:**
  - Public JSON contract is guaranteed for external tooling; CLI behavior is robust and script-friendly.

---

## ADR 0017: YARA Engine Choice and Rust Bridge Architecture

- **Date:** 2026-11-02 (Updated 2026-11-03, Revised 2026-11-07, Revised 2026-11-13, Revised 2026-11-17, Revised 2026-11-20)
- **Status:** Accepted (Decided by developer, 2026-12-31; see closing addendum)
- **Decision Owner:** Developer (Engine choice, CLI path, metadata conventions, and roadmap constraints decided; implementation details and spike plan recorded here)

### 1. Context

Separ requires static inspection of extracted archive entries (`classes*.dex`, native `lib/*/*.so`, `assets/*`, and decoded `AndroidManifest.xml`) using community YARA rules. 

The developer has decided that:
1. The scanning engine is **YARA-X**, reached through a **Rust bridge**.
2. The Android bridge will be built at **Milestone 4 / Milestone 6** and must **not block M1 or M2**.
3. A technical **spike comes before any permanent commitment** to a specific bridge design.
4. The rule license is undecided and out of scope; a dedicated rule license ADR is required before Milestone 3.

#### Why YARA-X:
- **Maintenance Status of Legacy YARA:** VirusTotal has put original C YARA (`libyara`) into maintenance mode ([VirusTotal YARA README](https://github.com/VirusTotal/yara/blob/master/README.md), excerpt: *"Important. This project is in maintenance mode."*). Active feature development and safety enhancements have transitioned to YARA-X.
- **Java Wrappers for Legacy YARA:** Existing Java bindings for classic YARA wrap legacy releases: [`p8a/yara-java`](https://github.com/p8a/yara-java) merged PR #30 adapting to YARA v4.0.2 on 2022-06-29 ([commit a6f6536](https://github.com/p8a/yara-java/commit/a6f6536f83ccf71de094270ce430bed7f722e7db), excerpt: *"Adapt to yara v4.0.2 version"*), while maintained community forks ([`subreption/yara-java`](https://github.com/subreption/yara-java), excerpt: *"Java bindings for YARA"*) wrap legacy C `libyara` 4.5.2 rather than YARA-X.
- **Built-in Format Parsers:** YARA-X natively provides a `dex` module for Android Dalvik Executables, as well as `elf` for compiled native libraries and `pe` for Windows binaries, enabling expressive structural rules without external C plugins.
- **Tooling:** Rich CLI tooling (`yr`), language server support (LSP), and compiler diagnostics streamline rule authoring and CI verification.

#### Why Not a Fork:
Forking the engine would impose an ongoing maintenance burden to track upstream YARA-X changes. Instead, Separ differentiates in the layers above the engine:
- Resilient extraction and unpacker/decryptor plugins that handle obfuscated APK containers.
- Data-driven YAML rules for AndroidManifest, component exposition, and signing schemes.
- Plain-language findings with full evidence locations and explanations.
- A strict rule linting and regression test pipeline.
Furthermore, YARA-X officially supports writing custom modules in external crates without modifying or forking the core codebase.

#### Why Rules are Precompiled (`.yarc`, previously `.yrc`) and Never Compiled on the Phone:
- **Mobile Resource Efficiency (Unverified Engineering Rationale):** Parsing rule text, validating schemas, and compiling Aho-Corasick automatons and Cranelift bytecode on-device is expected to incur CPU spikes, memory consumption, and battery drain. *(Note: This cost is an unverified engineering rationale until mobile compilation benchmarks are measured).*
- **Integrity & Security:** Deserializing precompiled rule bundles via `yara_x::Rules::deserialize` (unverified: not re-checked by the developer) bypasses compiler overhead, but official documentation ([`Rules::deserialize` docs.rs](https://docs.rs/yara-x/1.22.0/yara_x/struct.Rules.html#method.deserialize)) cautions: *"This implies a security risk and your program may panic during scanning."* (unverified: not re-checked by the developer). Separ satisfies this by signing the compiled bundle (Ed25519) in the release pipeline; the on-device engine loads precompiled rules only after cryptographic signature verification succeeds.
- **Serialization Format:** Official tool `yr compile` produces binary rules files with the default extension `.yarc`. Deserialization depends on matching binary format versions; claims that YARA-X tag v1.22.0 declares `const SERIALIZATION_VERSION: u32 = 8;` (`lib/src/compiler/rules.rs at v1.22.0, SERIALIZATION_VERSION`) are unverified: not re-checked by the developer, while v1.23.0 binary headers declare version `12` (observed in header bytes 8..11 [Observed]). Furthermore, claims from source documentation (`lib/src/compiler/rules.rs at v1.23.0, Rules::deserialize`) that `Rules::deserialize` rebuilds the WASM module from bytecode at load time unless built with `native-code-serialization` (disabled by default in YARA-X) and that a `rules-profiling` mismatch fails deserialization are unverified: not re-checked by the developer.

---

### 2. Verified Facts

All facts listed below are verified from official project repositories, documentation, and empirical observation of `yr` on 2026-11-07, 2026-11-13, 2026-11-17, and 2026-11-20. Status labels follow four standardized categories: `"Observed (yr 1.23.0, 2026-11-20)"` (or `2026-11-17`, `2026-11-13`, `2026-11-07`), `"Documented (official docs/page, cited)"`, `"Derived from source reading"`, and `"Inference"`.

| Topic | Verified Fact | Source URL | Short Excerpt (≤ 15 words) | Status |
|---|---|---|---|---|
| **DEX Module** | The `dex` module is built natively into YARA-X (`import "dex"`). Its documentation defines: `dex.header.*`, `dex.is_dex`, `dex.contains_class()`, `dex.contains_method()`, and `dex.contains_string()`. Valid DEX fixtures require compliance with the Android DEX format specification: magic `0x6465780a` (`dex\n`), versions 35–41, Adler-32 checksum, SHA-1 signature, file size, header size (0x70 / 112 bytes), and endian tag (`0x12345678`). Separately, `dex.md` documents `dex.is_dex` requirements. | https://github.com/VirusTotal/yara-x/blob/v1.22.0/site/content/docs/modules/dex.md <br> https://source.android.com/docs/core/runtime/dex-format | "True if the file is DEX" <br> "The header_size must be 0x70 (112) bytes." | **Documented (official docs/page, cited)** |
| **Engine License** | Distributed under the **BSD 3-Clause "New" or "Revised" License** (SPDX: `BSD-3-Clause`). Compatible with Separ's Apache-2.0 code license. Binary redistribution requires reproducing copyright notice and disclaimer. | https://github.com/VirusTotal/yara-x/blob/v1.22.0/LICENSE | "Redistribution and use in source and binary forms, with or without modification, are permitted" | **Documented (official docs/page, cited)** |
| **External Modules** | Modules can be developed in external Rust crates without modifying or forking the core codebase. | https://github.com/VirusTotal/yara-x/releases/tag/v1.17.0 | "Add support for modules developed in external crates (#655)." | **Documented (official docs/page, cited)** |
| **Pulley Feature & ABI** | YARA-X CI workflow includes a test target enabling `--features=pulley,magic-module`. Pulley is Cranelift's portable bytecode interpreter. *Inference separated:* That compiled rule files are binary-portable across all Android ABIs is inferred from Cranelift bytecode architecture; YARA-X docs make no explicit ABI portability claim. | https://github.com/VirusTotal/yara-x/blob/v1.22.0/.github/workflows/tests.yaml | "args: \"--features=pulley,magic-module\"" | **Derived from source reading** (workflow target) / **Inference** (ABI portability) |
| **Current Stable Version & Prebuilt Binaries** | Tag **v1.23.0** provides precompiled Windows x64 binary archive `yara-x-v1.23.0-x86_64-pc-windows-msvc.zip`. Live probe verified winget installed version `1.23.0` (`yara-x-cli 1.23.0`). | https://github.com/VirusTotal/yara-x/releases/tag/v1.23.0 | "yara-x-v1.23.0-x86_64-pc-windows-msvc.zip" | **Documented (official docs/page, cited)** <br> **Observed (yr 1.23.0, 2026-11-07)** |
| **Classic YARA Compatibility** | YARA-X is designed to be backwards-compatible with legacy YARA rules, with specific documented differences (e.g. `{` must be escaped in regex when not a quantifier). | https://github.com/VirusTotal/yara-x/blob/v1.22.0/site/content/docs/writing_rules/differences.md | "One of the main goals of YARA-X is maintaining compatibility with YARA" | **Documented (official docs/page, cited)** |
| **WinGet Manifest Status** | WinGet manifest in `microsoft/winget-pkgs` packages YARA-X version `1.23.0`. Probe on 2026-11-07 confirmed winget package `VirusTotal.YARA-X` version `1.23.0` installed on host. Manifest URL is pinned to commit `7f631313491840862f8817bfa41892db836203de`. | https://github.com/microsoft/winget-pkgs/blob/7f631313491840862f8817bfa41892db836203de/manifests/v/VirusTotal/YARA-X/1.23.0/VirusTotal.YARA-X.installer.yaml | "PackageIdentifier: VirusTotal.YARA-X" <br> "PackageVersion: 1.23.0" | **Documented (official docs/page, cited)** <br> **Observed (yr 1.23.0, 2026-11-07)** |
| **Release Assets & Checksums** | Official releases publish 8 assets: `capi-x86_64-pc-windows-msvc.zip`, `yara-x-v1.23.0-aarch64-apple-darwin.tar.gz`, `yara-x-v1.23.0-x86_64-apple-darwin.tar.gz`, `yara-x-v1.23.0-x86_64-pc-windows-msvc.zip`, `yara-x-v1.23.0-x86_64-unknown-linux-gnu.tar.gz`, `yara-x-v1.23.0-x86_64-unknown-linux-musl.tar.gz`, `Source code (zip)`, `Source code (tar.gz)`. Detached checksum files (`SHA256SUMS`) and cryptographic signature files (`.sig` / `.asc`) are not published as release assets; GitHub web UI displays asset digests, and WinGet manifests specify installer SHA-256. | https://github.com/VirusTotal/yara-x/releases/tag/v1.23.0 | "yara-x-v1.23.0-x86_64-pc-windows-msvc.zip" | **Documented (release page)** |
| **Compiled Rules Serialization** | Precompiled rules (`.yarc`) embed `const SERIALIZATION_VERSION: u32 = 8;` (in v1.22.0, unverified: not re-checked by the developer) and version `12` (observed in v1.23.0 header bytes 8..11 [Observed]). Flag `-C` accepts compiled rules. Deserialization fails (`SerializationError::InvalidVersion`, unverified: not re-checked by the developer) if formats mismatch across engine versions. | https://github.com/VirusTotal/yara-x/blob/v1.22.0/lib/src/compiler/rules.rs | "const SERIALIZATION_VERSION: u32 = 8;" | **Derived from source reading (unverified: not re-checked by the developer)** <br> **Observed (header version 12 in yr 1.23.0, 2026-11-07)** |
| **CLI `yr scan` Command** | `yr scan` CLI supports `--output-format ndjson|json|text`, `-s` (print strings), `-m` (print meta), `-g` (print tags), `-p <N>` (threads), `-a <SECS>` (timeout), and `-C` / `--compiled-rules` (boolean flag indicating rules are compiled). Options must precede positional arguments. String preview length flag requires `-s=N` syntax (`-s=50`), as `-s 50` causes Clap to parse `50` as a positional `RULES_PATH`. Official usage syntax is `yr scan [OPTIONS] <[NAMESPACE:]RULES_PATH>... <TARGET_PATH>`. | https://github.com/VirusTotal/yara-x/blob/v1.23.0/cli/src/commands/scan.rs | ".about(\"Scan a file or directory\")" | **Derived from source reading** <br> **Observed (flags --output-format, -s, -m, -g, -p, -a, -C: yr 1.23.0, 2026-11-07)** |
| **Timeout Attribution** | `yara_x::ScanError::Timeout` is a unit enum variant without fields (unverified: not re-checked by the developer). CLI `yr scan -a <SECS>` enforces a whole-run budget across the scan walk (`cli/src/commands/scan.rs at v1.23.0 lines 349–357`, `scanner.set_timeout`). When the budget expires, the scan terminates with exit code `0` (clean cutoff) OR exit code `1` (if an in-flight worker thread panics on `SendError` when sending matches during abort [Inference]). Stderr lines name a lower bound of in-flight entries (which may emit 0 path-form lines under default threads). For full empirical measurements across thread configurations, exit codes, and panic distributions, see the canonical table in Section 3.1.7. | https://github.com/VirusTotal/yara-x/blob/v1.23.0/cli/src/commands/scan.rs | - | **Derived from source reading** <br> **Observed (yr 1.23.0, 2026-11-07, 2026-11-13, 2026-11-17, 2026-11-20)** |
| **Rules Namespaces** | Rule compilation in `yr scan` fails with `error[E012]: duplicate rule '<id>'` if two rule files define identical rule identifiers without namespaces. Supplying namespaces via `<NAMESPACE>:<RULES_PATH>` isolates declarations and compiles cleanly. In `ndjson` output, the namespace key is omitted by default and emitted only when `-e` (`--print-namespace`) is passed (`"namespace":"ns1"`). In `--output-format json`, however, `-e` is ignored by `yr` 1.23.0 and no namespace key is emitted even when `-e` is passed (both matches emit identical `"rule":"<id>"` with no namespace field). | https://github.com/VirusTotal/yara-x/blob/v1.23.0/cli/src/commands/scan.rs | - | **Observed (yr 1.23.0, 2026-11-13)** |
| **Emulator VM Acceleration** | On x86_64 hosts, running ARM system images cannot use VM acceleration (WHPX). Dynamic binary translation distorts execution timing and resident memory measurements. | https://developer.android.com/studio/run/emulator-acceleration#system-image | "Warning: AVDs that use ARM or MIPS system images cannot use VM acceleration" | **Documented (official docs/page, cited)** |

---

### 3. Decisions on CLI Path and Alternatives Considered

#### Decision 1 (Decided by developer): Shell out to external `yr` binary (Option a)
- **Decision:** The JVM CLI shells out to the external `yr` binary.
- **Reason:** Avoids bundling native binaries or adding Rust/MSVC toolchain requirements to M2 CLI builds.
- **Path Resolution:** The CLI resolves `yr` via an explicit `--yr <path>` argument or system `PATH`.
- **Version Policy:** Minimum compatible version is 1.23.0 (the only probed version; Decided by developer, 2026-11-22; see Section 7 Question 5).
- **Test Isolation:** Default `./gradlew test` uses a fake `YaraScanner` implementation and never executes `yr`. Integration tests executing real `yr` live in a dedicated Gradle task `yaraIntegrationTest`, completely decoupled from default `test`.
- **Android Roadmap:** The Android Rust `cdylib` remains a spike for Milestone 4 / Milestone 6. Once built, a parity test suite will run the same synthetic fixtures through both execution paths.
- **Works on Windows?** Yes. Precompiled `yr.exe` is distributed via GitHub releases and winget (`VirusTotal.YARA-X`). No local compiler or build toolchain is required.
- **JAR Distribution Impact:** Zero KB added to `:cli` JAR.
- **Behavior on Malformed Input:**
  - *Invalid CLI flag:* Exits with code `2` (observed: `yr scan --nonexistent-flag-xyz` prints `error: unexpected argument ... found` to stderr).
  - *Malformed rule syntax:* Exits with code `1` (observed: prints `error[E001]: syntax error --> <file>:<line>:<col>` naming rule file and line).
  - *Directory containing one bad rule and one good rule:* Exits with code `1`, aborts compilation, and prints zero matches (observed).
  - *Missing scan target:* Logs `error: can't open ...: The system cannot find the file specified.` to stderr and exits with code `0` (observed).
  - *Locked target file (`FileShare.None`):* Logs `error: scanning "<path>": can not open ... (os error 32)` to stderr, continues scanning remaining files, outputs their matches, and exits with code `0` (observed).
- **Timeout and Memory Handling:** Whole-run timeout enforced via `yr scan -a <SECS>` plus JVM `Process.destroyForcibly()`. Memory limits require OS-level job objects on Windows.

#### Alternatives Considered:
- **Option (a2) — Bundle prebuilt `yr` binaries inside CLI jar:**
  - *Status:* Not chosen for M2; retained as a documented future alternative.
  - *Works on Windows?* Yes.
  - *JAR Distribution Impact:* Increases CLI JAR size by ~15–20 MB per supported OS platform (unverified footprint estimate).
  - *Tradeoffs:* Avoids external PATH setup, but requires build-time SHA-256 hash pinning, BSD-3-Clause notices, and unpacking binaries to temporary execution directories at runtime.
- **Option (b) — Embedded Rust dynamic library (`cdylib`) via JNI/UniFFI for CLI:**
  - *Status:* Not chosen for M2; deferred to M4/M6 spike for Android.
  - *Works on Windows?* Requires local toolchain: Microsoft C++ Build Tools (MSVC `link.exe` ~4–6 GB, unverified footprint estimate) and `rustup` (~1.5 GB, unverified footprint estimate).
  - *JAR Distribution Impact:* Increases JAR size by ~10–15 MB per desktop platform ABI (unverified footprint estimate).
  - *Tradeoffs:* Direct in-memory scanning without disk writes or process invocation, but significantly complicates JVM desktop developer setup and CI build pipelines.
- **Option (c) — Legacy `libyara` through NDK or `yara-java`:**
  - *Status:* Not chosen for M2.
  - *Works on Windows?* Requires C/C++ toolchain, CMake, and Android NDK.
  - *Tradeoffs:* Upstream legacy C YARA is in maintenance mode. Maintained community forks (`subreption/yara-java`) wrap legacy `libyara` 4.5.2, lacking YARA-X's native DEX module and modern tooling.
- **Option (d) — Minimal in-house pure-Kotlin matcher:**
  - *Status:* Documented alternative, no commitment; retained as an emergency pure-JVM fallback.
  - *Works on Windows?* Yes, 100% pure Kotlin/JVM with zero native code or external binaries.
  - *JAR Distribution Impact:* Negligible (<100 KB, unverified footprint estimate).
  - *Tradeoffs:* Zero native installation friction, but does not support full YARA syntax or DEX/ELF modules.

---

### 3.1 `yr` Process Integration (Option a)

This section presents implementation options for shelling out to `yr` (Option a) for developer review.

#### 1. Delivery of Bytes to `yr`
- **Option (i) Private Temporary Directory (Decided by developer, 2026-11-24):**
  - *Mechanism:* Extract each scan-eligible piece (DEX files, native `.so`, assets, and reconstructed `AndroidManifest.xml`) into a private temporary directory under synthetic, randomly generated names (e.g. `piece-0001.bin`, `piece-0002.bin`). Keep an in-memory map of `piece-xxxx.bin -> entryName`.
  - *Pros:* 100% resilient to archive path traversal attacks (Zip-Slip); completely isolates target entry names from the host filesystem; cross-platform across Windows and POSIX; directly compatible with `yr scan <RULES> <TEMP_DIR>`.
  - *Cons:* Incurs disk I/O overhead to write and delete temporary files.
  - *Windows Behavior:* Works natively using standard NTFS file APIs.
  - *Determinism:* Entry filenames are generated sequentially (`piece-0001.bin`), ensuring consistent path sorting.
  - *Failure Modes:* Disk space exhaustion; file lock contention from antivirus software.
- **Option (ii) Standard Input (Stdin):**
  - *Mechanism:* Attempting to stream entry bytes via standard input.
  - *Feasibility:* **Not supported by YARA-X for target contents.** Live empirical observation verified that `yr scan <rules> -` treats `-` as a literal filesystem path, failing with `error: can't open \`-\`: The system cannot find the file specified. (os error 2)`. Because `<[NAMESPACE:]RULES_PATH>...` accepts multiple values in Clap, options like `--scan-list` must precede positional rule arguments (`yr scan --scan-list <rules> -`). When `--scan-list` is passed before positional arguments, `yr` reads target file *paths* line-by-line from stdin and scans those files on disk (paths-not-contents). Raw archive entry byte streaming via stdin is not supported.
- **Option (iii) Named Pipes / FIFOs:**
  - *Mechanism:* Exposing extracted bytes via OS named pipes (Windows `\\.\pipe\...` or POSIX FIFOs).
  - *Pros:* Eliminates disk writes.
  - *Cons:* High complexity; Windows named pipe handling in standard JVM `ProcessBuilder` requires native JNI/JNA; `yr` file traversal expects regular filesystem entries.

##### Note on Mapping `yr` Output Paths on Windows
On Windows hosts, `yr scan` emits file paths using Windows path separators (observed: `<TEMP>\separ-yr-probe-...\fixtures\piece-0001.bin`). The mapping implementation in `:core` must:
1. Extract the file basename in a path-separator-agnostic manner (splitting on both `/` and `\`) to isolate `piece-0001.bin`.
2. Look up `piece-0001.bin` in the bidirectional in-memory map to retrieve the original APK archive entry name (e.g. `classes2.dex`).
3. Synthetic filenames use strictly lowercase ASCII characters (`piece-0001.bin`), guaranteeing that NTFS case-preservation and case-insensitivity do not produce lookup collisions or mismatches.

#### 2. Invocation Granularity
- **Option A: Batch Invocation per APK (Decided by developer, 2026-11-24):**
  - *Mechanism:* Extract all target entries to the temporary directory and execute a single `yr scan` command over the entire directory.
  - *Throughput & Fast Paths:* With 148 rules lacking filesize/header constraints against non-sparse random bytes, scan execution scales with file size:
    - *Hits fixture (72 B):* Median **37.5 ms** (min 35 ms, max 57 ms; `-p 1` median 33.5 ms), representing fixed process invocation and engine initialization overhead.
    - *Net incremental scaling:* 10 MB random file adds ~14.5 ms net scan time (52 ms total); 200 MB random file adds ~328.5 ms net scan time (366 ms total). Derivation: `(366 - 52) ms / (200 - 10) MB = 314 ms / 190 MB ≈ 1.65 ms/MB (~605 MB/s net scanning throughput)`; labeled as a two-point estimate on random data once fixed process launch overhead is amortized. Pseudo-random data is a best-case baseline for literal pattern scanning because the Aho-Corasick automaton rarely branches into candidate verification on pseudo-random byte streams.
    - *Fast-path per-pattern skip checks:* Upstream source code (`lib/src/compiler/rules.rs at v1.23.0`) implements per-pattern skip checks keyed by PatternId (filesize bounds and header constraints). Between v1.22.0 and v1.23.0, upstream `rules.rs` has git diff numstat 21/20 additions/deletions and hunk offsets summing to +1; lines 180–206 are identical in both tags. If a file does not satisfy the constraint for pattern `$a`, YARA-X skips evaluating `$a` on that file, saving pattern matching effort (it does not terminate traversal).
  - *Pros:* Only one JVM process spawn overhead per scan. Allows `yr` internal multi-threading (`-p`) to scan entries in parallel.
  - *Cons:* Requires temporary disk storage proportional to the uncompressed size of scan-eligible entries.
- **Option B: Per-Entry Invocation:**
  - *Mechanism:* Invoke `yr scan` separately for each individual extracted file.
  - *Pros:* Minimal disk usage (one file at a time); provides true per-file timeout and failure isolation without risking whole-run timeout aborts across other entries.
  - *Tradeoffs:* Benchmarking interleaved process spawn and full scan latency (30 alternating pairs, run 1 warm-up reported separately):
    - *Launch-only floor (`yr --version`):*
      - JDK 17 `ProcessBuilder`: Direct median **26.15 ms** (avg 30.55 ms, min 25.22 ms, max 105.74 ms; run 1 warm-up: 33.86 ms); WinGet shim median **29.30 ms** (avg 33.77 ms, min 28.01 ms, max 120.75 ms; run 1 warm-up: 30.94 ms).
      - .NET `System.Diagnostics.Process`: Direct median **14.27 ms** (avg 15.64 ms, min 13.81 ms, max 51.94 ms; run 1 warm-up: 21.20 ms); WinGet shim median **17.04 ms** (avg 17.13 ms, min 16.61 ms, max 18.88 ms; run 1 warm-up: 18.94 ms).
    - *Full per-entry scan call (`yr scan` 148 rules on 72 B file):*
      - JDK 17 `ProcessBuilder`: Direct median **37.80 ms** (avg 42.63 ms, min 36.63 ms, max 129.91 ms; run 1 warm-up: 39.60 ms); WinGet shim median **40.51 ms** (avg 44.20 ms, min 39.21 ms, max 115.56 ms; run 1 warm-up: 42.93 ms).
      - .NET `System.Diagnostics.Process`: Direct median **28.15 ms** (avg 56.50 ms, min 25.56 ms, max 137.45 ms; run 1 warm-up: 47.30 ms); WinGet shim median **31.76 ms** (avg 61.83 ms, min 28.56 ms, max 198.17 ms; run 1 warm-up: 48.29 ms).
    - *Totals across 50–100 entries:* In JDK 17 (the actual CLI runtime), per-entry scan invocation adds **~1.89–3.78 seconds** direct (50 * 37.80 ms ≈ 1.89 s; 100 * 37.80 ms ≈ 3.78 s using medians; ~2.13–4.26 s using direct average of 42.63 ms) or **~2.03–4.05 seconds** via WinGet shim (50 * 40.51 ms ≈ 2.03 s; 100 * 40.51 ms ≈ 4.05 s using medians; ~2.21–4.42 s using shim average of 44.20 ms). In .NET, totals are ~1.41–2.82 s direct. Benchmark harness notes: JDK 17 benchmark discarded stdout (`ProcessBuilder.Redirect.DISCARD`) to isolate process launch and scan execution from stream copy overhead. The 72 B benchmark rule bundle consisted of 148 synthetic rules declaring `condition: true` (`rule synth_001 { condition: true }` through `rule synth_148 { condition: true }`), where every rule matched the file (rather than 3 literal matches). Across 30 benchmark runs, exact counts of runs exceeding 70 ms were: JDK 17 direct: exactly 2 of 30 runs (Run 11: 129.91 ms, Run 20: 76.77 ms); JDK 17 shim: exactly 2 of 30 runs (Run 17: 115.56 ms, Run 23: 72.23 ms); .NET direct: exactly 11 of 30 runs (max 137.45 ms); .NET shim: exactly 9 of 30 runs (max 198.17 ms). While viable, batch invocation remains faster and enables multi-threaded parallel scanning.

#### 3. Rules Delivery: Text Rules vs Precompiled Binary (`-C`)
- **Option A: Text Rules (`.yar` / `.yara`) (Decided by developer, 2026-11-24):**
  - *Mechanism:* Pass source rule files or rule directories directly to `yr scan`.
  - *Pros:* Fully decoupled from engine binary format changes; updates to `yr` do not invalidate rule files. Compilation time on desktop CPUs for 148 rules is negligible: compilation time is **Median 30.95 ms** total process execution.
  - *Cons:* Minor per-scan CPU overhead due to rule parsing.
  - *Namespace Behavior & Rule Identifiers:* If multiple rule files declare an identically named rule (e.g. `dup`), `yr scan` aborts compilation with `error[E012]: duplicate rule 'dup'`. Passing explicit namespaces via `<NAMESPACE>:<RULES_PATH>` (e.g. `ns1:a.yar ns2:b.yar`) allows both rules to compile and scan. In `ndjson` output, passing `-e` (`--print-namespace`) emits `"namespace":"<ns>"` for each rule, allowing identically named rules to be distinguished. In `--output-format json`, however, `-e` is ignored by `yr` 1.23.0 and emits no namespace key (observed: both matches emit identical `"rule":"<id>"` with no namespace field). *Decided by developer, 2026-11-24:* Enforce globally unique rule identifiers across the entire rule bundle via a CI rule linter, rather than relying on namespaces. Namespaces remain an alternative, but require `ndjson` with `-e` and extending the domain match schema to preserve the namespace.
- **Option B: Precompiled Rules (`yr compile` -> `.yarc` via `-C`):**
  - *Mechanism:* Precompile rules to `.yarc` (observed default output file `output.yarc` from `yr compile`) and pass with `yr scan -C`. Flag `-C` is a CLI option.
  - *Cons:* Strongly couples rule bundle to the exact `yr` engine binary format. Claims that YARA-X embeds `const SERIALIZATION_VERSION: u32 = 8;` at tag v1.22.0 (`lib/src/compiler/rules.rs at v1.22.0, SERIALIZATION_VERSION`) are unverified: not re-checked by the developer, while v1.23.0 binary headers declare version `12` (observed in header bytes 8..11 [Observed]). A precompiled bundle produced by one version fails deserialization in another with `SerializationError::InvalidVersion` (unverified: not re-checked by the developer).

#### 4. Cleanup, Permissions, and Zip-Slip Safety
- **Cleanup Guarantee:** All extraction and scanning logic runs inside a JVM `try ... finally` block ensuring recursive deletion of the temporary directory via `java.nio.file.Files.walkFileTree`. In addition, register a JVM shutdown hook (`Runtime.getRuntime().addShutdownHook`) to clean up abandoned directories on unexpected JVM abort.
- **Location & Permissions:** Created under `java.io.tmpdir` with prefix `separ-yara-`. On POSIX systems, directory permissions are set strictly to `0700` (`rwx------`). On Windows, observed `icacls $env:TEMP` grants `(I)(OI)(CI)(F)` (Full Control inherited) to `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`, and current user (`<MACHINE>\<user>`).
- **Zip-Slip Defense:** Entry names from the APK are NEVER used as filesystem paths. Files are written solely using generated IDs (`piece-0001.bin`), preventing any directory traversal risk.

#### 5. Antivirus Interaction
- **Empirical Observation:** Microsoft Defender real-time protection was active during probe testing; 0 probe files were quarantined or locked (`Locked probe files count: 0`). When a probe file was held with `FileShare.None`, `yr scan` logged `os error 32` to stderr, continued scanning the remaining entries, printed their matches, and exited with code `0`.
- **Stderr-Only Failure Reporting for I/O vs Timeout Panics:** Per-file I/O failures in `yr scan` (locked files, missing files) exit with code `0` and appear exclusively on stderr with prefix `error: scanning "<path>": ...` or `error: can't open <path>: ...`. Parsers must key on that prefix and the trailing `(os error N)` code (e.g. `os error 32` for locked files, `os error 2` for missing files), rather than localized error message text which changes across Windows system display languages [Inference (only en-US observed)]. However, whole-run timeouts exit with code `0` (clean cutoff) OR exit code `1` (if an in-flight worker thread panics on `SendError` when sending matches during abort [Inference]).
- **Operational Risk on Live Payloads:** Writing unencrypted malware payloads to disk during real-world APK analysis may trigger antivirus quarantine or file locking.
- **Mitigation Options:**
  - *Option 1:* Provide a configurable temporary directory CLI option (`--temp-dir <dir>`), allowing analysts to designate an AV-excluded folder for Separ analysis.
  - *Option 2:* Graceful exception containment: catch OS file-access exceptions and map locked/missing files to an unscanned entries list (`UnscannedEntry`) without aborting the overall scan.

#### 6. Detection of Engine Availability and Version Verification
- **Availability Check:** Execute `yr --version` via `ProcessBuilder`. If the executable is not found on PATH or via `--yr`, catch `IOException` and mark the engine as unavailable.
- **Version Verification:** Parse stdout (observed format: `yara-x-cli 1.23.0`). Verify that the reported version meets or exceeds the minimum compatible version (1.23.0; Decided by developer, 2026-11-22; see Section 7 Question 5). If below the threshold, report engine incompatibility.

#### 7. Timeout and Process Limit Controls
- **Scan Timeout:** Flag `-a <SECS>` enforces a **whole-run timeout budget** across the entire scan walk (`cli/src/commands/scan.rs at v1.23.0 lines 349–357`: `if let Some(timeout) = timeout { if let Some(timeout) = timeout.checked_sub(elapsed_time) { scanner.set_timeout(timeout) } else { return Err(Error::from(ScanError::Timeout)) } }`). In addition, wrap the JVM process wait with a timeout (`process.waitFor(timeoutSeconds + gracePeriod, TimeUnit.SECONDS)`, where `gracePeriod` should scale with the largest entry). If the process hangs, execute `process.destroyForcibly()`. 

##### Canonical Timeout Observations across Empirical Measurements
The tables below are agent-run observations on one Windows 8-core host (`[Environment]::ProcessorCount = 8`, `yr` 1.23.0, 2026-11-20), not independently re-run.

**Table 1: 40 Heavy Files (870 B 'a' each) with `-a 2` across 6 Series (10 runs each, 2026-11-20):**

| Series | Rule Bundle | Threads | Output Mode | Runs | Exit Codes | Path-form Lines | Bare Lines | Panic Count | Panic Location | Files Completed | Elapsed Range |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A | Heavy only (`rules_h_only`) | 8 (default) | text | 10 | 0 (all 10) | 0 to 3 | 0 to 1 (5 runs had 1) | 0 | none | N/A (no sentinel) | 2043–2172 ms |
| B | Heavy only (`rules_h_only`) | 8 (default) | ndjson | 10 | 0 (all 10) | 1 to 4 | 0 | 0 | none | N/A (no sentinel) | 2033–2089 ms |
| C | Heavy + cheap + sentinel (`rules_h_c_s`) | 8 (default) | text | 10 | 0 (all 10) | 0 to 6 (1 run had 0) | 0 to 1 (1 run had 1) | 0 | none | 18 to 20 of 40 | 2044–2091 ms |
| D | Heavy + cheap + sentinel (`rules_h_c_s`) | 8 (default) | ndjson | 10 | 0 (7 runs), 1 (3 runs) | 1 to 4 | 0 | 3 (Runs 01, 08, 09) | `cli\src\commands\scan.rs:960:46` | 8 (on exit 1); 18 to 20 (on exit 0) | 1328–2070 ms |
| E | Heavy + cheap + sentinel (`rules_h_c_s`) | 4 (`-p 4`) | ndjson | 10 | 0 (all 10) | 1 to 3 | 0 | 0 | none | 12 of 40 (all 10) | 2026–2034 ms |
| F | Heavy + cheap + sentinel (`rules_h_c_s`) | 1 (`-p 1`) | ndjson | 10 | 0 (all 10) | 1 (all 10) | 0 | 0 | none | 3 of 40 (all 10) | 2026–2028 ms |

*(Historical note: Raw per-run data from earlier exploratory probes on 2026-11-07, 2026-11-13, and earlier 2026-11-17 runs were not retained in the canonical table above. Those earlier exploratory runs observed exit codes 0 and 1, elapsed ranges ~2000–2100 ms and 1061–2247 ms, and 0–8 stderr timeout lines. The canonical dataset above reflects fresh, fully recorded runs measured on 2026-11-20).*

**Table 2: Effective Budget and Scaling on Large Fixture (30 × 200 MB random files, 200 literal rules + sentinel, `-p 1`, 2026-11-20):**

| Configuration | Timeout (`-a`) | Runs | Exit Codes | Files Completed | Panic Count | Cutoff < N s | Elapsed Range (min / median / max) |
|---|---|---|---|---|---|---|---|
| Baseline | None | 5 | 0 (all 5) | 30 of 30 (all 5) | 0 | N/A | 7552 / 8446 / 8773 ms |
| Cutoff N=1 | `-a 1` | 15 | 0 (all 15) | 3 to 5 of 30 | 0 | 0 of 15 (0%) | 1058 / 1072 / 1317 ms |
| Cutoff N=2 | `-a 2` | 15 | 0 (all 15) | 7 of 30 (all 15) | 0 | 0 of 15 (0%) | 2051 / 2065 / 2071 ms |
| Cutoff N=3 | `-a 3` | 15 | 0 (all 15) | 10 to 11 of 30 | 0 | 0 of 15 (0%) | 3039 / 3058 / 3175 ms |

*(Table 2 Note: In the `-a 1` runs, completed file counts varied: 3 files completed at ~1.06 s (1058–1072 ms) and 5 files completed at ~1.31 s (up to 1317 ms). As an [Observed] fact, cutoff elapsed time can overshoot the nominal deadline by about one 200 MB file's scan time (~250 ms). That this occurs because the scanner checks the timeout deadline at file/entry granularity during traversal is an [Inference]).*

- **Observed Timeout Behavior & Exit Codes:** When `-a <SECS>` expires:
  1. *Traversal Halts upon Timeout Budget:* File tree traversal halts and `yr scan` terminates with exit code `0` (clean cutoff) OR exit code `1` (worker thread panic on `SendError`).
  2. *Early-Exit Correlation (Scoped per Series):*
     - In Series D with default 8 workers, NDJSON, heavy + cheap + sentinel: early termination (< 2000 ms: 1328–1668 ms) occurred in exactly 3 of 10 runs (Runs 01, 08, 09). In all 3 early runs, exit code was `1` and stderr logged a worker panic at `cli\src\commands\scan.rs:960:46`. The remaining 7 runs in Series D ran the full duration (2047–2070 ms), completed 18–20 files, and exited with code `0`.
     - In Series A, B, C, E, and F: zero runs exited early (all elapsed times >= 2026 ms), zero panics occurred (0 of 50 runs), and all 50 runs exited with code `0`. Across all 60 runs, zero runs exhibited exit code 1 with elapsed >= 2000 ms, and zero runs had incomplete files with exit code 0 and no timeout diagnostic text on stderr.
     - *Inference on Confounding Factors:* The heavy regex pattern (`/(a|aa|aaa|aaaa|aaaaa)+b/` on 870 `'a'` bytes) is uninterruptible during evaluation within PikeVM/automata regex execution [Inference], which may prolong thread execution until the regex match fails or reaches an engine check boundary.
  3. *Timeout constants verified in context.rs:* Upstream YARA-X (`lib/src/scanner/context.rs at v1.23.0`): defines `DEFAULT_SCAN_TIMEOUT = 315_360_000` (line 293), `fn set_timeout` (460), `cmp::min` with it (637), and `set_epoch_deadline` (651).
     - *Effective Budget Behavior [Observed]:* On the 30 × 200 MB random fixture under single-worker execution (`-p 1`, Table 2), cutoff elapsed times were strictly `>= N * 1000 ms` across all 45 timeout runs (0 of 45 runs had cutoff < N s). Cutoff occurred at 1058–1317 ms for `-a 1`, 2051–2071 ms for `-a 2`, and 3039–3175 ms for `-a 3`. That the engine has an internal heartbeat ticker and its phase alignment causes variation in elapsed cutoff is an [Inference], as the background ticker start phase is not directly isolated from process startup and thread initialization overhead.
     - *Decided by developer, 2026-11-24:* The evidence string for `yara-scan-timeout` should state `"within the time limit of about N seconds"` (not `"after N seconds"`), reflecting that the engine's internal 1-second ticker resolution enforces an approximate deadline [Inference]. Furthermore, the JVM-side process timeout (`process.waitFor`) grace period should scale with the largest entry (e.g. estimated scan duration of the largest archive entry) rather than using a fixed 1-second grace period, so the JVM host process does not prematurely kill `yr` while it is in the process of gracefully aborting traversal.
  4. *Mechanics of Exit Code 1 and Panic Locations:* When a whole-run timeout occurs, traversal aborts. If a concurrent worker thread completes matches on an in-flight file and attempts to send them after abort has begun, the send fails and the worker panics [Inference]:
     - In **NDJSON output mode**, the panic-site function is `cli/src/commands/scan.rs at v1.23.0, NdjsonOutputHandler::on_file_scanned` (line 960).
     - In **Text output mode**, the panic-site function is `cli/src/commands/scan.rs at v1.23.0, TextOutputHandler::on_file_scanned` (line 899). This line 899 panic is a historical 2026-11-13 text-mode observation; in fresh text-mode runs (Series A and C), zero panics occurred.
     - *Panic Distribution (Observed Facts):* Worker thread `SendError` panic and exit code 1 occurred strictly in Series D with NDJSON, default 8 workers, matching rules (3 of 10 runs, 30%). In all other 50 fresh runs (Series A, B, C, E, F) and Table 2 (single worker), zero panics occurred (0 of 50 runs, 0%) and all exited with code `0`. When no matches are produced during cutoff (Series A, B) or when concurrency is constrained (Series E with `-p 4`, Series F with `-p 1`), workers do not attempt concurrent sends during abort [Inference] and zero panics occur.
  5. *Diagnostic Formats on Stderr & Timeout Semantics [Inference]:* Stderr diagnostic outputs include:
     - Specific entry lines: `error: scanning "<path>": timeout`
     - Bare timeout lines: `error: timeout` (emitted without path context upon abort)
     - Rust worker panic text: `thread '<unnamed>' panicked at cli\src\commands\scan.rs:960:46: called Result::unwrap() on an Err value: "SendError(..)"` (or `scan.rs:899:49` in historical text mode)
     - Compiler warnings: `warning[slow_pattern]` and `warning[invariant_expr]`.
     - *Diagnostic Semantics [Inference]:* That bare `error: timeout` lines indicate a file was picked up by a worker after the whole-run budget was already exhausted (where `scan.rs` returns context-free `ScanError::Timeout`), whereas path-form `error: scanning "<path>": timeout` lines indicate interruption mid-file during scanning, is an [Inference]. Furthermore, that `-a <SECS>` is not a hard bound on large entries because deadline checks occur at periodic scanning checkpoints is an [Inference].
  6. *JSON Line Integrity:* Partial matches completed prior to cutoff are emitted to stdout as valid, parseable JSON lines (verified 0 invalid JSON lines across all benchmark runs).

- **Decided by developer, 2026-11-24: Disambiguating Exit Code 1:**
  Both rule compilation errors and timeout worker panics exit with code `1`. To prevent mis-mapping a timeout panic to `YaraRunResult.RulesRejected`, the runner must enforce strict diagnostic precedence:
  1. Inspect stderr for compiler error indicators (`error[E` prefix; note that compiler warnings also emit `-->`, so `-->` is not sufficient to indicate rejected rules) -> map to `YaraRunResult.RulesRejected(message, file, line)`. Compiler errors take strict precedence over subsequent timeout or panic signals.
  2. Else inspect stderr for timeout signals (`error: scanning "<path>": timeout`, bare `error: timeout`, or worker thread panic on `SendError`) or check whether completed entries are incomplete -> map to `YaraRunResult.Timeout(...)`, retaining partial matches parsed from stdout.
  3. Else (generic or unknown failure without compiler errors or timeout signals) -> map to `YaraRunResult.Failed(message, detail?)` (the runner may put exit-code text in `detail`; core types carry no process exit codes).

- **Decided by developer, 2026-11-24: Timeout Detection Options and Sentinel Rule:**
  - *Context:* When `yr scan -a <SECS>` times out under default threads, stderr may emit 0 path-form timeout lines, exit with code `0` or `1`, and complete only a subset of files. A pure wall-time heuristic (`elapsedMs >= timeoutSeconds * 1000`) is insufficient because early aborts occur due to heartbeat ticker jitter [Inference]. Furthermore, on clean files where no rules match, stdout emits 0 lines, so completed-entry count is unknowable without an entry marker.
  - *Options Considered:*
    - *Option 1 (Stderr signal heuristic with hedged wording):* If stderr contains timeout indicators (`error: scanning "<path>": timeout`, bare `error: timeout`, or worker thread panic on `SendError`), classify as a timeout with hedged wording ("Scan exceeded time limit; no entries named on stderr; partial matches retained").
      - *Tradeoff:* Catches timeouts with stderr signals in fast batch mode without per-entry spawn overhead; however, on clean files with 0 matches and 0 stderr lines, incomplete runs cannot be proven without an entry marker.
    - *Option 2 (Sentinel rule for deterministic entry counting):* Include a zero-overhead sentinel rule (`rule separ_sentinel { condition: true }`) in the rule bundle. Every file that completes scanning emits exactly one sentinel match JSON object to stdout.
      - The mapper in `:core` drops sentinel match lines from results (no Finding is produced, and sentinel matches are excluded from Decision 4 granularity/evidence).
      - The reserved identifier `separ_sentinel` is rejected by the CI rule linter if present in rule files.
      - The sentinel rule is injected at scan time as a separate rules path argument (`<rules_dir>` plus `<sentinel_rule_path>`).
      - The engine compiler note `rule separ_sentinel is always true` (`warning[invariant_expr]`) is expected and ignored by stderr parsing.
      - Empirically verified in the 20-run series (2026-11-17): the set of files with sentinel matches was 100% a subset of ground-truth files (no false entries emitted) and was strictly disjoint from the timed-out files reported on stderr (zero intersection between completed files and files named in `error: scanning "<path>": timeout`).
      - *Tradeoff:* Provides deterministic completion tracking even under silent timeouts; trades off one extra JSON line per completed file on stdout and an ignored engine compiler note.
    - *Option 3 (Per-entry invocation):* Invoke `yr scan` separately per archive entry with individual per-entry timeout (Option B).
      - *Tradeoff:* Provides unambiguous per-file timeout isolation and names the exact entry, but adds ~37.8 ms JDK process spawn cost per entry (~1.89–3.78 s for 50–100 entries).
    - *Option 4 (Hybrid):* Run batch scan first; if sentinel count indicates an incomplete run with unvisited entries, re-scan remaining entries individually.
      - *Tradeoff:* Highest detection fidelity, but increases pipeline and error handling complexity.
  - *Decided by developer, 2026-11-24:* Adopt Option 2 (sentinel rule `rule separ_sentinel { condition: true }`) for M2 to preserve fast batch scanning with deterministic completion tracking, using hedged uncertainty wording when `namedEntries` is empty.
- **Memory Caps (Platform Limit):** On Windows hosts, process memory cannot be capped from standard JVM `ProcessBuilder` without Windows Job Objects (`CreateJobObject`, `SetInformationJobObject` with `JobObjectExtendedLimitInformation`). *(Note: This constraint is a verified Windows platform characteristic; managing native job objects requires native code or external utilities).*

#### 8. Determinism and Multi-Threading
- **Thread Count (`-p`):** `yr scan` defaults to worker threads matching CPU cores. Multi-threaded scanning emits match lines in non-deterministic order (empirically observed: 10 distinct SHA-256 output hashes across 10 identical runs of 50 files).
- **Determinism Guarantee and `:core` Sort Key:** Separ `:core` must sort all raw matches deterministically prior to mapping into domain `Finding`s. The sort key in `:core` consists of:
  1. Rule identifier (`ruleId`)
  2. Archive entry relative path (`entryName`)
  3. Pattern match offset (`offset`)
  4. Pattern identifier (`identifier`)
  5. Pattern declaration order of `strings` within the rule
- **Empirical Proof:** Sorting `ndjson` lines produces exactly **1 identical SHA-256 hash** (`bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`) across all 10 runs, guaranteeing ADR 0016 byte-identical repeat runs for completed scans regardless of `-p`:
  - *Raw Hashes (10 runs, 10 distinct hashes):*
    - Run 1: `e6899f81a15b66fb3fa18959ce08cf96c25ceb32885e168fa1805b629b4a50e1`
    - Run 2: `a15dbf154433cfc042abb18268f41e82052513ba41aed43ababc605db1e8d7f3`
    - Run 3: `7b6d5c5fb5e8b931922a6b8b49292d2421ad77b38376e6d68afac596d26a8508`
    - Run 4: `6a1e69293a1778ef8b3fef2e22c53866f681dbb0ae47cd03a7497ed3947c88d5`
    - Run 5: `0ad994db1d8c6440da01b11e61be037aec4a7f902c40b3cef1dddef6d7ec0331`
    - Run 6: `74f504d2bfcf8f31326065ffae6c7b8a0db9fad42633c27a56be4d9e4302e61f`
    - Run 7: `8141902bcd487e841627164cc1c7fbe42ccc2221f4f2d604d5e4aac26b9df6e8`
    - Run 8: `7f43f75da0f4c88f0543023298c8bc03c12b0fc39086a72dbe970ae0b97a0b9c`
    - Run 9: `e11f7d816c58a3c88f533d2c79ffb8f09429d2f2aaf751fc962c78e740633ebf`
    - Run 10: `fe8c6959451c4024ac71502584d3beeb056c4f46a1565e5f274940579d7ee010`
  - *Sorted Hashes (10 runs, 10 identical hashes):*
    - Run 1: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 2: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 3: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 4: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 5: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 6: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 7: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 8: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 9: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
    - Run 10: `bcda966be049a6f76455e3304b3a6973d59b909a3be0e74a9a753ab1e69b69e6`
- **Scope Limitation:** Timeouts and partial process failures are **outside the determinism guarantee**. If a scan times out or is aborted partway through, the set of partial matches emitted depends on OS process scheduling and thread completion order; repeated timed-out runs cannot be guaranteed byte-identical.
- **Threading Options:**
  - *Option 1 (Decided by developer, 2026-11-24):* Allow default multi-threading for maximum scan throughput; rely on `:core` sorting for determinism.
  - *Option 2:* Pass `-p 1` to force single-threaded execution.

#### 9. Recording `yr` Version in Scan Reports
- **Option A (Preserve Schema):** Do not record the `yr` version in `ScanReport`. Keeps public JSON contract v1 unchanged.
- **Option B (Evidence Recording):** Record the detected `yr` version inside the `evidence` field of synthetic diagnostic findings (e.g. `yara-unavailable`).
- **Option C (New Report Field):** Add `yaraVersion: String?` to `ScanReport`. Requires a formal revision of the public JSON contract (ADR 0006/ADR 0016) and a dedicated ADR.

---

### 4. Proposed `YaraScanner` Interface Shape in `core/yara`

#### Decision 6 (Decided by developer): Scanner returns raw matches mapped by `:core`
- **Decision:** `YaraScanner.scan` returns raw matches (`RawYaraMatch`), and `:core` maps them to domain `Finding`s.
- **Reason:** Decouples the low-level bridge and process runner from Separ domain models and centralizes sanitization and UX formatting in `:core`.
- **Sanitization:** `:core` applies defaults, caps matched evidence, and passes matched strings through `EvidenceSanitizer`. In addition, any diagnostic text from `yr` stderr printed by the CLI passes through `EvidenceSanitizer` (ADR 0016).
- **Observed Output Shape in Option (a):**
  - Empirical probe settled the `strings` vs `patterns` naming: both `--output-format ndjson` and `--output-format json` strictly use the field name **`"strings"`** for matched patterns (not `"patterns"`).
  - In `ndjson`: each line emits a JSON object with top-level `path` (absolute path, e.g. `<TEMP_DIR>\\piece-0001.bin`) and `rules` (array of matched rules). Under each rule: `identifier` (rule name), `meta` (array of `[key, value]` pairs, preserving boolean, integer, and string types and retaining duplicate keys), `tags` (array of strings), and `strings` (array of matched patterns).
  - In `json`: top-level emits `version` (e.g. `"1.23.0"`) and `matches` (array of matches). Under each match: `rule` (rule name), `file` (scanned file path), `meta` (JSON object dictionary, where duplicate keys collapse into a JSON array), `tags` (array of strings), and `strings` (array of matched patterns).
  - In both formats: each element under `strings` contains `identifier` (string, e.g. `"$loader"`), `offset` (integer number, e.g. `0`), and `match` (string).
  - **Deterministic Match Encoding (Observed):** Empirical probe evaluated all 256 byte values (`0x00..0xFF`) with `-s=2000 --output-format ndjson`. YARA-X strictly follows Rust's `std::ascii::escape_default`:
    - Control characters: `0x09` -> `\t`, `0x0A` -> `\n`, `0x0D` -> `\r`.
    - Printable ASCII (`0x20..0x7E`): emitted literally, except `0x22` (`"` -> `\"`), `0x27` (`'` -> `\'`), and `0x5C` (`\` -> `\\`).
    - Control and non-ASCII bytes (`0x00..0x08`, `0x0B`, `0x0C`, `0x0E..0x1F`, `0x7F`, `0x80..0xFF`): encoded as `\xHH` with lowercase hex digits.
    - **No Ambiguity:** Because literal backslash (`\`, `0x5C`) is *always* escaped as `\\`, literal byte sequences like `5C 78 34 31` (ASCII `\x41`) serialize as `"\\\\x41"` (parsed JSON: `\\x41`), while byte `0x41` emits literal `"A"` and byte `0x01` emits `\x01`. An in-memory decoder in `:core` unambiguously and deterministically decodes all 256 byte values. Zero bytes were undetermined.
    - *Decided by developer, 2026-11-24:* Pass large `-s=N` (e.g. `-s=2000` or `-s=4096`; note that the `=` is required because `-s 50` is parsed by Clap as flag `-s` followed by positional argument `50`) to `yr scan` and perform preview capping deterministically in `:core` on decoded bytes first (e.g. at 120 or 256 characters), then escape and sanitize via `EvidenceSanitizer`, rather than relying on `yr`'s arbitrary text truncation marker (`... N more bytes`).
  - Truncation marker: matched patterns longer than 120 characters truncate by default with `" ... N more bytes"` (e.g. `"AAAAAAAAAAAAAAAA... ... 30 more bytes"`), unless extended with `-s=N`.
  - Condition-only rules: emit an empty array `"strings": []`.
  - Pattern length: **no** explicit `length` field exists in `strings` in either output format.

#### Interface Design Alternatives (Open Options, No Decision):

##### Alternative A: Batch Scan Returning Run-Level Outcome with Lazy Entry Streaming (Decided by developer, 2026-11-24)
`scan` consumes a lazy sequence of entry sources (`Sequence<YaraEntrySource>`), extracting each entry directly to a private temporary file on disk without buffering all uncompressed archive entries in JVM heap memory simultaneously. Runner executes `yr scan --output-format ndjson`. Returns a sealed run-level outcome (`YaraRunResult`) that carries both scan matches and an unscanned entries list (for entries affected by file locks, AV quarantine, or write errors). Public core types remain Android-neutral with no process exit codes:

```kotlin
package io.github.arshxm.separ.core.yara

import java.io.InputStream

interface YaraScanner {
    fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult
}

data class YaraEntrySource(
    val name: String,
    val openStream: () -> InputStream
)

sealed interface YaraRunResult {
    data class Completed(
        val matches: List<RawYaraMatch>,
        val unscannedEntries: List<UnscannedEntry> = emptyList()
    ) : YaraRunResult

    data class Unavailable(
        val reason: String
    ) : YaraRunResult

    data class IncompatibleVersion(
        val detectedVersion: String,
        val minimumVersion: String
    ) : YaraRunResult

    data class RulesRejected(
        val message: String,
        val file: String? = null,
        val line: Int? = null
    ) : YaraRunResult

    /**
     * Whole-run scan timeout occurred. Stderr timeout lines ([namedEntries]) are only a lower bound,
     * not the full in-flight set, and may be empty under multi-threaded execution or silent timeouts.
     * [requestedThreads] is null when using yr's default worker pool (derived from host CPU count);
     * only when explicitly requested as 1 ([requestedThreads] == 1) does a single named entry prove
     * that entry was the sole active file at cutoff.
     */
    data class Timeout(
        val elapsedSeconds: Int,
        val namedEntries: List<String>,
        val partialMatches: List<RawYaraMatch>,
        val requestedThreads: Int?
    ) : YaraRunResult

    data class Failed(
        val message: String,
        val detail: String? = null
    ) : YaraRunResult
}

data class UnscannedEntry(
    val entryName: String,
    val reason: String
)

data class RawYaraMatch(
    val ruleId: String,
    val entryName: String,
    val tags: List<String>,
    val meta: List<YaraMetaEntry>,
    val strings: List<RawPatternMatch>
)

data class YaraMetaEntry(
    val key: String,
    val value: YaraMetaValue
)

sealed interface YaraMetaValue {
    data class StringValue(val value: String) : YaraMetaValue
    data class IntValue(val value: Long) : YaraMetaValue
    data class FloatValue(val value: Double) : YaraMetaValue
    data class BoolValue(val value: Boolean) : YaraMetaValue
    data class BytesValue(val value: List<Int>) : YaraMetaValue
    data class Unknown(val raw: String) : YaraMetaValue
}

data class RawPatternMatch(
    val identifier: String,
    val offset: Long,
    val match: String
)
```

##### Observed `meta` Serialization in `ndjson`:
- `StringValue`: Standard JSON string `"..."`. Observed for plain ASCII strings with spaces (`"plain ASCII with spaces"`), as well as literal UTF-8 strings without escape sequences (e.g. French `"café"`, Persian `"سلام دنیا"` in UTF-8 without BOM).
- `IntValue`: Standard JSON integer; supports 64-bit signed integers (observed: `-42`, `9007199254740993`).
- `FloatValue`: JSON floating-point number (observed: `3.14`).
- `BoolValue`: JSON boolean (`true` / `false`).
- `BytesValue`: JSON array of integer byte values `[u8]` (e.g. `[104, 101, 108, 108, 111, 32, 34, 119, 111, 114, 108, 100, 34]`). In YARA-X, any string metadata value containing escape sequences (`\"`, `\n`, `\t`, `\\`, `\xHH`) is serialized as an integer byte array rather than a JSON string. String-typed domain fields (`title`, `explanation`, `reference`, `severity`, `confidence`) in `:core` decode byte arrays as UTF-8; invalid UTF-8 bytes (e.g. from `\xFF` escapes) are replacement-decoded (U+FFFD) and sanitized. Rule files with a UTF-8 BOM (`EF BB BF`) trigger compiler syntax error `error[E001]` at 1:1.
- `Unknown`: Fallback variant preserving raw JSON string if future engine versions introduce unexpected structures.

##### Alternative B: Per-Entry Scan with Separate Engine Status Query
`scan` is invoked iteratively per archive entry, returning an individual `EntryScanResult`. Engine availability and version are queried via a separate `engineStatus()` method. In JDK 17 ProcessBuilder, per-entry scan cost (148 rules, 72 B) is Median 37.80 ms direct / 40.51 ms shim, adding ~1.89–3.78 s for 50–100 files (in .NET: Median 28.15 ms direct, ~1.41–2.82 s). Launch-only floor is ~26.15 ms JDK / ~14.27 ms .NET.

```kotlin
package io.github.arshxm.separ.core.yara

interface YaraScanner {
    fun scan(entry: YaraEntrySource): EntryScanResult
    fun engineStatus(): YaraEngineStatus
}

sealed interface EntryScanResult {
    data class Success(
        val matches: List<RawYaraMatch>
    ) : EntryScanResult

    data class Skipped(
        val entryName: String,
        val reason: String
    ) : EntryScanResult

    data class TimedOut(
        val partialMatches: List<RawYaraMatch>
    ) : EntryScanResult

    data class Error(
        val message: String
    ) : EntryScanResult
}

data class YaraEngineStatus(
    val isAvailable: Boolean,
    val engineVersion: String?,
    val errorMessage: String?
)
```

*(Note: `getDisabledRules()` has been removed from all interface sketches. As noted in Section 2, claims that YARA-X `ScanError::Timeout` is a unit variant without fields are unverified: not re-checked by the developer, and neither YARA-X nor `yr scan` provides per-rule timeout attribution).*

#### Bad YARA Rule Handling:
- **Decided by developer, 2026-11-22 (Q4): Scanner Returns `RulesRejected`:**
  - When the scanner encounters a syntactically invalid or rejected YARA rule, `YaraScanner` returns `YaraRunResult.RulesRejected(message, file, line)`.
  - The CLI mapping for this outcome: exit code 1 naming rule file and line, matching ADR 0016 for invalid YAML rules; yr check in CI is the guard (Decided by developer, 2026-11-22; see Section 7 Question 4).
  - *CI Guard:* Running `yr check` in CI is the intended pre-release verification guard preventing broken rules from entering release bundles.
  - *Exit-Code Boundary:* Exit-code policy resides strictly in the `:cli` module, never in `:core`.
- **Alternative Considered: Skip Rule with Diagnostic Finding:**
  - Suppress the broken rule and emit an informational finding (`yara-rule-error`).
  - *Tradeoffs:* Conceals a broken detection rule behind a false "clean / no match" outcome, potentially missing real threats; requires per-rule validation before scanning, which `yr scan` cannot perform in a single pass without failing the entire run.

#### Decision 5 (Decided by developer): Reporting when YARA does not run & timeouts
- **Decision:** When the YARA engine is unavailable or disabled, the pipeline emits an informational heuristic finding without failing the scan.
- **Reason:** Preserves the public JSON contract v1 (ADR 0016) without schema alterations while transparently informing analysts that static pattern checks were omitted.
- **Unavailable Engine Finding:**
  - Draft ID: `yara-unavailable` (draft wording, unapproved)
  - `source = Source.HEURISTIC`, `severity = Severity.INFO`, `confidence = Confidence.MEDIUM` (engine absence is reliably determined at pipeline dispatch)
  - `location = ""` (empty string)
  - Draft Title: "YARA rules did not run"
  - Draft Explanation: "The pattern-matching engine was not available, so YARA rules were not checked. Results cover the manifest, signing and archive checks only."
  - Exit Code: Scan exits with code `0`. However, if an explicit `--yr <path>` is supplied by the user and fails to execute, the CLI exits with code `1`.
- **Scan Timeout Finding (Observed Behavior & Recommendations):**
  - Scanner does not throw on timeout; timeouts are emitted as findings.
  - Empirical observation verified that when `yr scan -a <SECS>` times out:
    1. Flag `-a <SECS>` enforces a whole-run timeout budget across the entire scan walk (`cli/src/commands/scan.rs at v1.23.0 lines 349–357`, `scanner.set_timeout`).
    2. Matches completed prior to the abort are printed to stdout as valid JSON.
    3. Diagnostic attribution on stderr provides only a lower bound of in-flight entries and may emit 0 path-form lines under default threads. (For the complete multi-series dataset and exact diagnostic counts across worker configurations, see the canonical table in Section 3.1.7).
    4. The process terminates with exit code `0` (clean cutoff) OR exit code `1` (worker thread `SendError` unwrap panic when concurrent matches are sent after abort).
  - **Decided by developer, 2026-11-24: Interrupted Entry Attribution:**
    - Parse stderr for `error: scanning "<path>": timeout`. Map `<path>` back to archive entry names into `namedEntries: List<String>`.
    - Attribution rules:
      - Set `location = "<interruptedEntryName>"` ONLY IF exactly one entry was named on stderr AND single-threaded execution was explicitly requested (`requestedThreads == 1` / `-p 1`) (**Observed (yr 1.23.0, 2026-11-13)**).
      - In all other cases (multiple entries named, zero entries named, or `requestedThreads != 1` including null / default threads where multiple workers execute concurrently and a single entry on stderr does not prove it was the only active file), set `location = ""` (empty string).
      - Evidence lists named entries prefixed with `"at least: ..."` (capped at 5 entries). If zero entries are named, evidence formats as `"Scan timed out within the time limit of about N seconds; no entries named on stderr; matches before timeout retained."`
    - Emit `yara-scan-timeout`:
      - Draft ID: `yara-scan-timeout` (draft wording, unapproved)
      - `source = Source.HEURISTIC`, `severity = Severity.INFO`, `confidence = Confidence.MEDIUM`
      - `location = "<interruptedEntryName>"` (if exactly 1 entry was named AND `requestedThreads == 1`; otherwise `""`)
      - Draft Title: "YARA scan timed out"
      - Draft Explanation: "The pattern-matching scan exceeded its allocated time limit and stopped while scanning. Subsequent archive entries may not have been scanned. This is a reason to look, not a conclusion."
      - Draft Evidence: `"Scan timed out within the time limit of about N seconds; at least: piece-xxxx.bin, ...; matches before timeout retained."` (if zero entries named: `"Scan timed out within the time limit of about N seconds; no entries named on stderr; matches before timeout retained."`)
    - Retain all matches completed prior to the timeout (observed: yr outputs them cleanly).
    - Decided by developer, 2026-11-24: The evidence wording states `"within the time limit of about N seconds"` (not `"after N seconds"`) because the internal 1-second ticker resolution enforces an approximate deadline [Inference], and the JVM runner must add a grace period >= 1 s to `process.waitFor` to avoid premature forced process termination.
  - **Alternatives with Tradeoffs (Open Options, No Decision):**
    - *Alternative 1 (Run-level finding with empty location):* Set `location = ""` for `yara-scan-timeout`. Tradeoff: avoids attributing a whole-run cumulative timeout to whichever entry happened to be active when the timer expired, but loses visibility into where the scan halted.
    - *Alternative 2 (Per-entry invocation with per-entry timeout):* Shell out to `yr scan` individually per entry (Option B). Tradeoff: provides true per-file timeout isolation at the scan spawn cost of Median 37.80 ms per entry in JDK 17 (~1.89–3.78 s overhead for 50–100 files; .NET: 28.15 ms / ~1.41–2.82 s).
  - *Note on DESIGN.md 7.9:* The UI list of auto-disabled rules cannot be populated until upstream YARA-X provides per-rule timeout attribution.

---

### 5. YARA Meta to Finding Mapping and Conventions

#### Decision 2 (Decided by developer): Mandatory `title` and `explanation` in rule metadata
- **Decision:** YARA rules contributed to Separ must define `title` and `explanation` in their `meta` block, in addition to fields specified in Context.md section 5 (`author`, `date`, `description`, `reference`, `hash`, `severity`, `confidence`).
- **Reason:** Guarantees that every finding carries an honest plain-language explanation and title conforming to Separ UX principles without engine-level synthesis.
- **Technical Description:** `description` remains a concise technical one-liner.
- **CI Rule Linter:** CI linting for YARA rules mirrors `RuleLintTest` (title under 60 characters, no forbidden buzzwords, suspicious rules end with "This is a reason to look, not a conclusion."). In addition, the rule linter rejects UTF-8 BOM in `.yar` / `.yara` files (observed compiler syntax error `error[E001]` at 1:1 expecting import statement or rule definition; rules must be UTF-8 without BOM).
- **Runtime Fallback:** If an unlinted rule lacks these fields at runtime, default safely to:
  - `title = rule.id`
  - `explanation = "This rule matched pattern indicators in the file, but no detailed explanation was provided with the rule definition. This is a reason to look, not a conclusion."` (draft wording, marked unapproved).

#### Decision 3 (Decided by developer): Match offsets formatted in `evidence`
- **Decision:** Pattern match offsets are formatted in `evidence` using `0x` followed by uppercase hex (e.g. `0x1A40`). `location` remains strictly the archive entry name (e.g. `classes2.dex`).
- **Reason:** Avoids mutating the `Finding.location` format and preserves ADR 0016 deterministic string sorting.
- **Roadmap Note:** Introducing a structured offset field requires a dedicated ADR and contract decision prior to Milestone 4 (evidence viewer).

#### Decision 4 (Decided by developer): Finding granularity and evidence capping
- **Decision:** Granularity is exactly one `Finding` per matching rule per archive entry.
- **Reason:** Prevents finding explosion while grouping related matched patterns for analyst triage.
- **Evidence Capping:** Evidence lists matched patterns, capped at the first 5 offsets per pattern, followed by `"and N more"` attached per pattern (draft, unapproved; proposed adjustable default).

#### Mapping Specification Table:

| `Finding` Field | Source in YARA Match | Formatting / Transformation Rule |
|---|---|---|
| `id` | Rule identifier | String identifier directly from rule declaration (e.g. `Android_Example_Loader`). |
| `title` | `meta.title` | Direct string value or UTF-8 decoded byte array (with replacement for invalid UTF-8). If missing or non-string/non-bytes (int/bool): fallback to `rule.id`. |
| `source` | Static | Always `Source.YARA` for rule matches; `Source.HEURISTIC` for engine diagnostics. |
| `severity` | `meta.severity` | Case-insensitive mapping from string or UTF-8 decoded byte array: `"info"` -> `Severity.INFO`, `"suspicious"` -> `Severity.SUSPICIOUS`, `"malicious"` -> `Severity.MALICIOUS`. If non-string/non-bytes or unrecognized: fallback to `Severity.INFO`. |
| `confidence` | `meta.confidence` | Case-insensitive mapping from string or UTF-8 decoded byte array: `"low"` -> `Confidence.LOW`, `"medium"` -> `Confidence.MEDIUM`, `"high"` -> `Confidence.HIGH`. If non-string/non-bytes or unrecognized: fallback to `Confidence.LOW`. |
| `location` | Target entry name | Archive entry relative path (e.g. `classes2.dex`, `lib/arm64-v8a/libpayload.so`). |
| `evidence` | `strings` | Formatted as `$id at 0xOFFSET: <preview>` (draft, unapproved) joined by `", "` between patterns (draft, unapproved). 0x-hex offsets are decided (Decision 3); capped at first 5 offsets per pattern (decided, Decision 4), then `"and N more"` attached per pattern (draft, unapproved). Matched string previews capped on decoded bytes first (120-character cap is draft, unapproved; 120 vs 256 options remain open) and sanitized via `EvidenceSanitizer`. Condition-only rules format as `"Rule matched on file conditions"`. Trailing space-delimited note `[Invalid severity/confidence in rule metadata; defaulted to INFO/LOW]` on invalid metadata (draft, unapproved). |
| `explanation` | `meta.explanation` | Direct string value or UTF-8 decoded byte array (with replacement for invalid UTF-8). If missing or non-string/non-bytes (int/bool): generic caution statement ending with "This is a reason to look, not a conclusion." |
| `references` | `meta.reference` | Populated as a list of strings from string values or UTF-8 decoded byte arrays. Supports single string, whitespace/comma-delimited list, or multiple duplicate `reference` meta entries (preserved in order). Non-string/non-bytes entries ignored. |

#### Invalid Metadata Handling (Options):
- **Option 1 (Default with Evidence Note - Reviewer recommendation (not a decision)):** If `severity` or `confidence` contains an unrecognized or non-string/non-bytes value at runtime, fall back safely to `Severity.INFO` and `Confidence.LOW`, and append a trailing space-delimited diagnostic note to `evidence`: `"[Invalid severity/confidence in rule metadata; defaulted to INFO/LOW]"` (draft, unapproved). If `title` or `explanation` is missing or non-string/non-bytes, fall back to safe defaults (`rule.id` and standard caution text).
- **Option 2 (Skip Rule with Finding):** Suppress the rule match and emit an informational finding notifying the analyst of corrupted rule metadata.

#### Evidence Length Capping (Options):
- Matched pattern string previews are capped on decoded bytes first, then escaped and sanitized via `EvidenceSanitizer.sanitizeSingleLine()`.
- **Option 1 (120 characters - draft, unapproved):** Cap matched pattern string previews at 120 characters, matching YARA-X's default `--print-strings` limit.
- **Option 2 (256 characters):** Cap matched pattern string previews at 256 characters to provide more context for long string matches.
- *(Note: The 120 vs 256 character preview cap options remain OPEN. The 120-character preview cap implemented in Step 2b is draft, unapproved).*

#### Synthetic Finding Definitions and Sort Order:
1. **`yara-unavailable`:**
   - `id`: `"yara-unavailable"`
   - `title`: `"YARA rules did not run"`
   - `source`: `Source.HEURISTIC`
   - `severity`: `Severity.INFO`
   - `confidence`: `Confidence.MEDIUM`
   - `location`: `""` (empty string)
   - `evidence`: `"YARA engine ('yr') was not found on PATH or via --yr"`
   - `explanation`: `"The pattern-matching engine was not available, so YARA rules were not checked. Results cover the manifest, signing and archive checks only."` (draft wording, unapproved)
   - `references`: `emptyList()`
   - *ADR 0016 Sort Order:* Under `Severity.INFO` and `Confidence.MEDIUM`, an empty location string `""` sorts before named entry paths, placing `yara-unavailable` predictably at the head of the INFO/MEDIUM finding block.
2. **`yara-scan-timeout`:**
   - `id`: `"yara-scan-timeout"`
   - `title`: `"YARA scan timed out"`
   - `source`: `Source.HEURISTIC`
   - `severity`: `Severity.INFO`
   - `confidence`: `Confidence.MEDIUM`
   - `location`: `"<interruptedEntryName>"` if exactly 1 entry was named on stderr AND `requestedThreads == 1` (`-p 1`); otherwise `""`
   - `evidence`: `"Scan timed out within the time limit of about N seconds; at least: piece-xxxx.bin, ...; matches before timeout retained."` (if zero entries named: `"Scan timed out within the time limit of about N seconds; no entries named on stderr; matches before timeout retained."`)
   - `explanation`: `"The pattern-matching scan exceeded its allocated time limit and stopped while scanning. Subsequent archive entries may not have been scanned. This is a reason to look, not a conclusion."` (draft wording, unapproved)
   - `references`: `emptyList()`
   - *ADR 0016 Sort Order:* Under `Severity.INFO` and `Confidence.MEDIUM`, findings sort by `location` then `id`. When `location` is populated with the single interrupted entry name under `-p 1` (e.g. `classes2.dex`), it groups alongside other findings for that entry; in all other cases (`""`), it sorts predictably at the head of the INFO/MEDIUM block.

#### Sample Rule with Full Metadata Convention:

```yara
rule Android_Example_Loader {
    meta:
        author = "Security Researcher"
        date = "2026-10-31"
        title = "Loads code at runtime"
        description = "Detects dynamic Dalvik class loading via DexClassLoader"
        explanation = "This file references DexClassLoader, which lets an app load and run code that was not part of the original install. Many legitimate apps do this (plugins, updates), and many loaders do it to hide a second stage. This is a reason to look, not a conclusion." // draft, unapproved
        reference = "https://attack.mitre.org/techniques/T1407/"
        hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // SHA-256 of empty byte array; placeholder, not a sample hash
        severity = "suspicious"
        confidence = "high"
    strings:
        $loader = "Ldalvik/system/DexClassLoader;" ascii
    condition:
        uint32(0) == 0x0A786564 and $loader
}
```
*(Reference verified: [MITRE ATT&CK T1407: Download New Code at Runtime](https://attack.mitre.org/techniques/T1407/), excerpt: "adversaries may download and execute dynamic code after installation").*

---

### 6. Spike Plan for the Next Step

#### Decision 7 (Decided by developer): Host-first build, physical arm64 device measurement
- **Decision:** The spike will compile and test the Rust `cdylib` on the Windows host first, and execute latency/memory benchmarks on a physical arm64 Android device provided by the developer.
- **Reason:** Ensures realistic timing and PSS memory metrics on target hardware without emulator translation distortions.

*(Note on Decision 8: Decision number 8 is not used in this ADR.)*

#### 6.1 Toolchain Prerequisites Checklist
The developer installs toolchain components after approving this ADR; the agent never runs installers.
- [ ] `rustup` with toolchain `stable-x86_64-pc-windows-msvc` (unverified footprint estimate: ~1.5 GB).
- [ ] Microsoft Visual C++ Build Tools (MSVC `link.exe`, Windows SDK) (unverified footprint estimate: ~4–6 GB).
- [ ] Android NDK r28 (unverified footprint estimate: ~3–4 GB).
- [ ] `cargo-ndk` cargo extension (unverified footprint estimate: ~15 MB).
- [ ] Rust Android targets (`aarch64-linux-android`, `x86_64-linux-android`) (unverified footprint estimate: ~300 MB each).
- [ ] Physical 64-bit ARM Android test device: to be provided by developer.

#### 6.2 Isolation Requirements
- A standalone top-level directory `spike/` will house the prototype crate and test harnesses.
- Excluding `spike/` from `settings.gradle.kts` guarantees that `./gradlew test` and `./gradlew build` ignore the directory.
- Additional isolation requirements:
  1. **`.gitignore` (Additive):** Ignore `spike/target/`, `spike/**/build/`, and native artifacts (`*.dll`, `*.so`).
  2. **Forbidden-Files Check:** `./gradlew checkForbiddenFiles` must verify `spike/` contains zero committed APK, DEX, or native `.so` binaries.
  3. **CI Safeguards:** GitHub Actions must not run `cargo` in the M1 JVM CI pipeline.

#### 6.3 Measurement Hardware
- **Android Emulator Limitation on Windows x86_64:** Per official Android documentation ([Configure hardware acceleration for the Android Emulator](https://developer.android.com/studio/run/emulator-acceleration#system-image), excerpt: *"Warning: AVDs that use ARM or MIPS system images cannot use VM acceleration"*), hardware acceleration (WHPX) requires host-to-guest architecture matching. Running an arm64 emulator image on an x86_64 Windows host relies on dynamic binary translation, which severely distorts CPU execution timing and resident memory measurements.
- **Physical Device Requirement:** A physical 64-bit ARM Android device (connected via ADB) is required for realistic execution timing and PSS memory measurement.

#### 6.4 Synthetic Fixture & Rule Bundle Strategy
- **No live malware:**
  - Synthetic DEX fixture: Programmatically generated valid DEX file (valid header, string pool, class defs, and dummy Dalvik bytecode) created in test code matching `$loader = "Ldalvik/system/DexClassLoader;"`.
  - Synthetic rule bundle: 148 synthetic rules (matching DESIGN.md section 12 bundle target) generated programmatically in test code with varying string lengths and conditions to evaluate realistic bundle parsing and scanning overhead.

#### 6.5 Cross-Architecture Serialization Check
- Compile synthetic rule bundle on host x86_64 into `.yarc` format, deserialize on arm64 target (and vice versa).
- Evaluate behavior both with and without `--features=pulley`.
- **WASM Rebuild and Profiling Invariants (Documented in `lib/src/compiler/rules.rs at v1.22.0, Rules::deserialize`, unverified: not re-checked by the developer):**
  - Deserialization rebuilds the WASM module from bytecode at load time (`wasm::runtime::Module::from_binary`) unless compiled with feature `native-code-serialization` (which is disabled by default in YARA-X) (unverified: not re-checked by the developer).
  - A rules-profiling mismatch fails deserialization with `SerializationError::InvalidWASM`: rules compiled with `rules-profiling` enabled cannot be deserialized by an engine without profiling enabled (and vice versa) (unverified: not re-checked by the developer).
- This is both a success criterion (validating that rule bundles can be compiled on CI and executed on mobile) and a stop condition if cross-architecture deserialization fails.

#### 6.6 Success Criteria & ABI Targets (All Thresholds Unverified Proposals Until Measured)

| Target Criterion | Measurable? | Meaningful? | Target Definition (All Thresholds Unverified Proposals Until Measured) |
|---|---|---|---|
| **arm64-v8a Binary & APK Footprint** | Yes | Yes | Unverified target proposal. Distinguishes: **< 10 MB compressed APK delta** vs **< 15 MB uncompressed stripped `.so` on disk**. Measured using `apktool` / `zipinfo`. |
| **Packaging Strategy Impact** | Yes | Yes | Universal APK (multiplying native library footprint across ABIs) vs per-ABI splits for GitHub releases. |
| **Scan Latency on Fixture** | Yes | Partially | Unverified target proposal. Disambiguates cold-start vs steady-state: <br>1. *Cold-start initialization* (load library + deserialize bundle + WASM module rebuild): **< 500 ms** (unverified target; includes measuring WASM compilation overhead from bytecode if `native-code-serialization` is disabled, claim unverified: not re-checked by the developer). <br>2. *Steady-state scan throughput* on 10 MB synthetic DEX: **< 100 ms** (>100 MB/s) (unverified target). Measured over 10 warm-up runs with `System.nanoTime()`. |
| **Peak Memory Usage** | Yes | Partially | Unverified target proposal. Disambiguates native RSS vs total process PSS: native RSS increase **< 50 MB** above baseline, and total Android process PSS **< 150 MB** (unverified target) measured via `dumpsys meminfo` on a physical arm64 device. |

#### 6.7 Stop Conditions (Triggering Fallback to Option a/a2 or d)
*(Note: Footprint and memory limits below are unverified proposals until measured).*
1. Stripped `arm64-v8a` binary size exceeds 15 MB uncompressed (unverified proposal until measured).
2. Cross-architecture serialized rule bundle fails to deserialize across x86_64 and arm64.
3. Cross-compilation via `cargo-ndk` requires patching YARA-X core crates.
4. Total process PSS exceeds 250 MB on mobile devices or triggers OOM kills (unverified proposal until measured).
5. Rust panics or memory faults cannot be trapped inside the bridge, leading to host process aborts.

---

### 7. Follow-up Steps, Extensions, Decisions on Decision 10 Questions, and Real Architectural Concerns

#### Decision 9 (Decided by developer): `manifest-malformed` wording & golden tests
- **Planned Wording Change:** Append `"This is a reason to look, not a conclusion."` to `manifest-malformed` explanation in `core`. (Planned change; no code edit in this docs step).
- **Follow-up Step ("wording golden tests"):**
  1. Update `manifest-malformed` explanation string in `ManifestParser.kt`.
  2. Replace substring assertions in `ManifestParserTest` with full-text assertions.
  3. Add exact full-text and location assertions for all 6 ADR 0015 extraction anomaly findings and `manifest-malformed`.
  4. Ensure finding locations (`location`) are covered in the golden test scope.

#### Decision 10 (Decided by developer): ADR 0016 CLI extension for `--yr`
- ADR 0017 adds the CLI option `--yr <path>` and an exit-1 failure case to ADR 0016, with zero alterations to existing CLI behavior:
  - If an explicit `--yr <path>` is supplied by the user and fails to execute (binary missing, permission denied, or unexecutable): CLI exits with code `1`.

#### Decisions on Questions from Decision 10 (Decided by developer):
1. **Rule Directory Interaction with `--rules <dir>`:**
   - *Option A:* `--rules <dir>` specifies a unified directory containing both YAML and YARA rule files.
   - *Option B:* Separate CLI flags: `--rules <dir>` for YAML rules (preserving ADR 0016) and a dedicated `--yara-rules <dir>` for YARA rules.
   - *Option C:* If bundled rules are embedded in the CLI jar, extract them to a temporary execution cache directory so `yr` can read them from disk.
   - *Decided by developer:* Option B. `--rules` stays YAML-only (ADR 0016 unchanged); new `--yara-rules <dir>` for YARA rules (Option C is not applicable while no rules are bundled).
   - Decided by developer, 2026-11-22.
2. **Bundled YARA Rules in M2 CLI JAR:**
   - *Option A:* Ship an initial curated set of Android YARA rules in the M2 CLI jar resources.
   - *Option B:* Ship zero bundled YARA rules in the M2 jar, relying strictly on `--yara-rules <dir>` and synthetic test fixtures until rule licensing is decided in M3.
   - *Decided by developer:* Option B. Zero bundled YARA rules in the M2 CLI jar; synthetic fixtures only; rule license undecided until M3.
   - Decided by developer, 2026-11-22.
3. **Behavior When Explicit `--yr <path>` Does Not Exist:**
   - *Option A:* Treat as a runtime execution failure: exit code `1` (consistent with an unreadable rule directory or unreadable APK).
   - *Option B:* Treat as a command-line usage error: exit code `2` (consistent with unrecognized flags or invalid flag arguments).
   - *Decided by developer:* Option A. Explicit `--yr <path>` that does not exist: exit 1 (consistent with Decision 10).
   - Decided by developer, 2026-11-22.
4. **Bad YARA Rule Handling:**
   - *Option A:* CLI maps `YaraRunResult.RulesRejected` to exit code `1`, printing diagnostic text to stderr naming the broken rule file and line number (matching ADR 0016 for invalid YAML rules).
   - *Option B:* Skip the broken rule and emit a diagnostic finding (`yara-rule-error`), continuing scan of remaining rules. (Tradeoff: conceals broken detection rules and risks missing real threats).
   - *Decided by developer:* Option A. `YaraRunResult.RulesRejected`: exit 1, stderr names rule file and line; `yr check` in CI is the guard (observed `yr` aborts whole run on one bad rule).
   - Decided by developer, 2026-11-22.
5. **Minimum Compatible Version Policy:**
   - *Option A:* Keep `v1.22.0`, labeled unverified (since host has `1.23.0` installed and `1.22.0` was not re-probed).
   - *Option B:* Raise minimum compatible version to `v1.23.0`, matching the verified WinGet package and empirically tested binary on the host.
   - *Option C:* Developer installs `v1.22.0` on host and it is re-probed.
   - *Decided by developer:* Option B. Minimum `yr` version 1.23.0 (the only probed version).
   - Decided by developer, 2026-11-22.

- **Decided by developer on `yara-unavailable` gating:** Emitted only when `--yara-rules` is supplied and `yr` cannot run. With no `--yara-rules` the YARA stage does not run and emits no finding (ADR 0016 golden JSON unchanged). Confirmed by developer.
  - Decided by developer, 2026-11-22.

#### Real Architectural Concerns and Tradeoffs

Rather than an uncritical checklist, the following genuine architectural tensions and operational risks are identified:

1. **Throughput, Fast Paths, and Process Spawning Latency:**
   - *Measurement Notes:* PowerShell 5.1 `Start-Process -Wait` adds ~1 s per call due to internal polling; timings reported in this ADR use `System.Diagnostics.Process` / JDK `ProcessBuilder` with high-resolution timers.
   - *Throughput with Unconstrained Rules:* With 148 rules lacking filesize/header constraints against non-sparse random bytes, scan execution scales with file size:
     - Hits fixture (72 B): Median **37.5 ms** (min 35 ms, max 57 ms; `-p 1` median 33.5 ms), representing fixed process invocation and engine initialization overhead.
     - Net incremental scaling: 10 MB random file adds ~14.5 ms net scan time (52 ms total); 200 MB random file adds ~328.5 ms net scan time (366 ms total). Derivation: `(366 - 52) ms / (200 - 10) MB = 314 ms / 190 MB ≈ 1.65 ms/MB (~605 MB/s net scanning throughput)`; labeled as a two-point estimate on random data once fixed process launch overhead is amortized. Pseudo-random data is a best-case baseline for literal pattern scanning because the Aho-Corasick automaton rarely branches into candidate verification on pseudo-random byte streams.
   - *Fast-Path Filters:* Upstream source inspection (`lib/src/compiler/rules.rs at v1.23.0`) implements per-pattern skip checks keyed by PatternId (filesize bounds and header constraints). Between v1.22.0 and v1.23.0, upstream `rules.rs` has git diff numstat 21/20 additions/deletions and hunk offsets summing to +1; lines 180–206 are identical in both tags. The corresponding getter functions expose these mappings for rule analysis. These are per-pattern skip checks mapped per `PatternId`: if a file does not satisfy the constraint for pattern `$a`, YARA-X skips evaluating `$a` on that file, saving pattern matching effort (it does not terminate traversal).
   - *Slow-Pattern Evaluation (Empirical, 2026-11-20):* The compiler warning `warning[slow_pattern]` was evaluated on a 200 MB random file (5 runs each, `yr` 1.23.0) comparing regex `/[a-zA-Z0-9]{16,32}/` against a literal string:
     - Regex rule emitted compiler warning:
       ```
       warning[slow_pattern]: slow pattern
        --> rule_slow_regex.yar:3:9
         |
       3 |         $re = /[a-zA-Z0-9]{16,32}/
         |         -------------------------- this pattern may slow down the scan
       ```
     - Timings (5 runs): Regex scanned at median **1700 ms** (min 1655 ms, max 1779 ms, ~118 MB/s), whereas the literal string scanned at median **166 ms** (min 149 ms, max 380 ms, ~1200 MB/s)—a 924% (~10x) scan duration increase on a 200 MB random-byte file. The compiler warning accurately flags patterns that degrade scan throughput.
   - *Process Spawn and Scan Latency:* Interleaved execution benchmark (30 alternating pairs, run 1 warm-up reported separately):
     - *Launch-only floor (`yr --version`):*
       - JDK 17 `ProcessBuilder`: Direct median **26.15 ms** (avg 30.55 ms, min 25.22 ms, max 105.74 ms; run 1 warm-up: 33.86 ms); WinGet shim median **29.30 ms** (avg 33.77 ms, min 28.01 ms, max 120.75 ms; run 1 warm-up: 30.94 ms).
       - .NET `System.Diagnostics.Process`: Direct median **14.27 ms** (avg 15.64 ms, min 13.81 ms, max 51.94 ms; run 1 warm-up: 21.20 ms); WinGet shim median **17.04 ms** (avg 17.13 ms, min 16.61 ms, max 18.88 ms; run 1 warm-up: 18.94 ms).
     - *Full per-entry scan call (`yr scan` 148 rules on 72 B file):*
       - JDK 17 `ProcessBuilder`: Direct median **37.80 ms** (avg 42.63 ms, min 36.63 ms, max 129.91 ms; run 1 warm-up: 39.60 ms); WinGet shim median **40.51 ms** (avg 44.20 ms, min 39.21 ms, max 115.56 ms; run 1 warm-up: 42.93 ms).
       - .NET `System.Diagnostics.Process`: Direct median **28.15 ms** (avg 56.50 ms, min 25.56 ms, max 137.45 ms; run 1 warm-up: 47.30 ms); WinGet shim median **31.76 ms** (avg 61.83 ms, min 28.56 ms, max 198.17 ms; run 1 warm-up: 48.29 ms).
     - *Totals across 50–100 entries:* In JDK 17, per-entry scan invocation adds **~1.89–3.78 seconds** direct (50 * 37.80 ms ≈ 1.89 s; 100 * 37.80 ms ≈ 3.78 s using medians; ~2.13–4.26 s using direct average of 42.63 ms) or **~2.03–4.05 seconds** via WinGet shim (50 * 40.51 ms ≈ 2.03 s; 100 * 40.51 ms ≈ 4.05 s using medians; ~2.21–4.42 s using shim average of 44.20 ms). In .NET, totals are ~1.41–2.82 s direct. Benchmark harness notes: JDK 17 benchmark discarded stdout (`ProcessBuilder.Redirect.DISCARD`) to isolate process launch and scan execution from stream copy overhead. The 72 B benchmark rule bundle consisted of 148 synthetic rules declaring `condition: true` (`rule synth_001 { condition: true }` through `rule synth_148 { condition: true }`), where every rule matched the file (rather than 3 literal matches). Across 30 benchmark runs, exact counts of runs exceeding 70 ms were: JDK 17 direct: exactly 2 of 30 runs (Run 11: 129.91 ms, Run 20: 76.77 ms); JDK 17 shim: exactly 2 of 30 runs (Run 17: 115.56 ms, Run 23: 72.23 ms); .NET direct: exactly 11 of 30 runs (max 137.45 ms); .NET shim: exactly 9 of 30 runs (max 198.17 ms). While viable, batch invocation remains faster and enables multi-threaded parallel scanning.
2. **Timeout Behavior, Failure Reporting, and Match Encoding:**
   - *Timeout Enforcement & Exit Codes:* Flag `-a <SECS>` enforces a **whole-run timeout budget** across the entire scan walk (`cli/src/commands/scan.rs at v1.23.0 lines 349–357`, `scanner.set_timeout`). When the budget expires, traversal terminates with exit code `0` (clean cutoff) OR exit code `1` (if an in-flight worker thread panics on `SendError` when sending matches during abort [Inference] at `cli/src/commands/scan.rs at v1.23.0, NdjsonOutputHandler::on_file_scanned` line 960 in NDJSON mode, or historical line 899 in `TextOutputHandler::on_file_scanned` in text mode). If rules produce no matches during cutoff, workers never send match info [Inference] and exit cleanly with code `0`.
   - *Timeout Diagnostic Semantics & Engine Bounds [Inference]:* That bare `error: timeout` lines mean a file was picked up after the whole-run budget expired (where `scan.rs` returns context-free `ScanError::Timeout`), while path-form lines mean a file was interrupted mid-scan, is an [Inference]. That `-a <SECS>` is not a hard bound on large entries because the deadline is only checked at periodic scan checkpoints is an [Inference]. *Decided by developer, 2026-11-24:* JVM process grace period should scale with the largest archive entry rather than a fixed 1 s.
   - *Attribution Datasets across Thread Configurations:* Stderr diagnostic attribution provides only a lower bound of in-flight entries and may emit 0 path-form lines under default threads. (For the complete multi-series dataset across thread configurations, see the canonical table in Section 3.1.7).
   - *Scoped Early-Exit Correlation:* In fresh 60-run empirical measurements (Table 1), early cutoff (< 2000 ms: 1328–1668 ms) occurred strictly in Series D [3 of 10 runs, 30%], and all 3 early runs exhibited exit code 1 with worker panics at `scan.rs:960:46`. Across Series A, B, C, E, and F across 50 runs, zero runs exited early, zero panics occurred (0%), and all 50 runs completed with exit code 0. That the heavy regex fixture is uninterruptible during evaluation within PikeVM/automata execution is an [Inference].
   - *Consequence & Failure Distinction:* Per-file I/O failures (locked files `os error 32`, missing files `os error 2`) exit with code `0` and appear exclusively on stderr as `error: scanning "<path>": ...` or `error: can't open <path>: ...`. Whole-run timeouts, however, exit with code `0` or code `1` (on worker panic).
   - *Parsing Invariants:*
     - Parsers must key strictly on the `error: scanning "<path>":` prefix and trailing `(os error N)` codes for I/O errors.
     - Parsers must recognize both `error: scanning "<path>": timeout` and bare `error: timeout` lines, as well as worker `SendError` panic diagnostics.
     - Partial stdout lines up to the abort are valid JSON objects (0 invalid JSON lines across all benchmark runs) and must be retained.
   - *Decided by developer, 2026-11-24 on Disambiguating Exit Code 1:* Both rule compilation errors and timeout worker panics exit with code `1`. To prevent mis-mapping a timeout panic to `YaraRunResult.RulesRejected`, the runner must enforce strict diagnostic precedence:
     1. Inspect stderr for compiler error indicators (`error[E` prefix; note that compiler warnings also emit `-->`, so `-->` is not sufficient to indicate rejected rules) -> map to `YaraRunResult.RulesRejected(message, file, line)`. Compiler errors take strict precedence over subsequent timeout or panic signals.
     2. Else inspect stderr for timeout signals (`error: scanning "<path>": timeout`, bare `error: timeout`, or worker thread panic on `SendError`) or check whether completed entries are incomplete -> map to `YaraRunResult.Timeout(...)`, retaining partial matches parsed from stdout.
     3. Else (generic or unknown failure without compiler errors or timeout signals) -> map to `YaraRunResult.Failed(message, detail?)` (the runner may put exit-code text in `detail`; core types carry no process exit codes).
   - *Match Decoding and Capping:* YARA-X serializes string matches using Rust's `std::ascii::escape_default`. Because literal backslash is always escaped as `\\`, there is zero ambiguity between raw bytes and escaped sequences; an in-memory decoder in `:core` deterministically decodes all 256 byte values. *Decided by developer, 2026-11-24:* Pass large `-s=N` (e.g. `-s=2000` or `-s=4096`; note that the `=` is required because `-s 50` is parsed by Clap as flag `-s` followed by positional argument `50`) to `yr scan` and perform preview capping deterministically in `:core` on decoded bytes first (at 120 or 256 characters), then escape and sanitize via `EvidenceSanitizer`, rather than relying on `yr`'s arbitrary text truncation marker (`... N more bytes`).
3. **WASM Module Rebuild at Deserialization (Cold-Start Latency) (unverified: not re-checked by the developer):**
   - *Concern:* Upstream source reading (`lib/src/compiler/rules.rs at v1.23.0, Rules::deserialize`, unverified: not re-checked by the developer) claims that deserializing a precompiled rule bundle (`.yarc`) rebuilds the Cranelift/WASM module from raw bytecode at load time (`wasm::runtime::Module::from_binary`) unless compiled with feature `native-code-serialization` (disabled by default in upstream YARA-X) (unverified: not re-checked by the developer).
   - *Impact:* Precompiling rules avoids textual parsing and AST validation, but does not bypass bytecode-to-machine-code compilation on the target device. Mobile cold-start benchmarking in Milestone 4 must measure both deserialization time and WASM build time. Furthermore, claims that a `rules-profiling` mismatch between compiler and engine triggers `SerializationError::InvalidWASM` and rejects the bundle are unverified: not re-checked by the developer.
4. **Engine Version Drift and Binary Serialization Incompatibility:**
   - *Concern:* Precompiled binary rule bundles (`.yarc`) are tightly coupled to the exact engine version. Claims that YARA-X embedded `const SERIALIZATION_VERSION: u32 = 8;` at tag v1.22.0 (`lib/src/compiler/rules.rs at v1.22.0, SERIALIZATION_VERSION`) and incremented in v1.23.0 source are unverified: not re-checked by the developer, whereas header version `12` in binary `.yarc` is [Observed] in header bytes 8..11.
   - *Tradeoff:* Shipping precompiled `.yarc` bundles for CLI integration introduces immediate failure (`SerializationError::InvalidVersion`, unverified: not re-checked by the developer) whenever the user's host `yr` binary updates. Using text rules (`.yar` / `.yara`) for desktop CLI execution completely eliminates version coupling with negligible parsing overhead (~31 ms total process execution).
5. **Antivirus Interference and File Locking (Windows Defender):**
   - *Concern:* On Windows hosts, real-time endpoint protection (Windows Defender / Microsoft Defender for Endpoint) monitors user temp directories. During empirical probing with Defender active, 0 synthetic probe files were quarantined or locked. However, when Separ extracts real malware pieces or suspicious payloads into cleartext temporary files, antivirus scanners may quarantine, lock, or delete the files asynchronously.
   - *Consequence:* `yr scan` or JVM file deletion in `finally` may fail with `AccessDeniedException` or file-not-found errors. Mitigated by `--temp-dir` configuration and graceful exception containment in `:core` (mapping locked entries to `unscannedEntries`).

#### Unverified Items Pending Implementation Measurement:
The following items remain unverified engineering proposals or platform limits pending physical target measurement:
1. *Mobile compilation overhead:* On-device rule compilation CPU, memory, and battery overhead remain an unverified engineering rationale until measured on physical Android hardware in Milestone 4.
2. *Native binary memory footprint on Android:* Memory targets (< 50 MB native RSS increase, < 150 MB total process PSS) are unverified design targets until profiled via `dumpsys meminfo` on a physical 64-bit ARM device.
3. *Multi-threaded scheduling variations:* Thread scheduling differences across POSIX / Linux / macOS hosts under default worker counts remain unmeasured; only Windows 8-core host behavior was empirically verified.
4. *Windows memory limits:* Process memory limits cannot be capped via standard JVM `ProcessBuilder` without Windows Job Objects (`CreateJobObject`).

#### Agent Observations (Agent opinion, not a decision):
- **16 KB Page Alignment Scope:** Per official Android Developer Documentation ([Support 16 KB page sizes](https://developer.android.com/guide/practices/page-sizes)): *"Beginning with Android 15, Android supports devices that are configured to use a page size of 16 KB."* Native libraries in apps targeting Android 15 (API 35) or running on 16 KB devices must have ELF segments aligned to 16 KB. NDK r28 and higher compiles with 16 KB alignment by default. NDK r27 can compile with 16 KB alignment using `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384`. NDK r26 and earlier default to 4 KB alignment.
- **Panic Containment Boundary:** Per official Rust Documentation ([`std::panic::catch_unwind`](https://doc.rust-lang.org/std/panic/fn.catch_unwind.html)): *"It is currently undefined behavior to unwind from Rust code into foreign code"*. `catch_unwind` only catches unwinding panics. The panic strategy is configured in `Cargo.toml` under `[profile.release]` via `panic = "unwind"` (the default). If `panic = "abort"` is set, or if fatal process faults (stack overflow, segmentation faults, out-of-memory aborts) occur, `catch_unwind` does not catch them and the host process terminates immediately.
- **DEX Module Incompatibility:** Per official YARA-X Documentation ([DEX module documentation](https://github.com/VirusTotal/yara-x/blob/main/site/content/docs/modules/dex.md)): *"This module has been designed from scratch and is not compatible with the original YARA dex module."* Legacy third-party community rules cannot be imported without syntax rewriting.

#### Implementation notes (Step 2c-1)
- **Deviations from decided ADR 0017 items:** None.
- **Single-pass `YrMatchDecoder` in NDJSON parser (Decided by developer, 2026-11-28):** `YrNdjsonParser` JSON-decodes `strings[*].match` and calls `YrMatchDecoder.decodeText` once so `RawPatternMatch.match` holds decoded UTF-8 text; `YaraFindingMapper` uses `m.match` directly without a second `YrMatchDecoder` decode pass (avoiding double-decoding of literal `\xHH` text).
- **JVM `waitFor` grace period heuristic (Decided by developer, 2026-11-28):** `grace = max(2, 1 + ceil(largestPieceBytes / 50 MiB))` seconds (`GRACE_BYTES_PER_SECOND = 50 MiB`, `MIN_GRACE_SECONDS = 2`, unverified heuristic). When `timeoutSeconds == null`, `-a` is omitted and no JVM-side timeout kill is applied (`waitFor()` waits for completion).
- **Timeout vs `Failed` semantics without `-a` (Decided by developer, 2026-11-28):** `YaraRunResult.Timeout.elapsedSeconds` holds the configured `timeoutSeconds` limit. `Timeout` is returned only when `timeoutSeconds != null` and stderr timeout signals, JVM-side kill after grace, or missing sentinels (excluding `UnscannedEntry` pieces) occur; when `timeoutSeconds == null` and the run is incomplete or stderr contains timeout signals, `YaraRunResult.Failed` is returned with the unfinished piece count in `detail`.

#### Implementation notes (Step 2c-2)
- **R1 — Optional `yaraScanner` on `ScanPipeline` (Decided by developer, 2026-11-28):** `ScanPipeline.scan` accepts `yaraScanner: YaraScanner? = null`; when `null`, `ScanStage.YARA` does not run and output remains byte-identical to M1/Step 2a.
- **R2 — Transient `yaraOutcome` on `ScanReport` (Decided by developer, 2026-11-28):** Added `@Transient val yaraOutcome: YaraRunResult? = null` to `ScanReport` so `IncompatibleVersion`, `RulesRejected`, and `Failed` reach `:cli` without throwing or changing the ADR 0016 JSON contract.
- **R3 — No `-a` timeout or `-p` thread flag in CLI (Decided by developer, 2026-11-28):** `SeparCli` constructs `YrScannerConfig` with `timeoutSeconds = null` and `requestedThreads = null`; `ScanPipeline` still handles `YaraRunResult.Timeout` for callers that configure a timeout limit.
- **R4 — Lazy YARA piece selection (Decided by developer, 2026-11-28):** `ScanPipeline` lazily exposes `classes*.dex`, `lib/*/*.so`, `assets/*`, and synthesized `AndroidManifest.xml` from `ExtractedArchive.entries` without re-opening the APK.
- **Known gap — `unscannedEntries` count not yet surfaced:** `YaraRunResult.Completed.unscannedEntries` is ignored in `ScanPipeline` (0 findings emitted for skipped/locked YARA pieces; `unscannedEntries` count is not surfaced in `ScanReport` or CLI text output in Step 2c-2).
- **CLI pre-flight check for explicit `--yr <path>`:** When `--yr` is supplied, `SeparCli` checks `exists() && isFile && canExecute()` before building `YrProcessScanner` (and also exits 1 if `Unavailable` is returned at runtime), ensuring missing `--yr` paths exit 1 without spawning a process.
- Correction found by yaraIntegrationTest: the Step 2c-1 command shape omitted `-m`, so yr emitted no rule metadata and the mapper fell back to INFO/LOW (Decided by developer, 2026-11-28). Fix: `-m` added to the scan command; unit test added.
- CLI stdout sanitization (Decided by developer, 2026-11-28): the CLI wraps JSON, text and help output in EvidenceSanitizer. Valid JSON output is unchanged because the sanitizer only escapes control and bidi characters; SeparCliTest verifies that no raw ESC or bidi characters reach JSON stdout and that the output still parses as JSON with YARA title and location decoded back to the input strings and evidence holding escaped \u202e and \u001b without raw characters.
- **Known gap (open item, not a decision):** YaraFindingMapper forwards rule title and location without sanitization in :core (ADR 0015 sanitizes locations for archive findings). The CLI wrapper covers stdout, but the Android UI (M4) will not go through it. Decide before M4 whether to sanitize in :core.

#### Implementation notes (Step 2d-1)
- **Crate name and stub symbol (Reviewer recommendation (not a decision)):** Created `spike/Cargo.toml` for crate `separ_yara_spike` (`edition = "2021"`, `crate-type = ["cdylib"]`, empty `[dependencies]` with a TODO to verify exact `yara-x` version on `crates.io`, minimum matching the CLI `1.23.0`) and minimal `spike/src/lib.rs` exporting `separ_yara_spike_stub() -> u32`.
- **`.gitignore` non-duplication (Reviewer recommendation (not a decision)):** Added `spike/target/` and `*.dll` to `.gitignore`; did not duplicate `spike/**/build/` (already covered by `**/build/`) or `*.so` (already ignored).
- **`checkForbiddenFiles` extension in root `build.gradle.kts` (Reviewer recommendation (not a decision)):** Added `"dll"` to `forbiddenExtensions`, blocked tracked `spike/target/`, added explicit `spike/` reporting and binary violation messages for tracked `apk`/`dex`/`so`/`dll`, while keeping the check scoped to `git ls-files` so local `.gitignore`d measurement outputs in Step 2d-2 do not block builds unless staged/committed.

#### Implementation notes (Step 2d-2a)
- **`yara-x` dependency pin (`=1.25.0`) (Decided by developer, 2026-11-29):** Pinned `yara-x = "=1.25.0"` (default features only) in `spike/Cargo.toml` and added `spike/Cargo.lock`. Inspecting the downloaded crate (`yara-x-1.25.0/Cargo.toml`) confirms feature `pulley = ["wasmtime/pulley"]` exists in `[features]` (deactivated by default; left disabled in Step 2d-2a).
- **Version drift vs probed CLI (Reviewer recommendation (not a decision)):** The pinned crate `1.25.0` differs from the only probed CLI (`yr 1.23.0`); spike results apply to `1.25.0` only; no `.yarc` serialization claim observed for `1.23.0` (version `12`) carries over to `1.25.0` without a fresh observation.
- **Crate shape and release profile (Reviewer recommendation (not a decision)):** Set `crate-type = ["cdylib", "rlib"]` and `[profile.release]` (`lto = true`, `codegen-units = 1`, `strip = true`, `panic = "unwind"`, keeping default `opt-level`).
- **FFI surface and synthetic smoke check (Reviewer recommendation (not a decision)):** Exported `separ_yara_compile`, `separ_yara_scan`, `separ_yara_free`, and `separ_yara_deliberate_panic` in `spike/src/lib.rs`, each wrapped in `std::panic::catch_unwind` returning `i32` error codes (`SEPAR_OK = 0`, `SEPAR_ERR_NULL_PTR = -1`, `SEPAR_ERR_INVALID_UTF8 = -2`, `SEPAR_ERR_COMPILE = -3`, `SEPAR_ERR_SCAN = -4`, `SEPAR_ERR_PANIC = -99`), exercised with literal rule `Synthetic_Dex_Probe` (`Ldalvik/system/DexClassLoader;`) and synthetic in-memory buffers in `cargo test` and `spike/src/bin/smoke.rs`.
- **Observed (agent-run, host/x86_64 emulator, 2026-12-01; functional smoke and artifact facts only — does not satisfy ADR 0017 section 6.3, physical arm64 required for latency/PSS, and does not evaluate section 6.6 thresholds as pass/fail):**
  - Windows host: `cargo test` passed (`4 passed, 0 failed`); `target/release/smoke.exe` exited `0` (all 4 `PASS` checks, panic caught as `rc=-99`); stripped `target/release/separ_yara_spike.dll` length `22,370,304` bytes.
  - Android `x86_64` emulator (`emulator-5554`): pushed `target/x86_64-linux-android/release/smoke` (`21,254,480` bytes) to `/data/local/tmp/separ_smoke`, executed (`android_exit=0`, all 4 `PASS` checks), and removed binary afterwards. Proves Rust code executes on Android's `x86_64` `libc`; does not test `System.loadLibrary`/JNI or `arm64`.
  - Cross-compiled `arm64-v8a` stripped `.so` (`target/aarch64-linux-android/release/libsepar_yara_spike.so`): `17,602,656` bytes; NDK `28.1.13356709` `llvm-readelf.exe -lW` shows all 4 `LOAD` segments have `Align 0x4000` (16 KB aligned).
  - Cross-compiled `x86_64` stripped `.so` (`target/x86_64-linux-android/release/libsepar_yara_spike.so`): `21,855,312` bytes; `llvm-readelf.exe -lW` shows all 4 `LOAD` segments have `Align 0x4000` (16 KB aligned).

#### Implementation notes (Step 2d-2c)
- **Feature flags and kept defaults (Reviewer recommendation (not a decision)):** Set `yara-x = { version = "=1.25.0", default-features = false, features = ["constant-folding", "exact-atoms", "fast-regexp", "generate-proto-code"] }` in `spike/Cargo.toml`, with `modules-all = ["yara-x/default-modules"]` (`default = ["modules-all"]`) and `modules-dex-elf = ["yara-x/dex-module", "yara-x/elf-module"]`, isolating module pruning from non-module compiler/engine defaults.
- **Footprint variants tested (Reviewer recommendation (not a decision)):** Variant A (`modules-all`, default `opt-level`), Variant B (`modules-dex-elf`, default `opt-level`), and Variant C (`modules-dex-elf`, `CARGO_PROFILE_RELEASE_OPT_LEVEL=z` via one-shot env var).
- **Synthetic 148-rule bundle and `bundle` binary (Reviewer recommendation (not a decision)):** Added `generate_synthetic_rules_148()` in `spike/src/lib.rs` (`synth_000`..`synth_147` using an LCG seed `0x5E9A_2D2C_0000_0001`, 8..64-char ASCII literals, `import "dex"` once at top with `dex.is_dex or $a` on `synth_001`, `synth_000` matching `"Ldalvik/system/DexClassLoader;"`, every 3rd two strings + `any of them`, every 5th `filesize < 50MB`, every 10th `uint32(0) == 0x0A786564`) and `spike/src/bin/bundle.rs` (`gen` / `load` using `yara_x::compile`, `Rules::serialize`, `Rules::deserialize` with default features—no `pulley` or `native-code-serialization`).
- **Observed (agent-run, Windows host / x86_64 emulator, 2026-12-04; functional and artifact-size data only — does not satisfy ADR 0017 section 6.3 or 6.5, and does not evaluate section 6.6/6.7 as pass or fail):**
  - Variant `.so` sizes (deflate entry size computed via `[System.IO.Compression.ZipArchive]` with `CompressionLevel.Optimal`; real APK compression may differ slightly; all `LOAD` segments `0x4000` aligned via NDK `28.1.13356709` `llvm-readelf.exe`):

| Variant | Features / Opt | `arm64-v8a` Raw (bytes) | `arm64-v8a` Deflate (bytes) | `x86_64` Raw (bytes) | `x86_64` Deflate (bytes) | `LOAD` Align |
|---|---|---|---|---|---|---|
| A | `modules-all`, default opt | 17,602,768 | 6,626,867 | 21,855,312 | 7,631,863 | `0x4000` |
| B | `modules-dex-elf`, default opt | 12,588,736 | 4,953,623 | 16,781,608 | 5,919,065 | `0x4000` |
| C | `modules-dex-elf`, `opt-level="z"` | 10,361,256 | 4,359,554 | 13,521,944 | 4,680,728 | `0x4000` |

  - Variant A `arm64-v8a` (`17,602,768` B) differs by `+112` bytes from Step 2d-2a (`17,602,656` B); `x86_64` (`21,855,312` B) equals Step 2d-2a.
  - Size arithmetic only: Variant A `arm64-v8a` uncompressed (`17,602,768` B) is **above** `15,000,000` bytes and **above** `15,728,640` bytes; Variant B (`12,588,736` B) and Variant C (`10,361,256` B) are **below** `15,000,000` bytes and **below** `15,728,640` bytes. Every compressed deflate size across Variants A, B, and C (`4,359,554` B to `7,631,863` B) is **below** `10,000,000` bytes (noting section 6.6's 10 MB figure concerns total APK delta, not just the `.so`).
  - The default-feature arm64-v8a .so exceeded 15 MB as measured in Step 2d-2a; whether this triggers ADR 0017 section 6.7 item 1 is for the developer to decide.
  - 148-rule bundle (`modules-dex-elf`, `102,542` B in `$env:TEMP\separ-synthetic-148.yarc`): Windows host `bundle gen` compiled in `18.079 ms`; `bundle load` x10 all passed (`matching=1`, `clean=0`, first `10.920 ms`, min `10.607 ms`, median `10.845 ms`, max `11.463 ms`). On `emulator-5554` (`x86_64`), all 10 `bundle load` runs exited `0` and passed (`matching=1`, `clean=0`, first `119.747 ms`, min `20.041 ms`, median `20.613 ms`, max `119.747 ms`; proves host-serialized bundle deserializes and scans on Android `x86_64` `libc`, not `arm64`, JNI, or section 6.6).

#### Implementation notes (Step 2d-2b)
- **Benchmark buffer and `/proc` memory sampler (Reviewer recommendation (not a decision)):** Added `synthetic_bench_buffer(mb)` (`mb * 1024 * 1024` bytes, `b"dex\n035\0"` header, `b"Ldalvik/system/DexClassLoader;"` in the middle, deterministic LCG pseudo-random fill; not a valid DEX and best case for literal scanning) and `mem_snapshot()` reading `/proc/self/status` (`VmRSS`, `VmHWM`) and `/proc/self/smaps_rollup` (`Pss`) in kB on Linux/Android targets (`None` elsewhere) in `spike/src/lib.rs`, plus `bench <bundle_path> <buffer_mb> <warmup> <runs> [hold_secs]` in `spike/src/bin/bundle.rs`.
- **Cross-architecture binary variants built (Reviewer recommendation (not a decision)):** Built Variant B (`modules-dex-elf`, default `opt-level`) for `arm64-v8a` (`12,374,272` B) and Windows host (`18,063,360` B), and Variant C (`modules-dex-elf`, `CARGO_PROFILE_RELEASE_OPT_LEVEL=z`) for `arm64-v8a` (`7,858,400` B).
- **Observed (agent-run, physical arm64 device SM-S721B, Android 17/API 37, 2026-12-05; single device, single session — no claim of general validity):**
  - Device environment: `arm64-v8a`, `PAGE_SIZE = 4096`, `nproc = 10`; battery before runs (`status: 2`, `level: 73`, `temperature: 357`) and after runs (`status: 2`, `level: 74`, `temperature: 371`).
  - Cross-architecture `.yarc` check (ADR 0017 section 6.5, `yara-x = "=1.25.0"`, `modules-dex-elf`, default non-module features, no `pulley`, no `native-code-serialization`):
    - Host `bundle gen`: `102,542` bytes, `compile_ms = 17.900 ms`, SHA-256 `D2F4C904E71B6E24F5564D4F7C0CAE4CA7561F80E388D73049CAFCBADDC48C2F`.
    - Variant B `arm64-v8a` `bundle load` on SM-S721B (10 runs): `14.671–28.061 ms` (`matching=1`, `clean=0`, exit `0` all 10 runs).
    - Phone `bundle gen`: `102,542` bytes, `compile_ms = 38.147 ms`, SHA-256 `D2F4C904E71B6E24F5564D4F7C0CAE4CA7561F80E388D73049CAFCBADDC48C2F` (byte-identical to host-generated bundle).
    - Host Variant B `bundle load` on phone-generated bundle (3 runs): `10.557`, `10.682`, `11.322 ms` (`matching=1`, `clean=0`, exit `0` all 3 runs).
    - Variant C `arm64-v8a` `bundle load` on host-generated bundle (3 runs): `40.256`, `51.715`, `61.194 ms` (`matching=1`, `clean=0`, exit `0` all 3 runs).
    - Proves bidirectional `.yarc` serialization compatibility between Windows `x86_64` and `arm64-v8a` and `opt-level` independence (`default` vs `"z"`) for `yara-x 1.25.0`; does not prove compatibility across differing `yara-x` versions or `rules-profiling` configurations.
  - Latency and memory benchmarks (`bench <host-bundle> 10 10 30`, separate shell processes, 10 MiB buffer):

| Variant / Run | `DESERIALIZE_MS` | `FIRST_SCAN_MS` | `DESER + FIRST` | `SCAN_MS` (min / med / max) | `after_start` (RSS / HWM / PSS kB) | `after_deser` (RSS / HWM / PSS kB) | `after_first` (RSS / HWM / PSS kB) | `after_bench` (RSS / HWM / PSS kB) |
|---|---:|---:|---:|---|---|---|---|---|
| B / Run 1 | 16.291 | 11.440 | 27.731 | 6.012 / 6.062 / 6.282 | 4080 / 4080 / 2041 | 11140 / 11140 / 9049 | 22864 / 22864 / 20793 | 22864 / 22864 / 20793 |
| B / Run 2 | 25.388 | 13.037 | 38.425 | 6.025 / 6.052 / 6.261 | 3772 / 3772 / 2025 | 11404 / 11404 / 9353 | 23108 / 23108 / 21141 | 23108 / 23108 / 21141 |
| B / Run 3 | 25.105 | 11.945 | 37.050 | 6.050 / 6.085 / 6.278 | 3808 / 3808 / 2029 | 11424 / 11436 / 9345 | 23156 / 23156 / 21133 | 23156 / 23156 / 21133 |
| B / Hold=20 | 24.026 | 12.584 | 36.610 | 6.024 / 6.058 / 6.256 | 3812 / 3812 / 2030 | 11444 / 11452 / 9350 | 23148 / 23148 / 21138 | 23148 / 23148 / 21138 |
| C / Run 1 | 25.781 | 9.290 | 35.071 | 7.749 / 7.999 / 8.565 | 3748 / 3748 / 2483 | 10336 / 10336 / 8247 | 21276 / 21276 / 19307 | 21276 / 21276 / 19307 |
| C / Run 2 | 43.592 | 13.095 | 56.687 | 7.654 / 8.156 / 8.800 | 3828 / 3828 / 2630 | 10520 / 10520 / 8334 | 21296 / 21296 / 19378 | 21296 / 21296 / 19378 |
| C / Run 3 | 50.039 | 13.884 | 63.923 | 7.711 / 8.196 / 10.902 | 3792 / 3792 / 2578 | 10424 / 10424 / 8302 | 21424 / 21424 / 19322 | 21424 / 21424 / 19322 |
| C / Hold=20 | 33.632 | 9.787 | 43.419 | 7.936 / 8.483 / 9.875 | 3692 / 3692 / 2616 | 10420 / 10420 / 8336 | 21196 / 21196 / 19380 | 21196 / 21196 / 19380 |

  - `adb shell dumpsys meminfo <pid>` during `hold=20`: Variant B returned `No process found for: 17937`; Variant C returned `TOTAL PSS: 19361` kB, `TOTAL RSS: 21548` kB (`Native Heap` `13144` kB, `Code` `80` kB PSS / `1296` kB RSS, `Private Other` `5948` kB).
  - Size & metric arithmetic only (vs ADR 0017 section 6.6 unverified proposals):
    - `(deserialize + first_scan)`: Variant B (`27.731`, `38.425`, `37.050 ms`) and Variant C (`35.071`, `56.687`, `63.923 ms`) are all **below** `500 ms`.
    - Steady-state scan median (10 MiB): Variant B (`6.052–6.085 ms`) and Variant C (`7.999–8.196 ms`) are all **below** `100 ms`.
    - `VmHWM` growth over `after_start`: Variant B (`18,784`, `19,336`, `19,348 kB`) and Variant C (`17,528`, `17,468`, `17,632 kB`) are all **below** `50 MB`.
    - Peak `PSS`: Variant B (`21,141 kB`) and Variant C (`19,380 kB`) are all **below** `150 MB` and **below** `250 MB`.
  - Scope limitation: All ADR 0017 section 6.6/6.7 figures remain unverified proposals; these numbers were gathered from standalone `adb shell` processes, not inside an Android app process, and do not cover `System.loadLibrary`/JNI overhead, Zygote/ART app-process PSS, or APK delta.

#### Implementation notes (Step 2d-2b follow-up)
- Decided by developer, 2026-12-05: the baseline for the Android bridge is Variant B (`yara-x` features `modules-dex-elf`, default `opt-level`). The default-feature build (`modules-all`) is not the Android baseline. Variant C (`opt-level z`) is not adopted.
- Reviewer recommendation (not a decision): the reasons recorded were `arm64-v8a` `.so` `12,588,736` B (B) vs `17,602,768` B (A) vs `10,361,256` B (C), and scan median about `6.1 ms` (B) vs about `8.0 ms` (C) in the 2d-2b shell-process runs.
- Observed limitations (agent-run, SM-S721B, Android 17/API 37, 2026-12-05): (1) the Variant B hold run captured no `dumpsys meminfo` data (`No process found for: 17937`); only Variant C has a `dumpsys meminfo` capture (`TOTAL PSS: 19361` kB); (2) the test device reported `PAGE_SIZE 4096`, so 16 KB paging was not exercised on a device; 16 KB alignment is verified only at the ELF header level (`LOAD Align 0x4000`).
- ADR status & scope: This decision does not edit ADR 0017 sections 6.6 or 6.7, and whether section 6.7 item 1 is considered resolved is not recorded here. ADR 0017 stays `Status: Proposed`.

#### Implementation notes (Step 2d-2d)
- **Location decision vs recommendations:**
  - Decided by developer, 2026-12-05: the JNI/app-process test lives in a throwaway Android Gradle project under `spike/android-probe/`, excluded from root `settings.gradle.kts`, without modifying `:app` or root `./gradlew test`.
  - Reviewer recommendation (not a decision): adding optional `jni = "=0.22.4"` behind feature `jni-probe = ["dep:jni"]` in `spike/Cargo.toml`, exporting `Java_io_github_arshxm_separ_probe_Native_{nativeInit,nativeScan,nativeFree,nativeMem,nativePanic}` (`nativeInit`/`nativeScan`/`nativeMem`/`nativeFree` each wrapped in `catch_unwind` (panic result: `nativeInit` 0, `nativeScan` -99, `nativeMem` null, `nativeFree` none), and `nativePanic` delegating to `separ_yara_deliberate_panic()` without its own wrapper), using `env.convert_byte_array` (`GetByteArrayRegion` copy), and configuring `spike/android-probe/` with AGP `9.4.1`, `compileSdk 37`, `minSdk 31`, `targetSdk 37`, and flavors `withNative` / `noNative`, reading generated artifacts from `$TEMP\separ-spike-2dd` (`assets/separ-148.yarc` and `jniLibs/arm64-v8a`).
- **Build & packaging facts (`Observed (agent-run, single device, 2026-12-06)` for rebuilt APKs; initial build `2026-12-05`):**
  - Initial `spike/Cargo.toml` / `jni-probe` build and first probe build ran on `2026-12-05`; the first `android-probe` Gradle build failed attempting to resolve `com.android.tools.build:aapt2:9.4.1-15978811`, and a subsequent build on `2026-12-06` succeeded with the build configuration unchanged (cause not established).
  - Probe `.so` size vs Variant B baseline: probe `libsepar_yara_spike.so` (`modules-dex-elf,jni-probe`) is `12,854,848` B vs Step 2d-2c Variant B `12,588,736` B (`+266,112` B, cause not established). The `4,953,623` B deflate figure from Step 2d-2c was measured standalone via `[System.IO.Compression.ZipArchive]` and was not measured inside an APK.
  - Rebuilt debug APKs (`2026-12-06`):
    - `separ-android-probe-withNative-debug.apk`: `15,378,316` B; contains `lib/arm64-v8a/libsepar_yara_spike.so` (`12,854,848` B, `compressed=12854848`, `method=Stored`) and `assets/separ-148.yarc` (`102,542` B raw, `17,470` B `Deflated`).
    - `separ-android-probe-noNative-debug.apk`: `2,512,102` B; contains no `.so` entries, and does contain `assets/separ-148.yarc` (`102,542` B raw) because `assets` was configured on `main` rather than only `withNative`.
    - APK size delta (`withNative - noNative`): `12,866,214` B (`2,866,214` B above `10,000,000` B).
  - Merged manifest (`withNativeDebug`): `android:extractNativeLibs="false"`.
  - `zipalign` (`build-tools/36.0.0`): both `-c -v 4` and `-c -P 16 -v 4` exited `0` (`Verification successful`).
  - ELF `llvm-readelf -lW` on `libsepar_yara_spike.so`: all 4 `LOAD` segments report `Align 0x4000`.
- **On-device measurements (`Observed (agent-run, single device, 2026-12-06)`, `SM-S721B`, Android 17/API 37):**
  - Workload: serialized synthetic 148-rule `separ-148.yarc` (`102,542` B) scanning a pseudo-random `10,485,760` B (10 MiB) `ByteArray` buffer (not a valid DEX; 1 match per scan); all scan timings include the `jni::JNIEnv::convert_byte_array` copy into Rust `Vec<u8>`. Warmup `10`, measured `30` iterations per run, no outliers dropped. `"alive=true"` in the raw `PANIC_RC` log line is a hardcoded log string and is not cited as evidence; process survival is shown by unchanged PID before/after `PANIC_BEFORE`/`PANIC_RC` and subsequent `FREE_OK`, `MEM after_free`, and `PROBE_DONE` log lines.

| Run | `am start -W` Total / Wait (ms) | `LOAD_LIB_MS` | `ASSET_INIT_MS` | `FIRST_SCAN_MS` | Combined Cold (Load+Init+First) (ms) | Steady `SCAN_MS` min / median / max | `PANIC_RC` (PID before/after & continuation) | `Debug.MemoryInfo.totalPss` start → after_load → after_init → after_buf_alloc → after_first_scan → after_bench → after_free (kB) | `/proc/self/status` `VmRSS` / `VmHWM` (via `nativeMem`) after_load → after_free (kB) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 (`pid 10829`) | `578` / `614` | `4.333` | `24.829` | `22.637` | `51.799` | `7.273` / `8.084` / `9.264` | `-99` (`10829`→`10829`, `FREE_OK`/`MEM after_free`/`PROBE_DONE` logged) | `33171` → `50611` → `65872` → `90886` → `101808` → `108749` → `109076` | `113612`/`113724` → `178504`/`178504` |
| 2 (`pid 12664`) | `300` / `304` | `6.824` | `59.011` | `11.049` | `76.884` | `5.941` / `6.451` / `7.280` | `-99` (`12664`→`12664`, `FREE_OK`/`MEM after_free`/`PROBE_DONE` logged) | `33418` → `52545` → `64451` → `82053` → `93932` → `86819` → `87001` | `118984`/`118984` → `155860`/`162848` |
| 3 (`pid 13282`) | `221` / `229` | `3.430` | `21.473` | `9.649` | `34.552` | `5.803` / `6.098` / `6.708` | `-99` (`13282`→`13282`, `FREE_OK`/`MEM after_free`/`PROBE_DONE` logged) | `33461` → `52979` → `61512` → `75419` → `87258` → `87281` → `87255` | `116604`/`116612` → `155184`/`155536` |

  - `dumpsys meminfo io.github.arshxm.separ.probe` during Run 3 20 s hold (`pid 13282`): `TOTAL PSS: 87482` kB, `TOTAL RSS: 174193` kB, `TOTAL SWAP PSS: 1462` kB (`Native Heap 20008`, `Dalvik Heap 11472`, `.so mmap 5383`, `.apk mmap 10119`, `.art mmap 8841`, `EGL mtrack 10173`, `GL mtrack 5184`).
- **Arithmetic comparisons against ADR 0017 sections 6.6 / 6.7 (numbers only):**
  - Cold native init + first scan (`LOAD_LIB_MS + ASSET_INIT_MS + FIRST_SCAN_MS`): `51.799` ms (Run 1, `448.201` ms below `500` ms), `76.884` ms (Run 2, `423.116` ms below `500` ms), `34.552` ms (Run 3, `465.448` ms below `500` ms).
  - Steady scan median: `8.084` ms (Run 1, `91.916` ms below `100` ms), `6.451` ms (Run 2, `93.549` ms below `100` ms), `6.098` ms (Run 3, `93.902` ms below `100` ms).
  - App-process PSS (`Debug.MemoryInfo.totalPss` / `dumpsys TOTAL PSS`; `"peak"` = highest logged checkpoint): peak `109,076` kB (`111,693,824` B, `40,924` kB below `150,000` kB); Run 3 `dumpsys TOTAL PSS` `87,482` kB (`62,518` kB below `150,000` kB and `162,518` kB below `250,000` kB).
  - Side-by-side memory deltas (`VmRSS` via `/proc/self/status` vs `Debug.MemoryInfo.totalPss`; ADR 0017 section 6.6 references `< 50 MB` native RSS increase, whereas `totalPss` is a different process-wide proportional metric; `"peak"` = highest logged checkpoint):
    - Run 1 (`pid 10829`): `VmRSS` `after_init - after_load` `+17,660` kB (`131,272 - 113,612`), `after_free - after_load` `+64,892` kB (`178,504 - 113,612`); `totalPss` `after_init - start` `+32,701` kB (`65,872 - 33,171`), `after_free - start` `+75,905` kB (`109,076 - 33,171`, also peak `109,076` kB), `after_buf_alloc - after_init` `+25,014` kB (`90,886 - 65,872`; `VmRSS` `+24,612` kB).
    - Run 2 (`pid 12664`): `VmRSS` `after_init - after_load` `+11,416` kB (`130,400 - 118,984`), `after_free - after_load` `+36,876` kB (`155,860 - 118,984`); `totalPss` `after_init - start` `+31,033` kB (`64,451 - 33,418`), `after_free - start` `+53,583` kB (`87,001 - 33,418`, peak `after_first_scan` `93,932` kB = `+60,514` kB over `start`), `after_buf_alloc - after_init` `+17,602` kB (`82,053 - 64,451`; `VmRSS` `+20,500` kB).
    - Run 3 (`pid 13282`): `VmRSS` `after_init - after_load` `+7,580` kB (`124,184 - 116,604`), `after_free - after_load` `+38,580` kB (`155,184 - 116,604`); `totalPss` `after_init - start` `+28,051` kB (`61,512 - 33,461`), `after_free - start` `+53,794` kB (`87,255 - 33,461`, peak `after_bench` `87,281` kB = `+53,820` kB over `start`), `after_buf_alloc - after_init` `+13,907` kB (`75,419 - 61,512`; `VmRSS` `+19,200` kB).
  - APK size delta (`withNative - noNative`): `12,866,214` B (`2,866,214` B above `10,000,000` B).
- **Limitations & ADR status (`Observed (agent-run, single device, 2026-12-06)`):**
  - Single device (`SM-S721B`, Android 17/API 37), single session; `PAGE_SIZE 4096`, so 16 KB paging is not exercised on hardware.
  - `nativePanic` (`Java_io_github_arshxm_separ_probe_Native_nativePanic`) calls `separ_yara_deliberate_panic()`, which has its own `catch_unwind` (`catch_ffi` in `spike/src/lib.rs`), so the `catch_unwind` blocks in the JNI wrappers and `jni`'s `Outcome::Panic` path were not exercised; a panic originating inside a JNI entry point is not observed.
  - Synthetic 148-rule bundle and pseudo-random 10 MiB buffer (not real malware/APK DEX payloads); timings include Kotlin `ByteArray` JNI copy; measurement ran in throwaway `spike/android-probe/` reading `$TEMP\separ-spike-2dd`, not `:app`.
  - ADR 0017 sections 6.6 and 6.7 remain unedited and ADR 0017 stays `Status: Proposed`.

#### Implementation notes (Step 2e-1)
- **Probe additions (no decisions recorded):** Added `Java_io_github_arshxm_separ_probe_Native_nativePanicInEnv` (panics inside `unowned_env.with_env(...)`; `Outcome::Panic(_)` returns `-98`) and `Java_io_github_arshxm_separ_probe_Native_nativePanicInWrapper` (panics outside `with_env` inside `panic::catch_unwind`; `.unwrap_or(-99)` returns `-99`) inside `mod jni_probe` (`feature = "jni-probe"`) in `spike/src/lib.rs`, without changing the five existing JNI functions (`nativeInit`, `nativeScan`, `nativeFree`, `nativeMem`, `nativePanic`). Added `nativePanicInEnv()` and `nativePanicInWrapper()` to `spike/android-probe/src/main/java/io/github/arshxm/separ/probe/Native.kt` and called them in `MainActivity.kt` after `nativePanic()`, logging `Process.myPid()` before and after each call with no hardcoded `"alive"` string.
- **Build & symbols (`Observed (agent-run, single device, 2026-12-12)`):**
  - `cargo test` (default features) and `cargo test --no-default-features --features modules-dex-elf,jni-probe` both passed (`4 passed; 0 failed`).
  - `cargo ndk -t arm64-v8a -P 31` (`modules-dex-elf,jni-probe`) built `libsepar_yara_spike.so` (`12,855,384` B); `llvm-nm -D` reported 7 `Java_io_github_arshxm_separ_probe_Native_*` dynamic symbols (`nativeFree`, `nativeInit`, `nativeMem`, `nativePanic`, `nativePanicInEnv`, `nativePanicInWrapper`, `nativeScan`).
  - `assembleWithNativeDebug` succeeded.
- **On-device observation (`Observed (agent-run, single device, 2026-12-12)`, `SM-S721B`, `arm64-v8a`, Android 17/API 37, `PAGE_SIZE 4096`):**
  - Cold start (`am start -W`: `LaunchState: COLD`, `TotalTime: 680` ms, `WaitTime: 692` ms, `pid=31072`):
    - `PANIC_ENV_BEFORE pid=31072` -> `PANIC_ENV_RC=-98 pid=31072`
    - `PANIC_WRAPPER_BEFORE pid=31072` -> `PANIC_WRAPPER_RC=-99 pid=31072`
  - Subsequent `SeparProbe` log lines in `pid=31072` printed (`FREE_OK`, `MEM after_free totalPss_kb=103578 vmrss=172908 vmhwm=180636 pss=88037`, `HOLD_START pid=31072 hold_secs=20`, `PROBE_DONE`).
  - Uninstalled via `adb uninstall io.github.arshxm.separ.probe` (`Success`) and confirmed absent with `adb shell pm list packages io.github.arshxm.separ.probe` (empty).
- **Limitations & ADR status:**
  - Single device (`SM-S721B`, Android 17/API 37, `PAGE_SIZE 4096`), single cold-start run.
  - Still not tested: panic in an unguarded `extern "system"` fn (without `catch_unwind` or `with_env` panic catching), or fatal process faults (e.g., stack overflow, OOM abort, segfault).
  - No decisions recorded; ADR 0017 sections 6.6 and 6.7 remain unedited and ADR 0017 stays `Status: Proposed`.

#### Step 2e: ADR 0017 addendum and decisions (2026-12-12)

##### Part A: Addendum (observations only, no verdicts)
- **Summary of `Observed` results (copied from existing notes):**
  - Shell-process (`Observed (agent-run, physical arm64 device SM-S721B, Android 17/API 37, 2026-12-05)`, Step 2d-2b, standalone `adb shell` processes, 10 MiB buffer): Variant B (`12,374,272` B) `DESERIALIZE_MS` `16.291–25.388`, `FIRST_SCAN_MS` `11.440–13.037`, `DESER + FIRST` `27.731–38.425` (Hold=20 `36.610`), steady `SCAN_MS` medians `6.052–6.085`, `VmHWM` growth `18,784–19,348 kB`, peak `PSS` `21,141 kB`; Variant C (`7,858,400` B) `DESERIALIZE_MS` `25.781–50.039`, `FIRST_SCAN_MS` `9.290–13.884`, `DESER + FIRST` `35.071–63.923` (Hold=20 `43.419`), steady `SCAN_MS` medians `7.999–8.196`, `VmHWM` growth `17,468–17,632 kB`, peak `PSS` `19,380 kB`, `dumpsys meminfo` hold `TOTAL PSS: 19361` kB / `TOTAL RSS: 21548` kB. Bidirectional cross-architecture `.yarc` bundle (`102,542` B, SHA-256 `D2F4C904E71B6E24F5564D4F7C0CAE4CA7561F80E388D73049CAFCBADDC48C2F`) deserialized and scanned across host `x86_64` and `arm64-v8a` (`yara-x = "=1.25.0"`, `modules-dex-elf`).
  - App-process (`Observed (agent-run, single device, 2026-12-06)`, Step 2d-2d, `SM-S721B`, Android 17/API 37, throwaway `spike/android-probe/`, `jni = "=0.22.4"`): `.so` `12,854,848` B, `withNative` APK `15,378,316` B (`lib/arm64-v8a/libsepar_yara_spike.so` `Stored`, `android:extractNativeLibs="false"`), `noNative` APK `2,512,102` B, delta `12,866,214` B, `zipalign -c -P 16 -v 4` exit `0`, ELF `LOAD Align 0x4000`. Across 3 cold starts (10 MiB pseudo-random `ByteArray` including `convert_byte_array` copy): `LOAD_LIB_MS` `3.430`–`6.824` ms, `ASSET_INIT_MS` `21.473`–`59.011` ms, `FIRST_SCAN_MS` `9.649`–`22.637` ms, combined cold `34.552`–`76.884` ms, steady `SCAN_MS` medians `6.098`–`8.084` ms, peak `Debug.MemoryInfo.totalPss` `109,076` kB, Run 3 `dumpsys meminfo` `TOTAL PSS: 87482` kB (`TOTAL RSS: 174193` kB), `nativePanic` returned `-99` with PID unchanged (`10829`, `12664`, `13282`).
  - Panic probe (`Observed (agent-run, single device, 2026-12-12)`, Step 2e-1, `SM-S721B`, `arm64-v8a`, Android 17/API 37, `PAGE_SIZE 4096`): `.so` `12,855,384` B, `llvm-nm -D` showed 7 `Java_` symbols; cold start (`pid=31072`) logged `PANIC_ENV_BEFORE pid=31072` -> `PANIC_ENV_RC=-98 pid=31072` (`with_env` `Outcome::Panic` path) and `PANIC_WRAPPER_BEFORE pid=31072` -> `PANIC_WRAPPER_RC=-99 pid=31072` (outer `catch_unwind` `.unwrap_or(-99)` path), followed by `FREE_OK`, `MEM after_free`, `HOLD_START`, `PROBE_DONE` in `pid=31072`.
- **Metric comparability vs ADR 0017 section 6.6:**
  - The section 6.6 latency rows (cold-start initialization + first scan; steady-state 10 MB scan) are comparable metrics to the measured `LOAD_LIB_MS + ASSET_INIT_MS + FIRST_SCAN_MS` and steady `SCAN_MS` values.
  - The section 6.6 memory row (native RSS increase) and size row (compressed APK delta) are not directly comparable to what was measured (`Debug.MemoryInfo.totalPss` / `/proc/self/status` `VmRSS`; `Stored` `.so` APK delta `12,866,214` B).
- **Not shown:**
  - Panic in an unguarded `extern "system"` fn or fatal process faults (e.g., stack overflow, OOM abort, segfault).
  - Behavior on any other device.
  - Panic occurring mid-scan during a real `yara_x::Scanner::scan` invocation.
  - 16 KB paging at runtime (test device reported `PAGE_SIZE 4096`).
  - Byte-reproducible native builds (observed `.so` sizes `12,854,848` / `12,854,344` / `12,855,384` B across builds; cause not established).
  - Cause of the initial `aapt2` resolution flake (`com.android.tools.build:aapt2:9.4.1-15978811`).
- Whether this satisfies ADR 0017 section 6.7 item 5 is NOT recorded.

##### Part B: Decided by developer, 2026-12-12
1. ADR 0017 stays `Proposed`; sections 6.6 and 6.7 are not edited; this addendum is the record.
2. No new APK size threshold is recorded; the `12,866,214` B delta is a measurement only. Universal vs per-ABI APKs and the `extractNativeLibs` choice remain open.
3. Before M4: sanitize `title`, `location`, `explanation`, and `references` in `:core` (`YaraFindingMapper`) with `EvidenceSanitizer`, following ADR 0015; the `:cli` stdout sanitizer stays. Note that `SeparCliTest` expectations will change when implemented.
4. Before M4: surface `unscannedEntries` as a `Source.HEURISTIC` `INFO`/`MEDIUM` finding (no JSON schema change). Wording is a draft and needs developer approval; entry names must be sanitized and capped (`5`); key detection logic on error codes, not localized text.
5. Before M4: document that YARA offsets on `AndroidManifest.xml` index into the bytes of `ScanReport.synthesizedManifest`, not raw AXML. Encoding verified in `ScanPipeline.buildYaraEntries` (`core/src/main/kotlin/io/github/arshxm/separ/core/pipeline/ScanPipeline.kt:288`): explicit UTF-8 (`synthesizedManifest.toByteArray(Charsets.UTF_8)`).
6. Before M5: rule bundles are compiled in CI with the same pinned `yara-x` crate AND the same feature set as the Android bridge (`modules-dex-elf`), not a separately installed `yr`; record the `1.25.0` `.yarc` header version (bytes `8..11`) at that time.
7. Before release: verify 16 KB paging on a 16 KB device or emulator image.

##### Part C: Deferred (not decided)
- ADR 0018 rule license, before M3. The claim that DRL 1.1 is copyleft/"share-back" is unverified; read the license text before comparing options.
- `app/` package migration (`com.not.separ` -> `io.github.arshxm.separ`) at the start of M4.
- Optional compressed-`.so` (`extractNativeLibs="true"`) APK measurement.
- 504 B build variance and `aapt2` flake: ignore unless they recur.

---

## ADR 0018: Rule License (DRL 1.1) and Rule Attribution

- **Date:** 2026-12-12
- **Status:** Accepted (license choice) / Proposed (attribution display)
- **Context:**
  Separ's application and library code is licensed under Apache-2.0 (ADR 0003), while the rule license remained pending.
  - `Observed (agent-run, fetched text, 2026-12-12)` from `SigmaHQ/Detection-Rule-License`, `spdx.org`, `apache.org`, and `creativecommons.org`: DRL 1.1 is permissive (MIT-structured), has no share-back requirement, and imposes no commercial-use restriction; attribution applies both when sharing rules (retain supplied `author`, rule/ruleset URI where practicable, and DRL notice) and when match output is produced (retain supplied `author`).
  - License compatibility conclusions for importing third-party rule sets are inference, not legal advice.
- **Decided by developer, 2026-12-12:**
  1. Code stays Apache-2.0 (ADR 0003 unchanged).
  2. Separ's own rules and community-contributed rules are licensed under DRL 1.1.
  3. Rule sets under GPL-2.0, GPL-3.0, CC-BY-SA, or any non-commercial license are not imported into the rule bundle. Importing from DRL 1.1, MIT, or Apache-2.0 sources requires a per-rule check of headers and keeping their notices.
- **Reviewer recommendation (not a decision), attribution display (open):**
  - Keep the `Finding` JSON contract unchanged for now (ADR 0006/0016).
  - Before M4, write a separate ADR on showing the rule author in match output (CLI text, JSON, app UI), e.g. an optional `author` field; it would change golden JSON tests.
  - Verify that the `author` meta survives `.yarc` compilation and reaches `RawYaraMatch.meta` before M5 (currently unverified).
  - The YAML rule schema (`schema_version: 1`, ADR 0013) has no `author` field and strict mode rejects unknown keys; the 9 YAML rules need an `author` field before DRL attribution applies to them. Needs its own decision.
  - `CONTRIBUTING` (M3) should state that contributed rules are licensed under DRL 1.1 and must include an `author` meta field.
- **Open items (not decided):**
  - Where the DRL text and notices live in the repo (e.g. `rules/LICENSE.Detection.Rules.md`).
  - In-app notices screen.
  - Koodous terms unreadable (`unverified`).
  - Legal review not performed.
- **Consequences:**
  - ADR 0018 is the record; no code changed.

### Addendum (2026-12-13)
- Decided by developer, 2026-12-13: the DRL 1.1 text and notices live at `rules/LICENSE.Detection.Rules.md`, with a note in `README.md`.
- Source of the text: `https://raw.githubusercontent.com/SigmaHQ/Detection-Rule-License/9900a183487aa09e4ec2cacfbd0efd5afb2ee5c7/LICENSE.Detection.Rules.md`, commit `9900a183487aa09e4ec2cacfbd0efd5afb2ee5c7`, SHA-256 `D5F4C36A0528E01CFDD9E4FC60879201D3AF49B41C520200643D321FE53DA5F9`.
- Still open: whether the notice ships inside the CLI jar (`copyRules` packages `rules/yaml/` only), an in-app notices screen, the `author` meta requirement for contributions, attribution display, legal review.
- Decided by developer, 2026-12-13: contributed rules must carry an `author` field (YARA `meta`). Not decided: author display in output (separate ADR before M4), YAML schema `author` support, CI enforcement.

---

## ADR 0019: Rule-Validation CI Approach
- **Date:** 2026-12-13
- **Status:** Accepted (approach) / Open (details)
- **Decided by developer, 2026-12-13:**
  1. CI validates YARA rules with both `yr check` (syntax) and a custom linter (metadata and policy).
  2. The linter lives in Kotlin in `:core` with a Gradle task and tests, next to `RuleLintTest`, not in a standalone script.
  3. Order: write 2 or 3 seed rules first, then the linter and CI, tested against those rules plus a deliberately bad fixture.
  4. CI pins `yr` 1.23.0, the only probed version (ADR 0017).
- **Linter checks (from existing decisions, not new ones):** `author`, `title` and `explanation` present (ADR 0018, ADR 0017 Decision 2); title under 60 characters and no forbidden words, and suspicious rules ending with "This is a reason to look, not a conclusion." (mirrors `RuleLintTest`); globally unique rule identifiers; no UTF-8 BOM; reserved identifier `separ_sentinel` rejected (ADR 0017).
- **Open (not decided):** how CI installs the pinned `yr`; GitHub Actions workflow layout; whether `yr` 1.23.0 syntax checking is sufficient for rules the Android bridge compiles with crate 1.25.0 (unverified); performance and false-positive checks from Context.md section 6 (not part of this step); YAML rule validation (YAML `author` support is still undecided).
- **Consequences:** no code changed; ADR 0019 is the record.

### Addendum (2026-12-13)
- Decided by developer, 2026-12-13: (1) hand-written meta reader, not a full YARA parser; (2) required fields are `author`, `title`, `explanation`, `severity`, `confidence`, `date`, `description`, `reference` (`hash` not required); (3) linter, Gradle task and tests live in `:core`, default `test` never runs `yr`, `yr check` only in a future GitHub Actions workflow.
- Implemented: `YaraRuleLinter`, `YaraRuleLinterMain`, task `lintYaraRules`, tests (`YaraRuleLinterTest`: 13 tests; full suite: 194 tests across 20 suites, 0 failures).
- Not decided: how CI installs `yr` 1.23.0, workflow layout, severity/confidence value validation, one-rule-per-file check, replacing placeholder hashes, performance and false-positive CI checks, YAML rule validation.

### Addendum (2026-12-19)
- Reviewer recommendation (not a decision): hardened `YaraRuleLinter` and `YaraRuleLinterMain` with:
  - `severity-value` and `confidence-value` checks (trim, case-insensitive; allowed `severity`: `info`, `suspicious`, `malicious`; allowed `confidence`: `low`, `medium`, `high`; non-string or disallowed present values are violations; missing/blank keys stay with `required-meta`).
  - Rule header regex extended for leading `private`/`global` modifiers (any number, any order) so `unique-id` and `reserved-id` apply to them; added additive `rule-modifier` violation (`"private/global rules are not supported in Separ rule bundles"`).
  - `no-rule` violation for files that parse to zero rules (reports both `bom` and `no-rule` when a BOM is present with no rule).
  - `YaraRuleLinterMain.lintDirectory` prints sanitized `"No .yar or .yara files found in <dir>"` and returns `1` when the directory exists but contains zero `.yar`/`.yara` files.
- Verified (`Observed (agent-run, 2026-12-19)`): `YaraRuleLinterTest` has 22 tests (full suite: 203 tests across 20 suites, 0 failures, 0 errors, 0 skipped); `lintYaraRules` exited `0` (`3 file(s) checked, 0 violations.`); `checkForbiddenFiles` exited `0` (`133 files checked, 12 in spike/.`); negative checks against a bad temp fixture (`private rule` + `severity = "suspicous"`) and an empty temp directory each exited `1`.
- Still not covered / open: YARA syntax (`yr check` in future CI), one-rule-per-file check, placeholder hash detection, reference URL check, performance and false-positive checks, YAML rule `author` validation, how CI installs `yr` 1.23.0, and GitHub Actions workflow layout.

### Addendum (2026-12-19, CI install)
- Decided by developer, 2026-12-19: CI installs yr by downloading the official release asset https://github.com/VirusTotal/yara-x/releases/download/v1.23.0/yara-x-v1.23.0-x86_64-unknown-linux-gnu.tar.gz and verifying SHA-256 da0c17f23fc743dcd44ad6d3135c906a4c0d197685b661c4cdc923c2f8967a64 (digest copied by the developer from the GitHub release page; upstream publishes no checksum file).
- Reviewer recommendation (not a decision), `.github/workflows/rules.yml`:
  - `ubuntu-24.04` pinned runner (`timeout-minutes: 15`), `permissions: contents: read`, triggers `pull_request`, `push` to `main`, and `workflow_dispatch`.
  - Actions referenced by major version tags (`actions/checkout@v4`, `actions/setup-java@v4` with Temurin JDK 17); SHA-pinning of actions is not done.
  - Exact `yr --version` assertion (`yara-x-cli 1.23.0`), explicit `find` loop for `yr check` (since `yr check` does not recurse into subdirectories), and `sh ./gradlew :core:lintYaraRules` (since `gradlew` is tracked as mode `100644`).
  - No secrets, no cache, no artifacts, no `./gradlew test`, no `cargo`, no Android build, and no `yr scan`.
- Verified (`Observed (agent-run, 2026-12-19)`): downloaded Linux tarball SHA-256 matched (`DA0C17F23FC743DCD44AD6D3135C906A4C0D197685B661C4CDC923C2F8967A64`), `tar -tzf` listed a single entry `yr`, local `yr --version` printed `yara-x-cli 1.23.0`, `yr check` silently exited `0` on parent directories without checking subdirectories while failing (`exit 1`) when pointed directly at a subdirectory containing a syntax error, `git ls-files -s gradlew` returned `100644`, and `.github/workflows/rules.yml` parsed with Python PyYAML (UTF-8 no BOM, LF endings). The workflow has not been run on GitHub.
- Still open: first real Actions run not yet observed, whether `yr` 1.23.0 syntax checking suffices for crate 1.25.0 rules (unverified), performance/false-positive CI checks, YAML rule validation, SHA-pinning of actions, and branch protection / required checks.

### Addendum (2026-12-23, seed rule revision)
- Reviewer recommendation (not a decision): revised `rules/yara/dex/android_runs_shell_commands.yar` (keeping filename and rule ID `Android_Runs_Shell_Commands`, `author = "Arshxm"`, labeled placeholder `hash`, `severity = "info"`, `confidence = "low"`, `reference = "https://attack.mitre.org/techniques/T1623/"`, and `uint32(0) == 0x0A786564 and $rt and $exec`) so `title`, `description`, and `explanation` claim only matching DEX magic together with the `"Ljava/lang/Runtime;"` and `"exec"` strings rather than proving a call occurs or that shell commands run.
- Observations (`Observed (agent-run, 2026-12-23)`):
  - `yr --version` printed `yara-x-cli 1.23.0`. Upstream `v1.23.0` `dex.md` documents examples `dex.contains_string("Landroid/content/ComponentName;")` and `dex.contains_method("<init>")` (no formal parameter signature or class binding on `contains_method`), so the rule keeps the byte-string + DEX-magic condition.
  - Fetched `https://attack.mitre.org/techniques/T1623/`: technique `Command and Scripting Interpreter` (mentions Java's `Runtime` package on Android), confirming the reference URL.
  - `yr check rules\yara\dex\android_runs_shell_commands.yar` returned `[ PASS ]` (exit `0`); `.\gradlew.bat lintYaraRules checkForbiddenFiles` exited `0` (`3 file(s) checked, 0 violations.`; `134 files checked, 12 in spike/.`).
  - Synthetic `yr scan` check (temp dir outside repo, removed afterwards): repo rule did not match plain non-DEX byte fixtures (`both.bin`, `exec_only.bin`) because of `uint32(0) == 0x0A786564`; a temp rule copy without the magic condition matched `both.bin` (`"Ljava/lang/Runtime; exec"`) and did not match `exec_only.bin` (`"exec"`). Proves string logic only, not real DEX or detection quality.
- Still open: real sample hashes, no corpus or false-positive testing, and the other two seed rules remain untested on any APK.

### Addendum (2026-12-23, placeholder hashes dropped)
- Decided by developer, 2026-12-23: drop the placeholder `hash` lines from the 3 seed rules now; real sample hashes are added later, when the Android app is in a ready state.
- Verified (`Observed (agent-run, 2026-12-23)`): `YaraRuleLinter.REQUIRED_META_KEYS` does not contain `"hash"`. Removed the `hash = "..."` line (with trailing placeholder comment) from all 3 files under `rules/yara/dex/`; `yr check` returned `[ PASS ]` on all 3 (`exit 0`), and `.\gradlew.bat lintYaraRules checkForbiddenFiles` exited `0` (`3 file(s) checked, 0 violations.`; `134 files checked, 12 in spike/.`).
- Open documentation inconsistencies (reported, not edited):
  - `Context.md` (`104`, `114`) still lists `hash` as a required YARA `meta` field (`150`, `155`, `160` reference contributor/rule-request hashes), and `CONTRIBUTING.md` (`11`) points to `Context.md` section 5.
  - `.github/PULL_REQUEST_TEMPLATE.md` (`15`) and `.github/ISSUE_TEMPLATE/rule_request.md` (`12`, `14`) reference sample hashes.
  - Historical entries in `docs/decision-log.md` (`883`, `960`, `1376`, `1385`, `1398`) and `docs/STATUS.md` (`11`, `18`, `45`, `72`, `100`, `102`, `443`) reference `hash` as required in `Context.md` section 5 or mention placeholder hashes on the 3 seed rules.
- Still open: real sample hashes (when the Android app is ready), no corpus or false-positive testing, and the true-positive CI check from `Context.md` section 6 has no hashes to use yet.

### Addendum (2026-12-26, docs aligned on optional hash)
- Reviewer recommendation (not a decision): aligned contributor-facing docs with the 2026-12-13 and 2026-12-23 decisions that `YaraRuleLinter` does not require `hash` and the 3 seed rules carry no `hash` line.
- Files edited:
  - `Context.md` (section 5): moved `hash` out of the required `meta` list into optional (`hash` added when available, needed by the planned true-positive CI check in section 6 once it exists) and marked `hash = "<sha256>"` in the YARA example with an optional comment.
  - `CONTRIBUTING.md`: added explicit sentence listing the 8 linter-enforced `YaraRuleLinter.REQUIRED_META_KEYS` (`author`, `title`, `explanation`, `severity`, `confidence`, `date`, `description`, `reference`) and stating `hash` is optional.
- Places left as is:
  - `.github/PULL_REQUEST_TEMPLATE.md` (`15`: "Sample hashes or references provided") and `.github/ISSUE_TEMPLATE/rule_request.md` (`12, 14`: "Sample SHA-256 hashes or report links") already allow references/report links rather than requiring `hash`; `PULL_REQUEST_TEMPLATE.md` (`14`) references `Context.md` section 5, which now marks `hash` optional.
  - `Context.md` section 6 (`150`, `155`, `160`) describes the planned PR flow, true-positive CI test, and rule requests.
  - Historical entries in `docs/decision-log.md` and `docs/STATUS.md` record what was true when written.
- Still open: real sample hashes when the Android app is ready, the planned true-positive CI check (`Context.md` section 6) is not built yet, and there is no corpus or false-positive testing.






---

## Implementation notes (ADR 0017): YARA field sanitization in :core (2026-12-26)
- **Decided by developer (2026-12-12, Step 2e Part B item 3):** sanitize `title`, `location`, `explanation`, and `references` in `:core` (`YaraFindingMapper`) with `EvidenceSanitizer`, following ADR 0015; the `:cli` stdout sanitizer stays. ADR 0017 remains `Proposed`; sections 6.6 and 6.7 are unchanged.
- **Code changes (`YaraFindingMapper.kt`, `SeparCliTest.kt`, `YaraFindingMapperTest.kt`):**
  - `title` (including the `ruleId` fallback when `title` meta is missing or blank), `location` (`entryName`, matching `ScanPipeline.mapAnomalyToFinding`), and each `reference` token (split on `[,\\s]+` first so newline/whitespace delimiters still work, then sanitized per item) use `EvidenceSanitizer.sanitizeSingleLine(...)`.
  - `explanation` (including `GENERIC_EXPLANATION_FALLBACK`) uses `EvidenceSanitizer.sanitize(...)` so legitimate `\n`, `\r`, and `\t` whitespace in multiline explanations is preserved while ESC, C0/C1 controls, zero-width marks, line/paragraph separators, and bidi overrides/isolates are escaped. Both `sanitize` and `sanitizeSingleLine` are idempotent, so keeping `:cli` stdout sanitization does not double-escape.
  - `id`, `evidence`, `severity`/`confidence` logic, and match ordering are unchanged.
  - Updated 2 decoded `ScanReport` assertions in `SeparCliTest` (`assets/evil\u202e\u001b.bin` and `Hostile \u202e\u001b hit`) and added 6 tests in `YaraFindingMapperTest`.
- **Not covered (Part A item 4, left untouched):** `SyntheticYaraFindings.buildTimeoutFinding` builds `location` and `evidence` from raw `namedEntries` without `EvidenceSanitizer`, and `SyntheticYaraFindings.buildUnavailableFinding` forwards its `evidence` parameter without `EvidenceSanitizer`.
- **Reviewer recommendation (not a decision) doc fixes:** added `title` and `explanation` to `Context.md` section 5 required `meta` list and YARA example (verified with `lintYaraRules`: `1 file(s) checked, 0 violations.`), and updated `docs/STATUS.md` `How to Resume`.
- **Verification (`Observed (agent-run, 2026-12-26)`):** `.\gradlew.bat test lintYaraRules checkForbiddenFiles --rerun-tasks` passed (`209` tests across `20` suites, `0` failures, `0` errors, `0` skipped; `lintYaraRules`: `3 file(s) checked, 0 violations.`; `checkForbiddenFiles`: `134 files checked, 12 in spike/.`); `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).

---

## Implementation notes (ADR 0017): unscannedEntries finding and SyntheticYaraFindings sanitization (2026-12-26)
- **ADR 0017 status:** Remains `Proposed`; sections 6.6 and 6.7 are unchanged.
- **Decided by developer, 2026-12-12 (Step 2e Part B item 4):**
  - Surface `unscannedEntries` as a `Source.HEURISTIC`, `Severity.INFO`, `Confidence.MEDIUM` finding.
  - No JSON schema change (`ScanReport` and `Finding` JSON fields remain unchanged).
  - Sanitized entry names capped at `5`.
  - Detection keyed on exception types / error codes, not localized text.
- **Reviewer recommendation (not a decision):**
  - `SyntheticYaraFindings.buildUnscannedEntriesFinding(unscannedEntries: List<String>)`: requires non-empty input; `id = "yara-unscanned-entries"`; `title = "Some files were not checked by YARA rules"`; `location = ""`; `references = emptyList()`; draft `explanation = "YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion."`; `evidence` deduplicates and sorts entry names deterministically (ADR 0016), sanitizes each with `EvidenceSanitizer.sanitizeSingleLine`, caps displayed names at `5`, and formats `"1 unscanned file: <name1>"`, `"<N> unscanned files: <name1>, ..."`, or `"<N> unscanned files: <name1>, ..., <name5>, and <N-5> more"`.
  - `YaraRunResult.Timeout` extended with `val unscannedEntries: List<UnscannedEntry> = emptyList()` (`YaraTypes.kt`), populated by `YrProcessScanner.kt` alongside partial matches so unscanned entries are not dropped when a scan also times out.
  - `ScanPipeline.kt` emits `yara-unscanned-entries` when `unscannedEntries` is non-empty on `YaraRunResult.Completed` and `YaraRunResult.Timeout` (alongside `yara-scan-timeout`), participating in `FindingOrder.sort(...)`.
  - Sanitized existing `SyntheticYaraFindings`: `buildTimeoutFinding` (`location` and interpolated entry names in `evidence`) and `buildUnavailableFinding` (`evidence`) using `EvidenceSanitizer.sanitizeSingleLine`.
- **Error-code detection verification (`YrProcessScanner.kt`, `YrStderrParser.kt`):**
  - Extraction/staging in `YrProcessScanner.kt` catches `IOException` and `SecurityException` by exception type without inspecting localized messages.
  - Stderr parsing in `YrStderrParser.kt` matches `error: scanning "<path>": ... (os error \d+)` and `error: can't open <path>: ...` with `pieceName in knownPieces`, without matching localized OS error text.
- **Tests added:** 8 tests in `SyntheticYaraFindingsTest` (now 14), 3 tests in `ScanPipelineTest` (now 25), and 2 tests in `YrProcessScannerTest` (now 22).
- **Verification (`Observed (agent-run, 2026-12-26)`):** `.\gradlew.bat test lintYaraRules checkForbiddenFiles` passed (`222` tests across `20` suites, `0` failures, `0` errors, `0` skipped; `lintYaraRules`: `3 file(s) checked, 0 violations.`; `checkForbiddenFiles`: `134 files checked, 12 in spike/.`); `.\gradlew.bat :cli:yaraIntegrationTest --rerun-tasks` ran `1` test (`0` skipped, `0` failures, `0` errors).

---

## Implementation notes (ADR 0017): YARA match offset convention and M4 evidence-viewer notes (2026-12-26)
- **ADR 0017 status:** Remains `Proposed`; sections 6.6 and 6.7 are unchanged.
- **Reviewer recommendation (not a decision):** Documentation note recording the exact byte buffers indexed by YARA match offsets in `:core` and `:cli` (ADR 0017 Step 2e Part B item 5, decided 2026-12-12, and ADR 0017 Decision 3):
  - **`AndroidManifest.xml` (`Source.YARA`):** When `Finding.location == "AndroidManifest.xml"` and `source == Source.YARA`, pattern offsets formatted in `Finding.evidence` (`"0x" + m.offset.toString(16).uppercase()` in `YaraFindingMapper.formatStringsEvidence`, per ADR 0017 Decision 3) index the **UTF-8 byte buffer** of `ScanReport.synthesizedManifest` (`synthesizedManifest.toByteArray(Charsets.UTF_8)` in `ScanPipeline.buildYaraEntries`), **not** the raw binary AXML bytes in the APK.
    - `ManifestTextFormatter.format` constructs `synthesizedManifest` with `<!-- Reconstructed AndroidManifest.xml (Separ Manifest Synthesizer v1) -->` and `<?xml version="1.0" encoding="utf-8"?>` header lines, LF (`\n`) line endings (including a trailing `\n`), and XML-escaped / `EvidenceSanitizer.sanitize`-escaped attribute names and values.
    - CLI `--dump-manifest` output (`cli/Main.kt`) is **not** byte-identical to that YARA input buffer because `outStream.println(EvidenceSanitizer.sanitize(manifest))` runs `EvidenceSanitizer.sanitize` over the full text (including element tag names not sanitized by `ManifestTextFormatter`), appends `PrintStream`'s platform line separator (`\r\n` on Windows) after the trailing `\n`, and writes using `outStream`'s encoding (`System.out` default charset rather than explicit `Charsets.UTF_8`).
  - **Other YARA-scanned entries (`classes*.dex`, `lib/*/*.so`, `assets/*`):** `ScanPipeline.buildYaraEntries` passes `ByteArrayInputStream(entry.data)`, so `Finding.evidence` offsets index the extracted raw entry bytes directly.
  - **M4 evidence-viewer implications:**
    1. To highlight a `Source.YARA` match in `AndroidManifest.xml`, the future evidence viewer must index the UTF-8 bytes of the same `ScanReport.synthesizedManifest` representation (neither raw AXML bytes nor CLI `--dump-manifest` stdout).
    2. Because `YaraFindingMapper` now sanitizes `Finding.location` with `EvidenceSanitizer.sanitizeSingleLine` (commit `c3660d1`), `Finding.location` may contain `\uXXXX` / `\n` / `\r` / `\t` escapes that differ from the raw ZIP entry name; the future evidence viewer must not use `Finding.location` directly as an archive entry key to reopen an entry. Introducing structured offsets or raw entry keys requires a separate ADR and contract decision before M4 (ADR 0017 Decision 3).

---

## ADR 0020: Rule Author Attribution and Display

*(Note: numbered ADR 0020 because ADR 0019 is already assigned to `Rule-Validation CI Approach`.)*

- **Date:** 2026-12-26
- **Status:** Accepted (Decided by developer, 2026-12-31)
- **Governance:** Decided by developer, 2026-12-31 (accepted following full end-to-end verification; see Acceptance Note below).
- **Context:**
  - ADR 0018 adopted DRL 1.1 for Separ's own and community-contributed rules, which requires retaining the supplied rule `author` in match output as well as when sharing rules.
  - Contributed YARA rules already require `author` in `meta` (ADR 0018 Addendum 2026-12-13; enforced by `YaraRuleLinter`), whereas `YaraFindingMapper` did not yet propagate `meta.author` to `Finding`.
  - The YAML rule schema (`schema_version: 1`, ADR 0013) used `strictMode = true` with no `author` field, blocking YAML author attribution and contribution rules.
  - `Finding` (ADR 0004) and `SeparJson.compact` (ADR 0006, `encodeDefaults = true`) had no `author` field; adding a field affects golden JSON output (`cli/src/test/resources/golden_report.json`).
- **Proposed decisions (Reviewer recommendation, not a decision):**
  1. **`Finding.author: String? = null` and JSON contract:**
     - Add `val author: String? = null` to `Finding`.
     - Populate with `EvidenceSanitizer.sanitizeSingleLine(...)` in `:core` for `Source.YAML` (`RuleEvaluator`) and `Source.YARA` (`YaraFindingMapper` from `meta.author` string/bytes when present and non-blank; `null` if absent, blank, or non-string/non-bytes).
     - Keep `author = null` for `Source.HEURISTIC` and synthetic YARA findings (`yara-unavailable`, `yara-scan-timeout`, `yara-unscanned-entries`).
     - Keep `SeparJson.compact` unchanged (`encodeDefaults = true`, `ignoreUnknownKeys = true`), emitting `"author":null` or `"author":"<sanitized>"` as an additive field while staying backwards-compatible when reading older JSON lacking `"author"`.
  2. **Display placement:**
     - Display `author` only when non-null in Level 2 technical details (Android Finding detail sheet "About this rule" and Rules tab in M4 per `DESIGN.md` section 7.5/7.9) and as an optional `Author: <sanitized>` metadata line in CLI text output (`TextReportRenderer`); omit when `null`.
     - Never place `author` in Level 1 `title` or `explanation`.
  3. **YAML rule schema (`schema_version: 1`):**
     - Add required `author: String` to `YamlRule`, reject missing or blank `author` in `YamlRuleLoader` and `RuleLintTest`, and backfill `author: "Separ"` on all 9 existing YAML rules under `rules/yaml/`.
  4. **Pre-M5 `.yarc` meta preservation check:**
     - Before Milestone 5 (signed precompiled rule bundles), verify that compiled `.yarc` bundles preserve YARA `author` meta (and other required `meta` fields) through the Android Rust/JNI bridge (`yara_x::Rules::serialize` / `deserialize` -> `RawYaraMatch.meta`).
- **Consequences (if accepted):**
  - Golden JSON report includes `"author"` on every `Finding` (`"author":"Separ"` on the 2 golden YAML findings).
  - External consumers using `ignoreUnknownKeys = true` stay compatible; ADR 0017 remains `Proposed` with sections 6.6 and 6.7 unchanged.

### Acceptance Note (2026-12-31)
- **Decided by developer, 2026-12-31:** ADR 0020 is **Accepted**, confirming full end-to-end verification across:
  - `Finding.author: String? = null` (`:core` model and `SeparJson.compact` JSON output, keeping `author = null` for `Source.HEURISTIC` and synthetic YARA findings),
  - Required non-blank `author` on all 9 bundled YAML rules under `rules/yaml/`,
  - CLI `Author:` metadata output (`TextReportRenderer`) and `SeparCliTest`,
  - Android Level 2 display (`FindingDetailSheet` "About this rule" and `RuleDetailSheet` / `RulesScreen`),
  - `.yarc` metadata round-trip preservation in `yara-x 1.25.0` (M5 Step 1), and
  - Live JNI metadata forwarding (`AndroidYaraScanner` / `native/separ-yara-jni/`) verified on both the API 34 emulator and a physical `arm64-v8a` device.

---

## Implementation notes (pre-M5): yara-x 1.25.0 .yarc header version and metadata preservation (2026-12-31)
- **Governance & ADR status:** Reviewer recommendation (not a decision). `ADR 0017` (`Status: Proposed`, sections 6.6 and 6.7 unchanged) and `ADR 0020` (`Status: Proposed`) remain unedited.
- **Observed (agent-run, 2026-12-31) under `spike/` (`yara-x = "=1.25.0"`, `--no-default-features --features modules-dex-elf`):**
  - Compiling all 3 repository rules under `rules/yara/dex/` with `yara_x::Compiler` and calling `Rules::serialize()` produces a `.yarc` payload starting with magic bytes `b"YARA-X\0\0"` (bytes `0..7`) followed by little-endian `u32` serialization version `14` at bytes `8..11` (`bytes_8_11=[14, 0, 0, 0]`). `Rules::deserialize(...)` reloads all 3 rules cleanly.
  - Round-tripping a synthetic rule (`Separ_Metadata_Probe`, `$s = "SEPAR_META_PROBE"`) through `Rules::serialize()` -> `Rules::deserialize()` and scanning a matching buffer confirms `matching_rules()` preserves `author` (`MetaValue::String`) and all Separ metadata keys (`severity`, `confidence`, `title`, `explanation`, `reference`, `references`, `date`, `description`) intact.
  - Round-tripping the 3 real rules under `rules/yara/dex/` (`Android_Loads_Code_At_Runtime`, `Android_Loads_Dex_From_Memory`, `Android_Runs_Shell_Commands`) through `Rules::serialize()` -> `Rules::deserialize()` and inspecting `rules.iter()` plus scanning a synthetic DEX-magic buffer (`dex\n035\0...Ljava/lang/Runtime;\0exec\0`) confirms `author = "Arshxm"` (`MetaValue::String`) and all 8 `YaraRuleLinter.REQUIRED_META_KEYS` survive `.yarc` serialization intact.
- **Scope note:** This verifies Rust `yara-x 1.25.0` `Rules::serialize` / `Rules::deserialize` metadata and `.yarc` header format `14`; forwarding `Rule::metadata()` across JNI into `:core`'s `RawYaraMatch.meta` belongs to M5 Step 2 (`AndroidYaraScanner`).

---

## ADR 0017: Addendum (2026-12-31 — Governance Sign-Off, Decided by developer, 2026-12-31)

1. **ADR 0017 Accepted (`Decided by developer, 2026-12-31`):**
   - Production Rust-JNI bridge under `native/separ-yara-jni/` is accepted with `yara-x = "=1.25.0"`, Variant B features (`dex-module` + `elf-module`), Ed25519 + SHA-256 signed rule bundles (`separ-rule-bundle-v1`), 16 KB ELF `LOAD` segment alignment (`Align 0x4000`) plus `zipalign -c -P 16 -v 4` verification, and panic containment (`std::panic::catch_unwind`) verified on both the API 34 emulator and a physical `arm64-v8a` device.
   - Historical sections 6.6 and 6.7 (and earlier dated implementation notes) remain unedited. Live `PAGE_SIZE = 16384` kernel runtime verification remains an explicit pre-release check until a 16 KB emulator image or physical 16 KB device is available.
2. **`yara-unscanned-entries` wording approved as-is (`Decided by developer, 2026-12-31`):**
   - Resolves ADR 0017 Step 2e Part B item 4 draft marker with zero code changes: `id = "yara-unscanned-entries"`, title `"Some files were not checked by YARA rules"`, explanation `"YARA rules could not check some files in this app, so results for those files are missing. This is a reason to look, not a conclusion."`, `location = ""`, and evidence format `"1 unscanned file: ..."` / `"<N> unscanned files: ..., and <N-5> more"` (capped at 5 sanitized filenames).
3. **Android packaging decision (`Decided by developer, 2026-12-31`):**
   - Resolves ADR 0017 Step 2e Part B item 2: `packaging { jniLibs { useLegacyPackaging = false } }` (uncompressed 16 KB-aligned `.so`) plus opt-in per-ABI splits (`-Psepar.abiSplits=true`) for releases, keeping universal APK as the default for local and instrumented builds.

---

## ADR 0017 Addendum (2027-01-01): Live 16 KB Kernel Verification & x86_64 Pulley Backend

- **Empirical finding (`Observed (agent-run, 2027-01-01)`):** On an Android 15 (API 35) `x86_64` 16 KB emulator (`getconf PAGE_SIZE = 16384`), `libsepar_yara_jni.so` loaded cleanly (`nativeloader ... ok`), but `yara_x::Rules::deserialize` panicked inside `wasmtime-48.0.12\src\runtime\vm\mmap.rs:310` (`"changing of protections isn't page-aligned"`) because `wasmtime-environ-48.0.12` (`page_size_align`) aligns `x86_64` JIT `.text` to `0x1000` (4 KB) while aligning Android/Linux `aarch64` to `0x10000` (64 KB). `std::panic::catch_unwind` at the JNI boundary trapped the panic non-fatally as `VerificationFailed(code=panic)`.
- **Decision (`Decided by developer, 2027-01-01`):** Enable `yara-x` feature `"pulley"` strictly for Android `x86_64` (`[target.'cfg(all(target_os = "android", target_arch = "x86_64"))'.dependencies]` in `native/separ-yara-jni/Cargo.toml`), leaving `arm64-v8a` and desktop host builds on the accepted Variant B baseline (`arm64-v8a` is 64 KB-aligned in Wasmtime) and keeping `.yarc` header version `14` cross-architecture portable (`native-code-serialization` disabled).
- **Verification (`Observed (agent-run, 2027-01-01)`):**
  - Rebuilt `arm64-v8a` (`10,741,848` B) and `x86_64` (`14,614,536` B) `libsepar_yara_jni.so` via `.\native\separ-yara-jni\build-android.ps1`; NDK `28.1.13356709` `llvm-readelf.exe -lW` confirmed all 4 `LOAD` segments in both `.so` files report `Align 0x4000`.
  - `.\gradlew.bat :app:connectedDebugAndroidTest --rerun-tasks` on API 35 `x86_64` (`Pixel_8-16KB(AVD) - 15`, `PAGE_SIZE = 16384`) passed **9/9 across 3 suites** (`AndroidYaraBridgeInstrumentedTest`: 2, `SeparAppUiTest`: 3, `SeparRuntimePersistenceTest`: 4; `0` failures, `0` errors, `0` skipped).
- **Honest scope note:** Live 16 KB runtime verification is confirmed on API 35 `x86_64`; physical `arm64-v8a` 16 KB hardware remains untested (`arm64-v8a` Wasmtime 64 KB code alignment, ELF `0x4000` `LOAD` alignment, and `zipalign -c -P 16 -v 4` are verified).
