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
  - Adopt `io.github.reandroid:ARSCLib:1.4.0` (active release July 2, 2026; Apache-2.0 license).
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

