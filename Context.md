# Separ (Android APK Triage Tool)

An open-source Android security tool that statically triages APK files and installed apps, using community-contributed YARA rules plus a small set of data-driven manifest/permission/signing rules. Every finding explains *what was found, where, and why it matters*. No opaque risk score.

- Project name: **Separ**
- Base package: `io.github.arshxm.separ`
- Upstream repo: `github.com/Arshxm/Separ`
- CLI command: `separ`

Use this file as the project brief / `AGENTS.md` / `CLAUDE.md` seed for a coding agent or a Claude Project. Items marked **Decided** come from the developer; items marked **Proposed** were suggested in discussion and still need a decision.

Companion file: `DESIGN.md` (UI/UX brief for Material 3).

---

## 1. Goals and non-goals

**Goals**
- Static triage of APK files (user-picked) and installed apps (via `PackageManager`).
- Evidence-based findings: location + rationale for each.
- Community-extensible YARA rule set with a validated contribution pipeline.
- Core logic reusable as a JVM CLI and inside the Android app.
- Everything on-device by default. No file uploads.
- **Decided:** released on GitHub only, for now. The primary audience is analysts, researchers, Android enthusiasts and developers. Regular users may come later; the UI keeps that door open with layered depth: plain titles and explanations first, technical evidence in a section beneath it (see `DESIGN.md` section 7.0).
- **Decided:** a side feature, an opt-in informational activity log (section 7), that records unusual background behavior for analysts to review.
- **Proposed:** vulnerability-indicator rules in the YAML layer (section 5).

**Non-goals (v1)**
- Dynamic analysis / sandboxing.
- Cloud scanning or telemetry.
- A single "% malicious" score, grade, or risk gauge.
- Real-time protection. Note: the activity log is periodic and informational, not real-time protection. Scope can grow when a feature serves security; record any change to the non-goals in `docs/decision-log.md`.
- A decompiler or decompiled-code viewer in v1.

## 2. Architecture

```
Separ/
├── core/            # Kotlin/JVM library, NO Android dependencies
│   ├── extract/     # ZIP handling, robust to malformed/fake-encrypted entries & ZIP-bomb limits
│   ├── manifest/    # AXML parsing -> structured model
│   ├── rules/       # YAML rule engine (permissions, components, signing, vulnerability indicators)
│   ├── yara/        # YARA adapter (interface + implementations)
│   ├── heuristics/  # entropy, hidden DEX, ABI mismatch, loader indicators
│   └── report/      # Finding model + JSON/text renderers
├── cli/             # JVM CLI wrapping core (first deliverable, command: separ)
├── app/             # Android app (Compose UI) wrapping core
├── rules/
│   ├── yara/        # community YARA rules (dex/, native/, assets/)
│   └── yaml/        # permission/component/signing rules
├── corpus/          # test manifest: benign set + expected findings (no samples in repo)
└── docs/            # architecture, decision log, status, threat model, CONTRIBUTING
```

Key design points:
- `core` exposes `scan(apk: ApkSource): ScanReport`. CLI and app are thin shells.
- YARA sits behind an interface (`YaraScanner`) so implementations can be swapped (see section 8).
- Findings share one model:

```kotlin
data class Finding(
    val id: String,            // rule id
    val title: String,         // short plain-language name shown in lists
    val source: Source,        // YARA | YAML | HEURISTIC
    val severity: Severity,    // INFO | SUSPICIOUS | MALICIOUS
    val confidence: Confidence,// LOW | MEDIUM | HIGH
    val location: String,      // e.g. "classes2.dex", "AndroidManifest.xml", "assets/x.bin"
    val evidence: String,      // matched strings / values
    val explanation: String,   // why it matters, plain language
    val references: List<String>,
    val author: String? = null // proposed (ADR 0020): rule author for attribution; null for heuristics
)
```

Severity describes the rule, not the app. The activity-log entries also use this model (source HEURISTIC, severity INFO).

- **Decided:** `title` (short plain-language name shown in lists and as the sheet title) is part of the `Finding` model and rule metadata.
- **Decided:** JSON output is a public contract (ADR 0006). `SeparJson.compact` defines the machine contract (`prettyPrint = false`, `encodeDefaults = true`, `ignoreUnknownKeys = true`).
- **Decided:** The extractor enforces configurable ZIP-bomb limits (ADR 0007). If limits are tripped on legitimate entries, warnings and structured anomalies are recorded.
- **Decided:** For a lone APK, signature scheme v4 is reported as `"not checked"`, never `"not present"` (since v4 data resides in a companion `.idsig` file).
- An optional `advice` field (a cautious next step in plain words) is deferred until the audience includes regular users.

## 3. Analysis pipeline

1. **Extract**: open APK as ZIP; tolerate malformed headers and fake-encrypted entries; produce a list of entries (DEX, native libs, assets, manifest, certs).
2. **Parse manifest**: binary AXML via a parser library (not regex). Output permissions, components (activities/services/receivers/providers), exported flags, intent filters, priorities.
3. **Run YAML rules** over the structured manifest + signing info:
   - Permission combos: SMS + notification listener, overlay + accessibility, `REQUEST_INSTALL_PACKAGES` + `QUERY_ALL_PACKAGES`.
   - Components: accessibility services, device-admin receivers, high-priority SMS receivers, exported components.
   - Signing: debug cert, cert details, mismatch against known-good cert for a package name (repackaging detection).
   - **Proposed** vulnerability indicators (cheap, data-only): `debuggable`, `allowBackup`, `usesCleartextTraffic`, low `targetSdkVersion`, exported components without a permission, WebView JavaScript bridges, packages/versions matching known CVEs.
4. **Run YARA** on each extracted piece separately (never on the raw APK, since entries are compressed): every DEX, asset, `.so`, and the decoded manifest.
5. **Heuristics**: DexClassLoader / Runtime.exec / reflection density, high-entropy assets, DEX files outside standard paths, native libs without matching ABI, URL/IP/domain extraction.
6. **Report**: list of `Finding`s grouped by severity, each with location + explanation. JSON for machines (SARIF export is a possible later format), readable text/Compose UI for humans.

Known limitation: packers and encrypted loaders defeat stage-1 string rules. Future work: decrypt known loader schemes (e.g. XOR-based asset loaders), then rescan the stage-2 payload. The UI must say plainly that "no rules matched" does not mean an app is safe.

## 4. Two scan modes

- **Installed apps**: use `PackageManager` for permissions, services, signatures. No APK parsing needed, so easiest first version. Note: Android 11+ package visibility requires declaring `QUERY_ALL_PACKAGES`. With GitHub-only distribution this is not restricted by Play policy, but it would matter if the app later goes to F-Droid or Play; verify the requirements then.
- **APK file picker**: full pipeline above.

## 5. Rule formats

**YARA** (community-contributed): required `meta` fields: `author`, `title`, `explanation`, `severity`, `confidence`, `date`, `description`, `reference`; optional: `hash` (sample SHA-256s, added when available; the planned true-positive CI check in section 6 will need them once it exists), `family`.

```yara
rule Android_Example_Loader
{
    meta:
        author = "..."
        title = "Loads code at runtime"
        explanation = "This file references DexClassLoader, which lets an app load code at runtime. Many legitimate apps do this, and some loaders use it to hide a second stage. This is a reason to look, not a conclusion."
        date = "YYYY-MM-DD"
        description = "..."
        reference = "..."
        hash = "<sha256>" // optional: sample SHA-256, added when available
        severity = "suspicious"
        confidence = "medium"
    strings:
        $a = "Ldalvik/system/DexClassLoader;" ascii
    condition:
        uint32(0) == 0x0A786564 and filesize < 5MB and $a
}
```

**YAML** (manifest/permission/signing rules): data-only, never executable. Example shape:

```yaml
schema_version: 1
id: perm-overlay-accessibility
author: "Separ" # proposed (ADR 0020): required non-blank rule author
title: Can draw over other apps and read the screen
severity: suspicious
confidence: medium
cwe: null
when:
  all:
    - permissions_all:
        - "android.permission.SYSTEM_ALERT_WINDOW"
    - components_any:
        - type: service
          permission: "android.permission.BIND_ACCESSIBILITY_SERVICE"
explanation: This app can show content on top of other apps. It also declares an accessibility service, which can see what is on screen. Some assistive apps need both. The same pair is a pattern associated with some banking malware that captures what people type. This is a reason to look, not a conclusion.
references:
  - "https://attack.mitre.org/techniques/T1417/002/"
  - "https://attack.mitre.org/techniques/T1453/"
```

## 6. Community contribution pipeline

Flow (GitHub-based):
1. One rule per file in `rules/yara/<category>/`.
2. Contributor opens PR using template: family/behavior, sample hashes, source/reference, duplicate check.
3. **CI** (GitHub Actions) on every PR:
   - Compile + lint (`yarac` / `plyara`, or the YARA-X `yr check` tooling if YARA-X is adopted), enforce required metadata.
   - **Performance check** on a large benign set; reject slow rules (bad regex, loose short strings).
   - **False-positive test** against benign corpus (e.g. F-Droid apps); fail on any hit.
   - **True-positive test** against contributor-supplied hashes (samples fetched by hash, not stored in repo).
   - Duplicate/overlap check against existing rules.
4. Maintainer review (at least one approval; protected main branch; signed commits for maintainers).
5. **Release**: merged rules compiled into a **versioned, signed bundle** (Ed25519; public key embedded in the app). App downloads the bundle and verifies the signature.

Rule requests: GitHub Issues with a "rule request" template (family, hashes, report links). In the app, "Report a false positive" opens a prefilled GitHub issue in the browser; the app uploads nothing.

## 7. Activity log (side feature, later milestone)

**Decided:** it is one feature alongside the main triage tool, not a monitoring product. Unusual-time activity is only a red flag in a log for analysts to review; it is informational and never presented as a verdict. Motivation: help spot legitimate apps that may be abused through a vulnerability.

Proposed implementation (keep it small):
- Opt-in. A periodic `WorkManager` job (not an always-on service) samples per-app background activity (`NetworkStatsManager`, `UsageStatsManager`; both need the user to grant usage access) and appends entries to a local Room log.
- A simple time rule (configurable quiet hours, traffic threshold) marks entries. No baselines, no ML, no scoring in the first version.
- Entries use the `Finding` shape with `source = HEURISTIC`, `severity = INFO`, and neutral wording ("common for sync and updates; review if the app has no such function").
- Exportable as JSON. Per-app ignore list to reduce noise.
- Where useful, show the app's static vulnerability indicators next to a log entry (exposed components plus unusual background activity is a stronger lead than either alone).
- Known limits: stats are bucketed (coarse time resolution), benign apps are active at night (noise), and without root the tool sees *that* behavior changed but not *why*.
- Later, optional, needs its own design: opt-in sharing of anonymized aggregates to spot newly exploited app versions. This conflicts with "no telemetry by default" and is not part of the first version.

## 8. YARA engine (research findings and proposal)

Findings from research:
- There is no polished, ready-made "YARA for Android" library.
- **YARA-X** (VirusTotal's Rust rewrite of YARA) is the strongest candidate. VirusTotal uses it in production and has put classic YARA in maintenance mode. It has Python/JS bindings, a `dex` module, and tooling (`yr`, language server). The open-source HydraDragonAV-Mobile project runs YARA-X on Android through JNI built with `cargo-ndk`, with a `pulley` feature that uses an interpreter instead of JIT so one compiled rule file works across ABIs.
- Newer YARA-X releases reportedly allow modules to live in external crates without forking (verify in official release notes).
- Classic YARA via `yara-java` exists for the JVM, but it targets old YARA versions.
- Public evidence of YARA on Android devices is thin: one open-source AV (HydraDragon), student projects, server-side platforms (Koodous). A Google Play Protect YARA hint appeared in an APK teardown but is unconfirmed. No major commercial Android AV was confirmed to ship YARA on-device.
- Rules written for classic YARA mostly work in YARA-X but not all; test any imported rule sets early.

**Decided** approach (engine is YARA-X through a Rust bridge; details pending ADR 0017):
- Keep the `YaraScanner` interface. CLI: shell out to the `yr` binary (or the same Rust crate). Android: a thin Rust `cdylib` over YARA-X with a very small JNI surface (load compiled rules, scan buffer/file, free), built with `cargo-ndk`; consider UniFFI to generate Kotlin bindings.
- Load precompiled rules (`.yarc`) from the signed bundle, never compile rule text on the phone. The CLI uses text rules; precompiled .yarc applies to the Android bridge only.
- Do not fork the engine. Differentiate in layers above it: YAML manifest/signing/vulnerability rules, explanations on every finding, stage-2 rescanning after decryptor plugins, and the rule-quality CI pipeline.
- Start by scanning the decoded manifest as its own piece; consider a custom YARA-X module for APK data only if that proves too limiting.
- Build the Android bridge at M4/M6; do not let NDK setup block M1/M2.
- First spike: a hello-world `.so` for arm64-v8a called from a Compose button, to measure APK size growth, scan time and memory. Fallbacks if too heavy: libyara via NDK, or a minimal in-house matcher for v1.
- Cost to weigh: Rust toolchain in the build vs the goal of deepening Kotlin.
- Engineering notes: catch Rust panics at the boundary, avoid copying large buffers across JNI, per-scan timeouts and memory caps, native libs aligned for 16 KB pages.

## 9. Security considerations

- Rule bundle must be signed; the app rejects unsigned/invalid bundles.
- Rules and YAML are declarative only. Nothing executes.
- Guard against rule poisoning (rules that defame legitimate apps or are tuned to miss real malware): review, protected branches, signed commits.
- On-device resource caps: per-rule time and memory limits; auto-disable offenders; run scans in `WorkManager`, not the foreground.
- No file upload by default; any future upload must be opt-in and clearly disclosed.
- UI wording: "matches rule X (family Y)", not "this app is malware". Keep Suspicious calm, give no score or "safe" claim, and keep any future advice cautious ("check", "review"), never "delete immediately". This matters more if regular users start using the app.
- Rule versioning and deprecation so the database doesn't grow forever.

## 10. Tech stack

- Language: Kotlin (core + CLI + app); Python acceptable for early prototyping of extraction/rules. Rust only for the optional YARA-X bridge.
- UI: Jetpack Compose, Material 3 (see `DESIGN.md`).
- Async: coroutines + Flow for the scan pipeline.
- Background: WorkManager.
- Storage: Room for scan history and the activity log.
- Parsing: `io.github.reandroid:ARSCLib` (v1.4.0) decodes extracted `AndroidManifest.xml` bytes only. `net.dongliu:apk-parser` rejected (archived Sept 2020, crashes on fake-encrypted and truncated ZIPs).
- Signing: `com.android.tools.build:apksig` (pinned 8.11.1) handles signature scheme detection (v1/v2/v3/v4) and certificate details.
- DEX inspection: dexlib2 (later milestones).
- YARA: see section 8.
- Testing: JUnit 5 + corpus-based regression tests (benign set + expected findings).
- CI: GitHub Actions.

## 11. Design direction (see `DESIGN.md`)

**Decided:** modern, professional, human Material 3 design, deliberately not the generic generated-dashboard look.

Ideas carried forward (reshaped to this project; confirm the list): finding detail bottom sheet, inline annotations in an evidence viewer, signing/certificate inspector (v1/v2/v3), permission and component lists with exported flags, staged scan progress with real stages, severity/source filter chips, recent reports list, JSON/SARIF export, optional CWE/OWASP reference chips.

Dropped from consideration: score and grade, CVSS, decompiled viewer and taint analysis, neon/gradient/glow styling, fake device bezel, sub-12 sp text.

Audience decision: GitHub-only release, analysts and power users first. One reading flow with three levels (plain, details, raw). Level 1 (plain title and explanation) leads; technical details are expanded by default and collapsible via a Settings option. Deferred until the audience widens: glossary sheets, the `advice` field and a first-run screen.

Design brief decisions in `DESIGN.md` (adjust if you disagree): seed color #2F6B7A (petrol teal-blue), Atkinson Hyperlegible Next for UI text and JetBrains Mono only for literal evidence values, severity shown as icon plus text with fixed custom roles (Info / Suspicious amber / Malicious error red), navigation Scan / Reports / Rules with Settings in the top bar, adaptive layouts (rail and side pane on larger screens), RTL-ready, honest empty state ("no rules matched" is not "safe").

## 12. Milestones

1. **M1: CLI prototype**: extract APK, parse manifest, run a handful of YAML rules (including a few vulnerability indicators), print findings with explanations.
   - *Step 1 (Foundations & Models): Done.*
   - *Step 2 (Resilient Extraction): Done.*
   - *Step 3 (Manifest Model & Signing): Done.*
   - *Step 4 (YAML Rule Engine): Done.*
   - *Step 5 (Report & CLI Orchestrator): Done.*
2. **M2: YARA integration**: scan extracted DEX/assets/.so via YARA; unify findings; build test corpus and regression tests.
3. **M3: Public repo**: README, CONTRIBUTING.md, PR/issue templates, rule-validation CI workflow, 10 to 20 high-quality seed rules written from own analyses.
4. **M4: Android app**: Compose UI (per `DESIGN.md`) wrapping `core`; installed-app scan mode first, then APK picker.
5. **M5: Signed rule bundles**: release workflow, in-app updates with signature verification.
6. **M6 (optional)**: on-device YARA via NDK/Rust bridge (if not already done at M4); decryptor plugins for known loader schemes then rescan stage 2.
7. **M7 (optional)**: activity log side feature (section 7), after the app and Room history exist.

## 13. Licensing

- Code: Apache-2.0 (**Decided** - see ADR 0003).
- Rules: Detection Rule License (DRL) 1.1 for Separ's own and community-contributed rules (**Decided** - see ADR 0018). Code stays Apache-2.0.
- Verify license compatibility before importing rules from other repos. Check the license of any engine or library adopted (YARA and YARA-X are BSD-licensed as far as known; confirm). Rule sets under GPL-2.0, GPL-3.0, CC-BY-SA or any non-commercial license are not imported; DRL 1.1, MIT and Apache-2.0 sources need a per-rule header check and kept notices (**Decided**, ADR 0018).

## 14. Open decisions

- YARA engine: **Decided:** YARA-X reached through a Rust bridge (Android bridge built at M4/M6; implementation details and spike pending ADR 0017).
- Distribution: **Decided** for now: GitHub releases only. F-Droid or IzzyOnDroid later is optional; revisit `QUERY_ALL_PACKAGES` then. Decide how the app itself is updated (GitHub releases, and whether to document Obtainium-style updating); rule bundles update separately and are signed.
- Whether to add the vulnerability-indicator YAML rules at M1/M3.
- Whether the activity-log baseline is per-app only, and when it is scheduled.
- Rule license: **Decided** DRL 1.1 (ADR 0018). Showing the rule author in match output is still open and needs its own ADR before M4.
- Community rule sets: exclusion list **Decided** (ADR 0018); which specific sets can be imported is still a per-rule check.
- Confirm the list of ideas carried forward and the design decisions in section 11.
- Later, if regular users arrive: the `advice` field, glossary sheets, a first-run screen, and what the app says when a rule with MALICIOUS severity matches without implying a verdict.

## 15. Instructions for the coding agent

See [`AGENTS.md`](AGENTS.md) at the repository root for the required reading order, operating rules, working agreement, and constraints.

