# Separ: design brief (Material 3, Jetpack Compose)

Project name: `Separ`. Do not invent a logo or mascot. Use "Separ" as the wordmark in plain text.

This file is the design source of truth for the Android app. Read all of it before designing. Where this brief and an earlier design disagree, this brief wins.

---

## 1. What you are designing

An open-source Android app that statically triages APK files and installed apps. It runs entirely on the device. For each app it lists **findings**: what was found, where it was found, and why it matters. There is no risk score and no verdict.

- **Distribution:** GitHub releases only, for now. People who install an APK from GitHub are a self-selected, technical group, so design for them first.
- **Primary audience:** malware analysts, mobile security researchers, Android enthusiasts and developers who can read a manifest and want the full evidence, fast, often on a phone, often one-handed.
- **Secondary audience (later):** regular users who want to know whether an app deserves a second look. They do not know what a manifest, a DEX file or a YARA rule is. Do not design extra screens for them in this pass, but keep the door open: every screen leads with plain-language titles and explanations, and technical detail sits in a clearly structured section underneath. One reading flow with layered depth (section 7.0), never two apps or a separate "pro mode".
- **Primary job:** let someone open a report and understand, within seconds, which findings deserve attention, what each one means in plain words, and, for those who want it, exactly what evidence supports it. Evidence must be easy to read, copy and export.
- **Secondary jobs:** browse past reports, check which rule set is loaded and whether its signature is valid, export a report.
- **Later (not v1):** a small, opt-in activity log that records informational notes about unusual background behavior, for analysts to review.

## 2. Design intent

The app should feel like **a careful analyst's field notebook**: calm, precise, evidence-first, quietly confident. It is a tool a professional would trust and a student could learn from, and it should be just as approachable to someone who has never heard of malware analysis: calm, clear, never alarming. It is not a hacker movie and not a consumer antivirus.

Principles:

1. **Evidence over atmosphere.** The most important thing on any screen is the evidence and the explanation. Chrome stays quiet.
2. **Honest about uncertainty.** Static analysis has limits. The UI says so plainly (see section 9).
3. **Standard Material 3, applied with taste.** Use real M3 components, roles, shape, motion and adaptive layouts. Personality comes from color choices, typography, spacing, and especially the writing, not from custom widgets.
4. **One memorable thing.** The finding detail view (what / where / why / evidence, laid out as a clear reading flow) is the signature of the app. Spend effort there. Keep everything else disciplined.
5. **Human, not generated.** See the anti-slop rules in section 5. They are requirements, not suggestions.
6. **Plain first, technical on demand.** The first thing on any screen is understandable without security knowledge. Depth is always available and never hidden permanently.

## 3. Hard product constraints (these shape the UI)

- **No score, no grade, no percentage, no traffic-light verdict for an app.** Do not show A to F, 0 to 100, "risk level", a gauge, a ring, or a shield that turns red.
- **Some users will want a verdict ("is this app safe?"). Do not give one.** Static analysis cannot honestly say it. Give a plain "what stands out" summary instead (section 7.4). The wording must stay calm: a Suspicious finding means "worth a look", not "you are in danger".
- **Finding model** (the UI must show every field):
  - `id` (rule id), `source` (YARA | YAML | HEURISTIC), `severity` (INFO | SUSPICIOUS | MALICIOUS), `confidence` (LOW | MEDIUM | HIGH), `location` (for example `classes2.dex`, `AndroidManifest.xml`, `assets/x.bin`), `evidence` (matched strings or values), `explanation` (plain language), `references` (list of links).
  - Severity and confidence are two separate things. Show both, never merge them into one color.
  - Severity describes the **rule**, not the app. Never write "this app is malware".
- **No CVSS numbers** (a static rule cannot honestly produce one). CWE or OWASP Mobile references may appear as optional reference chips only when a rule declares them.
- **No decompiler in v1.** Do not design a decompiled Java/Kotlin viewer. Evidence is shown as manifest XML excerpts, matched strings, and hex/ASCII windows around a match.
- **On-device, no uploads, no telemetry.** Never design anything that implies sending a file or report to a server. Sharing and exporting go through the Android share sheet and are user-initiated. The app may download a signed rule bundle; show that as "rule updates", clearly separate from the user's files.
- **Two scan sources:** installed apps (via PackageManager, so no file parsing; fewer fields available) and APK files (user-picked, full pipeline). Installed-app reports have no "Files" tab content and may lack some fields. Design for both.
- **Scans are long-running and cancellable.** They run in the background (WorkManager). The UI must survive the app being closed and reopened mid-scan.
- **Rule bundles are signed.** The UI shows the bundle version and whether signature verification passed.

## 4. Ideas carried forward: keep, change, drop

Keep (reshaped to this brief):

| Idea | How it appears here |
|---|---|
| Tap a finding to open a detail bottom sheet | Finding detail (modal bottom sheet on compact, side pane on expanded). Content restructured as what / where / why / evidence / references. |
| Inline annotation under a flagged line | Evidence viewer: a note attached beneath the matching manifest line or hex row, linking back to the finding. |
| Signing inspector (v1/v2/v3 schemes, certificate details) | Signing tab. Add: debug-certificate note and "known signer for this package: matches / differs / unknown". |
| Permissions and components with exported flags | Manifest tab, grouped, with an indicator on rows that triggered a finding. |
| Staged scan progress | Scan progress screen with real stages and real counts (see 7.2). No fake percentage. |
| Filter chips | Severity, source and location filters on the Findings tab. |
| Recent scans on the home screen | Reports list. |
| JSON / SARIF export | Share action on a report; JSON first. |
| Optional CWE / OWASP chips | Reference chips inside finding detail only, when the rule provides them. |

Change:

- Severity labels: use `Info`, `Suspicious`, `Malicious` (rule severity), not Critical/High/Medium/Low.
- "Remediation" text exists only for vulnerability-indicator rules where there is a real fix (for example "set `android:exported` to `false`"). Malware-pattern findings explain significance, they do not give fix steps.

Drop completely:

- The 0 to 100 score, A to F grade, and any ring/gauge for them.
- CVSS scores.
- The decompiled code viewer, taint analysis and jadx stages.
- Neon emerald/cyan accents on slate-navy, gradient washes, glowing shadows, translucent "glass" panels.
- The fake phone bezel. Design the real screen.
- Text under 12 sp, all-caps monospace micro-labels, numbered tab labels ("1. Dashboard"), and "try the interactive demo" callouts.

## 5. Anti-slop rules (mandatory)

The previous design looked like a generic generated dashboard. To avoid that:

1. **No default "hacker" look.** Do not use near-black plus a single neon green/cyan accent. Do not use a purple-to-blue gradient. Do not use the stock M3 baseline purple.
2. **No gradient washes as decoration.** Gradients are not part of this app at all.
3. **Do not chop everything into identical rounded cards.** Use the M3 shape scale with different radii per role (section 6.4). Prefer list rows with dividers or tonal grouping over a card for every item. Use a card only when the content is a self-contained object.
4. **No all-caps eyebrow labels** above headings. No tracked-out uppercase. Use sentence case everywhere.
5. **Monospace only for literal, copyable values** (hashes, file paths, matched strings, hex). Never as a general "technical flavor" for small labels, chips or navigation.
6. **No decorative icons.** Every icon either aids recognition of a repeated thing or is a control. Do not put an icon beside every heading.
7. **No hero.** The home screen does not open with a big number, a score, or a banner. It opens with the two things a person can do.
8. **Numbers only where they mean something.** Do not add stat tiles ("12 scanned, 3 flagged, 0 safe") for decoration.
9. **Restrained motion.** Only motion that answers a user action (opening a sheet, expanding a row, completing a stage) and a calm scan-progress animation. No staggered fade-in on every list, no hover-style bounces, no pulsing glows.
10. **No emoji** in the UI or in sample content.
11. **Realistic content.** Use plausible sample data (section 12), not "Lorem ipsum", not "Sample App 1", not "Acme".
12. **Copy is design.** Write the way section 9 describes. Do not use marketing language ("Powerful", "Supercharge", "Advanced AI").

Before presenting designs, critique your own work against this list and remove one decorative element you are fond of.

## 6. Material 3 foundations

Use the current Material 3 specification (Compose `material3`). Support light and dark. Edge-to-edge. Predictive back.

### 6.1 Color

Seed color: **#2F6B7A** (a muted petrol teal-blue). Tonal palette generated with the Material tonal-spot scheme. Token values below are generated from that seed (the dark scheme's surfaces are lifted slightly so the app is not near-black).

**Light**

| Role | Hex |
|---|---|
| primary | #206778 |
| onPrimary | #FFFFFF |
| primaryContainer | #A9EAFD |
| onPrimaryContainer | #045868 |
| secondary | #4C636A |
| secondaryContainer | #CEE7EF |
| onSecondaryContainer | #3E555C |
| tertiary | #476083 |
| tertiaryContainer | #BCD6FE |
| onTertiaryContainer | #314A6C |
| surface | #F6FAFB |
| surfaceContainerLow | #EFF4F7 |
| surfaceContainer | #E8EFF2 |
| surfaceContainerHigh | #E1E9EC |
| surfaceContainerHighest | #DAE4E8 |
| onSurface | #2B3437 |
| onSurfaceVariant | #576164 |
| outline | #737C80 |
| outlineVariant | #AAB4B7 |

**Dark**

| Role | Hex |
|---|---|
| primary | #9ECEDC |
| onPrimary | #114652 |
| primaryContainer | #285965 |
| onPrimaryContainer | #BBEBFA |
| secondary | #B2CBD3 |
| secondaryContainer | #283F45 |
| onSecondaryContainer | #ABC3CB |
| tertiary | #D3E3FF |
| tertiaryContainer | #314A6C |
| onTertiaryContainer | #BCD6FE |
| surface | #111719 |
| surfaceContainerLow | #151C1E |
| surfaceContainer | #1A2224 |
| surfaceContainerHigh | #1F282A |
| surfaceContainerHighest | #252F32 |
| onSurface | #DDE7EB |
| onSurfaceVariant | #A3ADB0 |
| outline | #6D777A |
| outlineVariant | #40494D |

**Custom semantic roles** (not generated by M3; define them as extended colors and keep them fixed even if dynamic color is on):

| Role | Light color / container / on-container | Dark color / container / on-container |
|---|---|---|
| Info | uses `secondary` / `secondaryContainer` / `onSecondaryContainer` | same |
| Suspicious (amber) | #7A5900 / #FFDF9E / #261A00 | #F2C14E / #4D3800 / #FFDF9E |
| Malicious (M3 error) | #BA1A1A / #FFDAD6 / #410002 | #FFB4AB / #93000A / #FFDAD6 |

Rules:
- Color is never the only carrier of meaning. Severity always appears as **icon + text label**. Confidence always appears as **text** (Low / Medium / High) with an optional three-step indicator.
- Severity container colors are used only on small elements (leading icon tile, chip). Do not tint whole rows or whole screens by severity.
- Dynamic color (Material You) is a Settings option, off by default so screenshots and documentation look consistent. Severity roles remain fixed when it is on.
- Verify contrast: body text at least 4.5:1, large text and UI components at least 3:1, in both themes.

### 6.2 Typography

Typefaces:
- **UI text:** Atkinson Hyperlegible Next (Google Fonts, variable). Chosen for legibility at small sizes and for a distinct, humane character that is not the usual Inter/Roboto look. Fallback: Roboto Flex.
- **Evidence and literal values:** JetBrains Mono. Used only as described in anti-slop rule 5. Fallback: system monospace.

Use the M3 type scale roles; do not invent sizes. Minimum text size is 12 sp.

| M3 role | Size / line height | Weight | Used for |
|---|---|---|---|
| headlineSmall | 24 / 32 | 500 | Screen titles in large top app bar, finding title in detail |
| titleLarge | 22 / 28 | 500 | Section titles in sheets |
| titleMedium | 16 / 24 | 600 | List item headlines, group headers |
| bodyLarge | 16 / 24 | 400 | Explanation text |
| bodyMedium | 14 / 20 | 400 | Supporting text, metadata |
| labelLarge | 14 / 20 | 500 | Buttons, tabs |
| labelMedium | 12 / 16 | 500 | Chips, counts |
| Evidence (custom) | 13 / 20 | 400 (mono) | Matched strings, hashes, paths, hex |

Explanation text line length stays under about 70 characters on tablets and foldables (constrain content width instead of stretching).

### 6.3 Layout and spacing

- 4 dp base grid. Screen margins 16 dp (compact), 24 dp (medium), 24 dp (expanded). Common gaps: 8, 12, 16, 24 dp.
- Touch targets at least 48 dp.
- **Adaptive:** Compact (phone): single pane, navigation bar. Medium (foldable, small tablet): navigation rail. Expanded (tablet): navigation rail plus list-detail, with the finding detail as a side pane instead of a bottom sheet.
- Content is left-aligned. Do not center body content.

### 6.4 Shape, elevation, motion

- **Shape (vary by role):** buttons: full (pill); chips: 8 dp; list-item containers and cards: 12 dp; evidence blocks: 8 dp; bottom sheets: 28 dp top corners; dialogs: 28 dp. Do not apply one radius to everything.
- **Elevation:** tonal (surface container roles), not drop shadows. At most one soft shadow, on the modal bottom sheet scrim boundary if needed.
- **Motion:** M3 motion specs (emphasized easing for large transitions, standard for small). Use container transforms for list item to detail. Respect the system "remove animations" setting.
- **Icons:** Material Symbols Outlined, weight 400, optical size 24. Filled style only for selected navigation items.

## 7. Information architecture and screens

Navigation bar (compact) / rail (medium+) with three destinations: **Scan**, **Reports**, **Rules**. Settings is an icon button in the top app bar. A fourth destination, **Activity**, is added only when the optional activity log (7.11) is enabled.

### 7.0 Reading levels (layered depth)

The same report serves both audiences through three levels. Do not make separate screens for them.

| Level | What it holds | Where it appears |
|---|---|---|
| 1. Plain | Title in everyday words, one-to-three-sentence "what this means", a cautious "what you can do" | Findings list rows, top of Finding detail, report summary |
| 2. Details | Where it was found (file, offset, manifest line), the matched evidence, references | "Technical details" section in Finding detail; Manifest, Signing and Files tabs |
| 3. Raw | Rule id, rule metadata, hashes, hex/ASCII windows, JSON export | "About this rule", Evidence viewer, Share finding (JSON) |

Rules:
- Level 1 always leads. For this GitHub-only release, **Level 2 is expanded by default** because the audience wants the evidence. A Settings option, "Expand technical details by default" (on), lets it be collapsed later when a wider audience arrives.
- Nothing in Level 1 may require knowing a file format, a permission name or a rule language.
- An analyst should be able to reach any raw value in at most two taps from the finding.
- **Later, not in this pass:** tappable glossary sheets for technical terms (what it is, why apps use it, why it is sometimes misused; under 60 words each).

### 7.1 Scan (home)

Large top app bar titled "Scan". Under it:
1. Two large, clearly separated actions as list-style action rows (not hero cards): **Installed apps** ("Pick one app or scan all of them") and **APK file** ("Choose a file from your device"). Each opens the relevant picker.
2. A quiet status line: "Rules 2026.10.2, signature verified" linking to Rules.
3. **Recent reports**, the last five, as list rows (app name, package or file name, version, time, finding counts as text).

Empty state (no reports yet): short instruction and the two actions. No illustration of a shield or robot.

Entry points:
- "Installed apps" must work in one or two taps ("Scan all installed apps").
- An APK received elsewhere (browser, file manager, messaging app) can be opened with Separ from the system share/open menu, so people can check a file before installing it.
- Later, not in this pass: a short first-run screen explaining what the app cannot do.

```
┌──────────────────────────────┐
│ Scan                      ⚙  │  large top app bar
│                              │
│ ▣ Installed apps             │
│   Pick one app or scan all   │
│ ───────────────────────────  │
│ ▣ APK file                   │
│   Choose a file from device  │
│                              │
│ Rules 2026.10.2 · verified   │
│                              │
│ Recent reports               │
│  Northwind Pay  4.12.0       │
│  2 suspicious · 5 info    ›  │
│  ...                         │
├──────────────────────────────┤
│ Scan   Reports   Rules       │
└──────────────────────────────┘
```

### 7.2 Scan progress

Shown as a full screen (or a persistent card if the user navigates away) while a scan runs.
- Stage list: Reading archive, Reading manifest, Checking manifest rules, Running YARA rules, Heuristics. Each stage has a state (waiting, running, done, skipped) shown with icon + text.
- Show real detail on the running stage: "Scanning classes2.dex (3 of 5)". Use a determinate linear progress indicator only when the total is known; otherwise indeterminate.
- "Cancel" is always available. After cancel, keep partial results only if the user chooses to.
- Completion opens the report. Failures explain what failed and what to try (for example "This archive has a damaged header; 3 entries could not be read. Showing results for the rest.").

### 7.3 Reports

List of past reports, newest first, with search. Each row: app name or file name, package, version, scan time, and a text summary of findings by severity. Swipe or overflow to delete. Multi-select to export or delete.

### 7.4 Report detail

Collapsing large top app bar showing the app name. Under the bar:
- Package and version on one line, SHA-256 (truncated, tap to copy, mono).
- A single plain-language summary sentence, for example "2 findings worth a look, 5 for information." If nothing matched, see the empty-state wording in section 9.
- **What stands out:** up to three findings shown first, ordered by severity, then confidence. This is a reading order, not a score. Each shows its plain title and one line of "what this means". "See all findings" leads to the Findings tab.

Secondary tabs: **Findings**, **Manifest**, **Signing**, **Files** (Files only for APK scans).

**Findings tab:**
- Filter chips row: severity (multi-select), source (YARA / YAML / Heuristic), location type (Manifest / DEX / Native / Assets).
- Findings grouped by severity with sticky group headers: Malicious, Suspicious, Info (empty groups hidden).
- Each row: leading severity icon in a small tonal tile; headline = human-readable rule title; supporting line = location; trailing = confidence as text ("High confidence"). Rule id is shown in the detail view, not in the row.
- Tapping a row opens Finding detail.

```
┌──────────────────────────────┐
│ ←  Northwind Pay          ⋮  │
│ com.northwind.pay · 4.12.0   │
│ SHA-256 e3b0c442…b855  ⧉     │
│ 2 suspicious, 5 info.        │
│ Findings Manifest Signing Files│
│ [Severity ▾][Source ▾][Where ▾]│
│ Suspicious                   │
│  ⚠ Loads code at runtime     │
│    classes2.dex   High conf. │
│  ⚠ Overlay + accessibility   │
│    AndroidManifest.xml  Med. │
│ Info                         │
│  ⓘ Debug signing certificate │
│  ...                         │
└──────────────────────────────┘
```

### 7.5 Finding detail (the signature screen)

Modal bottom sheet (compact) that can expand to full height; side pane on expanded layouts. Reading order:

**Level 1 (always visible)**
1. **Title** (headlineSmall) in plain language, with severity chip and confidence chip beside or below it (text + icon). A caption explains the chips: "Severity of the rule, not a verdict on the app."
2. **What this means:** the rule's `explanation`, in plain language (bodyLarge). Technical terms are tappable and open the glossary sheet.
3. **What you can do (later, not in this pass):** one or two cautious, concrete steps, shown only when a rule provides advice. Example: "If you did not expect this from this app, check where you installed it from, and review the permissions you granted it." Never alarmist; never "delete immediately". Leave this block out of the v1 designs.

**Level 2 and 3 (under "Technical details", expanded by default and collapsible; a Settings option sets the default)**
4. **What was found:** one or two sentences stating the match factually: "The rule `Android_Example_Loader` matched in `classes2.dex`."
5. **Where:** location and, when available, offset or manifest line. A "View in context" button opens the Evidence viewer at that spot.
6. **Evidence:** matched strings or values in a mono block with a copy button. Long evidence is collapsed with "Show all (n)".
7. **References:** list of links. CWE / OWASP chips appear here when the rule declares them.
8. **About this rule:** source (YARA / YAML / Heuristic), rule id, author, date, family if any, rule bundle version, rule hash. Collapsed inside Technical details.

**Actions (always reachable):** Copy evidence, Share finding (JSON), "Report a false positive" (opens a prefilled GitHub issue in the browser; nothing is sent by the app).

Use dividers or tonal grouping between these blocks. Do not wrap each block in its own card.

### 7.6 Evidence viewer

Full screen, opened from a finding or a manifest row.
- **Manifest XML:** line-numbered, horizontally scrollable, soft-wrap toggle. Lines related to findings get a subtle severity container background and a small annotation row beneath them ("Matches overlay + accessibility rule", with "Open finding").
- **Binary matches (DEX, native, assets):** hex plus ASCII window around the match (about 256 bytes before and after), matched bytes highlighted, offset shown. Next/previous match controls.
- Header shows file name, size and entry path. Search within the view. Copy selected text.
- Handle large content with virtualized lists.

### 7.7 Manifest and permissions tab

Grouped lists: Permissions (dangerous, special/appop, normal), Components (activities, services, receivers, providers) with an "exported" label and intent filters on expand, and Flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`, target SDK). Rows that contributed to a finding show a small indicator linking to it. Searchable. Installed-app reports show the same tab from PackageManager data.

- **Manifest could not be parsed state:** When binary AXML decoding fails (corrupted headers, truncated data), the tab displays a plain, honest card: *"Couldn't read the manifest: the file is damaged. Other checks still ran."* This is linked directly to the `manifest-malformed` finding (`confidence = MEDIUM`, explaining the file may simply be damaged or tampered with).

### 7.8 Signing tab and Files tab

**Signing:** signature schemes (v1, v2, v3, v4) as a simple list with "Present" / "Not present" / "Not checked". For a lone APK without an accompanying `.idsig` companion file, v4 is reported as "Not checked" (v4 signature metadata resides in a separate companion file that cannot be verified from the APK container alone). Certificate details: subject, issuer, valid from/to, algorithm, SHA-256 and SHA-1 fingerprints (mono, copyable). Notes tied to rules ("Signed with a debug certificate") link to their findings. "Known signer for this package": matches / differs / unknown, with a short explanation of what that comparison means.

**Files (APK only):** archive entries with name, type, size and compression, sortable. Entries that matched a rule are marked. Optional entropy indicator as a small text value, not a chart.

### 7.9 Rules

- Status block: bundle version, signature verification result, last checked, "Check for updates" button. Show what updating does ("Downloads a signed rule bundle; no files are uploaded").
- Rule list with search and filters (YARA / YAML, family). Rule detail shows metadata and reference links.
- A section for rules automatically disabled for exceeding time or memory limits, with the reason.

### 7.10 Settings

Theme (system, light, dark), dynamic color toggle, "Expand technical details by default" (on), default export format, language, activity log (optional, 7.11), a plain-language privacy statement ("Files and reports stay on this device"), open-source licenses, about.

### 7.11 Activity log (optional, later milestone)

An opt-in module. Onboarding screen explains what it reads (per-app background activity statistics), that usage access must be granted in system settings, and that nothing leaves the device. The Activity destination lists dated entries. Each entry is an **Info** finding in the same shape (app, time window, evidence such as bytes transferred, plain explanation: "Background network activity during quiet hours. This is common for sync and updates; review if the app has no such function."). Per-app "ignore" action. Export as JSON. No alarming styling; same Info treatment as other Info findings. For regular users, add one line of context to every entry: "Not a problem by itself." The log is raw material for review, and the onboarding screen must say so.

## 8. Component map (use real M3 components)

| Need | Component |
|---|---|
| Top bars | Large/medium top app bar with collapsing behavior; small top app bar in sheets and viewers |
| Primary navigation | Navigation bar (compact), navigation rail (medium and expanded) |
| Report sections | Secondary tabs |
| Filters | Filter chips (with dropdown menus where multi-value) |
| Severity and confidence | Assist-style chips or small labeled badges: icon + text; read-only, not clickable |
| Lists | M3 list items (one-, two-, three-line) with dividers; sticky group headers |
| Detail on phone | Modal bottom sheet with drag handle |
| Detail on tablet | Side pane (supporting pane in list-detail layout) |
| Confirmations | Basic dialog (delete, cancel scan) |
| Transient feedback | Snackbar ("Evidence copied") |
| Progress | Linear progress indicator (determinate when known) |
| Actions | Filled button for the one primary action per screen, tonal or text buttons for others; icon buttons for copy/share |
| Search | M3 search bar with search view |
| Term explanations (later) | Small modal bottom sheet (glossary) opened from underlined terms |
| Expandable depth | List item with expand/collapse ("Technical details"), animated in place |

## 9. Voice and content

Principles: write for the person using the app, in plain verbs and sentence case. Say what is true and no more.

- Use the words **finding**, **rule**, **evidence**, **location**. Avoid "threat", "infection", "danger", "safe", "clean", "secure", "protected".
- State matches factually: "Matches rule Android_Example_Loader (family: Example)." Never: "This app is malware."
- Severity chips read **Info**, **Suspicious**, **Malicious**, and carry a tooltip or caption: "Severity of the rule, not a verdict on the app."
- When nothing matches: "No rules matched. This does not mean the app is safe. Packed or encrypted code can hide from static rules." Keep this honest line; do not replace it with a green check.
- Buttons name the action: "Copy evidence", "Check for updates", "Choose APK file". An action keeps the same name everywhere ("Share finding" produces a share sheet, not "Exported").
- Errors say what happened and what to do next, without apology. Example: "Couldn't read classes3.dex: the file header is damaged. The other 4 files were scanned."
- Empty states are instructions, not moods.

- Write Level 1 text for a general reader, at about a lower-secondary reading level: short sentences, everyday words, one idea per sentence. Put the technical name in Level 2, not in the title. Prefer "Loads code at runtime" over "DexClassLoader reference".
- Keep Suspicious calm. Pair it with context: "Many legitimate apps do this, so this is a reason to look, not a conclusion."
- Advice is cautious and optional ("check", "review", "consider"). Do not tell people to panic, delete, or factory-reset.

Do not use: exclamation marks, "Oops", "Awesome", "Powerful", "Supercharge", "AI-powered".

## 10. Accessibility and internationalization

- WCAG AA contrast in both themes; verify custom severity roles.
- Every severity has icon + text. Every icon-only button has a content description.
- Support font scaling to 200% without clipped or overlapping content; evidence blocks scroll horizontally instead of truncating silently.
- TalkBack: findings read as "Suspicious, high confidence. Loads code at runtime. Location classes2.dex." Sheets and viewers announce their title on open.
- Full keyboard and D-pad focus order for large screens.
- **RTL from day one.** Mirror layouts for Persian and Arabic. Hashes, file paths, package names, matched strings and hex stay left-to-right inside RTL layouts (isolate them as LTR text spans). Leave room for string expansion (translations can run 30 to 40% longer).
- Text selection and copy work on all evidence and metadata.
- Support a first-time user: every screen has an obvious next action, no gesture is the only way to do something, and nothing depends on knowing security vocabulary.

## 11. Deliverables and process

Work in this order:

1. **Plan first.** Before any screens, write a short design plan: palette (confirm or justify any change), type, layout concept, and three principles. Then review it against section 5 and say what you changed and why.
2. **Theme code.** Provide `Color.kt`, `Type.kt`, `Shape.kt` and `Theme.kt` for Compose Material 3, including the extended severity roles and a light/dark `ColorScheme`.
3. **Screens**, at minimum: Scan (home), Scan progress, Report detail (Findings tab), Finding detail, Evidence viewer (manifest and hex variants), Manifest tab, Signing tab, Rules. Each in light and dark. Show Finding detail with Technical details expanded (default) and collapsed. Also show the Report detail "What stands out" block. Report detail and Finding detail also in an expanded (tablet) layout, and one screen in RTL.
4. **Component notes** for anything not a stock M3 component (the evidence block, the annotation row, the severity chip) with exact paddings, shapes and states (default, pressed, focused, disabled).
5. If prototyping in HTML/React, use these exact tokens (as CSS variables) and the M3 shape/type scales. Do not use Tailwind's default slate/emerald palettes, and do not wrap screens in a device frame.
6. **Self-critique** against section 5, listing what you removed.

Definition of done: someone who has never seen the app can open a report, find the most important finding, see where it came from, read why it matters, and copy the evidence, without any text smaller than 12 sp and without any score.

## 12. Sample content to use in designs

Use these (fictional) apps and findings. Keep the wording style.

**Apps:** Northwind Pay (`com.northwind.pay`, 4.12.0), Fieldnotes Scanner (`org.fieldnotes.scanner`, 2.4.1), a sideloaded file `update_v3.apk`.

**Findings (shape of the real model):**

1. Severity Suspicious, confidence High, source YARA. Title: "Loads code at runtime". Rule id `Android_Example_Loader`. Location `classes2.dex`. Evidence: `Ldalvik/system/DexClassLoader;` at offset `0x1A40`. Explanation: "This file references DexClassLoader, which lets an app load and run code that was not part of the original install. Many legitimate apps do this (plugins, updates), and many loaders do it to hide a second stage."
2. Severity Suspicious, confidence Medium, source YAML. Title: "Can draw over other apps and read the screen". Rule id `perm-overlay-accessibility`. Location `AndroidManifest.xml`. Evidence: permission `android.permission.SYSTEM_ALERT_WINDOW`; service `.AssistService` bound with `android.permission.BIND_ACCESSIBILITY_SERVICE`. Explanation: "Drawing over other apps together with an accessibility service is a pattern used by banking trojans to capture input. Some accessibility and assistant apps legitimately use both."
3. Severity Info, confidence High, source YAML. Title: "Signed with a debug certificate". Rule id `sign-debug-cert`. Location `META-INF/CERT.RSA`. Evidence: subject `CN=Android Debug, O=Android, C=US`. Explanation: "Apps released to users are normally signed with a private release key. A debug certificate suggests a test build or a repackaged app."
4. Severity Info, confidence High, source YAML (vulnerability indicator). Title: "Component exported without a permission". Rule id `vuln-exported-component-no-permission`. Location `AndroidManifest.xml`, line 42. Evidence: `<activity android:name=".PaymentCallbackActivity" android:exported="true"/>`. Explanation: "Other apps on the device can start this screen. If it handles sensitive actions, it should require a permission or be set to `android:exported="false"`." References: CWE-926.
5. Severity Info, confidence Low, source HEURISTIC. Title: "High-entropy asset". Location `assets/x.bin`. Evidence: entropy 7.96 over 412 KB. Explanation: "The file looks compressed or encrypted. Packed content cannot be inspected by static rules."

**Plain-language layer** (Level 1 text to show at the top of those findings; the "What you can do" lines are for a later pass and can be left out of v1 mockups):

1. "Loads code at runtime". What this means: "This app can download and run extra code after you install it. Updates and plug-ins work this way, and so does some unwanted software." What you can do: "If you did not expect this from this app, check where you installed it from."
2. "Can draw over other apps and read the screen". What this means: "The app can show content on top of other apps and use accessibility features to see what is on screen. Some assistive apps need both. Some banking malware uses them to capture what you type." What you can do: "If this is not an accessibility or assistant app, review the permissions you granted it."
3. "Signed with a test certificate". What this means: "Apps from stores are normally signed with a private release key. A test certificate often means a development build or a modified copy of an app." What you can do: "Prefer the version from the official store if you have a choice."

**Rule bundle:** version `2026.10.2`, signature verified, 148 rules (96 YARA, 52 YAML).

## 13. Out of scope for this design pass

Authentication or accounts, cloud features, a social feed, scoring or ranking apps, a decompiler, dynamic analysis views, ads, onboarding carousels, a first-run screen, glossary sheets and "what you can do" advice (these are planned for later, if the audience grows beyond analysts and power users), marketing screens, and any logo or brand work.
