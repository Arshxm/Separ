# Agent Guidelines for Separ

Welcome to the **Separ** codebase. This file specifies instructions and operating constraints for all AI coding agents working on this repository.

## Required Reading Order

Before starting or resuming any task, read these documents in the following exact order:
1. `docs/STATUS.md`: The living project status: current milestone/step, what was built, what is next, open decisions, and resumption instructions.
2. `Context.md`: The architectural brief, analysis pipeline, rule specifications, and non-goals.
3. `DESIGN.md`: The UI/UX specification (Material 3) ensuring domain models align with all UI fields and display rules.
4. `docs/decision-log.md`: The record of architectural decision records (ADRs), alternatives, and tradeoffs.

## Operating Rules

1. **Update `docs/STATUS.md` at the end of every step:**
   - Keep status synchronized with repo state.
2. **Stop after each step and report:**
   - Work in small, incremental steps.
   - Run tests, explain what was built and why, and wait for developer review before advancing to the next step.
3. **Ask before open decisions:**
   - You propose; the developer decides.
   - For library choices, architectural forks, or items in Context.md section 14, explain tradeoffs briefly and ask.
4. **On-device and offline principle:**
   - Strictly NO network calls, telemetry, or file uploads.
   - Everything runs locally on-device.
5. **No live malware:**
   - Never write, commit, or download live malware or working exploit code.
   - All test fixtures must be generated programmatically in test code or referenced by hash only.
6. **Maintain architecture boundaries:**
   - `:core` is a pure Kotlin/JVM library and must NEVER have Android SDK/framework dependencies.
   - `:app` is active alongside `:core` and `:cli`, and wraps `:core` without leaking Android dependencies back into `:core` or `:cli`.
7. **No committed samples, keys, or credentials:**
   - Never commit APK, DEX, or .so samples, keys, keystores, or credentials.
   - All test fixtures must be generated programmatically in test code (the existing approach).
   - `corpus/` holds metadata and hashes only.
8. **Additive `.gitignore` edits only:**
   - `.gitignore` is edited additively only, except when the developer explicitly asks for a removal.
9. **Public-readiness gate:**
   - Before any step that makes the repository public (M3 or earlier), run the "Before the repo goes public" checklist in `docs/STATUS.md` and ask the developer first.
   - Do not change the repository's visibility or push to a public remote.

## Working Agreement

- Explain design tradeoffs briefly; the project owner makes all architectural calls.
- Work in small, incremental steps with tests alongside each stage.
- Do not scaffold everything at once; do not add dependencies without approval.
- Every finding must carry location + explanation.
- UI work must follow `DESIGN.md`: no score or grade, severity always icon plus text, honest uncertainty wording.
