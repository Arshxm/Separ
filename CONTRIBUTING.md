# Contributing to Separ

Contributions are welcome; this file covers rules.

## Rule license

Contributed rules are licensed under the Detection Rule License (DRL) 1.1 (see rules/LICENSE.Detection.Rules.md). Code contributions are Apache-2.0 (see LICENSE).

## Required rule metadata

Every contributed YARA rule must include an `author` field in its `meta` block, plus the other fields listed in Context.md section 5 and the `title` and `explanation` fields from ADR 0017. Required `meta` fields enforced by the linter are `author`, `title`, `explanation`, `severity`, `confidence`, `date`, `description`, and `reference`; `hash` is optional (sample SHA-256s are added when available, and the planned true-positive CI check in Context.md section 6 will need them once it exists). YAML rules: an `author` field is required in principle, but the YAML schema does not support it yet; YAML rule contributions wait for that decision.

## Not yet available

Automated rule validation (CI), PR and issue templates, and seed rules are planned and not in the repository yet.
