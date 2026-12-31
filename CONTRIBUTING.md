# Contributing to Separ

Contributions are welcome; this file covers rules.

## Rule license

Contributed rules are licensed under the Detection Rule License (DRL) 1.1 (see rules/LICENSE.Detection.Rules.md). Code contributions are Apache-2.0 (see LICENSE).

## Required rule metadata

Every contributed YARA rule must include an `author` field in its `meta` block, plus the other fields listed in Context.md section 5 and the `title` and `explanation` fields from ADR 0017. Required `meta` fields enforced by the linter are `author`, `title`, `explanation`, `severity`, `confidence`, `date`, `description`, and `reference`; `hash` is optional (sample SHA-256s are added when available, and the planned true-positive CI check in Context.md section 6 will need them once it exists). YAML rules must include a required non-blank `author` field (`YamlRuleLoader` / `RuleLintTest`; ADR 0020).

## Existing checks & templates

- Pull request template: `.github/PULL_REQUEST_TEMPLATE.md`
- Issue templates: `.github/ISSUE_TEMPLATE/` (`bug_report.md`, `false_positive.md`, `rule_request.md`)
- Seed rules: `rules/yaml/` (9 YAML rules) and `rules/yara/dex/` (3 YARA rules)
- Local YARA rule metadata/policy linter: `./gradlew :core:lintYaraRules`
- Rule-validation workflow definition: `.github/workflows/rules.yml` (runs `yr check` and `:core:lintYaraRules`)

## Not yet available

- Automated true-positive and benign-corpus false-positive / performance CI checks (described in `Context.md` section 6).
- Real sample SHA-256 hashes and corpus regression fixtures for the 3 seed YARA rules.
- Initial GitHub Actions run activation (`.github/workflows/rules.yml` and `.github/workflows/release-rule-bundle.yml` are defined in-repo and waiting on GitHub Actions billing).
