package io.github.arshxm.separ.core.rules

import io.github.arshxm.separ.core.manifest.ComponentType
import io.github.arshxm.separ.core.manifest.ManifestComponent
import io.github.arshxm.separ.core.manifest.ManifestLineNumbers
import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.signing.SignatureInfo
import io.github.arshxm.separ.core.util.EvidenceSanitizer

object RuleEvaluator {

    fun evaluate(
        rules: List<YamlRule>,
        manifest: ParsedManifest?,
        signature: SignatureInfo?,
        lineNumbers: ManifestLineNumbers? = null
    ): List<Finding> {
        val findings = mutableListOf<Finding>()
        for (rule in rules) {
            findings.addAll(evaluateRule(rule, manifest, signature, lineNumbers))
        }
        return findings
    }

    private fun evaluateRule(
        rule: YamlRule,
        manifest: ParsedManifest?,
        signature: SignatureInfo?,
        lineNumbers: ManifestLineNumbers?
    ): List<Finding> {
        val conditionList = rule.whenCondition.all ?: rule.whenCondition.any ?: return emptyList()
        val isAll = rule.whenCondition.all != null

        val results = conditionList.map { item ->
            evaluateConditionItem(item, manifest, signature, lineNumbers)
        }

        if (isAll) {
            // All conditions must pass
            if (results.any { !it.matches }) return emptyList()
        } else {
            // At least one condition must pass
            if (results.none { it.matches }) return emptyList()
        }

        // Granularity rule:
        // "Component rules produce one Finding per matching component; other rules one per rule. Finding.id stays the rule id."
        val componentResults = if (isAll) {
            results.filterIsInstance<ConditionResult.ComponentMatches>()
        } else {
            results.filterIsInstance<ConditionResult.ComponentMatches>().filter { it.matches }
        }

        val sanitizedAuthor = EvidenceSanitizer.sanitizeSingleLine(rule.author)

        if (componentResults.isNotEmpty()) {
            val nonComponentResults = (if (isAll) results else results.filter { it.matches })
                .filter { it !is ConditionResult.ComponentMatches }

            val nonComponentEvidence = nonComponentResults
                .mapNotNull { it.evidence }
                .filter { it.isNotBlank() }

            val firstNonComponentLoc = nonComponentResults.firstNotNullOfOrNull { it.location }

            val findings = mutableListOf<Finding>()
            for (cr in componentResults) {
                for (match in cr.matchesList) {
                    val componentLoc = if (match.line != null) {
                        "AndroidManifest.xml:${match.line}"
                    } else {
                        "AndroidManifest.xml"
                    }
                    // When a finding has several evidence parts, its location is the line of the first part (ADR 0014).
                    val location = if (nonComponentEvidence.isNotEmpty() && firstNonComponentLoc != null) {
                        firstNonComponentLoc
                    } else {
                        componentLoc
                    }
                    val combinedEvidence = (nonComponentEvidence + match.evidence)
                        .filter { it.isNotBlank() }
                        .joinToString("\n")

                    findings.add(
                        Finding(
                            id = rule.id,
                            title = rule.title,
                            source = Source.YAML,
                            severity = rule.resolvedSeverity,
                            confidence = rule.resolvedConfidence,
                            location = location,
                            evidence = EvidenceSanitizer.sanitize(combinedEvidence),
                            explanation = rule.explanation,
                            references = rule.references,
                            author = sanitizedAuthor
                        )
                    )
                }
            }
            return findings
        }

        // Non-component rule: produces exactly one Finding
        val passingResults = if (isAll) results else results.filter { it.matches }
        val combinedEvidence = passingResults
            .mapNotNull { it.evidence }
            .filter { it.isNotBlank() }
            .joinToString("\n")
            .ifEmpty { rule.title }

        val location = passingResults.firstNotNullOfOrNull { it.location } ?: "AndroidManifest.xml"

        return listOf(
            Finding(
                id = rule.id,
                title = rule.title,
                source = Source.YAML,
                severity = rule.resolvedSeverity,
                confidence = rule.resolvedConfidence,
                location = location,
                evidence = EvidenceSanitizer.sanitize(combinedEvidence),
                explanation = rule.explanation,
                references = rule.references,
                author = sanitizedAuthor
            )
        )
    }

    private sealed class ConditionResult {
        abstract val matches: Boolean
        abstract val evidence: String?
        abstract val location: String?

        data class Single(
            override val matches: Boolean,
            override val evidence: String? = null,
            override val location: String? = null
        ) : ConditionResult()

        data class ComponentMatches(
            override val matches: Boolean,
            val matchesList: List<ComponentMatch> = emptyList()
        ) : ConditionResult() {
            override val evidence: String?
                get() = matchesList.joinToString("; ") { it.evidence }
            override val location: String?
                get() = matchesList.firstOrNull()?.line?.let { "AndroidManifest.xml:$it" }
        }
    }

    private data class ComponentMatch(
        val component: ManifestComponent,
        val line: Int?,
        val evidence: String
    )

    private fun evaluateConditionItem(
        item: RuleConditionItem,
        manifest: ParsedManifest?,
        signature: SignatureInfo?,
        lineNumbers: ManifestLineNumbers?
    ): ConditionResult {
        // Signing condition (evaluates regardless of manifest validity)
        item.signing?.let { sigPattern ->
            if (sigPattern.debugCertificate == true) {
                val isDebug = signature?.hasDebugCertificate == true
                val cert = signature?.certificates?.firstOrNull { it.isDebugCertificate }
                    ?: signature?.certificates?.firstOrNull()
                val verificationNote = if (signature?.isVerified != true) " [signature not verified]" else ""
                val evidence = if (isDebug && cert != null) {
                    "Signed with debug certificate (Subject: ${cert.subject}, SHA-256: ${cert.sha256Fingerprint})$verificationNote"
                } else if (isDebug) {
                    "Signed with known Android debug certificate$verificationNote"
                } else {
                    null
                }
                return ConditionResult.Single(
                    matches = isDebug,
                    evidence = evidence,
                    location = "META-INF/"
                )
            }
        }

        // Manifest-based conditions require a non-null, non-malformed manifest
        if (manifest == null || manifest.isMalformed) {
            return ConditionResult.Single(matches = false)
        }

        // Permissions All
        item.permissionsAll?.let { reqList ->
            val hasAll = manifest.permissions.containsAll(reqList)
            val firstLine = reqList.firstNotNullOfOrNull { lineNumbers?.permissionLines?.get(it) }
            val loc = if (firstLine != null) "AndroidManifest.xml:$firstLine" else "AndroidManifest.xml"
            val ev = if (hasAll) {
                reqList.joinToString("\n") { "<uses-permission android:name=\"$it\" />" }
            } else null
            return ConditionResult.Single(matches = hasAll, evidence = ev, location = loc)
        }

        // Permissions Any
        item.permissionsAny?.let { anyList ->
            val matchedPerms = manifest.permissions.filter { it in anyList }
            val hasAny = matchedPerms.isNotEmpty()
            val firstLine = matchedPerms.firstNotNullOfOrNull { lineNumbers?.permissionLines?.get(it) }
            val loc = if (firstLine != null) "AndroidManifest.xml:$firstLine" else "AndroidManifest.xml"
            val ev = if (hasAny) {
                matchedPerms.joinToString("\n") { "<uses-permission android:name=\"$it\" />" }
            } else null
            return ConditionResult.Single(matches = hasAny, evidence = ev, location = loc)
        }

        // Application flags
        item.application?.let { app ->
            var matches = true
            val evidenceParts = mutableListOf<String>()
            var targetLine: Int? = null

            if (app.debuggable == true) {
                if (manifest.applicationFlags.debuggable) {
                    evidenceParts.add("android:debuggable=\"true\"")
                    targetLine = lineNumbers?.applicationFlagLines?.get("debuggable") ?: lineNumbers?.manifestLine
                } else {
                    matches = false
                }
            }

            if (app.allowBackup == true) {
                if (manifest.applicationFlags.allowBackup) {
                    evidenceParts.add("android:allowBackup=\"true\"")
                    if (targetLine == null) {
                        targetLine = lineNumbers?.applicationFlagLines?.get("allowBackup") ?: lineNumbers?.manifestLine
                    }
                } else {
                    matches = false
                }
            }

            if (app.usesCleartextTraffic == true) {
                if (manifest.applicationFlags.usesCleartextTraffic == true) {
                    evidenceParts.add("android:usesCleartextTraffic=\"true\"")
                    if (targetLine == null) {
                        targetLine = lineNumbers?.applicationFlagLines?.get("usesCleartextTraffic") ?: lineNumbers?.manifestLine
                    }
                } else {
                    matches = false
                }
            }

            val loc = if (targetLine != null) "AndroidManifest.xml:$targetLine" else "AndroidManifest.xml"
            return ConditionResult.Single(
                matches = matches,
                evidence = if (matches) evidenceParts.joinToString(", ") else null,
                location = loc
            )
        }

        // Target SDK
        item.targetSdk?.let { sdk ->
            val lessThan = sdk.lessThan ?: return ConditionResult.Single(matches = false)
            // Android platform convention: absent targetSdkVersion defaults to minSdkVersion, or 1 if both are absent
            val isExplicit = manifest.targetSdkVersion != null
            val effectiveTargetSdk = manifest.targetSdkVersion ?: manifest.minSdkVersion ?: 1
            val matches = effectiveTargetSdk < lessThan

            val line = lineNumbers?.targetSdkLine ?: lineNumbers?.usesSdkLine
            val loc = if (line != null) "AndroidManifest.xml:$line" else "AndroidManifest.xml"
            val ev = if (matches) {
                if (isExplicit) {
                    "targetSdkVersion = $effectiveTargetSdk (less than $lessThan)"
                } else {
                    "targetSdkVersion is not declared (defaults to $effectiveTargetSdk, less than $lessThan)"
                }
            } else null

            return ConditionResult.Single(matches = matches, evidence = ev, location = loc)
        }

        // Components Any
        item.componentsAny?.let { patterns ->
            val matchingComponents = mutableListOf<ComponentMatch>()

            for (comp in manifest.components) {
                for (pat in patterns) {
                    if (matchesComponent(comp, pat)) {
                        val line = lineNumbers?.componentLines?.get(comp.name)
                        val typeTag = comp.type.name.lowercase().replace("_", "-")
                        val tagText = buildString {
                            append("<$typeTag android:name=\"${comp.name}\"")
                            if (comp.explicitExported != null) {
                                append(" android:exported=\"${comp.explicitExported}\"")
                            }
                            if (comp.permission != null) {
                                append(" android:permission=\"${comp.permission}\"")
                            }
                            if (comp.type == ComponentType.PROVIDER) {
                                if (comp.readPermission != null) append(" android:readPermission=\"${comp.readPermission}\"")
                                if (comp.writePermission != null) append(" android:writePermission=\"${comp.writePermission}\"")
                            }
                            append(" />")
                        }
                        val note = if (pat.permission == "none") {
                            when {
                                comp.explicitExported != null -> "  [exported: explicit; no permission]"
                                comp.intentFilters.isNotEmpty() -> "  [exported: implied by intent filter]"
                                comp.type == ComponentType.PROVIDER -> "  [exported: implied by platform default]"
                                else -> "  [exported: implied]"
                            }
                        } else {
                            ""
                        }
                        matchingComponents.add(
                            ComponentMatch(
                                component = comp,
                                line = line,
                                evidence = "$tagText$note"
                            )
                        )
                        break // Avoid duplicate matches for same component across multiple patterns in components_any
                    }
                }
            }

            return ConditionResult.ComponentMatches(
                matches = matchingComponents.isNotEmpty(),
                matchesList = matchingComponents
            )
        }

        return ConditionResult.Single(matches = false)
    }

    private fun matchesComponent(comp: ManifestComponent, pat: ComponentPattern): Boolean {
        if (pat.type != null && comp.type != pat.type) {
            return false
        }
        if (pat.exported != null && comp.effectiveExported != pat.exported) {
            return false
        }
        if (pat.excludeLauncher == true && comp.hasLauncherIntent) {
            return false
        }
        if (pat.permission != null) {
            if (pat.permission == "none") {
                if (comp.type == ComponentType.PROVIDER) {
                    // For providers, permission: none means NO permission, readPermission, or writePermission
                    if (comp.permission != null || comp.readPermission != null || comp.writePermission != null) {
                        return false
                    }
                } else {
                    if (comp.permission != null) {
                        return false
                    }
                }
            } else {
                // Must match specified permission
                if (comp.type == ComponentType.PROVIDER) {
                    val matchesAny = comp.permission == pat.permission ||
                            comp.readPermission == pat.permission ||
                            comp.writePermission == pat.permission
                    if (!matchesAny) return false
                } else {
                    if (comp.permission != pat.permission) return false
                }
            }
        }
        return true
    }
}
