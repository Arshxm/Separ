package io.github.arshxm.separ.scan

import io.github.arshxm.separ.core.manifest.ParsedManifest
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.pipeline.FindingOrder
import io.github.arshxm.separ.core.rules.RuleEvaluator
import io.github.arshxm.separ.core.rules.YamlRule
import io.github.arshxm.separ.core.signing.SignatureInfo

/**
 * Pure-Kotlin result of evaluating bundled YAML rules against an installed app's metadata.
 */
data class InstalledAppScanResult(
    val packageName: String,
    val versionName: String?,
    val versionCode: Long?,
    val parsedManifest: ParsedManifest,
    val signatureInfo: SignatureInfo,
    val findings: List<Finding>
)

/**
 * Evaluates bundled YAML rules on an [InstalledPackageMetadata] snapshot without touching disk APKs.
 */
object InstalledAppRuleRunner {

    fun scan(
        metadata: InstalledPackageMetadata,
        rules: List<YamlRule>
    ): InstalledAppScanResult {
        val manifest = InstalledPackageMapper.toParsedManifest(metadata)
        val signature = InstalledPackageMapper.toSignatureInfo(metadata.signingCertificateDerBytes)
        val findings = FindingOrder.sort(
            RuleEvaluator.evaluate(
                rules = rules,
                manifest = manifest,
                signature = signature,
                lineNumbers = null
            )
        )
        return InstalledAppScanResult(
            packageName = metadata.packageName,
            versionName = metadata.versionName,
            versionCode = metadata.versionCode,
            parsedManifest = manifest,
            signatureInfo = signature,
            findings = findings
        )
    }
}
