package io.github.arshxm.separ.cli

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.util.EvidenceSanitizer

object TextReportRenderer {

    private const val MAX_EVIDENCE_LENGTH = 300

    fun render(report: ScanReport): String {
        val sb = StringBuilder()

        // 1. Header
        val sanitizedFileName = EvidenceSanitizer.sanitizeSingleLine(report.apk.fileName)
        sb.appendLine("File: $sanitizedFileName")
        sb.appendLine("SHA-256: ${report.apk.sha256}")

        report.parsedManifest?.let { manifest ->
            manifest.packageName?.let { pkg ->
                sb.appendLine("Package: ${EvidenceSanitizer.sanitizeSingleLine(pkg)}")
            }
            if (manifest.versionName != null || manifest.versionCode != null) {
                val vName = manifest.versionName?.let { EvidenceSanitizer.sanitizeSingleLine(it) } ?: ""
                val vCode = manifest.versionCode?.let { "($it)" } ?: ""
                val vStr = "$vName $vCode".trim()
                if (vStr.isNotEmpty()) {
                    sb.appendLine("Version: $vStr")
                }
            }
        }
        sb.appendLine()

        // 2. Findings or Empty State
        if (report.findings.isEmpty()) {
            sb.appendLine("No rules matched. This does not mean the app is safe. Packed or encrypted code can hide from static rules.")
            return sb.toString().trimEnd()
        }

        val malicious = report.findings.filter { it.severity == Severity.MALICIOUS }
        val suspicious = report.findings.filter { it.severity == Severity.SUSPICIOUS }
        val info = report.findings.filter { it.severity == Severity.INFO }

        if (malicious.isNotEmpty()) {
            renderGroup(sb, "Malicious", malicious)
        }
        if (suspicious.isNotEmpty()) {
            renderGroup(sb, "Suspicious", suspicious)
        }
        if (info.isNotEmpty()) {
            renderGroup(sb, "Info", info)
        }

        // 3. Footer
        sb.appendLine("Severity describes the rule, not the app.")

        return sb.toString().trimEnd()
    }

    private fun renderGroup(sb: StringBuilder, groupName: String, findings: List<Finding>) {
        sb.appendLine("--- $groupName ---")
        sb.appendLine()
        for (f in findings) {
            sb.appendLine(EvidenceSanitizer.sanitize(f.title))
            sb.appendLine("Severity: ${formatSeverity(f.severity)} | Confidence: ${formatConfidence(f.confidence)}")
            sb.appendLine("Location: ${EvidenceSanitizer.sanitizeSingleLine(f.location)}")
            f.author?.let { author ->
                sb.appendLine("Author: ${EvidenceSanitizer.sanitizeSingleLine(author)}")
            }
            val truncatedEv = truncateEvidence(f.evidence)
            sb.appendLine("Evidence: ${EvidenceSanitizer.sanitize(truncatedEv)}")
            sb.appendLine("Explanation: ${EvidenceSanitizer.sanitize(f.explanation)}")
            if (f.references.isNotEmpty()) {
                val refStr = f.references.joinToString(", ") { EvidenceSanitizer.sanitizeSingleLine(it) }
                sb.appendLine("References: $refStr")
            }
            sb.appendLine()
        }
    }

    private fun truncateEvidence(evidence: String): String {
        val singleLine = evidence.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").trim()
        return if (singleLine.length > MAX_EVIDENCE_LENGTH) {
            singleLine.substring(0, MAX_EVIDENCE_LENGTH) + "... (truncated)"
        } else {
            singleLine
        }
    }

    private fun formatSeverity(sev: Severity): String = when (sev) {
        Severity.INFO -> "Info"
        Severity.SUSPICIOUS -> "Suspicious"
        Severity.MALICIOUS -> "Malicious"
    }

    private fun formatConfidence(conf: Confidence): String = when (conf) {
        Confidence.LOW -> "Low"
        Confidence.MEDIUM -> "Medium"
        Confidence.HIGH -> "High"
    }
}
