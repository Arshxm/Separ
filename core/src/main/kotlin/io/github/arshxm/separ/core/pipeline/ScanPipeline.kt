package io.github.arshxm.separ.core.pipeline

import io.github.arshxm.separ.core.extract.ExtractionAnomaly
import io.github.arshxm.separ.core.extract.ExtractionLimits
import io.github.arshxm.separ.core.extract.ResilientZipExtractor
import io.github.arshxm.separ.core.manifest.ManifestParser
import io.github.arshxm.separ.core.manifest.ManifestTextFormatter
import io.github.arshxm.separ.core.model.ApkMetadata
import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Finding
import io.github.arshxm.separ.core.model.ScanReport
import io.github.arshxm.separ.core.model.SeparVersion
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.rules.RuleEvaluator
import io.github.arshxm.separ.core.rules.YamlRule
import io.github.arshxm.separ.core.signing.SignatureInspector
import io.github.arshxm.separ.core.util.EvidenceSanitizer
import io.github.arshxm.separ.core.yara.SyntheticYaraFindings
import io.github.arshxm.separ.core.yara.YaraEntrySource
import io.github.arshxm.separ.core.yara.YaraFindingMapper
import io.github.arshxm.separ.core.yara.YaraRunResult
import io.github.arshxm.separ.core.yara.YaraScanner
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.util.Locale

/**
 * Represents an input APK source.
 * Abstracted to support local File objects, in-memory ByteArrays, and future Android Content URIs.
 */
interface ApkSource {
    val name: String
    val sizeBytes: Long
    fun openStream(): InputStream
    fun readBytes(): ByteArray = openStream().use { it.readBytes() }
    val file: File? get() = null
}

class FileApkSource(private val f: File) : ApkSource {
    override val name: String get() = f.name
    override val sizeBytes: Long get() = f.length()
    override fun openStream(): InputStream = f.inputStream()
    override fun readBytes(): ByteArray = f.readBytes()
    override val file: File get() = f
}

class ByteArrayApkSource(
    override val name: String,
    private val bytes: ByteArray
) : ApkSource {
    override val sizeBytes: Long get() = bytes.size.toLong()
    override fun openStream(): InputStream = ByteArrayInputStream(bytes)
    override fun readBytes(): ByteArray = bytes.copyOf()
}

/**
 * Scan pipeline execution stages.
 */
enum class ScanStage {
    EXTRACT,
    MANIFEST,
    SIGNING,
    RULES,
    YARA
}

/**
 * Options configuring scan limits and execution.
 */
data class ScanOptions(
    val extractionLimits: ExtractionLimits = ExtractionLimits()
)

/**
 * Exception thrown when the input file cannot be opened as an archive.
 */
class UnreadableArchiveException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Deterministic finding ordering contract (ADR 0016).
 * Order: Severity (MALICIOUS, SUSPICIOUS, INFO), then Confidence (HIGH, MEDIUM, LOW),
 * then location, then id.
 * This represents a reading order for analysts, not a risk score.
 */
object FindingOrder {
    private val severityRank = mapOf(
        Severity.MALICIOUS to 0,
        Severity.SUSPICIOUS to 1,
        Severity.INFO to 2
    )

    private val confidenceRank = mapOf(
        Confidence.HIGH to 0,
        Confidence.MEDIUM to 1,
        Confidence.LOW to 2
    )

    private fun compareLocations(locA: String, locB: String): Int {
        val colonA = locA.lastIndexOf(':')
        val colonB = locB.lastIndexOf(':')
        val fileA = if (colonA != -1) locA.substring(0, colonA) else locA
        val fileB = if (colonB != -1) locB.substring(0, colonB) else locB
        val fileComp = fileA.compareTo(fileB)
        if (fileComp != 0) return fileComp

        val lineA = if (colonA != -1) locA.substring(colonA + 1).toIntOrNull() else null
        val lineB = if (colonB != -1) locB.substring(colonB + 1).toIntOrNull() else null

        if (lineA != null && lineB != null) {
            return lineA.compareTo(lineB)
        }
        if (lineA != null) return 1  // locB has no line suffix; locB precedes locA
        if (lineB != null) return -1 // locA has no line suffix; locA precedes locB

        return locA.compareTo(locB)
    }

    val comparator: Comparator<Finding> = Comparator { a, b ->
        val sComp = (severityRank[a.severity] ?: 99).compareTo(severityRank[b.severity] ?: 99)
        if (sComp != 0) return@Comparator sComp

        val cComp = (confidenceRank[a.confidence] ?: 99).compareTo(confidenceRank[b.confidence] ?: 99)
        if (cComp != 0) return@Comparator cComp

        val locComp = compareLocations(a.location, b.location)
        if (locComp != 0) return@Comparator locComp

        val idComp = a.id.compareTo(b.id)
        if (idComp != 0) return@Comparator idComp

        a.evidence.compareTo(b.evidence)
    }

    fun sort(findings: List<Finding>): List<Finding> = findings.sortedWith(comparator)
}

/**
 * Core analysis orchestrator.
 * Pure Kotlin/JVM, no file-locating side effects, no network calls.
 */
object ScanPipeline {

    fun scan(
        source: ApkSource,
        rules: List<YamlRule>,
        options: ScanOptions = ScanOptions(),
        yaraScanner: YaraScanner? = null,
        onStage: (ScanStage) -> Unit = {}
    ): ScanReport {
        val apkBytes = source.readBytes()
        val sha256 = computeSha256(apkBytes)

        val allFindings = mutableListOf<Finding>()

        // 1. Stage: EXTRACT
        onStage(ScanStage.EXTRACT)
        val extracted = if (source.file != null && source.file!!.exists()) {
            ResilientZipExtractor.extract(source.file!!, options.extractionLimits)
        } else {
            ResilientZipExtractor.extract(apkBytes, options.extractionLimits)
        }

        // If not a valid ZIP at all (< 22 bytes, no entries recovered, or unreadable archive)
        if (extracted.entries.isEmpty()) {
            val reason = extracted.unreadableEntries.firstOrNull()?.reason
                ?: extracted.warnings.firstOrNull()
                ?: "No valid ZIP entries found in file"
            throw UnreadableArchiveException("Cannot read '${source.name}': $reason")
        }

        // Map archive extraction anomalies (ADR 0015)
        for (anomaly in extracted.anomalies) {
            allFindings.add(mapAnomalyToFinding(anomaly))
        }

        // 2. Stage: MANIFEST
        onStage(ScanStage.MANIFEST)
        val manifestEntry = extracted.entries.firstOrNull { it.name == "AndroidManifest.xml" }
        val (parsedManifest, synthesizedText, lineNumbers) = if (manifestEntry != null) {
            val parsed = ManifestParser.parse(manifestEntry.data)
            val synth = ManifestTextFormatter.format(manifestEntry.data)
            if (parsed.isMalformed) {
                ManifestParser.toFinding(parsed)?.let { allFindings.add(it) }
            }
            Triple(parsed, synth?.text, synth?.lineNumbers)
        } else {
            Triple(null, null, null)
        }

        // 3. Stage: SIGNING
        onStage(ScanStage.SIGNING)
        val signatureInfo = if (source.file != null && source.file!!.exists()) {
            SignatureInspector.inspect(source.file!!, archiveEntries = extracted.entries)
        } else {
            SignatureInspector.inspect(apkBytes, archiveEntries = extracted.entries)
        }

        if (signatureInfo.isUnreadable) {
            allFindings.add(
                Finding(
                    id = "signature-unreadable",
                    title = "Signing information could not be read",
                    source = Source.HEURISTIC,
                    severity = Severity.INFO,
                    confidence = Confidence.MEDIUM,
                    location = "META-INF/",
                    evidence = EvidenceSanitizer.sanitizeSingleLine(signatureInfo.unreadableReason ?: "Signing data could not be parsed"),
                    explanation = "The signature data could not be parsed completely. The signing block or certificate records in this file may be damaged, missing, or malformed.",
                    references = emptyList()
                )
            )
        }

        // 4. Stage: RULES
        onStage(ScanStage.RULES)
        val ruleFindings = RuleEvaluator.evaluate(
            rules = rules,
            manifest = parsedManifest,
            signature = signatureInfo,
            lineNumbers = lineNumbers
        )
        allFindings.addAll(ruleFindings)

        // 5. Stage: YARA (optional; runs only when a YaraScanner is supplied)
        val yaraOutcome = if (yaraScanner != null) {
            onStage(ScanStage.YARA)
            val yaraEntries = buildYaraEntries(extracted.entries, synthesizedText)
            val outcome = yaraScanner.scan(yaraEntries)
            when (outcome) {
                is YaraRunResult.Completed -> {
                    allFindings.addAll(YaraFindingMapper.map(outcome.matches))
                    if (outcome.unscannedEntries.isNotEmpty()) {
                        allFindings.add(
                            SyntheticYaraFindings.buildUnscannedEntriesFinding(
                                outcome.unscannedEntries.map { it.entryName }
                            )
                        )
                    }
                }
                is YaraRunResult.Unavailable -> {
                    allFindings.add(SyntheticYaraFindings.buildUnavailableFinding())
                }
                is YaraRunResult.Timeout -> {
                    allFindings.add(
                        SyntheticYaraFindings.buildTimeoutFinding(
                            elapsedSeconds = outcome.elapsedSeconds,
                            namedEntries = outcome.namedEntries,
                            requestedThreads = outcome.requestedThreads
                        )
                    )
                    if (outcome.unscannedEntries.isNotEmpty()) {
                        allFindings.add(
                            SyntheticYaraFindings.buildUnscannedEntriesFinding(
                                outcome.unscannedEntries.map { it.entryName }
                            )
                        )
                    }
                    allFindings.addAll(YaraFindingMapper.map(outcome.partialMatches))
                }
                is YaraRunResult.IncompatibleVersion,
                is YaraRunResult.RulesRejected,
                is YaraRunResult.Failed -> Unit
            }
            outcome
        } else {
            null
        }

        // Deterministic sorting
        val sortedFindings = FindingOrder.sort(allFindings)

        return ScanReport(
            reportVersion = 1,
            toolVersion = SeparVersion.CURRENT,
            apk = ApkMetadata(
                fileName = EvidenceSanitizer.sanitizeSingleLine(source.name),
                sizeBytes = source.sizeBytes,
                sha256 = sha256
            ),
            findings = sortedFindings,
            synthesizedManifest = synthesizedText,
            parsedManifest = parsedManifest,
            yaraOutcome = yaraOutcome
        )
    }

    private fun buildYaraEntries(
        extractedEntries: List<io.github.arshxm.separ.core.extract.ExtractedEntry>,
        synthesizedManifest: String?
    ): Sequence<YaraEntrySource> {
        val archivePieces = extractedEntries.asSequence()
            .filter { isYaraEligibleEntry(it.name) }
            .map { entry ->
                YaraEntrySource(entry.name) { ByteArrayInputStream(entry.data) }
            }
        val manifestPiece = if (synthesizedManifest != null) {
            sequenceOf(
                YaraEntrySource("AndroidManifest.xml") {
                    ByteArrayInputStream(synthesizedManifest.toByteArray(Charsets.UTF_8))
                }
            )
        } else {
            emptySequence()
        }
        return archivePieces + manifestPiece
    }

    private fun isYaraEligibleEntry(name: String): Boolean {
        if (name.endsWith("/")) return false
        if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains('/')) {
            return true
        }
        if (name.startsWith("lib/") && name.endsWith(".so")) {
            val parts = name.split('/')
            if (parts.size == 3 && parts[1].isNotEmpty() && parts[2].length > 3) {
                return true
            }
        }
        if (name.startsWith("assets/")) {
            return true
        }
        return false
    }

    private fun mapAnomalyToFinding(anomaly: ExtractionAnomaly): Finding {
        return when (anomaly) {
            is ExtractionAnomaly.PathTraversal -> Finding(
                id = "archive-path-traversal",
                title = "Path traversal in archive entry name",
                source = Source.HEURISTIC,
                severity = Severity.SUSPICIOUS,
                confidence = Confidence.HIGH,
                location = EvidenceSanitizer.sanitizeSingleLine(anomaly.rawName),
                evidence = EvidenceSanitizer.sanitizeSingleLine("Entry '${anomaly.rawName}' contains directory traversal characters"),
                explanation = "An entry in this archive contains directory traversal characters. Standard extractors may write files outside the target directory if they do not check entry paths. This is a reason to look, not a conclusion.",
                references = emptyList()
            )
            is ExtractionAnomaly.CompressionRatioExceeded -> Finding(
                id = "archive-compression-ratio",
                title = "High compression ratio on archive entry",
                source = Source.HEURISTIC,
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                location = EvidenceSanitizer.sanitizeSingleLine(anomaly.name),
                evidence = EvidenceSanitizer.sanitizeSingleLine("Decompressed size ${anomaly.uncompressedSize} bytes vs compressed size ${anomaly.compressedSize} bytes (ratio ${String.format(Locale.US, "%.1f", anomaly.ratio)}:1)"),
                explanation = "This entry expands to much more than its compressed size. Some files compress well naturally, and unusually high ratios can also appear in archive bombs designed to use up storage. This is a reason to look, not a conclusion.",
                references = emptyList()
            )
            is ExtractionAnomaly.FakeEncryption -> Finding(
                id = "archive-fake-encryption",
                title = "Fake encryption flag on archive entry",
                source = Source.HEURISTIC,
                severity = Severity.SUSPICIOUS,
                confidence = Confidence.MEDIUM,
                location = EvidenceSanitizer.sanitizeSingleLine(anomaly.entryName),
                evidence = EvidenceSanitizer.sanitizeSingleLine("Entry '${anomaly.entryName}' has encryption flag set but is stored without encryption (method ${anomaly.compressionMethod})"),
                explanation = "An entry in this archive has its encryption flag turned on, but the file is stored without encryption. Some packers do this to prevent standard analysis tools from reading the archive. This is a reason to look, not a conclusion.",
                references = emptyList()
            )
            is ExtractionAnomaly.DuplicateEntry -> Finding(
                id = "archive-duplicate-entry",
                title = "Duplicate archive entry name",
                source = Source.HEURISTIC,
                severity = Severity.SUSPICIOUS,
                confidence = Confidence.MEDIUM,
                location = EvidenceSanitizer.sanitizeSingleLine(anomaly.name),
                evidence = EvidenceSanitizer.sanitizeSingleLine("Multiple archive entries share the relative path '${anomaly.name}'"),
                explanation = "This archive contains more than one file with the same name. Different tools and Android versions may read different copies of the file. This is a reason to look, not a conclusion.",
                references = emptyList()
            )
            is ExtractionAnomaly.HeaderMismatch -> Finding(
                id = "archive-header-mismatch",
                title = "Archive header mismatch",
                source = Source.HEURISTIC,
                severity = Severity.INFO,
                confidence = Confidence.MEDIUM,
                location = EvidenceSanitizer.sanitizeSingleLine(anomaly.cdhName),
                evidence = EvidenceSanitizer.sanitizeSingleLine("Central directory name '${anomaly.cdhName}' does not match local header name '${anomaly.lfhName}'"),
                explanation = "The header records for this entry differ between the central directory and the local file header. This can happen when an archive is damaged or when an entry is altered.",
                references = emptyList()
            )
        }
    }

    private fun computeSha256(bytes: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        val digest = md.digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }
}
