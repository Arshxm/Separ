package io.github.arshxm.separ.core.yara

import java.io.IOException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * [YaraScanner] implementation that shells out to external YARA-X CLI (`yr`) per ADR 0017.
 */
class YrProcessScanner(
    private val config: YrScannerConfig
) : YaraScanner {

    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
        when (val versionCheck = checkVersion()) {
            is VersionCheckResult.Unavailable -> return YaraRunResult.Unavailable(versionCheck.reason)
            is VersionCheckResult.Incompatible -> return YaraRunResult.IncompatibleVersion(
                detectedVersion = versionCheck.detected,
                minimumVersion = MINIMUM_VERSION_STRING
            )
            is VersionCheckResult.Failed -> return YaraRunResult.Failed(
                message = versionCheck.message,
                detail = versionCheck.detail
            )
            is VersionCheckResult.Ok -> Unit
        }

        if (config.rulesPaths.isEmpty()) {
            return YaraRunResult.Failed("No YARA rules paths configured")
        }

        val baseTempDir = config.tempParentDir ?: Path.of(System.getProperty("java.io.tmpdir"))
        val tempDir = createPrivateTempDir(baseTempDir)
        val sentinelFile = createSentinelRuleFile(baseTempDir)

        val shutdownHook = Thread({
            deleteRecursivelyQuietly(tempDir)
            deleteQuietly(sentinelFile)
        }, "separ-yara-cleanup")
        Runtime.getRuntime().addShutdownHook(shutdownHook)

        try {
            val pieceToEntry = linkedMapOf<String, String>()
            val entryToPiece = linkedMapOf<String, String>()
            val writtenPieces = linkedSetOf<String>()
            val extractionUnscanned = mutableListOf<UnscannedEntry>()
            val unscannedPieceNames = linkedSetOf<String>()
            var largestPieceBytes = 0L
            var pieceCounter = 0

            for (entry in entries) {
                pieceCounter++
                val pieceName = String.format(Locale.ROOT, "piece-%04d.bin", pieceCounter)
                val piecePath = tempDir.resolve(pieceName)
                pieceToEntry[pieceName] = entry.name
                entryToPiece[entry.name] = pieceName

                try {
                    val bytesWritten = streamEntryToFile(entry, piecePath)
                    writtenPieces.add(pieceName)
                    if (bytesWritten > largestPieceBytes) {
                        largestPieceBytes = bytesWritten
                    }
                } catch (e: IOException) {
                    deleteQuietly(piecePath)
                    unscannedPieceNames.add(pieceName)
                    extractionUnscanned.add(
                        UnscannedEntry(entry.name, e.message ?: "Failed to extract entry")
                    )
                } catch (e: SecurityException) {
                    deleteQuietly(piecePath)
                    unscannedPieceNames.add(pieceName)
                    extractionUnscanned.add(
                        UnscannedEntry(entry.name, e.message ?: "Access denied extracting entry")
                    )
                }
            }

            val command = buildScanCommand(sentinelFile = sentinelFile, targetDir = tempDir)

            val process = try {
                config.processRunner.start(command)
            } catch (e: IOException) {
                return YaraRunResult.Unavailable(e.message ?: "YARA executable '${config.yrPath}' not found")
            }

            val timedOutByJvmKill: Boolean
            val exitCode: Int?
            val configuredTimeout = config.timeoutSeconds
            if (configuredTimeout != null) {
                val graceSeconds = computeGraceSeconds(largestPieceBytes)
                val waitBudgetSeconds = configuredTimeout.toLong() + graceSeconds
                val exited = process.waitFor(waitBudgetSeconds, TimeUnit.SECONDS)
                if (!exited) {
                    process.destroyForcibly()
                    timedOutByJvmKill = true
                    exitCode = null
                } else {
                    timedOutByJvmKill = false
                    exitCode = process.exitCode()
                }
            } else {
                timedOutByJvmKill = false
                exitCode = process.waitFor()
            }

            val stdout = process.stdout()
            val stderr = process.stderr()

            val diagnostics = YrStderrParser.parse(stderr, knownPieces = pieceToEntry.keys)

            // Precedence 1: compiler errors (`error[E`) always take strict precedence.
            val compilerError = diagnostics.compilerError
            if (compilerError != null) {
                return YaraRunResult.RulesRejected(
                    message = compilerError.message,
                    file = compilerError.file,
                    line = compilerError.line
                )
            }

            val ndjsonResult = try {
                YrNdjsonParser.parse(stdout, pieceToEntry)
            } catch (e: Exception) {
                if (configuredTimeout != null && (diagnostics.hasTimeoutSignal || timedOutByJvmKill)) {
                    NdjsonParseResult(emptyList(), emptySet())
                } else {
                    return YaraRunResult.Failed(
                        message = "Failed to parse YARA ndjson output",
                        detail = e.message
                    )
                }
            }

            val allUnscanned = extractionUnscanned.toMutableList()
            for (ioErr in diagnostics.ioErrors) {
                unscannedPieceNames.add(ioErr.pieceName)
                val entryName = pieceToEntry[ioErr.pieceName] ?: ioErr.pieceName
                allUnscanned.add(UnscannedEntry(entryName = entryName, reason = ioErr.reason))
            }

            val missingSentinels = writtenPieces - unscannedPieceNames - ndjsonResult.sentinelCompletedPieces
            val isIncomplete = missingSentinels.isNotEmpty()
            val namedEntries = diagnostics.timeoutPieces.map { piece ->
                pieceToEntry[piece] ?: piece
            }

            // Precedence 2: timeout vs incomplete run without configured limit.
            if (configuredTimeout != null) {
                if (diagnostics.hasTimeoutSignal || timedOutByJvmKill || isIncomplete) {
                    return YaraRunResult.Timeout(
                        elapsedSeconds = configuredTimeout,
                        namedEntries = namedEntries,
                        partialMatches = ndjsonResult.matches,
                        requestedThreads = config.requestedThreads,
                        unscannedEntries = allUnscanned
                    )
                }
            } else {
                if (diagnostics.hasTimeoutSignal || isIncomplete) {
                    val detailParts = buildList {
                        add("unfinishedPieces=${missingSentinels.size}")
                        if (exitCode != null) add("exitCode=$exitCode")
                        val errText = stderr.trim()
                        if (errText.isNotEmpty()) add(errText)
                    }
                    return YaraRunResult.Failed(
                        message = "YARA scan did not complete all entries",
                        detail = detailParts.joinToString("; ")
                    )
                }
            }

            // Precedence 3: generic non-zero exit without compiler error or timeout/incomplete signals.
            if (exitCode != null && exitCode != 0) {
                val detailParts = buildList {
                    add("exitCode=$exitCode")
                    val errText = stderr.trim()
                    if (errText.isNotEmpty()) add(errText)
                }
                return YaraRunResult.Failed(
                    message = "YARA scan failed",
                    detail = detailParts.joinToString("; ")
                )
            }

            return YaraRunResult.Completed(
                matches = ndjsonResult.matches,
                unscannedEntries = allUnscanned
            )
        } finally {
            deleteRecursivelyQuietly(tempDir)
            deleteQuietly(sentinelFile)
            try {
                Runtime.getRuntime().removeShutdownHook(shutdownHook)
            } catch (_: IllegalStateException) {
                // JVM shutdown already in progress.
            }
        }
    }

    private fun checkVersion(): VersionCheckResult {
        val process = try {
            config.processRunner.start(listOf(config.yrPath, "--version"))
        } catch (e: IOException) {
            return VersionCheckResult.Unavailable(
                e.message ?: "YARA executable '${config.yrPath}' not found"
            )
        }

        val exited = process.waitFor(VERSION_CHECK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        if (!exited) {
            process.destroyForcibly()
            return VersionCheckResult.Failed("Timed out checking YARA version", null)
        }

        val exitCode = process.exitCode()
        val stdout = process.stdout()
        val stderr = process.stderr()
        if (exitCode != 0) {
            val detail = stderr.trim().ifEmpty { stdout.trim() }.ifEmpty { null }
            return VersionCheckResult.Failed("YARA version check failed (exitCode=$exitCode)", detail)
        }

        return parseVersion(stdout, stderr)
    }

    internal fun buildScanCommand(sentinelFile: Path, targetDir: Path): List<String> {
        return buildList {
            add(config.yrPath)
            add("scan")
            add("--output-format")
            add("ndjson")
            add("-m")
            add("-s=4096")
            config.requestedThreads?.let { threads ->
                add("-p")
                add(threads.toString())
            }
            config.timeoutSeconds?.let { timeout ->
                add("-a")
                add(timeout.toString())
            }
            for (rulesPath in config.rulesPaths) {
                add(rulesPath.toString())
            }
            add(sentinelFile.toString())
            add(targetDir.toString())
        }
    }

    private fun streamEntryToFile(entry: YaraEntrySource, targetFile: Path): Long {
        var bytesWritten = 0L
        entry.openStream().use { input ->
            Files.newOutputStream(targetFile).use { output ->
                val buffer = ByteArray(8192)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    output.write(buffer, 0, read)
                    bytesWritten += read
                }
            }
        }
        return bytesWritten
    }

    private fun createPrivateTempDir(baseDir: Path): Path {
        return if (baseDir.fileSystem.supportedFileAttributeViews().contains("posix")) {
            val perms = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
            Files.createTempDirectory(baseDir, TEMP_DIR_PREFIX, perms)
        } else {
            Files.createTempDirectory(baseDir, TEMP_DIR_PREFIX)
        }
    }

    private fun createSentinelRuleFile(baseDir: Path): Path {
        val file = if (baseDir.fileSystem.supportedFileAttributeViews().contains("posix")) {
            val perms = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            Files.createTempFile(baseDir, SENTINEL_FILE_PREFIX, ".yar", perms)
        } else {
            Files.createTempFile(baseDir, SENTINEL_FILE_PREFIX, ".yar")
        }
        Files.writeString(file, SENTINEL_RULE_CONTENT, Charsets.UTF_8)
        return file
    }

    private fun deleteRecursivelyQuietly(dir: Path) {
        if (!Files.exists(dir)) return
        try {
            Files.walkFileTree(dir, object : SimpleFileVisitor<Path>() {
                override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                    deleteQuietly(file)
                    return FileVisitResult.CONTINUE
                }

                override fun postVisitDirectory(directory: Path, exc: IOException?): FileVisitResult {
                    deleteQuietly(directory)
                    return FileVisitResult.CONTINUE
                }

                override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult {
                    return FileVisitResult.CONTINUE
                }
            })
        } catch (_: IOException) {
            // Best-effort cleanup; shutdown hook acts as secondary guard.
        }
    }

    private fun deleteQuietly(path: Path) {
        try {
            Files.deleteIfExists(path)
        } catch (_: IOException) {
            // Ignore locked files during cleanup.
        }
    }

    internal sealed interface VersionCheckResult {
        data object Ok : VersionCheckResult
        data class Unavailable(val reason: String) : VersionCheckResult
        data class Incompatible(val detected: String) : VersionCheckResult
        data class Failed(val message: String, val detail: String?) : VersionCheckResult
    }

    companion object {
        const val TEMP_DIR_PREFIX = "separ-yara-"
        const val SENTINEL_FILE_PREFIX = "separ-sentinel-"
        const val SENTINEL_RULE_CONTENT = "rule separ_sentinel { condition: true }\n"
        const val MINIMUM_VERSION_STRING = "1.23.0"
        private const val MIN_MAJOR = 1
        private const val MIN_MINOR = 23
        private const val MIN_PATCH = 0
        private const val VERSION_CHECK_TIMEOUT_SECONDS = 15L

        /**
         * Unverified heuristic throughput assumption (50 MiB/s) for scaling JVM-side `waitFor` grace.
         * Reviewer recommendation (not a decision) pending developer approval.
         */
        const val GRACE_BYTES_PER_SECOND: Long = 50L * 1024L * 1024L

        /**
         * Minimum JVM-side `waitFor` grace period in seconds.
         * Unverified heuristic; Reviewer recommendation (not a decision) pending developer approval.
         */
        const val MIN_GRACE_SECONDS: Long = 2L

        private val VERSION_PATTERN = Regex("""^yara-x-cli\s+(\d+)\.(\d+)\.(\d+)$""")

        /**
         * Computes the JVM-side `process.waitFor` grace period in seconds:
         * `grace = max(2, 1 + ceil(largestPieceBytes / 50 MiB))`.
         *
         * Unverified heuristic (not yet empirically calibrated across workloads);
         * Reviewer recommendation (not a decision) pending developer approval.
         */
        internal fun computeGraceSeconds(largestPieceBytes: Long): Long {
            val clampedBytes = largestPieceBytes.coerceAtLeast(0L)
            val ceilChunks = if (clampedBytes == 0L) {
                0L
            } else {
                ((clampedBytes - 1L) / GRACE_BYTES_PER_SECOND) + 1L
            }
            return maxOf(MIN_GRACE_SECONDS, 1L + ceilChunks)
        }

        internal fun parseVersion(stdout: String, stderr: String = ""): VersionCheckResult {
            val trimmed = stdout.trim()
            val match = VERSION_PATTERN.matchEntire(trimmed)
                ?: return VersionCheckResult.Failed(
                    message = "Unparseable YARA version output",
                    detail = trimmed.ifEmpty { stderr.trim() }.ifEmpty { null }
                )

            val major = match.groupValues[1].toInt()
            val minor = match.groupValues[2].toInt()
            val patch = match.groupValues[3].toInt()
            val detected = "$major.$minor.$patch"

            val meetsMinimum = major > MIN_MAJOR ||
                (major == MIN_MAJOR && minor > MIN_MINOR) ||
                (major == MIN_MAJOR && minor == MIN_MINOR && patch >= MIN_PATCH)

            return if (meetsMinimum) {
                VersionCheckResult.Ok
            } else {
                VersionCheckResult.Incompatible(detected)
            }
        }
    }
}
