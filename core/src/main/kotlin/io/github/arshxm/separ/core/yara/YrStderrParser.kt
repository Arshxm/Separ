package io.github.arshxm.separ.core.yara

internal data class YrCompilerError(
    val message: String,
    val file: String?,
    val line: Int?
)

internal data class YrIoError(
    val pieceName: String,
    val reason: String
)

internal data class YrStderrDiagnostics(
    val compilerError: YrCompilerError?,
    val hasBareTimeout: Boolean,
    val hasSendErrorPanic: Boolean,
    val timeoutPieces: List<String>,
    val ioErrors: List<YrIoError>
) {
    val hasTimeoutSignal: Boolean
        get() = hasBareTimeout || hasSendErrorPanic || timeoutPieces.isNotEmpty()
}

/**
 * Parses `yr scan` stderr output per ADR 0017 diagnostic invariants:
 * - Compiler errors (`error[E...` and associated `--> <file>:<line>:<col>`) take strict precedence.
 * - Timeout signals (`error: scanning "<path>": timeout`, bare `error: timeout`, `SendError` panic).
 * - Per-file I/O errors (`error: scanning "<path>": ... (os error N)`, `error: can't open ...`).
 * - Compiler warnings (`warning[...]`) and their `-->` lines are ignored.
 */
internal object YrStderrParser {

    private val ARROW_FILE_LINE_COL = Regex("""-->\s+(.+):(\d+):(\d+)\s*$""")
    private val ARROW_FILE_LINE = Regex("""-->\s+(.+):(\d+)\s*$""")
    private val SCANNING_TIMEOUT_LINE = Regex("""^error:\s+scanning\s+"(.+?)":\s*timeout\s*$""")
    private val SCANNING_IO_ERROR_LINE = Regex("""^error:\s+scanning\s+"(.+?)":\s*(.+\(os error \d+\).*)$""")
    private val CANT_OPEN_LINE = Regex("""^error:\s+can't open\s+(.+?):\s+(.+)$""")

    fun parse(
        stderr: String,
        knownPieces: Set<String>
    ): YrStderrDiagnostics {
        val lines = stderr.lines()
        val compilerError = parseFirstCompilerError(lines)

        var hasBareTimeout = false
        var hasSendErrorPanic = false
        val timeoutPieces = linkedSetOf<String>()
        val ioErrors = mutableListOf<YrIoError>()
        val seenIoPieces = mutableSetOf<String>()

        for (rawLine in lines) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("warning[")) continue

            if (line == "error: timeout") {
                hasBareTimeout = true
                continue
            }

            if (line.contains("panicked at") && line.contains("SendError")) {
                hasSendErrorPanic = true
                continue
            }

            val timeoutMatch = SCANNING_TIMEOUT_LINE.matchEntire(line)
            if (timeoutMatch != null) {
                val pieceName = YrNdjsonParser.extractBasename(timeoutMatch.groupValues[1])
                timeoutPieces.add(pieceName)
                continue
            }

            val ioScanMatch = SCANNING_IO_ERROR_LINE.matchEntire(line)
            if (ioScanMatch != null) {
                val pieceName = YrNdjsonParser.extractBasename(ioScanMatch.groupValues[1])
                val reason = ioScanMatch.groupValues[2].trim()
                if (seenIoPieces.add(pieceName)) {
                    ioErrors.add(YrIoError(pieceName = pieceName, reason = reason))
                }
                continue
            }

            val cantOpenMatch = CANT_OPEN_LINE.matchEntire(line)
            if (cantOpenMatch != null) {
                val rawPath = cantOpenMatch.groupValues[1].trim().trim('"', '`')
                val reason = cantOpenMatch.groupValues[2].trim()
                val pieceName = YrNdjsonParser.extractBasename(rawPath)
                if (pieceName in knownPieces || reason.contains("(os error ")) {
                    if (pieceName in knownPieces && seenIoPieces.add(pieceName)) {
                        ioErrors.add(YrIoError(pieceName = pieceName, reason = reason))
                    }
                }
            }
        }

        return YrStderrDiagnostics(
            compilerError = compilerError,
            hasBareTimeout = hasBareTimeout,
            hasSendErrorPanic = hasSendErrorPanic,
            timeoutPieces = timeoutPieces.toList(),
            ioErrors = ioErrors
        )
    }

    private fun parseFirstCompilerError(lines: List<String>): YrCompilerError? {
        for (i in lines.indices) {
            val trimmed = lines[i].trimStart()
            if (!trimmed.startsWith("error[E")) continue

            val message = trimmed.trimEnd()
            var file: String? = null
            var lineNum: Int? = null

            // Check same line first in case diagnostic was collapsed, then scan following context lines
            // until the next diagnostic block.
            val sameLineLocation = parseArrowLocation(trimmed)
            if (sameLineLocation != null) {
                file = sameLineLocation.first
                lineNum = sameLineLocation.second
            } else {
                for (j in (i + 1) until lines.size) {
                    val nextTrimmed = lines[j].trimStart()
                    if (nextTrimmed.startsWith("error[") || nextTrimmed.startsWith("warning[")) {
                        break
                    }
                    val location = parseArrowLocation(nextTrimmed)
                    if (location != null) {
                        file = location.first
                        lineNum = location.second
                        break
                    }
                }
            }

            return YrCompilerError(
                message = message,
                file = file,
                line = lineNum
            )
        }
        return null
    }

    private fun parseArrowLocation(text: String): Pair<String, Int>? {
        val fullMatch = ARROW_FILE_LINE_COL.find(text)
        if (fullMatch != null) {
            val file = fullMatch.groupValues[1].trim()
            val line = fullMatch.groupValues[2].toIntOrNull()
            if (line != null) return file to line
        }
        val lineOnlyMatch = ARROW_FILE_LINE.find(text)
        if (lineOnlyMatch != null) {
            val file = lineOnlyMatch.groupValues[1].trim()
            val line = lineOnlyMatch.groupValues[2].toIntOrNull()
            if (line != null) return file to line
        }
        return null
    }
}
