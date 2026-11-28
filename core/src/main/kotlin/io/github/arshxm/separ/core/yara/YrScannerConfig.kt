package io.github.arshxm.separ.core.yara

import java.nio.file.Path

/**
 * Configuration for [YrProcessScanner].
 *
 * @property yrPath Path or command name for the `yr` executable (default `"yr"` on PATH).
 * @property rulesPaths Text rule files or directories (`.yar`/`.yara`) passed to `yr scan`.
 * @property requestedThreads Optional worker thread count (`-p N`). Null uses `yr` defaults.
 * @property timeoutSeconds Optional whole-run scan budget in seconds (`-a SECS`). Null disables timeout.
 * @property processRunner Process execution abstraction (injectable fake for unit tests).
 * @property tempParentDir Optional parent directory for private temp directories (defaults to `java.io.tmpdir`).
 */
data class YrScannerConfig(
    val yrPath: String = "yr",
    val rulesPaths: List<Path>,
    val requestedThreads: Int? = null,
    val timeoutSeconds: Int? = null,
    val processRunner: ProcessRunner = ProcessBuilderProcessRunner(),
    val tempParentDir: Path? = null
)
