package io.github.arshxm.separ.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.PrintHelpMessage
import com.github.ajalt.clikt.core.UsageError
import com.github.ajalt.clikt.core.parse
import com.github.ajalt.clikt.parameters.arguments.argument
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.types.choice
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.pipeline.FileApkSource
import io.github.arshxm.separ.core.pipeline.ScanPipeline
import io.github.arshxm.separ.core.pipeline.UnreadableArchiveException
import io.github.arshxm.separ.core.rules.RuleValidationException
import io.github.arshxm.separ.core.util.EvidenceSanitizer
import io.github.arshxm.separ.core.yara.YaraRunResult
import io.github.arshxm.separ.core.yara.YaraScanner
import io.github.arshxm.separ.core.yara.YrProcessScanner
import io.github.arshxm.separ.core.yara.YrScannerConfig
import kotlinx.serialization.encodeToString
import java.io.File
import java.io.PrintStream
import java.nio.file.Path
import kotlin.system.exitProcess

class SeparCli internal constructor(
    private val outStream: PrintStream = System.out,
    private val errStream: PrintStream = System.err,
    private val yaraScannerFactory: (YrScannerConfig) -> YaraScanner = { YrProcessScanner(it) }
) : CliktCommand(name = "separ") {

    constructor(
        outStream: PrintStream = System.out,
        errStream: PrintStream = System.err
    ) : this(outStream, errStream, { YrProcessScanner(it) })

    val apkPath by argument("apk", help = "Path to the APK file to scan")

    val format by option("--format", help = "Output format: text (default) or json")
        .choice("text", "json")

    val pretty by option("--pretty", help = "Format JSON output with indentation (JSON format only)")
        .flag(default = false)

    val dumpManifest by option("--dump-manifest", help = "Print the synthesized AndroidManifest.xml and exit")
        .flag(default = false)

    val rulesDir by option("--rules", help = "Directory containing custom YAML rules")

    val yaraRulesDir by option("--yara-rules", help = "Directory containing YARA text rules")

    val yrPath by option("--yr", help = "Path to the YARA-X (yr) executable")

    var exitCode: Int = 0
        private set

    override fun run() {
        // Validate option combinations
        if (dumpManifest) {
            if (format != null || pretty) {
                throw UsageError("--dump-manifest is mutually exclusive with --format and --pretty")
            }
            if (yaraRulesDir != null || yrPath != null) {
                throw UsageError("--dump-manifest is mutually exclusive with --yara-rules and --yr")
            }
        } else {
            if (pretty && (format ?: "text") != "json") {
                throw UsageError("--pretty is only valid with --format json")
            }
        }

        if (yrPath != null && yaraRulesDir == null) {
            throw UsageError("--yr requires --yara-rules")
        }

        val apkFile = File(apkPath)
        if (!apkFile.exists() || !apkFile.isFile) {
            errStream.println(EvidenceSanitizer.sanitize("Error: APK file does not exist or is not a file: $apkPath"))
            exitCode = 1
            return
        }

        val yaraScanner = if (yaraRulesDir != null) {
            val yaraDirFile = File(yaraRulesDir!!)
            if (!yaraDirFile.exists() || !yaraDirFile.isDirectory) {
                errStream.println(
                    EvidenceSanitizer.sanitize(
                        "Error: YARA rules directory does not exist or is not a directory: $yaraRulesDir"
                    )
                )
                exitCode = 1
                return
            }

            if (yrPath != null) {
                val yrFile = File(yrPath!!)
                if (!yrFile.exists() || !yrFile.isFile || !yrFile.canExecute()) {
                    errStream.println(
                        EvidenceSanitizer.sanitize(
                            "Error: YARA executable does not exist or cannot execute: $yrPath"
                        )
                    )
                    exitCode = 1
                    return
                }
            }

            val config = YrScannerConfig(
                yrPath = yrPath ?: "yr",
                rulesPaths = listOf(Path.of(yaraRulesDir!!)),
                requestedThreads = null,
                timeoutSeconds = null
            )
            yaraScannerFactory(config)
        } else {
            null
        }

        val rules = try {
            RuleLoaderHelper.loadRules(rulesDir)
        } catch (e: RuleValidationException) {
            errStream.println(EvidenceSanitizer.sanitize("Error loading rules: ${e.message}"))
            exitCode = 1
            return
        } catch (t: Throwable) {
            errStream.println(EvidenceSanitizer.sanitize("Error loading rules: ${t.message}"))
            exitCode = 1
            return
        }

        val report = try {
            ScanPipeline.scan(
                source = FileApkSource(apkFile),
                rules = rules,
                yaraScanner = yaraScanner
            )
        } catch (e: UnreadableArchiveException) {
            errStream.println(EvidenceSanitizer.sanitize("Scan could not complete: ${e.message}"))
            exitCode = 1
            return
        } catch (t: Throwable) {
            errStream.println(EvidenceSanitizer.sanitize("Scan could not complete: ${t.message}"))
            exitCode = 1
            return
        }

        when (val outcome = report.yaraOutcome) {
            is YaraRunResult.Unavailable -> {
                if (yrPath != null) {
                    errStream.println(
                        EvidenceSanitizer.sanitize(
                            "Error: YARA executable '$yrPath' could not be run: ${outcome.reason}"
                        )
                    )
                    exitCode = 1
                    return
                }
            }
            is YaraRunResult.RulesRejected -> {
                val locationSuffix = when {
                    outcome.file != null && outcome.line != null -> " (${outcome.file}:${outcome.line})"
                    outcome.file != null -> " (${outcome.file})"
                    else -> ""
                }
                errStream.println(
                    EvidenceSanitizer.sanitize(
                        "Error in YARA rules$locationSuffix: ${outcome.message}"
                    )
                )
                exitCode = 1
                return
            }
            is YaraRunResult.IncompatibleVersion -> {
                errStream.println(
                    EvidenceSanitizer.sanitize(
                        "Error: Incompatible YARA version '${outcome.detectedVersion}' (minimum required: ${outcome.minimumVersion})"
                    )
                )
                exitCode = 1
                return
            }
            is YaraRunResult.Failed -> {
                val detailSuffix = outcome.detail?.takeIf { it.isNotBlank() }?.let { ": $it" } ?: ""
                errStream.println(
                    EvidenceSanitizer.sanitize(
                        "Error running YARA scan: ${outcome.message}$detailSuffix"
                    )
                )
                exitCode = 1
                return
            }
            is YaraRunResult.Completed,
            is YaraRunResult.Timeout,
            null -> Unit
        }

        if (dumpManifest) {
            val manifest = report.synthesizedManifest
            if (manifest == null) {
                errStream.println("Error: AndroidManifest.xml could not be extracted or parsed from '${EvidenceSanitizer.sanitizeSingleLine(apkFile.name)}'")
                exitCode = 1
                return
            }
            outStream.println(EvidenceSanitizer.sanitize(manifest))
            exitCode = 0
            return
        }

        val effectiveFormat = format ?: "text"
        if (effectiveFormat == "json") {
            val jsonSerializer = if (pretty) SeparJson.pretty else SeparJson.compact
            val jsonString = jsonSerializer.encodeToString(report)
            outStream.println(EvidenceSanitizer.sanitize(jsonString))
        } else {
            val textOutput = TextReportRenderer.render(report)
            outStream.println(EvidenceSanitizer.sanitize(textOutput))
        }
        exitCode = 0
    }
}

fun executeCli(
    args: Array<String>,
    out: PrintStream = System.out,
    err: PrintStream = System.err
): Int = executeCliWithYaraFactory(args, out, err) { YrProcessScanner(it) }

internal fun executeCliWithYaraFactory(
    args: Array<String>,
    out: PrintStream = System.out,
    err: PrintStream = System.err,
    yaraScannerFactory: (YrScannerConfig) -> YaraScanner
): Int {
    val cli = SeparCli(
        outStream = out,
        errStream = err,
        yaraScannerFactory = yaraScannerFactory
    )
    return try {
        cli.parse(args)
        cli.exitCode
    } catch (e: PrintHelpMessage) {
        out.println(EvidenceSanitizer.sanitize(cli.getFormattedHelp()))
        0
    } catch (e: UsageError) {
        err.println(EvidenceSanitizer.sanitize(e.message ?: "Usage error"))
        2
    } catch (e: Throwable) {
        err.println(EvidenceSanitizer.sanitize("Error: ${e.message}"))
        2
    }
}

fun main(args: Array<String>) {
    val code = executeCli(args, System.out, System.err)
    if (code != 0) {
        exitProcess(code)
    }
}
