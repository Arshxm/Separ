package io.github.arshxm.separ.core.rules

import io.github.arshxm.separ.core.util.EvidenceSanitizer
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.isRegularFile
import kotlin.system.exitProcess

/**
 * CLI entry point used by the `:core:lintYaraRules` Gradle task.
 * Reads `*.yar` and `*.yara` files recursively, runs [YaraRuleLinter],
 * prints sanitized violations, and exits 1 if any violation is found.
 */
object YaraRuleLinterMain {

    fun lintDirectory(dir: Path, out: PrintStream = System.out, err: PrintStream = System.err): Int {
        if (!Files.isDirectory(dir)) {
            err.println(EvidenceSanitizer.sanitizeSingleLine("Rules directory not found: $dir"))
            return 1
        }

        val ruleFiles = Files.walk(dir).use { stream ->
            stream
                .filter { it.isRegularFile() && it.extension.lowercase() in setOf("yar", "yara") }
                .map { path ->
                    val rel = dir.relativize(path).toString().replace('\\', '/')
                    rel to path
                }
                .toList()
                .sortedBy { it.first }
                .map { (rel, path) ->
                    YaraRuleFile(relativePath = rel, bytes = Files.readAllBytes(path))
                }
        }

        if (ruleFiles.isEmpty()) {
            err.println(EvidenceSanitizer.sanitizeSingleLine("No .yar or .yara files found in $dir"))
            return 1
        }

        val violations = YaraRuleLinter.lint(ruleFiles)
        for (v in violations) {
            out.println(EvidenceSanitizer.sanitizeSingleLine("${v.file}: [${v.check}] ${v.message}"))
        }
        if (violations.isNotEmpty()) {
            return 1
        }
        out.println(EvidenceSanitizer.sanitizeSingleLine("lintYaraRules: ${ruleFiles.size} file(s) checked, 0 violations."))
        return 0
    }
}

fun main(args: Array<String>) {
    val dirArg = args.firstOrNull()
    if (dirArg.isNullOrBlank()) {
        System.err.println("Usage: YaraRuleLinterMain <rulesDir>")
        exitProcess(1)
    }
    exitProcess(YaraRuleLinterMain.lintDirectory(Path.of(dirArg)))
}
