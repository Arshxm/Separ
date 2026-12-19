package io.github.arshxm.separ.core.rules

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path

class YaraRuleLinterTest {

    private fun validRule(
        id: String = "Android_Valid_Probe",
        author: String? = "Tester",
        date: String? = "2026-12-13",
        title: String? = "Loads code at runtime",
        description: String? = "References DexClassLoader in a DEX file",
        explanation: String? = "This file references DexClassLoader. This is a reason to look, not a conclusion.",
        reference: String? = "https://attack.mitre.org/techniques/T1407/",
        severity: String? = "suspicious",
        confidence: String? = "medium",
        extraMeta: String = ""
    ): String = buildString {
        appendLine("rule $id")
        appendLine("{")
        appendLine("    meta:")
        if (author != null) appendLine("        author = \"$author\"")
        if (date != null) appendLine("        date = \"$date\"")
        if (title != null) appendLine("        title = \"$title\"")
        if (description != null) appendLine("        description = \"$description\"")
        if (explanation != null) appendLine("        explanation = \"$explanation\"")
        if (reference != null) appendLine("        reference = \"$reference\"")
        if (severity != null) appendLine("        severity = \"$severity\"")
        if (confidence != null) appendLine("        confidence = \"$confidence\"")
        if (extraMeta.isNotEmpty()) appendLine(extraMeta)
        appendLine("    strings:")
        appendLine("        \$a = \"Ldalvik/system/DexClassLoader;\" ascii")
        appendLine("    condition:")
        appendLine("        uint32(0) == 0x0A786564 and \$a")
        append("}")
    }

    private fun fileOf(path: String, text: String): YaraRuleFile =
        YaraRuleFile(path, text.toByteArray(Charsets.UTF_8))

    @Test
    fun `valid rule passes with zero violations`() {
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/valid.yar", validRule())))
        assertTrue(violations.isEmpty(), "Expected no violations, got: $violations")
    }

    @Test
    fun `bom fixture triggers only bom check`() {
        val bom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
        val content = bom + validRule().toByteArray(Charsets.UTF_8)
        val violations = YaraRuleLinter.lint(listOf(YaraRuleFile("dex/bom.yar", content)))
        assertEquals(listOf("bom"), violations.map { it.check })
        assertEquals(null, violations.single().ruleId)
    }

    @Test
    fun `missing required meta triggers only required-meta check`() {
        val rule = validRule(author = null, date = null)
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/missing.yar", rule)))
        assertEquals(listOf("required-meta", "required-meta"), violations.map { it.check })
        assertTrue(violations.any { it.message.contains("'author'") })
        assertTrue(violations.any { it.message.contains("'date'") })
    }

    @Test
    fun `title of length 60 triggers only title-length check`() {
        val sixtyChars = "a".repeat(60)
        val rule = validRule(title = sixtyChars)
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/long_title.yar", rule)))
        assertEquals(listOf("title-length"), violations.map { it.check })
    }

    @Test
    fun `forbidden words trigger only forbidden-words check`() {
        val rule = validRule(
            title = "Critical alert",
            explanation = "Anyone can abuse this publicly known pattern. This is a reason to look, not a conclusion."
        )
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/forbidden.yar", rule)))
        assertTrue(violations.isNotEmpty())
        assertTrue(violations.all { it.check == "forbidden-words" })
        assertTrue(violations.any { it.message.contains("'critical'") })
        assertTrue(violations.any { it.message.contains("'anyone can'") })
        assertTrue(violations.any { it.message.contains("'publicly known'") })
    }

    @Test
    fun `suspicious rule without required ending triggers only suspicious-wording check`() {
        val rule = validRule(
            severity = "SUSPICIOUS",
            explanation = "This file loads code dynamically without explaining uncertainty."
        )
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/suspicious.yar", rule)))
        assertEquals(listOf("suspicious-wording"), violations.map { it.check })
    }

    @Test
    fun `duplicate rule ids across two files trigger only unique-id check`() {
        val f1 = fileOf("dex/a.yar", validRule(id = "Android_Duplicate_Id"))
        val f2 = fileOf("dex/b.yar", validRule(id = "Android_Duplicate_Id"))
        val violations = YaraRuleLinter.lint(listOf(f2, f1))
        assertEquals(1, violations.size)
        assertEquals("unique-id", violations.single().check)
        assertEquals("dex/b.yar", violations.single().file)
        assertEquals("Android_Duplicate_Id", violations.single().ruleId)
    }

    @Test
    fun `reserved rule id separ_sentinel triggers only reserved-id check`() {
        val rule = validRule(id = "separ_sentinel")
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/sentinel.yar", rule)))
        assertEquals(listOf("reserved-id"), violations.map { it.check })
    }

    @Test
    fun `trailing comment and escaped quote in meta value parse without violations`() {
        val rule = validRule(
            description = "Matches \\\"quoted\\\" loader marker",
            extraMeta = "        hash = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\" // placeholder comment\n" +
                "        score = 10 // non-string integer\n" +
                "        enabled = true // non-string bool"
        )
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/comment_quote.yar", rule)))
        assertTrue(violations.isEmpty(), "Expected no violations, got: $violations")
    }

    @Test
    fun `non-string meta value counts as present and non-blank`() {
        val rule = validRule(
            author = null,
            extraMeta = "        author = 42"
        )
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/non_string.yar", rule)))
        assertTrue(violations.isEmpty(), "Expected no violations, got: $violations")
    }

    @Test
    fun `violations are returned in deterministic order regardless of input order`() {
        val badA = fileOf("dex/a.yar", validRule(id = "separ_sentinel", title = "Critical"))
        val badB = fileOf("dex/b.yar", validRule(id = "Android_Bad_B", author = null, explanation = "Wrong ending."))
        val order1 = YaraRuleLinter.lint(listOf(badA, badB))
        val order2 = YaraRuleLinter.lint(listOf(badB, badA))
        assertEquals(order1, order2)
        assertEquals(4, order1.size)
    }

    @Test
    fun `real rules yara directory has zero violations`() {
        val rulesDir = listOf(File("../rules/yara"), File("rules/yara")).firstOrNull { it.isDirectory }
            ?: error("rules/yara directory not found")

        val files = rulesDir.walkTopDown()
            .filter { it.isFile && it.extension.lowercase() in setOf("yar", "yara") }
            .map { file ->
                val rel = rulesDir.toPath().relativize(file.toPath()).toString().replace('\\', '/')
                YaraRuleFile(rel, file.readBytes())
            }
            .sortedBy { it.relativePath }
            .toList()

        assertTrue(files.size >= 3, "Expected at least 3 seed YARA rules, found ${files.size}")
        val violations = YaraRuleLinter.lint(files)
        assertTrue(violations.isEmpty(), "Expected zero violations in rules/yara, got: $violations")
    }

    @Test
    fun `lintDirectory sanitizes output and returns 1 on violations`(@TempDir tempDir: Path) {
        val badFile = tempDir.resolve("bad.yar")
        val longTitleWithEsc = "a".repeat(60) + "\u001b"
        Files.writeString(badFile, validRule(title = longTitleWithEsc), Charsets.UTF_8)
        val outBuf = ByteArrayOutputStream()
        val rc = YaraRuleLinterMain.lintDirectory(tempDir, PrintStream(outBuf, true, Charsets.UTF_8))
        val output = outBuf.toString(Charsets.UTF_8)
        assertEquals(1, rc)
        assertTrue(output.contains("[title-length]"), "Expected check name in output: $output")
        assertTrue(!output.contains('\u001b'), "Expected ESC to be sanitized: $output")
        assertTrue(output.contains("\\u001b"), "Expected escaped ESC in output: $output")
    }

    @Test
    fun `invalid severity value triggers only severity-value check`() {
        val rule = validRule(severity = "suspicous")
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/bad_severity.yar", rule)))
        assertEquals(listOf("severity-value"), violations.map { it.check })
    }

    @Test
    fun `invalid confidence value triggers only confidence-value check`() {
        val rule = validRule(confidence = "certain")
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/bad_confidence.yar", rule)))
        assertEquals(listOf("confidence-value"), violations.map { it.check })
    }

    @Test
    fun `non-string severity triggers only severity-value check`() {
        val rule = validRule(severity = null, extraMeta = "        severity = 3")
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/non_string_severity.yar", rule)))
        assertEquals(listOf("severity-value"), violations.map { it.check })
    }

    @Test
    fun `uppercase valid severity and confidence pass with zero violations`() {
        val files = listOf(
            fileOf("dex/upper_info.yar", validRule(id = "Android_Upper_Info", severity = " INFO ", confidence = " LOW ")),
            fileOf("dex/upper_susp.yar", validRule(id = "Android_Upper_Susp", severity = "SUSPICIOUS", confidence = "MEDIUM")),
            fileOf("dex/upper_mal.yar", validRule(id = "Android_Upper_Mal", severity = "MALICIOUS", confidence = "HIGH"))
        )
        val violations = YaraRuleLinter.lint(files)
        assertTrue(violations.isEmpty(), "Expected no violations, got: $violations")
    }

    @Test
    fun `private rule triggers only rule-modifier check`() {
        val rule = validRule().replaceFirst("rule ", "private rule ")
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/private.yar", rule)))
        assertEquals(listOf("rule-modifier"), violations.map { it.check })
        assertEquals(YaraRuleLinter.RULE_MODIFIER_MESSAGE, violations.single().message)
    }

    @Test
    fun `global rule triggers only rule-modifier check`() {
        val rule = validRule().replaceFirst("rule ", "global rule ")
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/global.yar", rule)))
        assertEquals(listOf("rule-modifier"), violations.map { it.check })
        assertEquals(YaraRuleLinter.RULE_MODIFIER_MESSAGE, violations.single().message)
    }

    @Test
    fun `file with no rule triggers only no-rule check`() {
        val violations = YaraRuleLinter.lint(listOf(fileOf("dex/empty.yar", "// comment only\n")))
        assertEquals(listOf("no-rule"), violations.map { it.check })
        assertEquals(null, violations.single().ruleId)
    }

    @Test
    fun `bom file with no rule reports both bom and no-rule checks`() {
        val bom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
        val content = bom + "// no rule\n".toByteArray(Charsets.UTF_8)
        val violations = YaraRuleLinter.lint(listOf(YaraRuleFile("dex/bom_empty.yar", content)))
        assertEquals(listOf("bom", "no-rule"), violations.map { it.check })
        assertTrue(violations.all { it.ruleId == null })
    }

    @Test
    fun `lintDirectory returns 1 on empty directory`(@TempDir tempDir: Path) {
        val outBuf = ByteArrayOutputStream()
        val errBuf = ByteArrayOutputStream()
        val rc = YaraRuleLinterMain.lintDirectory(
            tempDir,
            PrintStream(outBuf, true, Charsets.UTF_8),
            PrintStream(errBuf, true, Charsets.UTF_8)
        )
        val errOutput = errBuf.toString(Charsets.UTF_8)
        assertEquals(1, rc)
        assertTrue(errOutput.contains("No .yar or .yara files found in"), "Expected empty dir message in stderr: $errOutput")
    }
}
