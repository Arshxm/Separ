package io.github.arshxm.separ.core.yara

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

class YrProcessScannerTest {

    @TempDir
    lateinit var testTempRoot: Path

    private fun defaultVersionOkHandler(
        scanHandler: (List<String>) -> FakeProcessRunner.FakeProcessSpec
    ): FakeProcessRunner {
        return FakeProcessRunner { cmd ->
            if (cmd.size >= 2 && cmd[1] == "--version") {
                FakeProcessRunner.FakeProcessSpec(stdout = "yara-x-cli 1.23.0\n", exitCode = 0)
            } else {
                scanHandler(cmd)
            }
        }
    }

    private fun entry(name: String, content: String = "dex-bytes"): YaraEntrySource {
        return YaraEntrySource(name) { ByteArrayInputStream(content.toByteArray(Charsets.UTF_8)) }
    }

    @Test
    fun `test version parsing succeeds for 1_23_0 and higher`() {
        assertEquals(
            YrProcessScanner.VersionCheckResult.Ok,
            YrProcessScanner.parseVersion("yara-x-cli 1.23.0\n")
        )
        assertEquals(
            YrProcessScanner.VersionCheckResult.Ok,
            YrProcessScanner.parseVersion("yara-x-cli 1.24.1")
        )
    }

    @Test
    fun `test version below 1_23_0 returns IncompatibleVersion`() {
        val runner = FakeProcessRunner {
            FakeProcessRunner.FakeProcessSpec(stdout = "yara-x-cli 1.22.0\n", exitCode = 0)
        }
        val scanner = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        )
        val result = scanner.scan(sequenceOf(entry("classes.dex")))
        assertEquals(
            YaraRunResult.IncompatibleVersion(detectedVersion = "1.22.0", minimumVersion = "1.23.0"),
            result
        )
        assertEquals(1, runner.invocations.size)
    }

    @Test
    fun `test version unparseable garbage returns Failed`() {
        val runner = FakeProcessRunner {
            FakeProcessRunner.FakeProcessSpec(stdout = "totally-unknown-binary 99\n", exitCode = 0)
        }
        val scanner = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        )
        val result = scanner.scan(sequenceOf(entry("classes.dex")))
        assertTrue(result is YaraRunResult.Failed)
        assertEquals("totally-unknown-binary 99", (result as YaraRunResult.Failed).detail)
    }

    @Test
    fun `test missing executable throws IOException and returns Unavailable`() {
        val runner = FakeProcessRunner {
            FakeProcessRunner.FakeProcessSpec(startException = IOException("Cannot run program \"yr\""))
        }
        val scanner = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        )
        val result = scanner.scan(sequenceOf(entry("classes.dex")))
        assertTrue(result is YaraRunResult.Unavailable)
        assertTrue((result as YaraRunResult.Unavailable).reason.contains("yr"))
    }

    @Test
    fun `test command construction defaults omit -p and -a and place options before positionals`() {
        val rulesDir = testTempRoot.resolve("my-rules")
        var observedSentinelText: String? = null
        var observedCmd: List<String> = emptyList()

        val runner = defaultVersionOkHandler { cmd ->
            observedCmd = cmd
            val sentinelPath = Path.of(cmd[cmd.size - 2])
            observedSentinelText = Files.readString(sentinelPath)
            val targetDir = Path.of(cmd.last())
            val piecePath = targetDir.resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piecePath","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                exitCode = 0
            )
        }

        val scanner = YrProcessScanner(
            YrScannerConfig(
                yrPath = "/usr/local/bin/yr",
                rulesPaths = listOf(rulesDir),
                requestedThreads = null,
                timeoutSeconds = null,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        )

        val result = scanner.scan(sequenceOf(entry("classes.dex")))
        assertTrue(result is YaraRunResult.Completed)

        assertEquals("/usr/local/bin/yr", observedCmd[0])
        assertEquals("scan", observedCmd[1])
        assertEquals("--output-format", observedCmd[2])
        assertEquals("ndjson", observedCmd[3])
        assertEquals("-m", observedCmd[4])
        assertEquals("-s=4096", observedCmd[5])
        assertFalse(observedCmd.contains("-p"), "Default command must omit -p")
        assertFalse(observedCmd.contains("-a"), "Null timeout must omit -a")
        assertEquals(rulesDir.toString(), observedCmd[6])
        assertTrue(Path.of(observedCmd[7]).fileName.toString().startsWith("separ-sentinel-"))
        assertTrue(Path.of(observedCmd[8]).fileName.toString().startsWith("separ-yara-"))
        assertEquals("rule separ_sentinel { condition: true }\n", observedSentinelText)
        // Sentinel file deleted afterwards
        assertFalse(Files.exists(Path.of(observedCmd[7])))
        assertFalse(Files.exists(Path.of(observedCmd[8])))
    }

    @Test
    fun `test command construction includes -p and -a only when configured`() {
        val rulesDir = testTempRoot.resolve("rules")
        var observedCmd: List<String> = emptyList()

        val runner = defaultVersionOkHandler { cmd ->
            observedCmd = cmd
            val piecePath = Path.of(cmd.last()).resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piecePath","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                exitCode = 0
            )
        }

        val scanner = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(rulesDir),
                requestedThreads = 4,
                timeoutSeconds = 20,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        )

        val result = scanner.scan(sequenceOf(entry("classes.dex")))
        assertTrue(result is YaraRunResult.Completed)
        assertEquals(
            listOf("yr", "scan", "--output-format", "ndjson", "-m", "-s=4096", "-p", "4", "-a", "20", rulesDir.toString()),
            observedCmd.subList(0, 11)
        )
    }

    @Test
    fun `test command construction includes -m so rule metadata is printed`() {
        val rulesDir = testTempRoot.resolve("rules")
        var observedCmd: List<String> = emptyList()

        val runner = defaultVersionOkHandler { cmd ->
            observedCmd = cmd
            val piecePath = Path.of(cmd.last()).resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piecePath","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                exitCode = 0
            )
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(rulesDir),
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("classes.dex")))

        assertTrue(result is YaraRunResult.Completed)
        val mIndex = observedCmd.indexOf("-m")
        val rulesIndex = observedCmd.indexOf(rulesDir.toString())
        val sentinelIndex = observedCmd.indexOfFirst { Path.of(it).fileName.toString().startsWith("separ-sentinel-") }
        val targetDirIndex = observedCmd.lastIndex

        assertTrue(mIndex >= 0, "Command must include -m: $observedCmd")
        assertTrue(mIndex < rulesIndex, "-m must appear before rules path: $observedCmd")
        assertTrue(mIndex < sentinelIndex, "-m must appear before sentinel path: $observedCmd")
        assertTrue(mIndex < targetDirIndex, "-m must appear before target temp dir: $observedCmd")
    }

    @Test
    fun `test synthetic piece names never contain entry names for hostile path traversal entry`() {
        val createdFiles = mutableListOf<String>()
        val runner = defaultVersionOkHandler { cmd ->
            val targetDir = Path.of(cmd.last())
            Files.list(targetDir).use { stream ->
                stream.forEach { createdFiles.add(it.fileName.toString()) }
            }
            val piecePath = targetDir.resolve("piece-0001.bin")
            val escapedPath = piecePath.toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$escapedPath","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]},{"identifier":"TraversalRule","tags":[],"meta":[],"strings":[]}]}""",
                exitCode = 0
            )
        }

        val scanner = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        )

        val result = scanner.scan(sequenceOf(entry("../x"))) as YaraRunResult.Completed
        assertEquals(listOf("piece-0001.bin"), createdFiles)
        assertEquals(1, result.matches.size)
        assertEquals("../x", result.matches[0].entryName)
    }

    @Test
    fun `test temp dir and sentinel file cleaned up on success and on exception`() {
        var capturedTempDir: Path? = null
        var capturedSentinel: Path? = null

        val runnerSuccess = defaultVersionOkHandler { cmd ->
            capturedTempDir = Path.of(cmd.last())
            capturedSentinel = Path.of(cmd[cmd.size - 2])
            assertTrue(Files.exists(capturedTempDir!!))
            assertTrue(Files.exists(capturedSentinel!!))
            val piece = capturedTempDir!!.resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                exitCode = 0
            )
        }

        YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                processRunner = runnerSuccess,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("classes.dex")))

        assertFalse(Files.exists(capturedTempDir!!))
        assertFalse(Files.exists(capturedSentinel!!))

        // Now verify cleanup when ProcessRunner throws an unexpected RuntimeException during scan
        var exceptionTempDir: Path? = null
        var exceptionSentinel: Path? = null
        val runnerThrows = defaultVersionOkHandler { cmd ->
            exceptionTempDir = Path.of(cmd.last())
            exceptionSentinel = Path.of(cmd[cmd.size - 2])
            FakeProcessRunner.FakeProcessSpec(runtimeException = IllegalStateException("boom"))
        }

        var caught = false
        try {
            YrProcessScanner(
                YrScannerConfig(
                    rulesPaths = listOf(testTempRoot.resolve("rules")),
                    processRunner = runnerThrows,
                    tempParentDir = testTempRoot
                )
            ).scan(sequenceOf(entry("classes.dex")))
        } catch (_: IllegalStateException) {
            caught = true
        }
        assertTrue(caught)
        assertFalse(Files.exists(exceptionTempDir!!))
        assertFalse(Files.exists(exceptionSentinel!!))
    }

    @Test
    fun `test exit 1 precedence compiler error E-prefix beats timeout text and warnings`() {
        val stderr = """
            warning[slow_pattern]: slow pattern
             --> C:\rules\slow.yar:2:5
              |
            error[E001]: syntax error
             --> C:\rules\broken.yar:14:9
              |
            error: scanning "C:\temp\piece-0001.bin": timeout
            error: timeout
        """.trimIndent()

        val runner = defaultVersionOkHandler {
            FakeProcessRunner.FakeProcessSpec(stderr = stderr, exitCode = 1)
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 10,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("classes.dex")))

        assertEquals(
            YaraRunResult.RulesRejected(
                message = "error[E001]: syntax error",
                file = "C:\\rules\\broken.yar",
                line = 14
            ),
            result
        )
    }

    @Test
    fun `test exit 1 timeout only returns Timeout with mapped namedEntries and partial matches`() {
        val runner = defaultVersionOkHandler { cmd ->
            val piece1 = Path.of(cmd.last()).resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            val piece2 = Path.of(cmd.last()).resolve("piece-0002.bin").toString()
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece1","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]},{"identifier":"PartialRule","tags":[],"meta":[],"strings":[]}]}""",
                stderr = """
                    error: scanning "$piece2": timeout
                    thread '<unnamed>' panicked at cli\src\commands\scan.rs:960:46: called Result::unwrap() on an Err value: "SendError(..)"
                """.trimIndent(),
                exitCode = 1
            )
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                requestedThreads = 1,
                timeoutSeconds = 30,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("classes.dex"), entry("classes2.dex")))

        assertTrue(result is YaraRunResult.Timeout)
        val timeoutResult = result as YaraRunResult.Timeout
        assertEquals(30, timeoutResult.elapsedSeconds)
        assertEquals(listOf("classes2.dex"), timeoutResult.namedEntries)
        assertEquals(1, timeoutResult.partialMatches.size)
        assertEquals("PartialRule", timeoutResult.partialMatches[0].ruleId)
        assertEquals("classes.dex", timeoutResult.partialMatches[0].entryName)
        assertEquals(1, timeoutResult.requestedThreads)
    }

    @Test
    fun `test unknown exit 1 without error E or timeout returns Failed`() {
        val runner = defaultVersionOkHandler { cmd ->
            val piece1 = Path.of(cmd.last()).resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece1","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                stderr = "fatal: unexpected failure",
                exitCode = 1
            )
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 15,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("classes.dex")))

        assertTrue(result is YaraRunResult.Failed)
        val failed = result as YaraRunResult.Failed
        assertTrue(failed.detail!!.contains("fatal: unexpected failure"))
    }

    @Test
    fun `test io error lines and extraction errors become UnscannedEntry and warnings are ignored`() {
        val runner = defaultVersionOkHandler { cmd ->
            val dir = Path.of(cmd.last())
            val piece1 = dir.resolve("piece-0001.bin").toString()
            val piece2 = dir.resolve("piece-0002.bin").toString()
            val piece3 = dir.resolve("piece-0003.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece3","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]},{"identifier":"CleanMatch","tags":[],"meta":[],"strings":[]}]}""",
                stderr = """
                    warning[invariant_expr]: rule `separ_sentinel` is always true
                     --> separ-sentinel.yar:1:1
                    warning[slow_pattern]: slow pattern
                     --> rules\slow.yar:4:9
                    error: scanning "$piece1": can not open (os error 32)
                    error: can't open $piece2: The system cannot find the file specified. (os error 2)
                """.trimIndent(),
                exitCode = 0
            )
        }

        val streamErrorEntry = YaraEntrySource("locked-on-stream.dex") {
            throw IOException("Stream locked")
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 10,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(
            sequenceOf(
                entry("locked-by-av.dex"),
                entry("missing-on-disk.dex"),
                entry("ok.dex"),
                streamErrorEntry
            )
        )

        assertTrue(result is YaraRunResult.Completed, "UnscannedEntry pieces must be excluded from missing-sentinel count")
        val completed = result as YaraRunResult.Completed
        assertEquals(1, completed.matches.size)
        assertEquals("ok.dex", completed.matches[0].entryName)
        assertEquals(3, completed.unscannedEntries.size)
        assertEquals("locked-on-stream.dex", completed.unscannedEntries[0].entryName)
        assertEquals("locked-by-av.dex", completed.unscannedEntries[1].entryName)
        assertTrue(completed.unscannedEntries[1].reason.contains("os error 32"))
        assertEquals("missing-on-disk.dex", completed.unscannedEntries[2].entryName)
        assertTrue(completed.unscannedEntries[2].reason.contains("os error 2"))
    }

    @Test
    fun `test Timeout only with a limit and elapsedSeconds equals configured limit`() {
        // Incomplete sentinel count with timeoutSeconds = 25 -> Timeout(elapsedSeconds = 25)
        val runnerWithLimit = defaultVersionOkHandler { cmd ->
            val piece1 = Path.of(cmd.last()).resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece1","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                stderr = "",
                exitCode = 0
            )
        }

        val res = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 25,
                processRunner = runnerWithLimit,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("first.dex"), entry("second.dex")))

        assertTrue(res is YaraRunResult.Timeout)
        val timeout = res as YaraRunResult.Timeout
        assertEquals(25, timeout.elapsedSeconds)
        assertTrue(timeout.namedEntries.isEmpty())
    }

    @Test
    fun `test null limit and incomplete run or timeout text returns Failed with unfinished pieces count`() {
        val runnerNullLimit = defaultVersionOkHandler { cmd ->
            val piece1 = Path.of(cmd.last()).resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece1","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                stderr = "error: timeout",
                exitCode = 0
            )
        }

        val res = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = null,
                processRunner = runnerNullLimit,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("first.dex"), entry("second.dex"), entry("third.dex")))

        assertTrue(res is YaraRunResult.Failed)
        val failed = res as YaraRunResult.Failed
        assertTrue(failed.detail!!.contains("unfinishedPieces=2"))

        // Verify waitFor() without timeout was used when timeoutSeconds == null
        val scanInvocation = runnerNullLimit.invocations[1]
        assertTrue(scanInvocation.process.waitWithoutTimeoutCalled)
        assertTrue(scanInvocation.process.waitWithTimeoutCalls.isEmpty())
        assertFalse(scanInvocation.process.destroyForciblyCalled)
    }

    @Test
    fun `test jvm kill path via fake ProcessRunner triggers destroyForcibly and returns Timeout`() {
        val runner = defaultVersionOkHandler { cmd ->
            val piece1 = Path.of(cmd.last()).resolve("piece-0001.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece1","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]},{"identifier":"EarlyHit","tags":[],"meta":[],"strings":[]}]}""",
                stderr = "",
                exitCode = 0,
                waitReturnsTrue = false
            )
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 10,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("a.dex"), entry("b.dex")))

        assertTrue(result is YaraRunResult.Timeout)
        val timeout = result as YaraRunResult.Timeout
        assertEquals(10, timeout.elapsedSeconds)
        assertEquals(1, timeout.partialMatches.size)
        assertEquals("EarlyHit", timeout.partialMatches[0].ruleId)

        val scanProc = runner.invocations[1].process
        assertTrue(scanProc.destroyForciblyCalled)
        // Small entry (< 50 MiB) -> grace = 2 s, total wait = 10 + 2 = 12 s
        assertEquals(listOf(12L to TimeUnit.SECONDS), scanProc.waitWithTimeoutCalls)
    }

    @Test
    fun `test grace function boundaries`() {
        val fiftyMiB = 50L * 1024L * 1024L
        assertEquals(50L * 1024L * 1024L, YrProcessScanner.GRACE_BYTES_PER_SECOND)
        assertEquals(2L, YrProcessScanner.MIN_GRACE_SECONDS)

        assertEquals(2L, YrProcessScanner.computeGraceSeconds(0L))
        assertEquals(2L, YrProcessScanner.computeGraceSeconds(1L))
        assertEquals(2L, YrProcessScanner.computeGraceSeconds(fiftyMiB))
        assertEquals(3L, YrProcessScanner.computeGraceSeconds(fiftyMiB + 1L))
        assertEquals(3L, YrProcessScanner.computeGraceSeconds(2L * fiftyMiB))
        assertEquals(4L, YrProcessScanner.computeGraceSeconds(2L * fiftyMiB + 1L))
    }

    @Test
    fun `test UnscannedEntry pieces excluded from missing sentinel count`() {
        val runner = defaultVersionOkHandler { cmd ->
            val piece2 = Path.of(cmd.last()).resolve("piece-0002.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece2","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                stderr = "",
                exitCode = 0
            )
        }

        val brokenEntry = YaraEntrySource("broken.dex") { throw IOException("Locked") }
        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 10,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(brokenEntry, entry("good.dex")))

        assertTrue(result is YaraRunResult.Completed)
        val completed = result as YaraRunResult.Completed
        assertEquals(1, completed.unscannedEntries.size)
        assertEquals("broken.dex", completed.unscannedEntries[0].entryName)
        assertNull(completed.matches.firstOrNull())
    }

    @Test
    fun `test malformed ndjson with timeout limit and timeout signal returns Timeout with empty partial matches`() {
        val runner = defaultVersionOkHandler {
            FakeProcessRunner.FakeProcessSpec(
                stdout = "{not valid json",
                stderr = "error: timeout",
                exitCode = 0
            )
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 12,
                requestedThreads = 2,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("classes.dex")))

        assertEquals(
            YaraRunResult.Timeout(
                elapsedSeconds = 12,
                namedEntries = emptyList(),
                partialMatches = emptyList(),
                requestedThreads = 2
            ),
            result
        )
    }

    @Test
    fun `test malformed ndjson with no timeout signal returns Failed`() {
        val runner = defaultVersionOkHandler {
            FakeProcessRunner.FakeProcessSpec(
                stdout = "{not valid json",
                stderr = "",
                exitCode = 0
            )
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 12,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(entry("classes.dex")))

        assertTrue(result is YaraRunResult.Failed)
        val failed = result as YaraRunResult.Failed
        assertEquals("Failed to parse YARA ndjson output", failed.message)
        assertFalse(failed.detail.isNullOrBlank())
    }

    @Test
    fun `test unscannedEntries detection uses error codes and exception types rather than localized message text`() {
        val runner = defaultVersionOkHandler { cmd ->
            val dir = Path.of(cmd.last())
            val piece3 = dir.resolve("piece-0003.bin").toString()
            val piece4 = dir.resolve("piece-0004.bin").toString()
            val piece5 = dir.resolve("piece-0005.bin").toString().replace("\\", "\\\\")
            FakeProcessRunner.FakeProcessSpec(
                stdout = """{"path":"$piece5","rules":[{"identifier":"separ_sentinel","tags":[],"meta":[],"strings":[]}]}""",
                stderr = """
                    error: scanning "$piece3": Der Prozess kann nicht auf die Datei zugreifen (os error 32)
                    error: can't open $piece4: アクセスが拒否されました。 (os error 5)
                """.trimIndent(),
                exitCode = 0
            )
        }

        val ioLocalizedEntry = YaraEntrySource("io-localized.dex") {
            throw IOException("Zugriff verweigert")
        }
        val secNullMessageEntry = YaraEntrySource("sec-null.dex") {
            throw SecurityException(null as String?)
        }

        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                timeoutSeconds = 10,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(
            sequenceOf(
                ioLocalizedEntry,
                secNullMessageEntry,
                entry("german-lock.dex"),
                entry("japanese-perm.dex"),
                entry("ok.dex")
            )
        )

        assertTrue(result is YaraRunResult.Completed)
        val completed = result as YaraRunResult.Completed
        assertEquals(
            listOf("io-localized.dex", "sec-null.dex", "german-lock.dex", "japanese-perm.dex"),
            completed.unscannedEntries.map { it.entryName }
        )
    }

    @Test
    fun `test Timeout preserves unscannedEntries from extraction and io errors`() {
        val runner = defaultVersionOkHandler { cmd ->
            val dir = Path.of(cmd.last())
            val piece2 = dir.resolve("piece-0002.bin").toString()
            val piece3 = dir.resolve("piece-0003.bin").toString()
            FakeProcessRunner.FakeProcessSpec(
                stdout = "",
                stderr = """
                    error: scanning "$piece2": localized error (os error 32)
                    error: scanning "$piece3": timeout
                """.trimIndent(),
                exitCode = 1
            )
        }

        val streamFail = YaraEntrySource("stream-fail.dex") { throw IOException("boom") }
        val result = YrProcessScanner(
            YrScannerConfig(
                rulesPaths = listOf(testTempRoot.resolve("rules")),
                requestedThreads = 1,
                timeoutSeconds = 20,
                processRunner = runner,
                tempParentDir = testTempRoot
            )
        ).scan(sequenceOf(streamFail, entry("locked.dex"), entry("slow.dex")))

        assertTrue(result is YaraRunResult.Timeout)
        val timeout = result as YaraRunResult.Timeout
        assertEquals(listOf("slow.dex"), timeout.namedEntries)
        assertEquals(
            listOf("stream-fail.dex", "locked.dex"),
            timeout.unscannedEntries.map { it.entryName }
        )
    }
}
