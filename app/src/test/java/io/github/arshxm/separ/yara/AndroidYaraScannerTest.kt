package io.github.arshxm.separ.yara

import io.github.arshxm.separ.core.model.Confidence
import io.github.arshxm.separ.core.model.Severity
import io.github.arshxm.separ.core.model.Source
import io.github.arshxm.separ.core.yara.YaraEntrySource
import io.github.arshxm.separ.core.yara.YaraFindingMapper
import io.github.arshxm.separ.core.yara.YaraRunResult
import java.io.ByteArrayInputStream
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidYaraScannerTest {

    @Test
    fun `successful scan maps metadata and offsets into YaraFindingMapper findings and frees handle`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":true,"handle":42}""",
            scanResponses = mapOf(
                "classes.dex" to """
                {
                  "status": "ok",
                  "matches": [
                    {
                      "identifier": "Android_Runs_Shell_Commands",
                      "tags": ["dex"],
                      "meta": [
                        ["author", "Arshxm"],
                        ["title", "References Runtime\u001b and exec strings"],
                        ["explanation", "Matches Runtime and exec in DEX."],
                        ["severity", "info"],
                        ["confidence", "low"],
                        ["reference", "https://attack.mitre.org/techniques/T1623/"]
                      ],
                      "strings": [
                        {"identifier": "${'$'}rt", "offset": 11, "match": "Ljava/lang/Runtime;"},
                        {"identifier": "${'$'}exec", "offset": 31, "match": "exec"}
                      ]
                    }
                  ]
                }
                """.trimIndent()
            )
        )
        val scanner = AndroidYaraScanner(
            yarcBytesProvider = { byteArrayOf(1, 2, 3) },
            bridge = bridge
        )

        val result = scanner.scan(
            sequenceOf(YaraEntrySource("classes.dex") { ByteArrayInputStream(byteArrayOf(0)) })
        )

        assertTrue(result is YaraRunResult.Completed)
        val completed = result as YaraRunResult.Completed
        assertEquals(listOf(42L), bridge.freedHandles)

        val findings = YaraFindingMapper.map(completed.matches)
        assertEquals(1, findings.size)
        val finding = findings.single()
        assertEquals("Android_Runs_Shell_Commands", finding.id)
        assertEquals(Source.YARA, finding.source)
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.LOW, finding.confidence)
        assertEquals("Arshxm", finding.author)
        assertEquals("References Runtime\\u001b and exec strings", finding.title)
        assertEquals(
            "${'$'}rt at 0xB: Ljava/lang/Runtime;, ${'$'}exec at 0x1F: exec",
            finding.evidence
        )
        assertEquals(listOf("https://attack.mitre.org/techniques/T1623/"), finding.references)
    }

    @Test
    fun `incompatible_version maps cleanly without calling freeRules`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":false,"code":"incompatible_version","expected":14,"actual":12,"message":"incompatible .yarc version"}"""
        )
        val scanner = AndroidYaraScanner(
            yarcBytesProvider = { byteArrayOf(1, 2, 3) },
            bridge = bridge
        )

        val result = scanner.scan(emptySequence())

        assertTrue(result is YaraRunResult.IncompatibleVersion)
        val incompatible = result as YaraRunResult.IncompatibleVersion
        assertEquals("12", incompatible.detectedVersion)
        assertEquals("14", incompatible.minimumVersion)
        assertTrue(bridge.freedHandles.isEmpty())
    }

    @Test
    fun `timeout retains prior entry matches and frees handle`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":true,"handle":77}""",
            scanResponses = mapOf(
                "classes.dex" to """
                {
                  "status": "ok",
                  "matches": [
                    {
                      "identifier": "First_Rule",
                      "tags": [],
                      "meta": [["author", "Arshxm"], ["severity", "info"], ["confidence", "high"]],
                      "strings": [{"identifier": "${'$'}a", "offset": 16, "match": "hit"}]
                    }
                  ]
                }
                """.trimIndent(),
                "classes2.dex" to """{"status":"timeout","error":"timeout","matches":[]}"""
            )
        )
        val scanner = AndroidYaraScanner(
            yarcBytesProvider = { byteArrayOf(1, 2, 3) },
            bridge = bridge,
            perEntryTimeoutSecs = 15
        )

        val result = scanner.scan(
            sequenceOf(
                YaraEntrySource("classes.dex") { ByteArrayInputStream(byteArrayOf(1)) },
                YaraEntrySource("classes2.dex") { ByteArrayInputStream(byteArrayOf(2)) }
            )
        )

        assertTrue(result is YaraRunResult.Timeout)
        val timeout = result as YaraRunResult.Timeout
        assertEquals(15, timeout.elapsedSeconds)
        assertEquals(listOf("classes2.dex"), timeout.namedEntries)
        assertEquals(1, timeout.requestedThreads)
        assertEquals(1, timeout.partialMatches.size)
        assertEquals("First_Rule", timeout.partialMatches.single().ruleId)
        assertEquals(listOf(77L), bridge.freedHandles)
    }

    @Test
    fun `invalid_rules maps to Failed without calling freeRules`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":false,"code":"invalid_rules","message":"corrupt .yarc"}"""
        )
        val scanner = AndroidYaraScanner(
            yarcBytesProvider = { byteArrayOf(1, 2, 3) },
            bridge = bridge
        )

        val result = scanner.scan(emptySequence())

        assertTrue(result is YaraRunResult.Failed)
        val failed = result as YaraRunResult.Failed
        assertEquals("corrupt .yarc", failed.message)
        assertEquals("invalid_rules", failed.detail)
        assertTrue(bridge.freedHandles.isEmpty())
    }

    @Test
    fun `missing native library or missing yarc asset maps to Unavailable`() {
        val unavailableBridge = FakeYaraBridge(available = false, reason = "lib missing")
        val scannerNoLib = AndroidYaraScanner(
            yarcBytesProvider = { byteArrayOf(1, 2, 3) },
            bridge = unavailableBridge
        )
        val resNoLib = scannerNoLib.scan(emptySequence())
        assertTrue(resNoLib is YaraRunResult.Unavailable)
        assertEquals("lib missing", (resNoLib as YaraRunResult.Unavailable).reason)

        val availableBridge = FakeYaraBridge(available = true)
        val scannerNoAsset = AndroidYaraScanner(
            yarcBytesProvider = { null },
            bridge = availableBridge
        )
        val resNoAsset = scannerNoAsset.scan(emptySequence())
        assertTrue(resNoAsset is YaraRunResult.Unavailable)
        assertTrue(availableBridge.freedHandles.isEmpty())
    }

    @Test
    fun `unreadable entry records UnscannedEntry and still frees handle`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":true,"handle":99}""",
            scanResponses = mapOf(
                "classes2.dex" to """{"status":"ok","matches":[]}"""
            )
        )
        val scanner = AndroidYaraScanner(
            yarcBytesProvider = { byteArrayOf(1, 2, 3) },
            bridge = bridge
        )

        val result = scanner.scan(
            sequenceOf(
                YaraEntrySource("classes.dex") { throw IOException("corrupt zip entry") },
                YaraEntrySource("classes2.dex") { ByteArrayInputStream(byteArrayOf(2)) }
            )
        )

        assertTrue(result is YaraRunResult.Completed)
        val completed = result as YaraRunResult.Completed
        assertEquals(1, completed.unscannedEntries.size)
        assertEquals("classes.dex", completed.unscannedEntries.single().entryName)
        assertEquals(listOf(99L), bridge.freedHandles)
    }

    private class FakeYaraBridge(
        private val available: Boolean = true,
        private val reason: String? = null,
        private val loadJson: String = """{"ok":true,"handle":1}""",
        private val scanResponses: Map<String, String> = emptyMap()
    ) : YaraBridge {
        val freedHandles = mutableListOf<Long>()
        private var nextIndex = 0
        private val orderedResponses = scanResponses.values.toList()

        override fun isAvailable(): Boolean = available
        override fun unavailableReason(): String? = reason
        override fun loadRules(yarcBytes: ByteArray): String = loadJson

        override fun scanBytes(handle: Long, data: ByteArray, timeoutSecs: Int): String {
            val response = orderedResponses.getOrElse(nextIndex) { """{"status":"ok","matches":[]}""" }
            nextIndex++
            return response
        }

        override fun freeRules(handle: Long) {
            freedHandles.add(handle)
        }

        override fun deliberatePanic(): Int = -99
    }
}
