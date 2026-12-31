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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidYaraScannerTest {

    private val validPubKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private val dummyBundle = SignedYaraBundle(
        manifestBytes = byteArrayOf(1, 2),
        signatureBytes = ByteArray(64) { 3 },
        yarcBytes = byteArrayOf(4, 5, 6)
    )

    @Test
    fun `successful signed bundle scan maps metadata and offsets into YaraFindingMapper findings and frees handle`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":true,"handle":42,"bundleVersion":"2026.12.31-dev","ruleCount":3}""",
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
            bundleProvider = { dummyBundle },
            publicKeyHex = validPubKeyHex,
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
    fun `signature_invalid digest_mismatch and invalid_manifest map to Failed without calling freeRules`() {
        for (code in listOf("signature_invalid", "digest_mismatch", "invalid_manifest")) {
            val bridge = FakeYaraBridge(
                loadJson = """{"ok":false,"code":"$code","message":"verification failed: $code"}"""
            )
            val scanner = AndroidYaraScanner(
                bundleProvider = { dummyBundle },
                publicKeyHex = validPubKeyHex,
                bridge = bridge
            )

            val result = scanner.scan(emptySequence())

            assertTrue("Expected Failed for $code", result is YaraRunResult.Failed)
            val failed = result as YaraRunResult.Failed
            assertEquals("verification failed: $code", failed.message)
            assertEquals(code, failed.detail)
            assertTrue(bridge.freedHandles.isEmpty())
        }
    }

    @Test
    fun `incompatible_version maps cleanly without calling freeRules`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":false,"code":"incompatible_version","expected":14,"actual":12,"message":"incompatible .yarc version"}"""
        )
        val scanner = AndroidYaraScanner(
            bundleProvider = { dummyBundle },
            publicKeyHex = validPubKeyHex,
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
            loadJson = """{"ok":true,"handle":77,"bundleVersion":"2026.12.31-dev","ruleCount":3}""",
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
            bundleProvider = { dummyBundle },
            publicKeyHex = validPubKeyHex,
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
    fun `blank or malformed publicKeyHex fails closed as Unavailable without calling bridge`() {
        for (badKey in listOf("", "   ", "abcd", "z".repeat(64))) {
            val bridge = FakeYaraBridge(available = true)
            val scanner = AndroidYaraScanner(
                bundleProvider = { dummyBundle },
                publicKeyHex = badKey,
                bridge = bridge
            )

            val result = scanner.scan(emptySequence())

            assertTrue("Expected Unavailable for badKey='$badKey'", result is YaraRunResult.Unavailable)
            assertFalse(bridge.loadCalled)
            assertTrue(bridge.freedHandles.isEmpty())
        }
    }

    @Test
    fun `missing native library or missing bundle asset maps to Unavailable`() {
        val unavailableBridge = FakeYaraBridge(available = false, reason = "lib missing")
        val scannerNoLib = AndroidYaraScanner(
            bundleProvider = { dummyBundle },
            publicKeyHex = validPubKeyHex,
            bridge = unavailableBridge
        )
        val resNoLib = scannerNoLib.scan(emptySequence())
        assertTrue(resNoLib is YaraRunResult.Unavailable)
        assertEquals("lib missing", (resNoLib as YaraRunResult.Unavailable).reason)

        val availableBridge = FakeYaraBridge(available = true)
        val scannerNoAsset = AndroidYaraScanner(
            bundleProvider = { null },
            publicKeyHex = validPubKeyHex,
            bridge = availableBridge
        )
        val resNoAsset = scannerNoAsset.scan(emptySequence())
        assertTrue(resNoAsset is YaraRunResult.Unavailable)
        assertFalse(availableBridge.loadCalled)
        assertTrue(availableBridge.freedHandles.isEmpty())
    }

    @Test
    fun `unreadable entry records UnscannedEntry and still frees handle`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":true,"handle":99,"bundleVersion":"2026.12.31-dev","ruleCount":3}""",
            scanResponses = mapOf(
                "classes2.dex" to """{"status":"ok","matches":[]}"""
            )
        )
        val scanner = AndroidYaraScanner(
            bundleProvider = { dummyBundle },
            publicKeyHex = validPubKeyHex,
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

    @Test
    fun `inspectBundleStatus returns Verified and frees handle immediately`() {
        val bridge = FakeYaraBridge(
            loadJson = """{"ok":true,"handle":123,"bundleVersion":"2026.12.31-dev","ruleCount":3}"""
        )
        val scanner = AndroidYaraScanner(
            bundleProvider = { dummyBundle },
            publicKeyHex = validPubKeyHex,
            bridge = bridge
        )

        val status = scanner.inspectBundleStatus()

        assertTrue(status is YaraBundleStatus.Verified)
        val verified = status as YaraBundleStatus.Verified
        assertEquals("2026.12.31-dev", verified.bundleVersion)
        assertEquals(3, verified.ruleCount)
        assertEquals("1.25.0", verified.engineVersion)
        assertEquals(listOf(123L), bridge.freedHandles)
    }

    @Test
    fun `inspectBundleStatus maps signature_invalid and digest_mismatch to VerificationFailed without calling freeRules`() {
        for (code in listOf("signature_invalid", "digest_mismatch")) {
            val bridge = FakeYaraBridge(
                loadJson = """{"ok":false,"code":"$code","message":"rejected: $code"}"""
            )
            val scanner = AndroidYaraScanner(
                bundleProvider = { dummyBundle },
                publicKeyHex = validPubKeyHex,
                bridge = bridge
            )

            val status = scanner.inspectBundleStatus()

            assertTrue("Expected VerificationFailed for $code", status is YaraBundleStatus.VerificationFailed)
            val failed = status as YaraBundleStatus.VerificationFailed
            assertEquals(code, failed.code)
            assertEquals("rejected: $code", failed.message)
            assertTrue(bridge.freedHandles.isEmpty())
        }
    }

    @Test
    fun `inspectBundleStatus maps missing key missing assets and missing native lib to Unavailable without calling JNI`() {
        val bridgeBlankKey = FakeYaraBridge(available = true)
        val statusBlankKey = AndroidYaraScanner(
            bundleProvider = { dummyBundle },
            publicKeyHex = "",
            bridge = bridgeBlankKey
        ).inspectBundleStatus()
        assertTrue(statusBlankKey is YaraBundleStatus.Unavailable)
        assertFalse(bridgeBlankKey.loadCalled)

        val bridgeMissingAsset = FakeYaraBridge(available = true)
        val statusMissingAsset = AndroidYaraScanner(
            bundleProvider = { null },
            publicKeyHex = validPubKeyHex,
            bridge = bridgeMissingAsset
        ).inspectBundleStatus()
        assertTrue(statusMissingAsset is YaraBundleStatus.Unavailable)
        assertFalse(bridgeMissingAsset.loadCalled)

        val bridgeUnavailable = FakeYaraBridge(available = false, reason = "lib missing")
        val statusUnavailable = AndroidYaraScanner(
            bundleProvider = { dummyBundle },
            publicKeyHex = validPubKeyHex,
            bridge = bridgeUnavailable
        ).inspectBundleStatus()
        assertTrue(statusUnavailable is YaraBundleStatus.Unavailable)
        assertEquals("lib missing", (statusUnavailable as YaraBundleStatus.Unavailable).reason)
        assertFalse(bridgeUnavailable.loadCalled)
    }

    private class FakeYaraBridge(
        private val available: Boolean = true,
        private val reason: String? = null,
        private val loadJson: String = """{"ok":true,"handle":1,"bundleVersion":"2026.12.31-dev","ruleCount":3}""",
        private val scanResponses: Map<String, String> = emptyMap()
    ) : YaraBridge {
        var loadCalled = false
        val freedHandles = mutableListOf<Long>()
        private var nextIndex = 0
        private val orderedResponses = scanResponses.values.toList()

        override fun isAvailable(): Boolean = available
        override fun unavailableReason(): String? = reason

        override fun loadSignedRules(
            manifestBytes: ByteArray,
            signatureBytes: ByteArray,
            yarcBytes: ByteArray,
            publicKeyBytes: ByteArray
        ): String {
            loadCalled = true
            return loadJson
        }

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
