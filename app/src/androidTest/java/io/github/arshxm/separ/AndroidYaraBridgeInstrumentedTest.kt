package io.github.arshxm.separ

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.arshxm.separ.core.yara.YaraEntrySource
import io.github.arshxm.separ.core.yara.YaraFindingMapper
import io.github.arshxm.separ.core.yara.YaraRunResult
import io.github.arshxm.separ.yara.AndroidYaraScanner
import io.github.arshxm.separ.yara.NativeYaraBridge
import io.github.arshxm.separ.yara.SignedYaraBundle
import io.github.arshxm.separ.yara.YaraBundleStatus
import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AndroidYaraBridgeInstrumentedTest {

    @Test
    fun nativeBridge_verifiesSignedBundle_scansSyntheticDex_andCatchesDeliberatePanic() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(
            "NativeYaraBridge should load libsepar_yara_jni.so: ${NativeYaraBridge.unavailableReason()}",
            NativeYaraBridge.isAvailable()
        )
        assertTrue(
            "BuildConfig.RULE_BUNDLE_PUBKEY_HEX must be configured for connected test",
            BuildConfig.RULE_BUNDLE_PUBKEY_HEX.length == 64
        )

        val scanner = AndroidYaraScanner.fromAssets(context.assets)
        val bundleStatus = scanner.inspectBundleStatus()
        assertTrue("Expected YaraBundleStatus.Verified, got $bundleStatus", bundleStatus is YaraBundleStatus.Verified)
        val verified = bundleStatus as YaraBundleStatus.Verified
        assertEquals(3, verified.ruleCount)
        assertTrue("Expected non-blank bundleVersion", verified.bundleVersion.isNotBlank())
        assertEquals("1.25.0", verified.engineVersion)

        val dexBytes = "dex\n035\u0000\u0000\u0000\u0000Ljava/lang/Runtime;\u0000exec\u0000"
            .toByteArray(Charsets.ISO_8859_1)

        val result = scanner.scan(
            sequenceOf(YaraEntrySource("classes.dex") { ByteArrayInputStream(dexBytes) })
        )
        assertTrue("Expected Completed, got $result", result is YaraRunResult.Completed)
        val completed = result as YaraRunResult.Completed
        val findings = YaraFindingMapper.map(completed.matches)

        val shellFinding = findings.firstOrNull { it.id == "Android_Runs_Shell_Commands" }
        assertTrue("Expected Android_Runs_Shell_Commands finding", shellFinding != null)
        assertEquals("Arshxm", shellFinding!!.author)
        assertEquals("classes.dex", shellFinding.location)

        val panicRc = NativeYaraBridge.deliberatePanic()
        assertEquals(-99, panicRc)

        // Confirm process remains healthy after deliberate panic at the JNI boundary.
        val postPanicResult = scanner.scan(
            sequenceOf(YaraEntrySource("classes.dex") { ByteArrayInputStream(dexBytes) })
        )
        assertTrue(postPanicResult is YaraRunResult.Completed)
    }

    @Test
    fun nativeBridge_rejectsTamperedYarcAndTamperedSignature() {
        val assets = InstrumentationRegistry.getInstrumentation().targetContext.assets
        val manifest = assets.open(AndroidYaraScanner.BUNDLED_MANIFEST_ASSET_PATH).use { it.readBytes() }
        val sig = assets.open(AndroidYaraScanner.BUNDLED_SIGNATURE_ASSET_PATH).use { it.readBytes() }
        val yarc = assets.open(AndroidYaraScanner.BUNDLED_YARC_ASSET_PATH).use { it.readBytes() }

        val tamperedYarc = yarc.copyOf().apply { this[16] = (this[16].toInt() xor 0x55).toByte() }
        val yarcTamperScanner = AndroidYaraScanner(
            bundleProvider = { SignedYaraBundle(manifest, sig, tamperedYarc) },
            publicKeyHex = BuildConfig.RULE_BUNDLE_PUBKEY_HEX
        )
        val yarcTamperResult = yarcTamperScanner.scan(emptySequence())
        assertTrue("Expected Failed for tampered yarc, got $yarcTamperResult", yarcTamperResult is YaraRunResult.Failed)
        assertEquals("digest_mismatch", (yarcTamperResult as YaraRunResult.Failed).detail)

        val tamperedSig = sig.copyOf().apply { this[10] = (this[10].toInt() xor 0xFF).toByte() }
        val sigTamperScanner = AndroidYaraScanner(
            bundleProvider = { SignedYaraBundle(manifest, tamperedSig, yarc) },
            publicKeyHex = BuildConfig.RULE_BUNDLE_PUBKEY_HEX
        )
        val sigTamperResult = sigTamperScanner.scan(emptySequence())
        assertTrue("Expected Failed for tampered sig, got $sigTamperResult", sigTamperResult is YaraRunResult.Failed)
        assertEquals("signature_invalid", (sigTamperResult as YaraRunResult.Failed).detail)
    }
}
