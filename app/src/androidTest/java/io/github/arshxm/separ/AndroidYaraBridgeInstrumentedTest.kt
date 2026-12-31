package io.github.arshxm.separ

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.arshxm.separ.core.yara.YaraEntrySource
import io.github.arshxm.separ.core.yara.YaraFindingMapper
import io.github.arshxm.separ.core.yara.YaraRunResult
import io.github.arshxm.separ.yara.AndroidYaraScanner
import io.github.arshxm.separ.yara.NativeYaraBridge
import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AndroidYaraBridgeInstrumentedTest {

    @Test
    fun nativeBridge_loadsBundledYarc_scansSyntheticDex_andCatchesDeliberatePanic() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(
            "NativeYaraBridge should load libsepar_yara_jni.so: ${NativeYaraBridge.unavailableReason()}",
            NativeYaraBridge.isAvailable()
        )

        val scanner = AndroidYaraScanner.fromAssets(context.assets)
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
}
