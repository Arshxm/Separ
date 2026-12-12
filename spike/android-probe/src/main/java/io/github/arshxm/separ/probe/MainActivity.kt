package io.github.arshxm.separ.probe

import android.app.Activity
import android.os.Bundle
import android.os.Debug
import android.os.Process
import android.util.Log
import android.widget.TextView
import java.util.Locale

class MainActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val statusView = TextView(this).apply {
            text = "SeparProbe running..."
            setPadding(32, 32, 32, 32)
        }
        setContentView(statusView)

        Thread {
            val summary = runProbe()
            runOnUiThread {
                statusView.text = summary
            }
        }.start()
    }

    private fun logLine(msg: String, lines: MutableList<String>) {
        Log.i(TAG, msg)
        lines.add(msg)
    }

    private fun totalPssKb(): Int {
        val mi = Debug.MemoryInfo()
        Debug.getMemoryInfo(mi)
        return mi.totalPss
    }

    private fun buildSyntheticBenchBuffer(mb: Int): ByteArray {
        val header = "dex\n035\u0000".toByteArray(Charsets.US_ASCII)
        val marker = "Ldalvik/system/DexClassLoader;".toByteArray(Charsets.US_ASCII)
        val totalBytes = mb * 1024 * 1024
        val buf = ByteArray(totalBytes)
        var state = 0x5E9A2D2B00000001L
        for (i in 0 until totalBytes) {
            state = state * 6364136223846793005L + 1442695040888963407L
            buf[i] = (state ushr 56).toInt().toByte()
        }
        header.copyInto(buf, 0)
        val mid = (totalBytes / 2).coerceAtLeast(header.size).coerceAtMost(totalBytes - marker.size)
        marker.copyInto(buf, mid)
        return buf
    }

    private fun fmtMs(nanos: Long): String =
        String.format(Locale.US, "%.3f", nanos / 1_000_000.0)

    private fun runProbe(): String {
        val lines = mutableListOf<String>()

        if (!BuildConfig.HAS_NATIVE) {
            logLine("MODE noNative totalPss_kb=${totalPssKb()}", lines)
            return lines.joinToString("\n")
        }

        try {
            logLine("MEM start totalPss_kb=${totalPssKb()}", lines)

            val tLoad0 = System.nanoTime()
            System.loadLibrary("separ_yara_spike")
            val loadNs = System.nanoTime() - tLoad0
            logLine("LOAD_LIB_MS=${fmtMs(loadNs)}", lines)
            logLine("MEM after_load totalPss_kb=${totalPssKb()} ${Native.nativeMem()}", lines)

            val tInit0 = System.nanoTime()
            val bundleBytes = assets.open("separ-148.yarc").use { it.readBytes() }
            val handle = Native.nativeInit(bundleBytes)
            val initNs = System.nanoTime() - tInit0
            logLine(
                "ASSET_INIT_MS=${fmtMs(initNs)} bundle_bytes=${bundleBytes.size} handle_valid=${handle != 0L}",
                lines
            )
            logLine("MEM after_init totalPss_kb=${totalPssKb()} ${Native.nativeMem()}", lines)

            if (handle == 0L) {
                logLine("ERROR nativeInit returned 0", lines)
                return lines.joinToString("\n")
            }

            val benchBuffer = buildSyntheticBenchBuffer(10)
            logLine("MEM after_buf_alloc totalPss_kb=${totalPssKb()} ${Native.nativeMem()}", lines)

            val tFirst0 = System.nanoTime()
            val firstCount = Native.nativeScan(handle, benchBuffer)
            val firstNs = System.nanoTime() - tFirst0
            logLine(
                "FIRST_SCAN_MS=${fmtMs(firstNs)} buffer_bytes=${benchBuffer.size} matches=$firstCount pass_mode=ByteArray_JNI_copy",
                lines
            )
            logLine("MEM after_first_scan totalPss_kb=${totalPssKb()} ${Native.nativeMem()}", lines)

            repeat(10) {
                Native.nativeScan(handle, benchBuffer)
            }

            val timesNs = LongArray(30)
            var lastCount = firstCount
            var allOne = (firstCount == 1)
            for (i in 0 until 30) {
                val t0 = System.nanoTime()
                val c = Native.nativeScan(handle, benchBuffer)
                timesNs[i] = System.nanoTime() - t0
                lastCount = c
                if (c != 1) allOne = false
            }
            val sorted = timesNs.sortedArray()
            val minNs = sorted.first()
            val maxNs = sorted.last()
            val medianNs = (sorted[14] + sorted[15]) / 2L
            logLine(
                "SCAN_MS min=${fmtMs(minNs)} median=${fmtMs(medianNs)} max=${fmtMs(maxNs)} runs=30 warmup=10 all_one=$allOne last_matches=$lastCount pass_mode=ByteArray_JNI_copy",
                lines
            )
            logLine("MEM after_bench totalPss_kb=${totalPssKb()} ${Native.nativeMem()}", lines)

            logLine("PANIC_BEFORE pid=${Process.myPid()}", lines)
            val panicRc = Native.nativePanic()
            logLine("PANIC_RC=$panicRc pid=${Process.myPid()} alive=true", lines)

            logLine("PANIC_ENV_BEFORE pid=${Process.myPid()}", lines)
            val panicEnvRc = Native.nativePanicInEnv()
            logLine("PANIC_ENV_RC=$panicEnvRc pid=${Process.myPid()}", lines)

            logLine("PANIC_WRAPPER_BEFORE pid=${Process.myPid()}", lines)
            val panicWrapperRc = Native.nativePanicInWrapper()
            logLine("PANIC_WRAPPER_RC=$panicWrapperRc pid=${Process.myPid()}", lines)

            Native.nativeFree(handle)
            logLine("FREE_OK", lines)
            logLine("MEM after_free totalPss_kb=${totalPssKb()} ${Native.nativeMem()}", lines)

            logLine("HOLD_START pid=${Process.myPid()} hold_secs=20", lines)
            Thread.sleep(20_000L)
            logLine("PROBE_DONE", lines)
        } catch (t: Throwable) {
            logLine("PROBE_EXCEPTION=${t.javaClass.simpleName}:${t.message}", lines)
        }

        return lines.joinToString("\n")
    }

    companion object {
        private const val TAG = "SeparProbe"
    }
}
