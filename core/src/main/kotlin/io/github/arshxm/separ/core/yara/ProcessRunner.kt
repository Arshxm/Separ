package io.github.arshxm.separ.core.yara

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.TimeUnit

/**
 * Seam for spawning and managing external processes without tying `:core` tests
 * to live OS process execution.
 */
interface ProcessRunner {
    @Throws(IOException::class)
    fun start(command: List<String>): ManagedProcess
}

interface ManagedProcess {
    fun waitFor(timeout: Long, unit: TimeUnit): Boolean
    fun waitFor(): Int
    fun destroyForcibly()
    fun exitCode(): Int
    fun stdout(): String
    fun stderr(): String
}

/**
 * Production [ProcessRunner] backed by [ProcessBuilder].
 * Captures stdout and stderr concurrently on daemon threads to prevent pipe deadlocks.
 */
class ProcessBuilderProcessRunner : ProcessRunner {

    @Throws(IOException::class)
    override fun start(command: List<String>): ManagedProcess {
        val process = ProcessBuilder(command).start()
        val stdoutBuffer = ByteArrayOutputStream()
        val stderrBuffer = ByteArrayOutputStream()
        val stdoutThread = startReaderThread("separ-yr-stdout", process.inputStream, stdoutBuffer)
        val stderrThread = startReaderThread("separ-yr-stderr", process.errorStream, stderrBuffer)
        return ProcessBuilderManagedProcess(
            process = process,
            stdoutBuffer = stdoutBuffer,
            stderrBuffer = stderrBuffer,
            stdoutThread = stdoutThread,
            stderrThread = stderrThread
        )
    }

    private fun startReaderThread(
        name: String,
        stream: InputStream,
        target: ByteArrayOutputStream
    ): Thread {
        return Thread({
            try {
                stream.use { input ->
                    val buffer = ByteArray(8192)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        target.write(buffer, 0, read)
                    }
                }
            } catch (_: IOException) {
                // Stream closed on process exit or forcible destruction; partial bytes are retained.
            }
        }, name).apply {
            isDaemon = true
            start()
        }
    }

    private class ProcessBuilderManagedProcess(
        private val process: Process,
        private val stdoutBuffer: ByteArrayOutputStream,
        private val stderrBuffer: ByteArrayOutputStream,
        private val stdoutThread: Thread,
        private val stderrThread: Thread
    ) : ManagedProcess {

        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean {
            val exited = process.waitFor(timeout, unit)
            if (exited) {
                joinReaders()
            }
            return exited
        }

        override fun waitFor(): Int {
            val code = process.waitFor()
            joinReaders()
            return code
        }

        override fun destroyForcibly() {
            process.destroyForcibly()
            process.waitFor(READER_JOIN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            joinReaders()
        }

        override fun exitCode(): Int = process.exitValue()

        override fun stdout(): String {
            joinReaders()
            return stdoutBuffer.toString(Charsets.UTF_8)
        }

        override fun stderr(): String {
            joinReaders()
            return stderrBuffer.toString(Charsets.UTF_8)
        }

        private fun joinReaders() {
            stdoutThread.join(READER_JOIN_TIMEOUT_MS)
            stderrThread.join(READER_JOIN_TIMEOUT_MS)
        }
    }

    private companion object {
        const val READER_JOIN_TIMEOUT_MS = 2_000L
    }
}
