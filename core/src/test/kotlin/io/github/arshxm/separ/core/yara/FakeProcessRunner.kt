package io.github.arshxm.separ.core.yara

import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Test fake for [ProcessRunner] returning scripted [FakeProcessSpec] responses without
 * spawning any OS subprocesses.
 */
class FakeProcessRunner(
    private val handler: (List<String>) -> FakeProcessSpec
) : ProcessRunner {

    data class FakeProcessSpec(
        val stdout: String = "",
        val stderr: String = "",
        val exitCode: Int = 0,
        val waitReturnsTrue: Boolean = true,
        val startException: IOException? = null,
        val runtimeException: RuntimeException? = null,
        val onStart: ((List<String>) -> Unit)? = null
    )

    data class InvocationRecord(
        val command: List<String>,
        val process: FakeManagedProcess
    )

    val invocations = mutableListOf<InvocationRecord>()

    override fun start(command: List<String>): ManagedProcess {
        val spec = handler(command)
        spec.onStart?.invoke(command)
        spec.startException?.let { throw it }
        spec.runtimeException?.let { throw it }
        val managed = FakeManagedProcess(spec)
        invocations.add(InvocationRecord(command = command, process = managed))
        return managed
    }

    class FakeManagedProcess(
        private val spec: FakeProcessSpec
    ) : ManagedProcess {

        var waitWithTimeoutCalls: MutableList<Pair<Long, TimeUnit>> = mutableListOf()
        var waitWithoutTimeoutCalled: Boolean = false
        var destroyForciblyCalled: Boolean = false

        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean {
            waitWithTimeoutCalls.add(timeout to unit)
            return spec.waitReturnsTrue
        }

        override fun waitFor(): Int {
            waitWithoutTimeoutCalled = true
            return spec.exitCode
        }

        override fun destroyForcibly() {
            destroyForciblyCalled = true
        }

        override fun exitCode(): Int = spec.exitCode

        override fun stdout(): String = spec.stdout

        override fun stderr(): String = spec.stderr
    }
}
