package io.github.arshxm.separ.core.yara

/**
 * Test fake implementation of [YaraScanner] returning canned [YaraRunResult] values.
 * Used to ensure default Gradle test runs never execute the native `yr` executable.
 */
class FakeYaraScanner(
    var cannedResult: YaraRunResult
) : YaraScanner {

    var lastScannedEntries: List<YaraEntrySource> = emptyList()
        private set

    var scanCount: Int = 0
        private set

    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
        scanCount++
        lastScannedEntries = entries.toList()
        return cannedResult
    }
}
