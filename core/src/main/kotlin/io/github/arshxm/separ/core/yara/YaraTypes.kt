package io.github.arshxm.separ.core.yara

import java.io.InputStream

interface YaraScanner {
    fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult
}

data class YaraEntrySource(
    val name: String,
    val openStream: () -> InputStream
)

sealed interface YaraRunResult {
    data class Completed(
        val matches: List<RawYaraMatch>,
        val unscannedEntries: List<UnscannedEntry> = emptyList()
    ) : YaraRunResult

    data class Unavailable(
        val reason: String
    ) : YaraRunResult

    data class IncompatibleVersion(
        val detectedVersion: String,
        val minimumVersion: String
    ) : YaraRunResult

    data class RulesRejected(
        val message: String,
        val file: String? = null,
        val line: Int? = null
    ) : YaraRunResult

    /**
     * Whole-run scan timeout occurred. Stderr timeout lines ([namedEntries]) are only a lower bound,
     * not the full in-flight set, and may be empty under multi-threaded execution or silent timeouts.
     * [requestedThreads] is null when using yr's default worker pool (derived from host CPU count);
     * only when explicitly requested as 1 ([requestedThreads] == 1) does a single named entry prove
     * that entry was the sole active file at cutoff.
     */
    data class Timeout(
        val elapsedSeconds: Int,
        val namedEntries: List<String>,
        val partialMatches: List<RawYaraMatch>,
        val requestedThreads: Int?,
        val unscannedEntries: List<UnscannedEntry> = emptyList()
    ) : YaraRunResult

    data class Failed(
        val message: String,
        val detail: String? = null
    ) : YaraRunResult
}

data class UnscannedEntry(
    val entryName: String,
    val reason: String
)

data class RawYaraMatch(
    val ruleId: String,
    val entryName: String,
    val tags: List<String>,
    val meta: List<YaraMetaEntry>,
    val strings: List<RawPatternMatch>
)

data class YaraMetaEntry(
    val key: String,
    val value: YaraMetaValue
)

sealed interface YaraMetaValue {
    data class StringValue(val value: String) : YaraMetaValue
    data class IntValue(val value: Long) : YaraMetaValue
    data class FloatValue(val value: Double) : YaraMetaValue
    data class BoolValue(val value: Boolean) : YaraMetaValue
    data class BytesValue(val value: List<Int>) : YaraMetaValue
    data class Unknown(val raw: String) : YaraMetaValue
}

data class RawPatternMatch(
    val identifier: String,
    val offset: Long,
    val match: String
)
