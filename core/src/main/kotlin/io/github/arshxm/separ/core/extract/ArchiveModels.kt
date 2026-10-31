package io.github.arshxm.separ.core.extract

data class ExtractionLimits(
    val maxEntryCount: Int = DEFAULT_MAX_ENTRY_COUNT,
    val maxTotalUncompressedBytes: Long = DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
    val maxPerEntryBytes: Long = DEFAULT_MAX_PER_ENTRY_BYTES,
    val maxCompressionRatio: Double = DEFAULT_MAX_COMPRESSION_RATIO
) {
    companion object {
        const val DEFAULT_MAX_ENTRY_COUNT = 10_000
        const val DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES = 500L * 1024 * 1024 // 500 MB
        const val DEFAULT_MAX_PER_ENTRY_BYTES = 100L * 1024 * 1024 // 100 MB
        const val DEFAULT_MAX_COMPRESSION_RATIO = 100.0 // 100:1 ratio limit
    }
}

sealed interface ExtractionAnomaly {
    val offset: Long?

    data class FakeEncryption(
        val entryName: String,
        val compressionMethod: Int,
        override val offset: Long? = null
    ) : ExtractionAnomaly

    data class HeaderMismatch(
        val cdhName: String,
        val lfhName: String,
        override val offset: Long? = null
    ) : ExtractionAnomaly

    data class DuplicateEntry(
        val name: String,
        override val offset: Long? = null
    ) : ExtractionAnomaly

    data class PathTraversal(
        val rawName: String,
        override val offset: Long? = null
    ) : ExtractionAnomaly

    data class CompressionRatioExceeded(
        val name: String,
        val ratio: Double,
        val uncompressedSize: Long,
        val compressedSize: Long,
        override val offset: Long? = null
    ) : ExtractionAnomaly
}

data class ExtractedEntry(
    val name: String,
    val data: ByteArray,
    val compressedSize: Long,
    val uncompressedSize: Long,
    val compressionMethod: Int,
    val crc: Long,
    val offset: Long? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false
        other as ExtractedEntry
        return name == other.name && offset == other.offset && data.contentEquals(other.data)
    }

    override fun hashCode(): Int {
        var result = name.hashCode()
        result = 31 * result + (offset?.hashCode() ?: 0)
        result = 31 * result + data.contentHashCode()
        return result
    }
}

data class UnreadableEntry(
    val name: String,
    val reason: String,
    val offset: Long? = null
)

data class ExtractedArchive(
    val entries: List<ExtractedEntry>,
    val unreadableEntries: List<UnreadableEntry>,
    val anomalies: List<ExtractionAnomaly>,
    val warnings: List<String>
) {
    val entriesByName: Map<String, List<ExtractedEntry>>
        get() = entries.groupBy { it.name }

    fun getEntry(name: String): ExtractedEntry? =
        entries.firstOrNull { it.name == name }

    fun getEntryData(name: String): ByteArray? =
        getEntry(name)?.data

    val manifestBytes: ByteArray?
        get() = getEntryData("AndroidManifest.xml")

    val dexEntries: List<ExtractedEntry>
        get() = entries.filter { it.name.endsWith(".dex") }

    val certificateEntries: List<ExtractedEntry>
        get() = entries.filter {
            it.name.startsWith("META-INF/") &&
                    (it.name.endsWith(".RSA") || it.name.endsWith(".DSA") || it.name.endsWith(".EC"))
        }
}
