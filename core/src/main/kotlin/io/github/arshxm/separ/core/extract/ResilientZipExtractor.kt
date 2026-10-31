package io.github.arshxm.separ.core.extract

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.Inflater

object ResilientZipExtractor {

    private const val LFH_SIGNATURE = 0x04034b50
    private const val CDH_SIGNATURE = 0x02014b50
    private const val EOCD_SIGNATURE = 0x06054b50

    private data class CentralDirectoryScanResult(
        val isComplete: Boolean,
        val foundEocd: Boolean
    )

    fun extract(file: File, limits: ExtractionLimits = ExtractionLimits()): ExtractedArchive {
        return try {
            if (!file.exists()) {
                return ExtractedArchive(
                    entries = emptyList(),
                    unreadableEntries = listOf(UnreadableEntry(file.name, "File does not exist: ${file.absolutePath}")),
                    anomalies = emptyList(),
                    warnings = listOf("File not found")
                )
            }
            val bytes = file.readBytes()
            extract(bytes, limits)
        } catch (t: Throwable) {
            ExtractedArchive(
                entries = emptyList(),
                unreadableEntries = listOf(UnreadableEntry(file.name, "I/O error reading file: ${t.message}")),
                anomalies = emptyList(),
                warnings = listOf("Failed reading file: ${t.message}")
            )
        }
    }

    fun extract(bytes: ByteArray, limits: ExtractionLimits = ExtractionLimits()): ExtractedArchive {
        if (bytes.size < 22) {
            return ExtractedArchive(
                entries = emptyList(),
                unreadableEntries = listOf(UnreadableEntry("<archive>", "File is too small to be a valid ZIP (< 22 bytes)")),
                anomalies = emptyList(),
                warnings = listOf("Archive too small")
            )
        }

        val entries = mutableListOf<ExtractedEntry>()
        val unreadable = mutableListOf<UnreadableEntry>()
        val anomalies = mutableListOf<ExtractionAnomaly>()
        val warnings = mutableListOf<String>()

        var totalUncompressedBytes = 0L

        // Attempt 1: Central Directory Walk
        val cdResult = tryExtractCentralDirectory(bytes, limits, entries, unreadable, anomalies, warnings) {
            totalUncompressedBytes += it
            totalUncompressedBytes <= limits.maxTotalUncompressedBytes
        }

        // If Central Directory was not found, was corrupted, or was truncated before reading all declared entries,
        // fall back to scanning for Local File Headers sequentially from offset 0 to recover remaining files.
        if (!cdResult.isComplete) {
            warnings.add("Central directory incomplete or corrupt; running sequential local header scan")
            tryExtractSequentialLocalHeaders(bytes, limits, entries, unreadable, anomalies, warnings) {
                totalUncompressedBytes += it
                totalUncompressedBytes <= limits.maxTotalUncompressedBytes
            }
        }

        return ExtractedArchive(entries, unreadable, anomalies, warnings)
    }

    private fun tryExtractCentralDirectory(
        bytes: ByteArray,
        limits: ExtractionLimits,
        entries: MutableList<ExtractedEntry>,
        unreadable: MutableList<UnreadableEntry>,
        anomalies: MutableList<ExtractionAnomaly>,
        warnings: MutableList<String>,
        onBytesExtracted: (Long) -> Boolean
    ): CentralDirectoryScanResult {
        val eocdOffset = findEocdOffset(bytes) ?: return CentralDirectoryScanResult(isComplete = false, foundEocd = false)
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        return try {
            buffer.position(eocdOffset)
            val sig = buffer.int
            if (sig != EOCD_SIGNATURE) return CentralDirectoryScanResult(isComplete = false, foundEocd = false)

            buffer.position(eocdOffset + 10)
            val totalEntries = buffer.short.toInt() and 0xFFFF
            val cdSize = buffer.int.toLong() and 0xFFFFFFFFL
            val cdOffset = buffer.int.toLong() and 0xFFFFFFFFL

            if (cdOffset + cdSize > bytes.size) {
                warnings.add("Central directory declared offset/size exceeds file size ($cdOffset + $cdSize > ${bytes.size})")
                return CentralDirectoryScanResult(isComplete = false, foundEocd = true)
            }

            buffer.position(cdOffset.toInt())
            var processedCount = 0

            while (buffer.remaining() >= 46 && processedCount < totalEntries) {
                if (entries.size >= limits.maxEntryCount) {
                    warnings.add("Extraction limit reached: max entry count (${limits.maxEntryCount})")
                    break
                }

                val currentCdhOffset = buffer.position()
                val cdhSig = buffer.int
                if (cdhSig != CDH_SIGNATURE) {
                    warnings.add("Corrupted CDH record encountered at offset $currentCdhOffset")
                    return CentralDirectoryScanResult(isComplete = false, foundEocd = true)
                }

                buffer.position(currentCdhOffset + 8)
                val flags = buffer.short.toInt() and 0xFFFF
                val method = buffer.short.toInt() and 0xFFFF
                buffer.position(currentCdhOffset + 16)
                val crc = buffer.int.toLong() and 0xFFFFFFFFL
                val compSize = buffer.int.toLong() and 0xFFFFFFFFL
                val uncompSize = buffer.int.toLong() and 0xFFFFFFFFL
                val nameLen = buffer.short.toInt() and 0xFFFF
                val extraLen = buffer.short.toInt() and 0xFFFF
                val commentLen = buffer.short.toInt() and 0xFFFF
                buffer.position(currentCdhOffset + 42)
                val lfhOffset = buffer.int.toLong() and 0xFFFFFFFFL

                if (buffer.remaining() < nameLen) {
                    unreadable.add(UnreadableEntry("<truncated>", "CDH truncated before entry name at offset $currentCdhOffset"))
                    return CentralDirectoryScanResult(isComplete = false, foundEocd = true)
                }

                val nameBytes = ByteArray(nameLen)
                buffer.get(nameBytes)
                val entryName = String(nameBytes, StandardCharsets.UTF_8)

                buffer.position(buffer.position() + extraLen + commentLen)
                processedCount++

                // Security check: Path traversal
                if (isPathTraversal(entryName)) {
                    anomalies.add(ExtractionAnomaly.PathTraversal(entryName, currentCdhOffset.toLong()))
                    unreadable.add(UnreadableEntry(entryName, "Path traversal detected in entry name", currentCdhOffset.toLong()))
                    continue
                }

                // Check duplicate entry names: record anomaly, but keep both entries
                if (entries.any { it.name == entryName }) {
                    anomalies.add(ExtractionAnomaly.DuplicateEntry(entryName, currentCdhOffset.toLong()))
                    warnings.add("Duplicate entry name in central directory: $entryName")
                }

                // ZIP Bomb check: per entry max uncompressed size
                if (uncompSize > limits.maxPerEntryBytes) {
                    unreadable.add(UnreadableEntry(entryName, "Entry uncompressed size ($uncompSize) exceeds limit (${limits.maxPerEntryBytes})", currentCdhOffset.toLong()))
                    continue
                }

                // ZIP Bomb check: compression ratio.
                // If compression ratio is high, record anomaly and warning, but KEEP the entry.
                if (compSize > 0 && (uncompSize.toDouble() / compSize.toDouble()) > limits.maxCompressionRatio) {
                    val ratio = uncompSize.toDouble() / compSize.toDouble()
                    anomalies.add(ExtractionAnomaly.CompressionRatioExceeded(entryName, ratio, uncompSize, compSize, currentCdhOffset.toLong()))
                    warnings.add("High compression ratio (${ratio.toInt()}:1) for entry '$entryName'")
                }

                // Extract entry data from LFH offset
                val extracted = extractFromLocalHeader(
                    bytes = bytes,
                    lfhOffset = lfhOffset,
                    cdhName = entryName,
                    cdhMethod = method,
                    cdhFlags = flags,
                    cdhCompSize = compSize,
                    cdhUncompSize = uncompSize,
                    cdhCrc = crc,
                    limits = limits,
                    anomalies = anomalies,
                    warnings = warnings
                )

                if (extracted != null) {
                    if (!onBytesExtracted(extracted.data.size.toLong())) {
                        warnings.add("Extraction limit reached: max total uncompressed bytes (${limits.maxTotalUncompressedBytes})")
                        entries.add(extracted)
                        break
                    }
                    entries.add(extracted)
                } else {
                    unreadable.add(UnreadableEntry(entryName, "Failed extracting entry payload from LFH at offset $lfhOffset", lfhOffset))
                }
            }

            CentralDirectoryScanResult(isComplete = processedCount >= totalEntries, foundEocd = true)
        } catch (e: Throwable) {
            warnings.add("Exception during central directory walk: ${e.message}")
            CentralDirectoryScanResult(isComplete = false, foundEocd = true)
        }
    }

    private fun extractFromLocalHeader(
        bytes: ByteArray,
        lfhOffset: Long,
        cdhName: String,
        cdhMethod: Int,
        cdhFlags: Int,
        cdhCompSize: Long,
        cdhUncompSize: Long,
        cdhCrc: Long,
        limits: ExtractionLimits,
        anomalies: MutableList<ExtractionAnomaly>,
        warnings: MutableList<String>
    ): ExtractedEntry? {
        if (lfhOffset < 0 || lfhOffset + 30 > bytes.size) {
            return null
        }
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        buffer.position(lfhOffset.toInt())

        val sig = buffer.int
        if (sig != LFH_SIGNATURE) {
            warnings.add("Invalid LFH signature at offset $lfhOffset for entry $cdhName")
            return null
        }

        buffer.position(lfhOffset.toInt() + 6)
        val lfhFlags = buffer.short.toInt() and 0xFFFF
        val lfhMethod = buffer.short.toInt() and 0xFFFF
        buffer.position(lfhOffset.toInt() + 14)
        val lfhCrc = buffer.int.toLong() and 0xFFFFFFFFL
        val lfhCompSize = buffer.int.toLong() and 0xFFFFFFFFL
        val lfhUncompSize = buffer.int.toLong() and 0xFFFFFFFFL
        val lfhNameLen = buffer.short.toInt() and 0xFFFF
        val lfhExtraLen = buffer.short.toInt() and 0xFFFF

        val lfhNameOffset = (lfhOffset + 30).toInt()
        if (lfhNameOffset + lfhNameLen > bytes.size) return null
        val lfhNameBytes = ByteArray(lfhNameLen)
        buffer.position(lfhNameOffset)
        buffer.get(lfhNameBytes)
        val lfhName = String(lfhNameBytes, StandardCharsets.UTF_8)

        if (lfhName != cdhName) {
            anomalies.add(ExtractionAnomaly.HeaderMismatch(cdhName, lfhName, lfhOffset))
            warnings.add("Local/Central header mismatch for '$cdhName': LFH filename is '$lfhName'")
        }

        val dataOffset = lfhNameOffset + lfhNameLen + lfhExtraLen
        val effectiveMethod = if (cdhMethod != 0) cdhMethod else lfhMethod
        val effectiveCompSize = if (cdhCompSize > 0) cdhCompSize else lfhCompSize
        val effectiveUncompSize = if (cdhUncompSize > 0) cdhUncompSize else lfhUncompSize
        val isEncryptedBitSet = (cdhFlags and 0x0001 != 0) || (lfhFlags and 0x0001 != 0)

        if (dataOffset + effectiveCompSize > bytes.size) {
            warnings.add("Entry '$cdhName' payload extends beyond archive EOF")
            return null
        }

        val rawData = ByteArray(effectiveCompSize.toInt())
        System.arraycopy(bytes, dataOffset, rawData, 0, effectiveCompSize.toInt())

        val decompressed = if (effectiveMethod == 0) {
            // STORED
            if (isEncryptedBitSet) {
                anomalies.add(ExtractionAnomaly.FakeEncryption(cdhName, effectiveMethod, lfhOffset))
                warnings.add("Entry '$cdhName' has fake-encrypted bit set on STORED entry; tolerated and extracted")
            }
            rawData
        } else if (effectiveMethod == 8) {
            // DEFLATE
            try {
                val inflated = inflate(rawData, effectiveUncompSize.toInt(), limits)
                if (isEncryptedBitSet) {
                    anomalies.add(ExtractionAnomaly.FakeEncryption(cdhName, effectiveMethod, lfhOffset))
                    warnings.add("Entry '$cdhName' has fake-encrypted bit set on DEFLATED entry; successfully inflated")
                }
                inflated
            } catch (e: Throwable) {
                if (isEncryptedBitSet) {
                    warnings.add("Entry '$cdhName' is encrypted and could not be inflated: ${e.message}")
                }
                return null
            }
        } else {
            warnings.add("Unsupported compression method $effectiveMethod for entry '$cdhName'")
            return null
        }

        return ExtractedEntry(
            name = cdhName,
            data = decompressed,
            compressedSize = effectiveCompSize,
            uncompressedSize = decompressed.size.toLong(),
            compressionMethod = effectiveMethod,
            crc = cdhCrc,
            offset = lfhOffset
        )
    }

    private fun tryExtractSequentialLocalHeaders(
        bytes: ByteArray,
        limits: ExtractionLimits,
        entries: MutableList<ExtractedEntry>,
        unreadable: MutableList<UnreadableEntry>,
        anomalies: MutableList<ExtractionAnomaly>,
        warnings: MutableList<String>,
        onBytesExtracted: (Long) -> Boolean
    ) {
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        var offset = 0

        while (offset <= bytes.size - 30) {
            if (entries.size >= limits.maxEntryCount) {
                warnings.add("Extraction limit reached: max entry count (${limits.maxEntryCount})")
                break
            }

            buffer.position(offset)
            val sig = buffer.int
            if (sig != LFH_SIGNATURE) {
                offset++
                continue
            }

            val lfhStart = offset
            buffer.position(lfhStart + 6)
            val flags = buffer.short.toInt() and 0xFFFF
            val method = buffer.short.toInt() and 0xFFFF
            buffer.position(lfhStart + 14)
            val crc = buffer.int.toLong() and 0xFFFFFFFFL
            val compSize = buffer.int.toLong() and 0xFFFFFFFFL
            val uncompSize = buffer.int.toLong() and 0xFFFFFFFFL
            val nameLen = buffer.short.toInt() and 0xFFFF
            val extraLen = buffer.short.toInt() and 0xFFFF

            if (lfhStart + 30 + nameLen > bytes.size) {
                unreadable.add(UnreadableEntry("<truncated>", "LFH truncated before name at offset $lfhStart", lfhStart.toLong()))
                break
            }

            val nameBytes = ByteArray(nameLen)
            buffer.position(lfhStart + 30)
            buffer.get(nameBytes)
            val name = String(nameBytes, StandardCharsets.UTF_8)

            // If already extracted from Central Directory with identical offset, skip
            if (entries.any { it.name == name && it.offset == lfhStart.toLong() }) {
                val dataOffset = lfhStart + 30 + nameLen + extraLen
                offset = (dataOffset + compSize.toInt()).coerceAtLeast(lfhStart + 1)
                continue
            }

            if (isPathTraversal(name)) {
                anomalies.add(ExtractionAnomaly.PathTraversal(name, lfhStart.toLong()))
                unreadable.add(UnreadableEntry(name, "Path traversal detected in entry name", lfhStart.toLong()))
                offset += 30 + nameLen + extraLen
                continue
            }

            if (entries.any { it.name == name }) {
                anomalies.add(ExtractionAnomaly.DuplicateEntry(name, lfhStart.toLong()))
                warnings.add("Duplicate entry name in local headers: $name")
            }

            if (uncompSize > limits.maxPerEntryBytes) {
                unreadable.add(UnreadableEntry(name, "Entry uncompressed size ($uncompSize) exceeds limit (${limits.maxPerEntryBytes})", lfhStart.toLong()))
                offset += 30 + nameLen + extraLen + compSize.toInt()
                continue
            }

            if (compSize > 0 && (uncompSize.toDouble() / compSize.toDouble()) > limits.maxCompressionRatio) {
                val ratio = uncompSize.toDouble() / compSize.toDouble()
                anomalies.add(ExtractionAnomaly.CompressionRatioExceeded(name, ratio, uncompSize, compSize, lfhStart.toLong()))
                warnings.add("High compression ratio (${ratio.toInt()}:1) for entry '$name'")
            }

            val dataOffset = lfhStart + 30 + nameLen + extraLen
            if (dataOffset + compSize > bytes.size) {
                unreadable.add(UnreadableEntry(name, "Entry data extends beyond archive EOF", lfhStart.toLong()))
                offset = dataOffset
                continue
            }

            val isEncrypted = (flags and 0x0001) != 0
            val rawData = ByteArray(compSize.toInt())
            System.arraycopy(bytes, dataOffset, rawData, 0, compSize.toInt())

            val decompressed = try {
                if (method == 0) {
                    if (isEncrypted) {
                        anomalies.add(ExtractionAnomaly.FakeEncryption(name, method, lfhStart.toLong()))
                        warnings.add("Entry '$name' has fake-encrypted bit set on STORED entry; tolerated and extracted")
                    }
                    rawData
                } else if (method == 8) {
                    val inflated = inflate(rawData, uncompSize.toInt(), limits)
                    if (isEncrypted) {
                        anomalies.add(ExtractionAnomaly.FakeEncryption(name, method, lfhStart.toLong()))
                        warnings.add("Entry '$name' has fake-encrypted bit set on DEFLATED entry; successfully inflated")
                    }
                    inflated
                } else {
                    null
                }
            } catch (e: Throwable) {
                null
            }

            if (decompressed != null) {
                if (!onBytesExtracted(decompressed.size.toLong())) {
                    warnings.add("Extraction limit reached: max total uncompressed bytes")
                    break
                }
                entries.add(
                    ExtractedEntry(
                        name = name,
                        data = decompressed,
                        compressedSize = compSize,
                        uncompressedSize = decompressed.size.toLong(),
                        compressionMethod = method,
                        crc = crc,
                        offset = lfhStart.toLong()
                    )
                )
            } else {
                unreadable.add(UnreadableEntry(name, "Failed decompressing sequential entry", lfhStart.toLong()))
            }

            offset = (dataOffset + compSize.toInt()).coerceAtLeast(lfhStart + 1)
        }
    }

    private fun inflate(compressedData: ByteArray, expectedSize: Int, limits: ExtractionLimits): ByteArray {
        val inflater = Inflater(true)
        try {
            inflater.setInput(compressedData)
            val out = ByteArrayOutputStream(expectedSize.coerceAtLeast(32))
            val buf = ByteArray(8192)
            var total = 0L

            while (!inflater.finished()) {
                val count = inflater.inflate(buf)
                if (count == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) break
                }
                out.write(buf, 0, count)
                total += count
                if (total > limits.maxPerEntryBytes) {
                    throw IllegalStateException("Decompressed size exceeds per-entry limit (${limits.maxPerEntryBytes})")
                }
            }
            return out.toByteArray()
        } finally {
            inflater.end()
        }
    }

    private fun findEocdOffset(bytes: ByteArray): Int? {
        val maxSearch = 65536 + 22
        val start = (bytes.size - 22).coerceAtLeast(0)
        val end = (bytes.size - maxSearch).coerceAtLeast(0)

        for (i in start downTo end) {
            if (bytes[i] == 0x50.toByte() &&
                bytes[i + 1] == 0x4b.toByte() &&
                bytes[i + 2] == 0x05.toByte() &&
                bytes[i + 3] == 0x06.toByte()
            ) {
                return i
            }
        }
        return null
    }

    private fun isPathTraversal(name: String): Boolean {
        return name.contains("..") || name.startsWith("/") || name.startsWith("\\")
    }
}
