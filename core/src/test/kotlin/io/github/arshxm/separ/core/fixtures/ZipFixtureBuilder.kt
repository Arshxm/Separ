package io.github.arshxm.separ.core.fixtures

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SyntheticEntry(
    val name: String,
    val data: ByteArray,
    val compressed: Boolean = false,
    val fakeEncrypted: Boolean = false,
    val lfhNameOverride: String? = null,
    val lfhCrcOverride: Long? = null
)

object ZipFixtureBuilder {

    /**
     * Builds a basic valid ZIP byte array from entries using standard ZipOutputStream.
     */
    fun createStandardZip(entries: List<Pair<String, ByteArray>>): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            for ((name, data) in entries) {
                val entry = ZipEntry(name)
                zos.putNextEntry(entry)
                zos.write(data)
                zos.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    /**
     * Low-level custom ZIP builder allowing byte-level tampering.
     */
    fun buildCustomZip(
        entries: List<SyntheticEntry>,
        truncateCentralDirectoryBytes: Int = 0,
        duplicateCentralEntries: Boolean = false
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val cdhRecords = mutableListOf<ByteArray>()

        for (entry in entries) {
            val lfhOffset = out.size()
            val entryBytes = entry.data

            val crcValue = entry.lfhCrcOverride ?: calculateCrc32(entryBytes)
            val compMethod = if (entry.compressed) 8 else 0 // 0 = STORED, 8 = DEFLATE
            val (payloadBytes, compSize, uncompSize) = if (entry.compressed) {
                val deflated = deflate(entryBytes)
                Triple(deflated, deflated.size.toLong(), entryBytes.size.toLong())
            } else {
                Triple(entryBytes, entryBytes.size.toLong(), entryBytes.size.toLong())
            }

            val lfhName = (entry.lfhNameOverride ?: entry.name).toByteArray(StandardCharsets.UTF_8)
            val cdhName = entry.name.toByteArray(StandardCharsets.UTF_8)

            // Local File Header (LFH) - 30 bytes fixed
            val lfhFlags = if (entry.fakeEncrypted) 0x0001 else 0x0000
            val lfh = ByteBuffer.allocate(30 + lfhName.size).order(ByteOrder.LITTLE_ENDIAN)
            lfh.putInt(0x04034b50) // signature
            lfh.putShort(20.toShort()) // version needed (2.0)
            lfh.putShort(lfhFlags.toShort()) // bit flag
            lfh.putShort(compMethod.toShort()) // compression method
            lfh.putShort(0.toShort()) // last mod time
            lfh.putShort(0.toShort()) // last mod date
            lfh.putInt(crcValue.toInt()) // crc-32
            lfh.putInt(compSize.toInt()) // compressed size
            lfh.putInt(uncompSize.toInt()) // uncompressed size
            lfh.putShort(lfhName.size.toShort()) // filename length
            lfh.putShort(0.toShort()) // extra field length
            lfh.put(lfhName)

            out.write(lfh.array())
            out.write(payloadBytes)

            // Central Directory Header (CDH) - 46 bytes fixed
            // CDH bit flag can also reflect fake encryption or normal
            val cdhFlags = if (entry.fakeEncrypted) 0x0001 else 0x0000
            val realCrc = calculateCrc32(entryBytes)
            val cdh = ByteBuffer.allocate(46 + cdhName.size).order(ByteOrder.LITTLE_ENDIAN)
            cdh.putInt(0x02014b50) // signature
            cdh.putShort(20.toShort()) // version made by
            cdh.putShort(20.toShort()) // version needed
            cdh.putShort(cdhFlags.toShort()) // bit flag
            cdh.putShort(compMethod.toShort()) // compression method
            cdh.putShort(0.toShort()) // last mod time
            cdh.putShort(0.toShort()) // last mod date
            cdh.putInt(realCrc.toInt()) // crc-32 in central dir
            cdh.putInt(compSize.toInt()) // compressed size
            cdh.putInt(uncompSize.toInt()) // uncompressed size
            cdh.putShort(cdhName.size.toShort()) // file name length
            cdh.putShort(0.toShort()) // extra field length
            cdh.putShort(0.toShort()) // comment length
            cdh.putShort(0.toShort()) // disk number start
            cdh.putShort(0.toShort()) // internal file attributes
            cdh.putInt(0) // external file attributes
            cdh.putInt(lfhOffset) // relative offset of local header
            cdh.put(cdhName)

            cdhRecords.add(cdh.array())
            if (duplicateCentralEntries) {
                // Add duplicate CDH record
                cdhRecords.add(cdh.array().copyOf())
            }
        }

        val cdOffset = out.size()
        var totalCdSize = 0
        for (cdh in cdhRecords) {
            out.write(cdh)
            totalCdSize += cdh.size
        }

        var finalBytes = out.toByteArray()
        if (truncateCentralDirectoryBytes > 0) {
            // Cut off bytes from the end of the central directory before writing EOCD
            val truncatedLength = (finalBytes.size - truncateCentralDirectoryBytes).coerceAtLeast(cdOffset)
            finalBytes = finalBytes.copyOfRange(0, truncatedLength)
            totalCdSize = (truncatedLength - cdOffset).coerceAtLeast(0)
        }

        // End of Central Directory Record (EOCD) - 22 bytes
        val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
        eocd.putInt(0x06054b50) // signature
        eocd.putShort(0.toShort()) // disk number
        eocd.putShort(0.toShort()) // disk with CD
        eocd.putShort(cdhRecords.size.toShort()) // entries on this disk
        eocd.putShort(cdhRecords.size.toShort()) // total entries
        eocd.putInt(totalCdSize) // size of CD
        eocd.putInt(cdOffset) // offset of CD
        eocd.putShort(0.toShort()) // comment length

        val result = ByteArrayOutputStream()
        result.write(finalBytes)
        result.write(eocd.array())
        return result.toByteArray()
    }

    private fun calculateCrc32(data: ByteArray): Long {
        val crc = CRC32()
        crc.update(data)
        return crc.value
    }

    private fun deflate(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        deflater.setInput(data)
        deflater.finish()
        val buffer = ByteArray(data.size + 64)
        val out = ByteArrayOutputStream()
        while (!deflater.finished()) {
            val count = deflater.deflate(buffer)
            out.write(buffer, 0, count)
        }
        deflater.end()
        return out.toByteArray()
    }
}
