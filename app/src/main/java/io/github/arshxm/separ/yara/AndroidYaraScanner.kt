package io.github.arshxm.separ.yara

import android.content.res.AssetManager
import io.github.arshxm.separ.core.model.SeparJson
import io.github.arshxm.separ.core.yara.RawPatternMatch
import io.github.arshxm.separ.core.yara.RawYaraMatch
import io.github.arshxm.separ.core.yara.UnscannedEntry
import io.github.arshxm.separ.core.yara.YaraEntrySource
import io.github.arshxm.separ.core.yara.YaraMetaEntry
import io.github.arshxm.separ.core.yara.YaraMetaValue
import io.github.arshxm.separ.core.yara.YaraRunResult
import io.github.arshxm.separ.core.yara.YaraScanner
import java.io.IOException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull

/**
 * On-device [YaraScanner] backed by precompiled `.yarc` rules and [YaraBridge].
 * Loads rules for each scan and always frees the native handle in `finally`.
 */
class AndroidYaraScanner(
    private val yarcBytesProvider: () -> ByteArray?,
    private val bridge: YaraBridge = NativeYaraBridge,
    private val perEntryTimeoutSecs: Int = DEFAULT_PER_ENTRY_TIMEOUT_SECS
) : YaraScanner {

    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
        if (!bridge.isAvailable()) {
            return YaraRunResult.Unavailable(
                bridge.unavailableReason() ?: "Native YARA engine is unavailable"
            )
        }

        val yarcBytes = try {
            yarcBytesProvider()
        } catch (e: IOException) {
            return YaraRunResult.Unavailable(
                e.message ?: "Failed to read compiled YARA rules asset"
            )
        }

        if (yarcBytes == null || yarcBytes.isEmpty()) {
            return YaraRunResult.Unavailable("Compiled YARA rules asset was not found")
        }

        val loadJson = try {
            bridge.loadRules(yarcBytes)
        } catch (t: UnsatisfiedLinkError) {
            return YaraRunResult.Unavailable(
                t.message ?: "Native YARA library symbol missing"
            )
        }

        val loadObj = try {
            SeparJson.compact.parseToJsonElement(loadJson).jsonObject
        } catch (e: Exception) {
            return YaraRunResult.Failed(
                message = "Invalid JSON response from native YARA loader",
                detail = e.message
            )
        }

        val ok = (loadObj["ok"] as? JsonPrimitive)?.booleanOrNull ?: false
        if (!ok) {
            val code = loadObj.stringOrNull("code")
            return when (code) {
                "incompatible_version" -> YaraRunResult.IncompatibleVersion(
                    detectedVersion = loadObj.longOrNull("actual")?.toString() ?: "unknown",
                    minimumVersion = loadObj.longOrNull("expected")?.toString() ?: "unknown"
                )
                else -> YaraRunResult.Failed(
                    message = loadObj.stringOrNull("message")
                        ?: "Failed to deserialize compiled YARA rules",
                    detail = code
                )
            }
        }

        val handle = loadObj.longOrNull("handle")
        if (handle == null || handle == 0L) {
            return YaraRunResult.Failed("Native YARA loader returned an invalid handle")
        }

        val allMatches = mutableListOf<RawYaraMatch>()
        val unscannedEntries = mutableListOf<UnscannedEntry>()

        try {
            for (entry in entries) {
                val entryBytes = try {
                    entry.openStream().use { it.readBytes() }
                } catch (e: IOException) {
                    unscannedEntries.add(
                        UnscannedEntry(entry.name, e.message ?: "Failed to read entry")
                    )
                    continue
                } catch (e: SecurityException) {
                    unscannedEntries.add(
                        UnscannedEntry(entry.name, e.message ?: "Security error reading entry")
                    )
                    continue
                }

                val scanJson = try {
                    bridge.scanBytes(handle, entryBytes, perEntryTimeoutSecs)
                } catch (t: UnsatisfiedLinkError) {
                    return YaraRunResult.Unavailable(
                        t.message ?: "Native YARA scan symbol missing"
                    )
                }

                val payloadObj = try {
                    SeparJson.compact.parseToJsonElement(scanJson).jsonObject
                } catch (e: Exception) {
                    return YaraRunResult.Failed(
                        message = "Invalid JSON response from native YARA scanner",
                        detail = e.message
                    )
                }

                val status = payloadObj.stringOrNull("status") ?: "error"
                val matches = parseMatches(payloadObj["matches"], entry.name)
                when (status) {
                    "ok" -> allMatches.addAll(matches)
                    "timeout" -> {
                        allMatches.addAll(matches)
                        return YaraRunResult.Timeout(
                            elapsedSeconds = perEntryTimeoutSecs,
                            namedEntries = listOf(entry.name),
                            partialMatches = allMatches,
                            requestedThreads = 1,
                            unscannedEntries = unscannedEntries
                        )
                    }
                    else -> return YaraRunResult.Failed(
                        message = payloadObj.stringOrNull("error")
                            ?: "Native YARA scan failed on ${entry.name}",
                        detail = status
                    )
                }
            }
            return YaraRunResult.Completed(
                matches = allMatches,
                unscannedEntries = unscannedEntries
            )
        } finally {
            bridge.freeRules(handle)
        }
    }

    companion object {
        const val BUNDLED_YARC_ASSET_PATH = "yara/bundled-rules.yarc"
        const val DEFAULT_PER_ENTRY_TIMEOUT_SECS = 30

        fun fromAssets(
            assetManager: AssetManager,
            assetPath: String = BUNDLED_YARC_ASSET_PATH,
            bridge: YaraBridge = NativeYaraBridge,
            perEntryTimeoutSecs: Int = DEFAULT_PER_ENTRY_TIMEOUT_SECS
        ): AndroidYaraScanner = AndroidYaraScanner(
            yarcBytesProvider = {
                try {
                    assetManager.open(assetPath).use { it.readBytes() }
                } catch (_: IOException) {
                    null
                }
            },
            bridge = bridge,
            perEntryTimeoutSecs = perEntryTimeoutSecs
        )

        private fun parseMatches(element: JsonElement?, entryName: String): List<RawYaraMatch> {
            val array = element as? JsonArray ?: return emptyList()
            return array.mapNotNull { item ->
                val obj = item as? JsonObject ?: return@mapNotNull null
                val identifier = obj.stringOrNull("identifier") ?: return@mapNotNull null
                val tags = (obj["tags"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                    ?: emptyList()
                val meta = (obj["meta"] as? JsonArray)?.mapNotNull { entry ->
                    val pair = entry as? JsonArray ?: return@mapNotNull null
                    if (pair.size < 2) return@mapNotNull null
                    val keyPrim = pair[0] as? JsonPrimitive ?: return@mapNotNull null
                    if (!keyPrim.isString) return@mapNotNull null
                    YaraMetaEntry(
                        key = keyPrim.content,
                        value = mapMetaValue(pair[1])
                    )
                } ?: emptyList()
                val strings = (obj["strings"] as? JsonArray)?.mapNotNull { strEl ->
                    val strObj = strEl as? JsonObject ?: return@mapNotNull null
                    val patId = strObj.stringOrNull("identifier") ?: return@mapNotNull null
                    val offset = strObj.longOrNull("offset") ?: 0L
                    val matched = strObj.stringOrNull("match") ?: ""
                    RawPatternMatch(
                        identifier = patId,
                        offset = offset,
                        match = matched
                    )
                } ?: emptyList()

                RawYaraMatch(
                    ruleId = identifier,
                    entryName = entryName,
                    tags = tags,
                    meta = meta,
                    strings = strings
                )
            }
        }

        private fun mapMetaValue(element: JsonElement): YaraMetaValue {
            return when (element) {
                is JsonPrimitive -> {
                    if (element.isString) {
                        YaraMetaValue.StringValue(element.content)
                    } else {
                        element.booleanOrNull?.let { YaraMetaValue.BoolValue(it) }
                            ?: element.longOrNull?.let { YaraMetaValue.IntValue(it) }
                            ?: element.doubleOrNull?.let { YaraMetaValue.FloatValue(it) }
                            ?: YaraMetaValue.Unknown(element.toString())
                    }
                }
                is JsonArray -> {
                    val ints = element.map { item ->
                        (item as? JsonPrimitive)?.intOrNull
                            ?: return@mapMetaValue YaraMetaValue.Unknown(element.toString())
                    }
                    YaraMetaValue.BytesValue(ints)
                }
                else -> YaraMetaValue.Unknown(element.toString())
            }
        }

        private fun JsonObject.stringOrNull(key: String): String? {
            val value = this[key] ?: return null
            if (value is JsonNull) return null
            val prim = value as? JsonPrimitive ?: return null
            return if (prim.isString) prim.content else null
        }

        private fun JsonObject.longOrNull(key: String): Long? {
            val prim = this[key] as? JsonPrimitive ?: return null
            return prim.longOrNull
        }
    }
}
