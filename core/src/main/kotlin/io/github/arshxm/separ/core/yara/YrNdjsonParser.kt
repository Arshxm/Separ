package io.github.arshxm.separ.core.yara

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull

/**
 * Result of parsing `yr scan --output-format ndjson` stdout lines.
 *
 * @property matches Non-sentinel rule matches mapped back to archive entry names.
 * @property sentinelCompletedPieces Synthetic piece names (e.g. `piece-0001.bin`) that emitted a
 *   `separ_sentinel` match line, proving traversal completed that file.
 */
internal data class NdjsonParseResult(
    val matches: List<RawYaraMatch>,
    val sentinelCompletedPieces: Set<String>
)

/**
 * Parses `yr scan --output-format ndjson` lines into [RawYaraMatch] values.
 *
 * Note (Reviewer recommendation pending developer approval, Step 2c-1):
 * Pattern match strings in `strings[*].match` are JSON-unescaped and decoded once via
 * [YrMatchDecoder.decodeText] here, so [RawPatternMatch.match] holds decoded UTF-8 text.
 */
internal object YrNdjsonParser {

    const val SENTINEL_RULE_ID = "separ_sentinel"

    private val json = Json { ignoreUnknownKeys = true }

    fun parse(
        stdout: String,
        pieceToEntry: Map<String, String>
    ): NdjsonParseResult {
        val matches = mutableListOf<RawYaraMatch>()
        val sentinelCompletedPieces = linkedSetOf<String>()

        for (rawLine in stdout.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue

            val root = json.parseToJsonElement(line).jsonObject
            val rawPath = root["path"]?.jsonPrimitive?.content ?: continue
            val pieceName = extractBasename(rawPath)
            val entryName = pieceToEntry[pieceName] ?: pieceName

            val rules = root["rules"]?.jsonArray ?: continue
            for (ruleEl in rules) {
                val ruleObj = ruleEl.jsonObject
                val ruleId = ruleObj["identifier"]?.jsonPrimitive?.content ?: continue

                if (ruleId == SENTINEL_RULE_ID) {
                    sentinelCompletedPieces.add(pieceName)
                    continue
                }

                val tags = ruleObj["tags"]?.jsonArray?.mapNotNull { tagEl ->
                    (tagEl as? JsonPrimitive)?.takeIf { it.isString }?.content
                } ?: emptyList()

                val meta = parseMeta(ruleObj["meta"])
                val strings = parseStrings(ruleObj["strings"])

                matches.add(
                    RawYaraMatch(
                        ruleId = ruleId,
                        entryName = entryName,
                        tags = tags,
                        meta = meta,
                        strings = strings
                    )
                )
            }
        }

        return NdjsonParseResult(
            matches = matches,
            sentinelCompletedPieces = sentinelCompletedPieces
        )
    }

    internal fun extractBasename(path: String): String {
        return path.split('/', '\\').lastOrNull { it.isNotEmpty() } ?: path
    }

    private fun parseMeta(metaElement: JsonElement?): List<YaraMetaEntry> {
        val metaArray = metaElement as? JsonArray ?: return emptyList()
        val entries = mutableListOf<YaraMetaEntry>()
        for (item in metaArray) {
            val pair = item as? JsonArray ?: continue
            if (pair.size < 2) continue
            val key = (pair[0] as? JsonPrimitive)?.content ?: continue
            val value = parseMetaValue(pair[1])
            entries.add(YaraMetaEntry(key = key, value = value))
        }
        return entries
    }

    private fun parseMetaValue(element: JsonElement): YaraMetaValue {
        return when (element) {
            is JsonPrimitive -> when {
                element.isString -> YaraMetaValue.StringValue(element.content)
                element.booleanOrNull != null -> YaraMetaValue.BoolValue(element.booleanOrNull!!)
                element.longOrNull != null -> YaraMetaValue.IntValue(element.longOrNull!!)
                element.doubleOrNull != null -> YaraMetaValue.FloatValue(element.doubleOrNull!!)
                else -> YaraMetaValue.Unknown(element.toString())
            }
            is JsonArray -> {
                val ints = element.map { el ->
                    val prim = el as? JsonPrimitive
                    if (prim != null && !prim.isString) prim.intOrNull else null
                }
                if (ints.all { it != null && it in 0..255 }) {
                    YaraMetaValue.BytesValue(ints.filterNotNull())
                } else {
                    YaraMetaValue.Unknown(element.toString())
                }
            }
            is JsonObject -> YaraMetaValue.Unknown(element.toString())
        }
    }

    private fun parseStrings(stringsElement: JsonElement?): List<RawPatternMatch> {
        val stringsArray = stringsElement as? JsonArray ?: return emptyList()
        val result = mutableListOf<RawPatternMatch>()
        for (item in stringsArray) {
            val obj = item as? JsonObject ?: continue
            val identifier = obj["identifier"]?.jsonPrimitive?.content ?: continue
            val offset = obj["offset"]?.jsonPrimitive?.longOrNull ?: continue
            val rawEscapedMatch = obj["match"]?.jsonPrimitive?.content ?: ""
            // Single-pass decode: RawPatternMatch.match holds decoded UTF-8 text.
            val decodedMatch = YrMatchDecoder.decodeText(rawEscapedMatch)
            result.add(
                RawPatternMatch(
                    identifier = identifier,
                    offset = offset,
                    match = decodedMatch
                )
            )
        }
        return result
    }
}
