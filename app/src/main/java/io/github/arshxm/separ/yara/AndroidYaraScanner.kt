package io.github.arshxm.separ.yara

import android.content.res.AssetManager
import io.github.arshxm.separ.BuildConfig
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
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull

/**
 * Signed YARA-X rule bundle artifacts loaded from assets or test fixtures.
 */
data class SignedYaraBundle(
    val manifestBytes: ByteArray,
    val signatureBytes: ByteArray,
    val yarcBytes: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SignedYaraBundle) return false
        return manifestBytes.contentEquals(other.manifestBytes) &&
            signatureBytes.contentEquals(other.signatureBytes) &&
            yarcBytes.contentEquals(other.yarcBytes)
    }

    override fun hashCode(): Int {
        var result = manifestBytes.contentHashCode()
        result = 31 * result + signatureBytes.contentHashCode()
        result = 31 * result + yarcBytes.contentHashCode()
        return result
    }
}

/**
 * On-device [YaraScanner] backed by Ed25519-signed `.yarc` bundles and [YaraBridge].
 * Fails closed when the public key or signed bundle assets are missing/invalid,
 * and always frees the native handle in `finally`.
 */
class AndroidYaraScanner(
    private val bundleProvider: () -> SignedYaraBundle?,
    private val publicKeyHex: String,
    private val bridge: YaraBridge = NativeYaraBridge,
    private val perEntryTimeoutSecs: Int = DEFAULT_PER_ENTRY_TIMEOUT_SECS
) : YaraScanner {

    /**
     * Verifies the signed bundle using the same fail-closed JNI path as [scan],
     * immediately releasing the native handle before returning status.
     */
    fun inspectBundleStatus(): YaraBundleStatus {
        return when (val loaded = loadVerifiedBundle()) {
            is LoadedBundleResult.Ready -> {
                try {
                    YaraBundleStatus.Verified(
                        bundleVersion = loaded.bundleVersion,
                        ruleCount = loaded.ruleCount,
                        engineVersion = YARA_X_ENGINE_VERSION
                    )
                } finally {
                    bridge.freeRules(loaded.handle)
                }
            }
            is LoadedBundleResult.Unavailable -> YaraBundleStatus.Unavailable(loaded.reason)
            is LoadedBundleResult.Failed -> YaraBundleStatus.VerificationFailed(
                code = loaded.code,
                message = loaded.message
            )
        }
    }

    override fun scan(entries: Sequence<YaraEntrySource>): YaraRunResult {
        val loaded = loadVerifiedBundle()
        val handle = when (loaded) {
            is LoadedBundleResult.Unavailable -> return YaraRunResult.Unavailable(loaded.reason)
            is LoadedBundleResult.Failed -> {
                return if (loaded.code == "incompatible_version") {
                    YaraRunResult.IncompatibleVersion(
                        detectedVersion = loaded.actualVersion ?: "unknown",
                        minimumVersion = loaded.expectedVersion ?: "unknown"
                    )
                } else {
                    YaraRunResult.Failed(
                        message = loaded.message,
                        detail = loaded.code
                    )
                }
            }
            is LoadedBundleResult.Ready -> loaded.handle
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

    private fun loadVerifiedBundle(): LoadedBundleResult {
        if (!bridge.isAvailable()) {
            return LoadedBundleResult.Unavailable(
                bridge.unavailableReason() ?: "Native YARA engine is unavailable"
            )
        }

        val publicKeyBytes = decodePublicKeyHex(publicKeyHex)
            ?: return LoadedBundleResult.Unavailable("Rule bundle public key is not configured")

        val bundle = try {
            bundleProvider()
        } catch (e: IOException) {
            return LoadedBundleResult.Unavailable(
                e.message ?: "Failed to read signed YARA rule bundle assets"
            )
        }

        if (bundle == null ||
            bundle.manifestBytes.isEmpty() ||
            bundle.signatureBytes.isEmpty() ||
            bundle.yarcBytes.isEmpty()
        ) {
            return LoadedBundleResult.Unavailable("Signed YARA rule bundle assets were not found")
        }

        val loadJson = try {
            bridge.loadSignedRules(
                manifestBytes = bundle.manifestBytes,
                signatureBytes = bundle.signatureBytes,
                yarcBytes = bundle.yarcBytes,
                publicKeyBytes = publicKeyBytes
            )
        } catch (t: UnsatisfiedLinkError) {
            return LoadedBundleResult.Unavailable(
                t.message ?: "Native YARA library symbol missing"
            )
        }

        val loadObj = try {
            SeparJson.compact.parseToJsonElement(loadJson).jsonObject
        } catch (e: Exception) {
            return LoadedBundleResult.Failed(
                code = "invalid_json",
                message = "Invalid JSON response from native YARA loader: ${e.message}"
            )
        }

        val ok = (loadObj["ok"] as? JsonPrimitive)?.booleanOrNull ?: false
        if (!ok) {
            val code = loadObj.stringOrNull("code") ?: "unknown_error"
            return LoadedBundleResult.Failed(
                code = code,
                message = loadObj.stringOrNull("message")
                    ?: "Failed to verify or load signed YARA rule bundle",
                expectedVersion = loadObj.longOrNull("expected")?.toString(),
                actualVersion = loadObj.longOrNull("actual")?.toString()
            )
        }

        val handle = loadObj.longOrNull("handle")
        if (handle == null || handle == 0L) {
            return LoadedBundleResult.Failed(
                code = "invalid_handle",
                message = "Native YARA loader returned an invalid handle"
            )
        }

        val bundleVersion = loadObj.stringOrNull("bundleVersion")
            ?.takeIf { it.isNotBlank() }
            ?: "unknown"
        val ruleCount = loadObj.longOrNull("ruleCount")?.toInt() ?: 0
        return LoadedBundleResult.Ready(
            handle = handle,
            bundleVersion = bundleVersion,
            ruleCount = ruleCount
        )
    }

    private sealed interface LoadedBundleResult {
        data class Ready(
            val handle: Long,
            val bundleVersion: String,
            val ruleCount: Int
        ) : LoadedBundleResult

        data class Unavailable(val reason: String) : LoadedBundleResult

        data class Failed(
            val code: String,
            val message: String,
            val expectedVersion: String? = null,
            val actualVersion: String? = null
        ) : LoadedBundleResult
    }

    companion object {
        const val BUNDLED_MANIFEST_ASSET_PATH = "yara/bundle-manifest.json"
        const val BUNDLED_SIGNATURE_ASSET_PATH = "yara/bundle-manifest.sig"
        const val BUNDLED_YARC_ASSET_PATH = "yara/bundled-rules.yarc"
        const val YARA_X_ENGINE_VERSION = "1.25.0"
        const val DEFAULT_PER_ENTRY_TIMEOUT_SECS = 30

        fun decodePublicKeyHex(hex: String): ByteArray? {
            if (hex.length != 64) return null
            val out = ByteArray(32)
            for (i in 0 until 32) {
                val hi = hexDigit(hex[i * 2])
                val lo = hexDigit(hex[i * 2 + 1])
                if (hi < 0 || lo < 0) return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }

        private fun hexDigit(c: Char): Int = when (c) {
            in '0'..'9' -> c - '0'
            in 'a'..'f' -> c - 'a' + 10
            in 'A'..'F' -> c - 'A' + 10
            else -> -1
        }

        fun fromAssets(
            assetManager: AssetManager,
            publicKeyHex: String = BuildConfig.RULE_BUNDLE_PUBKEY_HEX,
            bridge: YaraBridge = NativeYaraBridge,
            perEntryTimeoutSecs: Int = DEFAULT_PER_ENTRY_TIMEOUT_SECS
        ): AndroidYaraScanner = AndroidYaraScanner(
            bundleProvider = {
                try {
                    val manifest = assetManager.open(BUNDLED_MANIFEST_ASSET_PATH).use { it.readBytes() }
                    val sig = assetManager.open(BUNDLED_SIGNATURE_ASSET_PATH).use { it.readBytes() }
                    val yarc = assetManager.open(BUNDLED_YARC_ASSET_PATH).use { it.readBytes() }
                    SignedYaraBundle(
                        manifestBytes = manifest,
                        signatureBytes = sig,
                        yarcBytes = yarc
                    )
                } catch (_: IOException) {
                    null
                }
            },
            publicKeyHex = publicKeyHex,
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
