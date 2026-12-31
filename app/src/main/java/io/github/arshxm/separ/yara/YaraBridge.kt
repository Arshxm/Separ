package io.github.arshxm.separ.yara

/**
 * Narrow native bridge abstraction for signed compiled YARA-X rule bundles so JVM unit tests
 * can exercise [AndroidYaraScanner] with a fake bridge without loading `.so` binaries.
 */
interface YaraBridge {
    fun isAvailable(): Boolean
    fun unavailableReason(): String?
    fun loadSignedRules(
        manifestBytes: ByteArray,
        signatureBytes: ByteArray,
        yarcBytes: ByteArray,
        publicKeyBytes: ByteArray
    ): String

    fun scanBytes(handle: Long, data: ByteArray, timeoutSecs: Int): String
    fun freeRules(handle: Long)
    fun deliberatePanic(): Int
}

/**
 * Production JNI bridge backed by `libsepar_yara_jni.so`.
 * Captures [UnsatisfiedLinkError] gracefully so JVM unit tests and builds without native libs
 * never crash during class initialization.
 */
object NativeYaraBridge : YaraBridge {

    private val loadError: String? = try {
        System.loadLibrary("separ_yara_jni")
        null
    } catch (t: UnsatisfiedLinkError) {
        t.message ?: "Unable to load libsepar_yara_jni.so"
    } catch (t: SecurityException) {
        t.message ?: "Security policy prevented loading libsepar_yara_jni.so"
    }

    override fun isAvailable(): Boolean = loadError == null

    override fun unavailableReason(): String? = loadError

    override fun loadSignedRules(
        manifestBytes: ByteArray,
        signatureBytes: ByteArray,
        yarcBytes: ByteArray,
        publicKeyBytes: ByteArray
    ): String = nativeLoadSignedRules(manifestBytes, signatureBytes, yarcBytes, publicKeyBytes)

    override fun scanBytes(handle: Long, data: ByteArray, timeoutSecs: Int): String =
        nativeScanBytes(handle, data, timeoutSecs)

    override fun freeRules(handle: Long) {
        nativeFreeRules(handle)
    }

    override fun deliberatePanic(): Int = nativeDeliberatePanic()

    @JvmStatic
    private external fun nativeLoadSignedRules(
        manifestBytes: ByteArray,
        signatureBytes: ByteArray,
        yarcBytes: ByteArray,
        publicKeyBytes: ByteArray
    ): String

    @JvmStatic
    private external fun nativeScanBytes(handle: Long, data: ByteArray, timeoutSecs: Int): String

    @JvmStatic
    private external fun nativeFreeRules(handle: Long)

    @JvmStatic
    private external fun nativeDeliberatePanic(): Int
}
