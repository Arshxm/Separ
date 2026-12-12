package io.github.arshxm.separ.probe

object Native {
    @JvmStatic
    external fun nativeInit(rulesBytes: ByteArray): Long

    @JvmStatic
    external fun nativeScan(handle: Long, buffer: ByteArray): Int

    @JvmStatic
    external fun nativeFree(handle: Long)

    @JvmStatic
    external fun nativeMem(): String

    @JvmStatic
    external fun nativePanic(): Int

    @JvmStatic
    external fun nativePanicInEnv(): Int

    @JvmStatic
    external fun nativePanicInWrapper(): Int
}
