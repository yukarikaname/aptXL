package io.github.yukarikaname.aptxforge

/**
 * JNI bridge to `libaptxforge_enc.so` — the Rust encoder backend.
 *
 * Symbols are exported directly from `crates/aptx-android-jni` via the `jni`
 * crate (`Java_io_github_yukarikaname_aptxforge_EncoderBridge_*`); there is no
 * C++ JNI shim in this path. The library ships inside the module APK under
 * `lib/arm64-v8a/` once built by `android/scripts/build-encoder.sh`.
 */
internal object EncoderBridge {

    /** Native library name (without `lib` / `.so`): `libaptxforge_enc.so`. */
    private const val LIBRARY = "aptxforge_enc"

    @Volatile
    private var loaded: Boolean = false

    /** Backend identity and capability state (probe surface). */
    @JvmStatic
    external fun probe(): String

    /** Backend ABI version (mirrors `crates/aptx-android-jni` `ABI_VERSION`). */
    @JvmStatic
    external fun abiVersion(): Int

    /** Capability bitmask (bit 0 = probe surface only). */
    @JvmStatic
    external fun capabilities(): Int

    /**
     * Load the encoder library once. Returns its [probe] line, or `null` when
     * the library could not be loaded (non-fatal: the Java-layer codec hooks
     * still work without the native encoder).
     */
    fun load(): String? {
        return try {
            if (!loaded) {
                System.loadLibrary(LIBRARY)
                loaded = true
            }
            val caps = capabilities()
            val abi = abiVersion()
            "${probe()} [abi=$abi caps=0x${caps.toString(16)}]"
        } catch (t: Throwable) {
            null
        }
    }
}
