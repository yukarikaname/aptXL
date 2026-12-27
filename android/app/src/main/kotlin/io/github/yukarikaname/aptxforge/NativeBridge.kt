package io.github.yukarikaname.aptxforge

/**
 * JNI bridge to `libaptxforge.so` (native side of the module).
 *
 * The native library will carry the codec-table hooks and, later, the encoder
 * entry points. It ships inside the module APK (`lib/arm64-v8a/`), so the
 * framework-loaded class loader resolves `System.loadLibrary("aptxforge")`
 * without any separate installation step.
 */
internal object NativeBridge {

    /** Native library name (without `lib` / `.so`): `libaptxforge.so`. */
    private const val LIBRARY = "aptxforge"

    @Volatile
    private var loaded: Boolean = false

    /**
     * Returned by the native side: library version and hook-layer status.
     * The signature must match `Java_..._NativeBridge_probe` in
     * `src/main/cpp/native_bridge.cpp`.
     */
    @JvmStatic
    external fun probe(): String

    /**
     * Load the native library once. Returns its [probe] string, or `null` when
     * the library could not be loaded (kept non-fatal so the module still
     * reports its state in LSPosed logs).
     */
    fun load(): String? {
        return try {
            if (!loaded) {
                System.loadLibrary(LIBRARY)
                loaded = true
            }
            probe()
        } catch (t: Throwable) {
            null
        }
    }
}
