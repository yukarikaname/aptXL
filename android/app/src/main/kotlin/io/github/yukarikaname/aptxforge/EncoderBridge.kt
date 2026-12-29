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

    /** Capability bitmask (bit 0 = probe, bit 1 = encode session,
     *  bit 2 = operating-point COMP=480 session). */
    @JvmStatic
    external fun capabilities(): Int

    /**
     * Create an encode session; returns a native handle (0 = failure).
     *
     * Sessions are STATEFUL and single-threaded: one per audio stream,
     * freed with [sessionFree]. The handle is an opaque native pointer
     * (64-bit platforms).
     */
    @JvmStatic
    external fun sessionNew(): Long

    /** Free a session handle (0 is a no-op). */
    @JvmStatic
    external fun sessionFree(handle: Long)

    /**
     * Push one PCM slot into the session: [pcm] = stereo-interleaved
     * s16 (960 samples = 480 frames = 10 ms @ 48 kHz completes one
     * slot), [out] receives the A2DP media packets (16 bytes each;
     * size `out` for at least one packet).
     *
     * Returns the number of packets written (0 while the slot is still
     * filling) or a negative error code (-1 null handle, -2 bad input
     * / output buffer). Errors are return codes, not exceptions.
     */
    @JvmStatic
    external fun sessionPush(handle: Long, pcm: ShortArray, out: ByteArray): Int

    /**
     * Create an operating-point (COMP=480) session; returns a native
     * handle (0 = failure). The real multi-band chain: two-call front
     * (FT 0x11→0x10) → WBA/field-write drives → Wr2Pkt.
     */
    @JvmStatic
    external fun session480New(): Long

    /** Free an operating-point session handle (0 is a no-op). */
    @JvmStatic
    external fun session480Free(handle: Long)

    /**
     * Push PCM into the operating-point session: [pcm] =
     * stereo-interleaved s16 (1920 samples = 960 stereo frames =
     * 20 ms completes one frame), [out] receives the packet bytes
     * (drain semantics — back-to-back, variable length).
     *
     * Returns the number of bytes written to [out] (0 while the frame
     * is still filling) or a negative error code.
     */
    @JvmStatic
    external fun session480Push(handle: Long, pcm: ShortArray, out: ByteArray): Int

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
