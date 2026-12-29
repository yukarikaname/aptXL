//! The aptX Adaptive/Lossless (R3) PipeWire codec plugin — the spa
//! shim over [`aptx_pwcodec`].
//!
//! The plugin body is two halves:
//!
//! * **C** (`src/codec_aptx_r3.c` + the vendored `media-codecs.c`
//!   skeleton, PipeWire 1.6.12): the `media_codec` entries following
//!   theacrat/aptx-linux's no-patch slot design — the plugin installs
//!   as `libspa-codec-bluez5-aptx.so` in the user spa dir (which wins
//!   the load order), the OWNER entry borrows the `APTX_HD` codec id
//!   and the ALIAS borrows `APTX` (one `aptx_adaptive` endpoint, the
//!   sbc/sbc_xq pattern; the owner binds on connect because it is the
//!   entry with `fill_caps` — ADR 0003/0004 of the reference design);
//! * **Rust** (this file): the encode backend behind the C ABI —
//!   S24 stereo PCM in, R3 packets out, through `CodecSession`
//!   (ring-slot staging → pump → quantize Process → code write-back →
//!   Begain/drive/Wr2Pkt → packet).
//!
//! The encoder itself never sees C: the boundary is the four exported
//! functions below, and the C side owns the spa ABI.
//!
//! # v1 status (documented boundaries)
//!
//! * The route is 48 kHz stereo only (the capture-verified R3 scope);
//! * the wire packetization maps one session slot (480 stereo frames
//!   = 10 ms — the LL wire timing) to one R3 packet; the real-audio
//!   frame mapping (LL 360 B / 10 ms, HD 668 B / 12 ms targets) lands
//!   with the packetization round;
//! * no passthrough dlopen of the system aptX plugin yet — on a
//!   non-Adaptive headset the aptX/aptX-HD profiles are simply absent
//!   (AAC/SBC/LDAC unaffected). The passthrough is the next shim step.

/// The PCM bytes one encode block consumes: one session slot = 480
/// stereo frames of S24_LE (6 bytes per frame) = 2880 bytes.
#[cfg(target_os = "linux")]
pub const BLOCK_SIZE: usize = 2880;

/// The encode backend + the C ABI surface (Linux only — the plugin
/// loads on a PipeWire host; every other platform builds this crate
/// to an empty library).
#[cfg(target_os = "linux")]
mod plugin {
    use aptx_pwcodec::{CodecSession, PACKET_BYTES};

    /// The backend state: the codec session + the packet queue for
    /// packets the output buffer could not take yet.
    pub struct R3Backend {
        session: CodecSession,
        out: Vec<u8>,
    }

    /// Create a backend (a fresh steady-window session — see the
    /// `aptx_pwcodec` docs for the attach point).
    #[unsafe(no_mangle)]
    pub extern "C" fn aptx_r3_backend_new() -> *mut R3Backend {
        Box::into_raw(Box::new(R3Backend {
            session: CodecSession::new(),
            out: Vec::new(),
        }))
    }

    /// Free a backend.
    ///
    /// # Safety
    /// `b` must be null or a pointer from [`aptx_r3_backend_new`].
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn aptx_r3_backend_free(b: *mut R3Backend) {
        if !b.is_null() {
            drop(unsafe { Box::from_raw(b) });
        }
    }

    /// The PCM bytes per encode block (see [`BLOCK_SIZE`]).
    #[unsafe(no_mangle)]
    pub extern "C" fn aptx_r3_block_size() -> usize {
        super::BLOCK_SIZE
    }

    /// The plugin entry — the Rust forwarder for the vendored
    /// `media-codecs.c` skeleton's enum function (renamed to
    /// `r3_codec_plugin_enum` at compile time; see build.rs). The
    /// rustc cdylib version script whitelists `#[no_mangle]` exports,
    /// so THIS is the symbol the codec-loader dlsyms.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn spa_handle_factory_enum(
        factory: *mut *const core::ffi::c_void,
        index: *mut u32,
    ) -> core::ffi::c_int {
        // The C signature takes `const struct spa_handle_factory **`
        // — pointer-to-pointer, ABI-identical to the c_void form.
        unsafe extern "C" {
            #[link_name = "r3_codec_plugin_enum"]
            fn impl_enum(factory: *mut *const core::ffi::c_void, index: *mut u32) -> i32;
        }
        unsafe { impl_enum(factory, index) }
    }

    /// Encode one block: S24_LE stereo-interleaved PCM in, R3 packets
    /// out.
    ///
    /// Returns the bytes consumed from `src` (the aligned prefix —
    /// whole stereo frames only), or a negative errno. `*dst_out`
    /// receives the bytes written to `dst`; `*need_flush` is 1 when
    /// at least one packet was produced (the sink may close the
    /// packet window), 0 otherwise. Queued packets from earlier calls
    /// drain first.
    ///
    /// # Safety
    /// `b` must be a live backend pointer; `src`/`dst` must be valid
    /// for `src_len`/`dst_len` bytes; `dst_out`/`need_flush` must be
    /// valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn aptx_r3_encode(
        b: *mut R3Backend,
        src: *const u8,
        src_len: usize,
        dst: *mut u8,
        dst_len: usize,
        dst_out: *mut usize,
        need_flush: *mut i32,
    ) -> isize {
        if b.is_null()
            || src.is_null()
            || dst.is_null()
            || dst_out.is_null()
            || need_flush.is_null()
        {
            return -(libc_einval());
        }
        let backend = unsafe { &mut *b };

        // The aligned prefix (whole 6-byte stereo S24 frames).
        let frames = src_len / 6;
        let consumed = frames * 6;
        if frames == 0 {
            unsafe {
                *dst_out = 0;
                *need_flush = 0;
            }
            return 0;
        }

        // S24 → s16: the S24_LE triple is (LSB, mid, MSB-sign); the
        // top 16 bits after the >>8 truncation are exactly bytes
        // [mid, MSB] little-endian — the sign comes with them.
        let src_bytes = unsafe { core::slice::from_raw_parts(src, consumed) };
        let mut pcm: Vec<i16> = Vec::with_capacity(frames * 2);
        for fi in 0..frames {
            let f = &src_bytes[fi * 6..fi * 6 + 6];
            for ch in [0usize, 3] {
                pcm.push(i16::from_le_bytes([f[ch + 1], f[ch + 2]]));
            }
        }

        // Run the session (the slot staging completes at 960 samples
        // → one packet per completed slot) and queue the packets.
        let scratch_cap = (pcm.len() / 960) * PACKET_BYTES;
        let mut scratch = vec![0u8; scratch_cap];
        match backend.session.push(&pcm, &mut scratch) {
            Ok(n) => {
                backend.out.extend_from_slice(&scratch[..n * PACKET_BYTES]);
            }
            Err(_) => return -(libc_einval()),
        }

        // Copy out (packet-queued bytes first).
        let take = backend.out.len().min(dst_len);
        unsafe {
            core::ptr::copy_nonoverlapping(backend.out.as_ptr(), dst, take);
            *dst_out = take;
            *need_flush = if take > 0 { 1 } else { 0 };
        }
        backend.out.drain(..take);

        consumed as isize
    }

    /// errno EINVAL (7 on Linux — the crate is Linux-gated; a literal
    /// keeps the boundary free of extra dependencies).
    fn libc_einval() -> isize {
        7
    }
}
