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
//!   S24 stereo PCM in, real multi-band R3 packets out, through
//!   [`CodecSession480`] (the operating-point chain: two-call front
//!   with the strategies 1/2 mirror → WBA/field-write drives →
//!   Wr2Pkt → the vendor-shaped packet).
//!
//! The encoder itself never sees C: the boundary is the four exported
//! functions below, and the C side owns the spa ABI.
//!
//! # v2 status (documented boundaries)
//!
//! * the route is 48 kHz stereo, the operating point (COMP=480):
//!   one encode block = one 20 ms frame (2 × 10 ms halves, the
//!   FT 0x11 → 0x10 flip);
//! * the packets are the REAL multi-band payloads (the round-20/21
//!   mirrors), not the degenerate 16-byte steady packet — the wire
//!   shape (header + Rice/Golomb payload + WrPadding markers) matches
//!   the vendor COMP=480 OUT capture's structure; the byte-exact
//!   alignment lands with the nu_dq table extraction (the tables are
//!   caller-injected — [`placeholder_tables`] exercises the chain
//!   until then);
//! * the cross-frame Begain carry is provisional (the per-frame
//!   park — the vendor's buffer-management rotation, 0x7150, is the
//!   op-route capture round's item);
//! * no passthrough dlopen of the system aptX plugin yet — on a
//!   non-Adaptive headset the aptX/aptX-HD profiles are simply absent
//!   (AAC/SBC/LDAC unaffected). The passthrough is the next shim step.

/// The PCM bytes one encode block consumes: one operating-point
/// frame = 960 stereo frames of S24_LE (6 bytes per frame) = 5760
/// bytes.
#[cfg(target_os = "linux")]
pub const BLOCK_SIZE: usize = 5760;

/// The encode backend + the C ABI surface (Linux only — the plugin
/// loads on a PipeWire host; every other platform builds this crate
/// to an empty library).
#[cfg(target_os = "linux")]
mod plugin {
    use aptx_pwcodec::{CodecSession480, placeholder_tables};

    /// The backend state: the operating-point codec session.
    pub struct R3Backend {
        session: CodecSession480,
    }

    /// Create a backend (a fresh operating-point session with the
    /// placeholder quantiser tables — the real nu_dq injection is the
    /// table-extraction round's item; see the module docs).
    #[unsafe(no_mangle)]
    pub extern "C" fn aptx_r3_backend_new() -> *mut R3Backend {
        match CodecSession480::new(placeholder_tables()) {
            Ok(session) => Box::into_raw(Box::new(R3Backend { session })),
            Err(_) => core::ptr::null_mut(),
        }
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

    /// Encode one block: S24_LE stereo-interleaved PCM in, real
    /// multi-band R3 packets out.
    ///
    /// Returns the bytes consumed from `src` (the aligned prefix —
    /// whole stereo frames only), or a negative errno. `*dst_out`
    /// receives the packet bytes written to `dst` (back-to-back, the
    /// v1 header-less wire); `*need_flush` is 1 when at least one
    /// packet was produced, 0 otherwise.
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

        // Run the session (the frame staging completes at 1920 s16
        // samples = 960 stereo frames → one packet per completed
        // frame) and drain the queue into dst.
        let mut empty: [u8; 0] = [];
        if backend.session.push(&pcm, &mut empty).is_err() {
            return -(libc_einval());
        }
        let dst_slice = unsafe { core::slice::from_raw_parts_mut(dst, dst_len) };
        let take = backend.session.drain(dst_slice);
        unsafe {
            *dst_out = take;
            *need_flush = if take > 0 { 1 } else { 0 };
        }

        consumed as isize
    }

    /// errno EINVAL (7 on Linux — the crate is Linux-gated; a literal
    /// keeps the boundary free of extra dependencies).
    fn libc_einval() -> isize {
        7
    }
}
