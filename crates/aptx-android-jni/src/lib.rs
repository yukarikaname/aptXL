//! Android JNI entry points for the aptXL encoder backend.
//!
//! The Kotlin side (`EncoderBridge.kt`) loads `libaptxforge_enc.so` and calls
//! the `external` methods below. JNI is the Android boundary proper: we export
//! the `Java_*` symbols directly from Rust with the `jni` crate instead of
//! layering a C++ JNI shim over a generic C ABI. (`crates/aptx-enc-ffi` remains
//! only for a native C++ hook layer that must call the encoder in-process; the
//! Java/Kotlin path never goes through it.)
//!
//! Surface (v2): probe/capabilities + the ENCODE session —
//! `sessionNew`/`sessionFree`/`sessionPush` wrap
//! [`aptx_pwcodec::CodecSession`] (the full PCM→A2DP-packet chain:
//! ring-slot staging → pump → quantize Process → code write-back →
//! Begain/drive/Wr2Pkt). The Kotlin path never touches the C ABI; the
//! session core below is JNI-free and unit-tested on the host.
//!
//! Sessions are STATEFUL and single-threaded: create one per stream
//! (`sessionNew`), push 960-sample slots (`sessionPush`: stereo
//! interleaved s16 @ 48 kHz = 10 ms per slot, one 16-byte A2DP packet
//! per completed slot), free with `sessionFree`. Negative returns are
//! error codes (no Java exception); positive = the packet count.

#![warn(missing_docs)]

use aptx_pwcodec::{CodecSession, CodecSession480, PACKET_BYTES, placeholder_tables};
use jni::EnvUnowned;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JClass, JShortArray, JString};
use jni::sys::{jint, jlong};

/// The backend ABI version. Mirrors `aptx-enc-ffi`'s `ABI_VERSION`; bump on
/// any breaking change to the JNI surface (additive methods do not bump).
pub const ABI_VERSION: u32 = 1;

/// Capability bit 0 — the probe surface answered. Mirrors `CAP_PROBE`.
pub const CAP_PROBE: u32 = 1 << 0;
/// Capability bit 1 — the encode session surface ([`CAP_PROBE`]/`CAP_ENCODE`).
pub const CAP_ENCODE: u32 = 1 << 1;
/// Capability bit 2 — the operating-point (COMP=480) session surface
/// (`session480*`: the real multi-band chain).
pub const CAP_SESSION480: u32 = 1 << 2;

/// The capability bitmask the backend advertises.
pub const CAPS: u32 = CAP_PROBE | CAP_ENCODE | CAP_SESSION480;

fn info_line() -> String {
    format!(
        "aptxforge-enc 0.1.0 (abi={ABI_VERSION}, caps=0x{CAPS:x}; probe + encode session + op480)",
    )
}

// ---------------------------------------------------------------------------
// The session core — JNI-free, unit-tested on the host.
// ---------------------------------------------------------------------------

/// Create a session (the steady-window attach — see `aptx_pwcodec`).
/// Returns the handle (a pointer as `jlong`; 64-bit platforms only) or 0.
///
/// # Safety
///
/// The return is an owned pointer; free it with [`session_free_core`].
pub unsafe fn session_new_core() -> jlong {
    let session = Box::new(CodecSession::new());
    Box::into_raw(session) as usize as jlong
}

/// Free a session handle (0 is a no-op).
///
/// # Safety
///
/// `handle` must be 0 or a live handle from [`session_new_core`], freed
/// at most once.
pub unsafe fn session_free_core(handle: jlong) {
    if handle != 0 {
        unsafe { drop(Box::from_raw(handle as usize as *mut CodecSession)) };
    }
}

/// Push one PCM slot into the session: `pcm` = stereo-interleaved s16
/// (960 samples = 480 frames = 10 ms @ 48 kHz completes one slot),
/// `out` receives the A2DP packets (16 bytes each).
///
/// Returns the number of packets written (0 while a slot is still
/// filling), or a negative error code (-1 null handle, -2 bad input /
/// output buffer).
///
/// # Safety
///
/// `handle` must be 0 or a live handle from [`session_new_core`]; the
/// caller must not race concurrent pushes (the session is not Sync).
pub unsafe fn session_push_core(handle: jlong, pcm: &[i16], out: &mut [u8]) -> jint {
    if handle == 0 {
        return -1;
    }
    let session = unsafe { &mut *(handle as usize as *mut CodecSession) };
    match session.push(pcm, out) {
        Ok(n) => n as jint,
        Err(_) => -2,
    }
}

// ---------------------------------------------------------------------------
// The operating-point (COMP=480) session core — JNI-free, host-tested.
// ---------------------------------------------------------------------------

/// Create an operating-point session (the placeholder quantiser tables
/// — the real nu_dq injection is the table-extraction round's item).
/// Returns the handle (a pointer as `jlong`; 64-bit platforms only) or 0.
///
/// # Safety
///
/// The return is an owned pointer; free it with [`session480_free_core`].
pub unsafe fn session480_new_core() -> jlong {
    match CodecSession480::new(placeholder_tables()) {
        Ok(session) => Box::into_raw(Box::new(session)) as usize as jlong,
        Err(_) => 0,
    }
}

/// Free an operating-point session handle (0 is a no-op).
///
/// # Safety
///
/// `handle` must be 0 or a live handle from [`session480_new_core`],
/// freed at most once.
pub unsafe fn session480_free_core(handle: jlong) {
    if handle != 0 {
        unsafe { drop(Box::from_raw(handle as usize as *mut CodecSession480)) };
    }
}

/// Push PCM into the operating-point session: `pcm` = stereo-
/// interleaved s16 (1920 samples = 960 stereo frames = 20 ms
/// completes one frame), `out` receives the packet bytes (drain
/// semantics — back-to-back, variable length).
///
/// Returns the number of bytes written to `out` (0 while a frame is
/// still filling), or a negative error code (-1 null handle, -2 bad
/// input).
///
/// # Safety
///
/// `handle` must be 0 or a live handle from [`session480_new_core`];
/// the caller must not race concurrent pushes.
pub unsafe fn session480_push_core(handle: jlong, pcm: &[i16], out: &mut [u8]) -> jint {
    if handle == 0 {
        return -1;
    }
    let session = unsafe { &mut *(handle as usize as *mut CodecSession480) };
    let mut empty: [u8; 0] = [];
    match session.push(pcm, &mut empty) {
        Ok(_) => session.drain(out) as jint,
        Err(_) => -2,
    }
}

/// `EncoderBridge.probe(): String` — library identity and capability state.
///
/// # Safety
///
/// Called only through the JNI dispatch table with a valid JNI environment.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_probe<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> JString<'local> {
    env.with_env(|env| -> jni::errors::Result<JString<'local>> {
        JString::from_str(env, info_line())
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// `EncoderBridge.abiVersion(): Int` — the backend ABI version.
///
/// # Safety
///
/// Called only through the JNI dispatch table.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_abiVersion<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jint {
    ABI_VERSION as jint
}

/// `EncoderBridge.capabilities(): Int` — capability bitmask.
///
/// # Safety
///
/// Called only through the JNI dispatch table.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_capabilities<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jint {
    CAPS as jint
}

/// `EncoderBridge.sessionNew(): Long` — create an encode session.
///
/// # Safety
///
/// Called only through the JNI dispatch table.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_sessionNew<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jlong {
    unsafe { session_new_core() }
}

/// `EncoderBridge.sessionFree(Long)` — free a session handle.
///
/// # Safety
///
/// Called only through the JNI dispatch table.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_sessionFree<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    unsafe { session_free_core(handle) };
}

/// `EncoderBridge.sessionPush(Long, ShortArray, ByteArray): Int` — push
/// one PCM slot; returns the packet count (or a negative error code).
///
/// # Safety
///
/// Called only through the JNI dispatch table.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_sessionPush<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    pcm: JShortArray<'local>,
    out: JByteArray<'local>,
) -> jint {
    env.with_env(|env| -> jni::errors::Result<jint> {
        let pcm_len = pcm.len(env)?;
        let mut pcm_buf = vec![0i16; pcm_len];
        // The region copy is bounds-checked by the jni crate.
        pcm.get_region(env, 0, &mut pcm_buf)?;
        let out_len = out.len(env)?;
        let mut out_buf = vec![0u8; out_len];
        let n = unsafe { session_push_core(handle, &pcm_buf, &mut out_buf) };
        if n > 0 {
            let written = (n as usize) * PACKET_BYTES;
            if written > out_len {
                return Ok(-2);
            }
            // Java bytes are i8 in jni 0.22 — the packet bytes are a
            // bit-pattern copy; set_region is bounds-checked.
            let src =
                unsafe { core::slice::from_raw_parts(out_buf.as_ptr() as *const i8, written) };
            out.set_region(env, 0, src)?;
        }
        Ok(n)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// `EncoderBridge.session480New(): Long` — create an operating-point
/// (COMP=480) session.
///
/// # Safety
///
/// Called only through the JNI dispatch table.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_session480New<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jlong {
    unsafe { session480_new_core() }
}

/// `EncoderBridge.session480Free(Long)` — free an operating-point
/// session handle.
///
/// # Safety
///
/// Called only through the JNI dispatch table.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_session480Free<
    'local,
>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    unsafe { session480_free_core(handle) };
}

/// `EncoderBridge.session480Push(Long, ShortArray, ByteArray): Int` —
/// push PCM into the operating-point session; returns the number of
/// packet bytes written to `out` (0 while a 20 ms frame is still
/// filling, or a negative error code).
///
/// # Safety
///
/// Called only through the JNI dispatch table.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yukarikaname_aptxforge_EncoderBridge_session480Push<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    pcm: JShortArray<'local>,
    out: JByteArray<'local>,
) -> jint {
    env.with_env(|env| -> jni::errors::Result<jint> {
        let pcm_len = pcm.len(env)?;
        let mut pcm_buf = vec![0i16; pcm_len];
        pcm.get_region(env, 0, &mut pcm_buf)?;
        let out_len = out.len(env)?;
        let mut out_buf = vec![0u8; out_len];
        let n = unsafe { session480_push_core(handle, &pcm_buf, &mut out_buf) };
        if n > 0 {
            let written = n as usize;
            if written > out_len {
                return Ok(-2);
            }
            // Java bytes are i8 in jni 0.22 — the packet bytes are a
            // bit-pattern copy; set_region is bounds-checked.
            let src =
                unsafe { core::slice::from_raw_parts(out_buf.as_ptr() as *const i8, written) };
            out.set_region(env, 0, src)?;
        }
        Ok(n)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vendor FINAL of the steady route (the 294-flip capture) —
    /// the packet one planted-ramp slot must produce.
    const WANT: [u8; 16] = [
        0x00, 0x81, 0x00, 0x04, 0x20, 0x80, 0x49, 0x24, 0x92, 0x00, 0x04, 0x10, 0x09, 0x24, 0x92,
        0x80,
    ];

    #[test]
    fn info_line_names_the_surface() {
        let line = info_line();
        assert!(line.contains("aptxforge-enc 0.1.0"));
        assert!(line.contains("abi=1"));
        assert!(line.contains("caps=0x7"));
        assert!(line.contains("encode session"));
        assert!(line.contains("op480"));
    }

    #[test]
    fn capabilities_advertise_probe_encode_and_op480() {
        assert_eq!(CAPS, CAP_PROBE | CAP_ENCODE | CAP_SESSION480);
        assert_eq!(ABI_VERSION, 1);
    }

    /// The full PCM→packet path through the JNI session core: the
    /// planted ramp slot (hw[k] = (k·0x61) & 0xFFFF, 960 samples)
    /// encodes to the vendor's capture packet — the same chain the
    /// Kotlin hook layer drives.
    #[test]
    fn session_core_pcm_to_packets() {
        let mut pcm = [0i16; 960];
        for (i, s) in pcm.iter_mut().enumerate() {
            *s = ((i * 0x61) & 0xFFFF) as u16 as i16;
        }
        let handle = unsafe { session_new_core() };
        assert_ne!(handle, 0, "the session handle");

        let mut out = [0u8; 16];
        let n = unsafe { session_push_core(handle, &pcm, &mut out) };
        assert_eq!(n, 1, "one packet per completed slot");
        assert_eq!(out, WANT, "the vendor capture packet");

        // A partial slot stages (no packet yet), then completes.
        let (a, b) = pcm.split_at(500);
        let handle2 = unsafe { session_new_core() };
        assert_eq!(unsafe { session_push_core(handle2, a, &mut out) }, 0);
        assert_eq!(unsafe { session_push_core(handle2, b, &mut out) }, 1);
        assert_eq!(out, WANT);
        unsafe {
            session_free_core(handle);
            session_free_core(handle2);
            session_free_core(0); // the no-op
        }
        // The freed handle is gone: pushing through a null/zero handle
        // errors instead of crashing.
        assert_eq!(unsafe { session_push_core(0, &pcm, &mut out) }, -1);
    }

    /// The operating-point path through the JNI session core: the
    /// planted ramp (1920 s16 = 960 stereo frames = one 20 ms frame)
    /// encodes to a REAL multi-band packet — non-degenerate (> 16 B),
    /// WrPadding-marker terminated. The same chain the Kotlin hook
    /// layer drives on the device.
    #[test]
    fn session480_core_pcm_to_real_packet() {
        let mut pcm = [0i16; 1920];
        for (i, s) in pcm.iter_mut().enumerate() {
            *s = ((i * 0x61) & 0xFFFF) as u16 as i16;
        }
        let handle = unsafe { session480_new_core() };
        assert_ne!(handle, 0, "the session handle");

        let mut out = [0u8; 2048];
        // The partial frame stages (no bytes yet).
        let (a, b) = pcm.split_at(1000);
        assert_eq!(unsafe { session480_push_core(handle, a, &mut out) }, 0);
        let n = unsafe { session480_push_core(handle, b, &mut out) };
        assert!(n > 16, "the packet is non-degenerate: {n}");
        let n = n as usize;
        assert_eq!(out[1], 0x81, "the WrPadding marker");
        assert_eq!(out[n - 1], 0x80, "the cursor marker");

        // A null handle errors.
        assert_eq!(unsafe { session480_push_core(0, &pcm, &mut out) }, -1);
        unsafe {
            session480_free_core(handle);
            session480_free_core(0);
        }
    }
}
