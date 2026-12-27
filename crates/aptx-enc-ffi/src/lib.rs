//! C-ABI boundary for the aptXL encoder backend.
//!
//! # Why this crate exists
//!
//! [`aptx_r3`] is the independent encoder reimplementation core and stays
//! `#![no_std]` + `#![forbid(unsafe_code)]` — that is a hard project
//! rule. A C ABI (for the Android JNI `.so` and the Linux host library)
//! inherently needs `unsafe`, so the boundary lives HERE instead: this
//! crate allows `unsafe` confined to the exported `extern "C"` functions
//! and re-exports nothing else raw. (This crate itself is std-enabled —
//! a cdylib needs the unwind runtime, and the JNI `.so` consumer expects
//! it; the no_std discipline stays with the encoder core.)
//!
//! # Surface (honest scope)
//!
//! v1 exposes the probe/capabilities surface only:
//!
//! - [`aptxforge_abi_version`] — the ABI version of this boundary.
//! - [`aptxforge_capabilities`] — a bitmask of what the backend can do.
//! - [`aptxforge_info`] — fills an [`AptxForgeInfo`] struct (size-checked,
//!   null-safe).
//!
//! The encoder itself is NOT yet callable through this ABI: the mirror's
//! end-to-end PCM→packet path is incomplete (payload residual open — see
//! `tools/qemu-oracle/README.md` rounds 16a/16b). The capability bits
//! below say exactly that; no bit claims an encode path that does not
//! exist yet. When the end-to-end path lands, a new capability bit +
//! entry points are added HERE without breaking this ABI (the
//! `size`-checked struct is the versioning mechanism).
//!
//! # Capability bits
//!
//! | bit | value | meaning |
//! |-----|-------|---------|
//! | 0 | `1` | PROBE — the bridge answers; the library loaded and is ABI-compatible |
//!
//! Bits 1.. are reserved for future surfaces (frame-process, packet
//! encode, codec enumeration). A caller must treat unknown bits as
//! "unknown", never as "supported".

#![warn(missing_docs)]

/// The ABI version of this boundary. Bump on any BREAKING change to the
/// exported functions/struct layout; additive changes (new fields at the
/// end, new capability bits) do NOT bump it.
pub const ABI_VERSION: u32 = 1;

/// Capability bit 0 — the probe surface answered.
pub const CAP_PROBE: u32 = 1 << 0;

/// The size-checked info struct. `size` MUST be set by the caller to
/// `size_of::<AptxForgeInfo>()` before calling [`aptxforge_info`]; a
/// smaller size makes the call fail with [`ERR_BAD_SIZE`] (forward
/// compatibility: an older caller against a newer library).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AptxForgeInfo {
    /// Caller-set: `core::mem::size_of::<AptxForgeInfo>()`.
    pub size: u32,
    /// The library's ABI version (mirrors [`aptxforge_abi_version`]).
    pub abi_version: u32,
    /// The library's capability bitmask (mirrors [`aptxforge_capabilities`]).
    pub capabilities: u32,
    /// The encoder kind wired into this build: 0 = none yet (the probe
    /// surface only). Non-zero values are assigned when an encode path
    /// lands (see the module docs).
    pub encoder_kind: u32,
    /// Reserved for future use; zero-filled.
    pub reserved: [u32; 4],
}

/// `aptxforge_info` failed: the caller's `size` is smaller than the
/// library's struct.
pub const ERR_BAD_SIZE: i32 = -1;

/// `aptxforge_info` failed: `out` was null.
pub const ERR_NULL: i32 = -2;

/// The library's ABI version (see [`ABI_VERSION`]).
#[unsafe(no_mangle)]
pub extern "C" fn aptxforge_abi_version() -> u32 {
    ABI_VERSION
}

/// The library's capability bitmask (see the module docs' bit table).
#[unsafe(no_mangle)]
pub extern "C" fn aptxforge_capabilities() -> u32 {
    CAP_PROBE
}

/// Fill `out` with the library's identity (size-checked, null-safe).
///
/// Returns 0 on success, [`ERR_BAD_SIZE`] when `(*out).size` is smaller
/// than this library's struct, [`ERR_NULL`] when `out` is null. On any
/// error nothing is written.
///
/// # Safety
///
/// `out` must be null or aligned and valid for writes of
/// `min((*out).size, size_of::<AptxForgeInfo>())` bytes... precisely:
/// the function reads `(*out).size` (4 bytes) and, when it is at least
/// `size_of::<AptxForgeInfo>()`, writes the full struct. Callers should
/// therefore pass a pointer to a struct whose `size` field is already
/// initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aptxforge_info(out: *mut AptxForgeInfo) -> i32 {
    if out.is_null() {
        return ERR_NULL;
    }
    // SAFETY: the caller guarantees `out` is valid for at least the
    // first 4 bytes (the contract above); a smaller caller struct still
    // carries the size field at offset 0.
    let caller_size = unsafe { (*out).size };
    let lib_size = core::mem::size_of::<AptxForgeInfo>() as u32;
    if caller_size < lib_size {
        return ERR_BAD_SIZE;
    }
    let info = AptxForgeInfo {
        size: lib_size,
        abi_version: ABI_VERSION,
        capabilities: CAP_PROBE,
        encoder_kind: 0,
        reserved: [0; 4],
    };
    // SAFETY: caller_size >= lib_size guarantees the write fits.
    unsafe { out.write(info) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_is_one() {
        assert_eq!(aptxforge_abi_version(), 1);
        assert_eq!(aptxforge_abi_version(), ABI_VERSION);
    }

    #[test]
    fn capabilities_advertise_probe_only() {
        let caps = aptxforge_capabilities();
        assert_eq!(caps, CAP_PROBE);
        // The honest-scope assertion: no encode-path bit is set.
        assert_eq!(caps & !(CAP_PROBE), 0, "no encode bits yet");
    }

    #[test]
    fn info_fills_the_struct() {
        let mut info = AptxForgeInfo {
            size: core::mem::size_of::<AptxForgeInfo>() as u32,
            abi_version: 0xdead,
            capabilities: 0xdead,
            encoder_kind: 0xdead,
            reserved: [0xdead; 4],
        };
        let rc = unsafe { aptxforge_info(&mut info) };
        assert_eq!(rc, 0);
        assert_eq!(info.size, core::mem::size_of::<AptxForgeInfo>() as u32);
        assert_eq!(info.abi_version, ABI_VERSION);
        assert_eq!(info.capabilities, CAP_PROBE);
        assert_eq!(info.encoder_kind, 0);
        assert_eq!(info.reserved, [0; 4]);
    }

    #[test]
    fn info_rejects_null() {
        let rc = unsafe { aptxforge_info(core::ptr::null_mut()) };
        assert_eq!(rc, ERR_NULL);
    }

    #[test]
    fn info_rejects_small_caller_struct() {
        // A forward-compat caller: its struct is smaller (size field
        // set to a short prefix). The library must refuse, not write.
        #[repr(C)]
        struct OldInfo {
            size: u32,
            abi_version: u32,
        }
        let mut old = OldInfo {
            size: core::mem::size_of::<OldInfo>() as u32,
            abi_version: 0,
        };
        let rc = unsafe { aptxforge_info(core::ptr::addr_of_mut!(old).cast()) };
        assert_eq!(rc, ERR_BAD_SIZE);
        assert_eq!(old.abi_version, 0, "nothing written on refusal");
    }

    #[test]
    fn aptx_r3_links_through_the_boundary() {
        // The boundary crate depends on the encoder core; prove the
        // dependency is real by naming one core type through it.
        let name = core::any::type_name::<aptx_r3::BitBuffer>();
        assert!(name.contains("BitBuffer"));
    }
}
