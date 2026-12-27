//! Android JNI entry points for the aptXL encoder backend.
//!
//! The Kotlin side (`EncoderBridge.kt`) loads `libaptxforge_enc.so` and calls
//! the `external` methods below. JNI is the Android boundary proper: we export
//! the `Java_*` symbols directly from Rust with the `jni` crate instead of
//! layering a C++ JNI shim over a generic C ABI. (`crates/aptx-enc-ffi` remains
//! only for a native C++ hook layer that must call the encoder in-process; the
//! Java/Kotlin path never goes through it.)
//!
//! Surface (v1): probe/capabilities only; encode entry points are added here
//! when the encoder end-to-end path lands.

#![warn(missing_docs)]

use jni::EnvUnowned;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JString};
use jni::sys::jint;

/// The backend ABI version. Mirrors `aptx-enc-ffi`'s `ABI_VERSION`; bump on
/// any breaking change to the JNI surface (additive methods do not bump).
pub const ABI_VERSION: u32 = 1;

/// Capability bit 0 — the probe surface answered. Mirrors `CAP_PROBE`.
pub const CAP_PROBE: u32 = 1 << 0;

fn info_line() -> String {
    format!(
        "aptxforge-enc 0.1.0 (abi={ABI_VERSION}, caps=0x{CAP_PROBE:x}; JNI probe surface, encode entry pending)",
    )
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
    CAP_PROBE as jint
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_line_names_the_probe_surface() {
        let line = info_line();
        assert!(line.contains("aptxforge-enc 0.1.0"));
        assert!(line.contains("abi=1"));
        assert!(line.contains("caps=0x1"));
    }

    #[test]
    fn capabilities_advertise_probe_only() {
        assert_eq!(CAP_PROBE, 1);
        assert_eq!(ABI_VERSION, 1);
    }
}
