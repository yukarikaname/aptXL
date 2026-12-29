//! The plugin build: the C half (the vendored `media-codecs.c`
//! skeleton with `-DCODEC_PLUGIN` + our `codec_aptx_r3.c`) compiles
//! into a static archive that links into the cdylib. Linux only —
//! the macOS/CI builds skip it entirely (the crate is an empty rlib
//! there; the plugin only ever loads on a PipeWire host).
//!
//! No `cc` crate: the workspace keeps its zero-external-dependency
//! posture, so the compiler runs through `std::process::Command`.
//! Headers come from `pkg-config spa-0.2` (Fedora: `pipewire-devel`),
//! falling back to the standard include dirs. `libbluetooth`
//! (`bluez-libs-devel`) provides the `htobs`/`htobl` the vendored
//! `media-codecs.c` LTV writer uses.

use std::process::{Command, exit};

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        println!("cargo:rerun-if-changed=build.rs");
        return;
    }

    println!("cargo:rerun-if-changed=vendor/media-codecs.c");
    println!("cargo:rerun-if-changed=vendor/media-codecs.h");
    println!("cargo:rerun-if-changed=src/codec_aptx_r3.c");

    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");

    // The spa include flags (pkg-config first, standard dirs as the
    // fallback — Fedora puts them under /usr/include unconditionally).
    let mut includes = Vec::new();
    for pc in ["spa-0.2", "pipewire-0.3"] {
        let Ok(o) = Command::new("pkg-config").args(["--cflags", pc]).output() else {
            continue;
        };
        if !o.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&o.stdout);
        includes.extend(
            text.split_whitespace()
                .filter(|a| a.starts_with('-'))
                .map(String::from),
        );
        break;
    }
    if includes.is_empty() {
        includes.push("-I/usr/include/spa-0.2".into());
        includes.push("-I/usr/include/pipewire-0.3".into());
    }

    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let mut objects = Vec::new();
    for src in ["vendor/media-codecs.c", "src/codec_aptx_r3.c"] {
        let obj = format!("{out}/{}", src.replace('/', "_").replace(".c", ".o"));
        let mut cmd = Command::new(&cc);
        cmd.args([
            "-c",
            "-O2",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-Wno-unused-parameter",
        ])
        .args(["-DCODEC_PLUGIN"])
        .arg(format!("-I{manifest}/vendor"))
        .args(&includes)
        .arg(format!("{manifest}/{src}"))
        .arg("-o")
        .arg(&obj);
        // The rustc cdylib link passes a generated --version-script
        // (the export whitelist — found via a fake-cc trace on
        // nightly-2026-12-22): C symbols outside it are demoted to
        // local and dlsym never sees them. The plugin entry is
        // therefore renamed here and re-exported by the Rust
        // forwarder in src/lib.rs (#[no_mangle] exports DO make the
        // whitelist).
        if src.ends_with("media-codecs.c") {
            cmd.arg("-Dspa_handle_factory_enum=r3_codec_plugin_enum");
        }
        match cmd.status() {
            Ok(s) if s.success() => objects.push(obj),
            _ => exit(1),
        }
    }

    // The objects go in as DIRECT link args, not an archive: the
    // plugin's entry (spa_handle_factory_enum) is resolved by dlsym
    // at runtime, so nothing references the C objects at link time and
    // a static archive's members would all be dropped.
    for obj in &objects {
        println!("cargo:rustc-link-arg={obj}");
    }
    // The vendored LTV writer's htobs/htobl (bluez-libs).
    println!("cargo:rustc-link-lib=bluetooth");
}
