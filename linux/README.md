# Linux side

Goal: aptX Adaptive/Lossless output on Linux with **stock BlueZ + PipeWire**,
no USB dongle.

## Status: our encoder IS the Linux path

There is no maintained external Linux aptX Adaptive encoder to integrate:
independent ports appear and disappear without vendor-bit-exact validation
(checked 2026-12-27).

This repo's `crates/aptx-r3` is the Linux encoder:

- the **v3 encoder family** (`libaptXAdaptiveEnc3.so` lineage) covers
  Adaptive-HQ / Adaptive / **Lossless** on current QTI silicon — the same
  mirror that is vendor-bit-exact under QEMU (see `docs/ARCHITECTURE.md` §5
  and `tools/qemu-oracle/README.md`);
- pure Rust, `no_std`, allocation-free ⇒ trivially native on x86_64/aarch64
  Linux; no NDK/vendor-binary drama;
- **native verification is green**: Fedora 45 x86_64, 122/122 tests inside a
  distrobox `dev` container on the owner's Linux machine (2026-12-27).

## Verify natively

```sh
./linux/verify-native.sh        # bare Linux, or inside any container
```

The script runs the same gates as CI: `cargo fmt --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo test
--release --workspace`. Proven recipe (owner's machine): Fedora 45 host →
`distrobox enter dev` → script.

## Next steps (productization)

1. **FFI encode wiring** — `crates/aptx-enc-ffi` currently exposes
   `abi_version`/`capabilities`; the encode entry points (frame in →
   A2DP payload out) land here, then the `.so` is shared by every consumer
   (Android JNI shim, Linux PipeWire plugin, CLI tools).
2. **PipeWire spa plugin** — a codec plugin wrapping the FFI backend
   (BlueZ D-Bus for codec negotiation; standard PipeWire spa codec-plugin
   shape).
3. **Real-time check** — `aptx-bench scale` runs the process path at
   n=8..64; `aptx-bench simd` compares the portable-SIMD kernels
   (`crates/aptx-simd`, `std::simd`, pinned nightly in
   `rust-toolchain.toml`, integer-only so bit-exact by construction)
   against their scalar references. `grice_setup` already uses the SIMD
   fold/sum kernels; profiling the quantize/pipeline hot loops is ongoing.

## Why not wrap the vendor `.so` directly on Linux

`libaptXAdaptiveEnc3.so` is **Hexagon DSP code** (EM_QDSP6) — it does not
execute on x86/ARM hosts. Only the numeric tables are host-portable, and our
mirror needs no vendor binary at runtime: every table is caller-injected or
reconstructed from the verified decode (owner rule: never commit vendor
material).
