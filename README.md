# aptXL

Independent reimplementation of Qualcomm's **aptX Adaptive** and **aptX
Lossless (R3)** encoder in Rust, with Bluetooth stack integration for
**Linux** and **Android**.

The encoder is a `no_std`, allocation-free mirror of the vendor v3 encoder
family, derived from instruction-level analysis of the vendor libraries and
proven **bit-exact against them under QEMU**. This is not a clean-room
implementation: it is an independent reimplementation based on reverse
engineering. No proprietary binaries or tables are distributed — ever;
numeric tables are caller-injected.

## Status

| Component | State |
|---|---|
| `crates/aptx-r3` — encoder core | **payload bit-exact vs vendor** (full readback parity); frame chain COMPLETE — Begain (short + overlap routes), Wr2Pkt roll, park, carry chain all vendor-exact; `SteadyFrameEncoder::run_frame` executes cross-frame capture streams seedless; the quantize front is COMPUTED (`front::QuantFront`: ring slot → pump → Process → code write-back) — full PCM→A2DP chain test byte-exact (151+ tests) |
| `crates/aptx-pwcodec` — codec session | `CodecSession::push`: s16 stereo in → 16-byte A2DP packets out (slot staging + countdown ledger); the product-facing API over the core |
| `crates/aptx-pw-plugin` — PipeWire spa shim | the bluez5 codec plugin (vendored 1.6.12 skeleton + owner/alias entries on the borrowed aptX ids) — **built, installed and LOADED by stock WirePlumber** on Fedora 45 (process-maps proof); v2: passthrough dlopen + real-audio packetization pending |
| `crates/aptx-android-jni` — Rust JNI backend | `libaptxforge_enc.so` (Kotlin ↔ Rust via `jni` crate, no C++ shim); probe + **encode session surface** (`sessionNew/sessionFree/sessionPush`) — **on-device self-test PASS on the Pixel 7 Pro** (vendor capture packet byte-exact through the real JNI path) |
| `crates/aptx-enc-ffi` — C-ABI boundary | native C++ hook-layer boundary (`aptxforge_*`); probe/capabilities surface, encode wiring next |
| `crates/aptx-simd` — portable-SIMD kernels | `fold_i32` / `block_sums_u64` / `sum_folded_u64` wired into `grice_setup`; bit-exact vs scalar, `no_std`, no `unsafe` |
| `crates/aptx-bench` — benchmark harness | true-seed baseline + `simd` mode (scalar vs SIMD comparison) |
| Android — LSPosed module APK | builds (arm64-v8a + x86_64 native libs, `libxposed/api` 102); Java-layer gate hooks validated on-device (alioth, 3/3, aptX-adaptive priority 9001); encoder on-device self-test PASS (cheetah); hook-layer audio-path wiring + audible output pending |
| Linux — native verification | green (Fedora 45 x86_64, distrobox); real-audio oracle round in flight (E2: the S24 re-plant broke the degenerate wall; the COMP-scale sweep produced real multi-band payloads on the CMFB route — its analysis stage is the next mirror target) |
| CI / releases | GitHub Actions (fmt, clippy `-D warnings`, tests, cross-builds); tag-triggered immutable-safe releases |

## Platform targets

| Platform | aptX Adaptive | aptX Lossless | Mechanism |
|---|---|---|---|
| **Linux** | 🎯 our encoder (bit-exact) | 🎯 same track | pure-Rust `aptx-r3` integration + PipeWire; stock BlueZ |
| **Android** | 🎯 one CPU encoder + one pattern-scanned AOSP Fluoride codec-table hook; QTI gate map traced on alioth (hook pending device session), Exynos/MTK unverified (no device yet) | 🎯 same encoder track | LSPosed module; a small vendor-stack adapter (e.g. QTI offload gate) only where a fork actually diverges |

## Layout

| Path | What it is |
|---|---|
| [`crates/aptx-r3/`](crates/aptx-r3) | the encoder: bit writer, Exp-Golomb/Rice, R3 quantizer, entropy search, GRice composer, framing (no vendor tables committed) |
| [`crates/aptx-simd/`](crates/aptx-simd) | portable-SIMD integer kernels (`std::simd`, nightly-only; toolchain pinned in `rust-toolchain.toml`) |
| [`crates/aptx-android-jni/`](crates/aptx-android-jni) | Android JNI entry points exported directly from Rust (`Java_..._EncoderBridge_*` owning `libaptxforge_enc.so`); no C ABI / C++ shim on the Kotlin path |
| [`crates/aptx-enc-ffi/`](crates/aptx-enc-ffi) | C-ABI boundary (`aptxforge_*`) for a native C++ hook layer; Linux does not use it |
| [`crates/aptx-bench/`](crates/aptx-bench) | benchmark harness (dev tool) |
| [`android/`](android/README.md) | single LSPosed module APK: build recipe, per-OEM hook-target research plan, on-device field maps |
| [`linux/`](linux/README.md) | native verification + PipeWire plugin plan |
| [`tools/`](tools/qemu-oracle/README.md) | the QEMU vendor-oracle + probe validators (evidence harness; findings ledger inside) |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | full design + the instruction-level decode chain of the v3 encoder |

## Build & test

The toolchain is pinned to a dated nightly in `rust-toolchain.toml` (the
`portable_simd` feature used by `aptx-simd` is nightly-only; CI mirrors the
same channel).

```sh
cargo test --release --workspace        # 150+ tests, host
./linux/verify-native.sh                # fmt + clippy(-D warnings) + tests (Linux/containers)
./android/scripts/build-encoder.sh      # aarch64 Android .so (NDK)
ANDROID_ABI=x86_64 ./android/scripts/build-encoder.sh
cd android && ./gradlew :app:assembleDebug   # module APK
./android/scripts/selftest-device.sh    # on-device encoder self-test (adb)
```

## Vendor material policy

The encoder consumes numeric tables (filterbank coefficients, quantiser logs,
bit-allocation tables) that exist only inside Qualcomm's proprietary
libraries. Rules: tables are **caller-injected at runtime or extracted from a
user-supplied copy** of their own device library under SHA-256 gates; nothing
proprietary is committed to this repository; vendor libraries are used solely
as reverse-engineering evidence.

## License

**MIT** for this repository's code (see `LICENSE`). Third-party components:

- **libxposed/api** — Apache-2.0; build-time `compileOnly` dependency for the
  module APK (supplied by the Xposed framework at runtime, not bundled).
- **Magisk / KernelSU / LSPosed** — GPL-3.0 (or Apache-2.0 for KernelSU);
  device-side prerequisites owned and installed by the user. They are not
  distributed here and no code from them is copied into this repository.

No source code from external projects is copied into this repository; external
projects are referenced only as mechanism or format documentation.
