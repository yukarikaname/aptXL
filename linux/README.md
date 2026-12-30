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
- **native verification is green**: Fedora 45 x86_64, inside a distrobox
  `dev` container on the owner's Linux machine — 2026-12-27 (122/122) and
  again 2026-12-29 with the round-18/19 additions (151 aptx-r3 + 3
  aptx-pwcodec + the rest, all suites green; `process` bench 675 ns/op).
  Note: the container needs the pinned toolchain installed once
  (`rustup toolchain install nightly-2026-12-22 --profile minimal
  --component rustfmt --component clippy` — the multi-component shorthand
  is rejected by current rustup).

## Verify natively

```sh
./linux/verify-native.sh        # bare Linux, or inside any container
```

The script runs the same gates as CI: `cargo fmt --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo test
--release --workspace`. Proven recipe (owner's machine): Fedora 45 host →
`distrobox enter dev` → script.

## Next steps (productization)

1. **Rust encode API** — LANDED, COMPLETE (rounds 18/19): the full
   frame chain is vendor-exact and seedless (`framing::framer_begain`
   short + overlap routes, the Wr2Pkt roll, the park, the carry
   chain), the productized executor is
   `aptx_r3::encoder::SteadyFrameEncoder::run_frame` (frame in → A2DP
   payload out), and the quantize front is COMPUTED
   (`aptx_r3::front::QuantFront::run_frame`: ring slot → pump →
   Process → code write-back — the round-19 entry bracket closed the
   CWBuf FIFO bookkeeping). The full PCM→A2DP chain runs seedless in
   `encoder::tests::steady_encoder_pcm_front_to_packets` (planted
   PCM → packets, byte-exact vs the capture). Linux consumes that
   Rust API directly — no C ABI / FFI on this side. Android's Kotlin
   bridge calls the same Rust core through `crates/aptx-android-jni`
   (Rust `jni` crate exports); the C-ABI crate `crates/aptx-enc-ffi`
   is reserved only for a native C++ hook layer that must call the
   encoder in-process.
2. **PipeWire integration (Rust)** — the codec session LANDED:
   `crates/aptx-pwcodec` (`CodecSession::push`: s16 stereo in →
   16-byte A2DP packets out, slot staging + countdown ledger;
   steady-window attach documented). The spa shim ABI investigation
   LANDED (2026-12-29, pinned to PipeWire 1.6.12 — entry symbol,
   interface version 16, caps structs, the upstream libfreeaptx-based
   `a2dp-codec-aptx.c` as the structural reference): see
   `linux/pipewire/README.md`. The remaining items: (a) the
   real-audio oracle round (the vendor `.so` driven through the full
   producer call pattern — the packetization mapping to RTP-framed
   packets can only be validated against real adaptive frames), then
   (b) the shim itself + the script install shape.
3. **Real-time check** — `aptx-bench scale` runs the process path at
   n=8..64; `aptx-bench simd` compares the portable-SIMD kernels
   (`crates/aptx-simd`, `std::simd`, pinned nightly in
   `rust-toolchain.toml`, integer-only so bit-exact by construction)
   against their scalar references. `grice_setup` already uses the SIMD
   fold/sum kernels; profiling the quantize/pipeline hot loops is ongoing.

## 2026-12-30 — the product chain emits real packets on Linux

The operating-point product chain landed and deployed on itx (Fedora 45,
PipeWire 1.6.12 user services):

- `aptx-pwcodec` grew `CodecSession480` (session480.rs): s16 staging →
  `Op480Front` (two-call, FT 0x11→0x10, strategies 1/2 mirror) →
  `Op480Packetizer` (Begain → WBA drive → Wr2Pkt → park → field-write
  drive → Wr2Pkt) → the variable-length packet queue;
  `placeholder_tables()` the algorithmic stand-in (the repo rule keeps
  the vendor-exact nu_dq arrays caller-injected);
- `aptx-pw-plugin` switched its backend to `CodecSession480`
  (BLOCK_SIZE 5760 = 960 stereo S24 frames; the interval 20 ms);
- itx verification: the release plugin build (distrobox), the user-spa
  install, and the WirePlumber reload — the new process (stable) maps
  `libspa-codec-bluez5-aptx.so` with all five exports
  (`aptx_r3_*` + `spa_handle_factory_enum`); the native `cargo test`
  run in the container passes the three session480 chain tests
  (non-degenerate packet, markers, determinism) alongside the
  degenerate-route fixtures;
- the old process's shutdown SEGV coincided with the .so file
  replacement (the timestamp match) — the new process loads clean.

**Update (later 2026-12-30)** — the byte-exact code row landed and the
deployment refreshed:

- **phase-4 resolved**: the op point takes the DELTA path (C+0x21b8
  bits 1,2 — the phase-3 first R3Q never fires; the block-count
  capture shows r31=0x89e8 ×2 + 0x854c ×1, never 0x8868). The
  phase-4 second R3Q runs on the fresh phase-0a state → the
  `steady_op480_witness_real_tables` code row `[0, 1×7]` is
  **byte-exact vs the vendor** (the equality assertion restored). Two
  witness bugs fixed en route (the ramp constant was 256× too large;
  the clear-path assumption).
- **the real tables are extracted** (`.scratch/tables/`, gitignored —
  `tools/extract_tables/`): `nu_dq{2..9}bit16` (i32-pair view),
  `nu_q{2..9}incr16`, `nu_logTable` — the B=2 set drives the witness.
- **itx redeployed** with the latest product code (the packetize
  park-carry / gate=1 / c29fc refinements): the release build, the
  user-spa install, the WirePlumber reload — the process (stable) maps
  the fresh `libspa-codec-bluez5-aptx.so` with all exports.
- **Android: the device self-test PASSES** on the real Pixel 7 Pro
  (cheetah) — `SELFTEST_PASS`, caps=0x7, the degenerate 16-byte vendor
  packet (byte-exact) AND the op480 real-frame path (an 850-byte
  multi-band packet).

Remaining: the packet PAYLOAD byte-exactness (the commit-block wb_src
staging — the cwbuf-head pairs; a deep-RE item distinct from the
code row), the audible verification (hardware-blocked: no Adaptive
headset), and the cross-frame carry capture (the per-frame park is
provisional).

## Why not wrap the vendor `.so` directly on Linux

`libaptXAdaptiveEnc3.so` is **Hexagon DSP code** (EM_QDSP6) — it does not
execute on x86/ARM hosts. Only the numeric tables are host-portable, and our
mirror needs no vendor binary at runtime: every table is caller-injected or
reconstructed from the verified decode (owner rule: never commit vendor
material).
