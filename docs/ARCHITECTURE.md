# Architecture

How aptXL delivers aptX Adaptive (today) and aptX Lossless/ULL
(research track) on Linux and Android.

Evidence tags used below: **[dwarf]**/**[qdsp6]** = vendor-artifact
analysis (Kalimba DWARF, Hexagon symbol tables); **[qemu]** = verified
under the QEMU oracle; **[verified]** = vendor-probe-locked; **[analysis]**
= static analysis; **[gap]** = not established — do not invent constants.

## 1. The codec problem, stated precisely

aptX Adaptive is a Qualcomm proprietary codec. Three distinct pieces are
needed to *use* it on a device:

1. **Negotiation** — the A2DP/AVDTP service-capability bytes, vendor/codec
   IDs, and selection logic. Documented from ADK 6.4 `apps/libs/a2dp/*`;
   values are listed in §3.3 and `android/README.md`. **No open problem.**
2. **Encoder body** — QMF analysis-synthesis filterbank, psychoacoustic bit
   allocation, ESCO packing, arithmetic coding. Proprietary. Two artifacts
   exist: the Kalimba DSP object (`aptXAdaptiveEncode.po`, [dwarf]) and the
   Hexagon DSP library (`libaptXAdaptiveEnc.so`, [qdsp6]).
   This repo's `crates/aptx-r3` is the independent reimplementation, derived
   from instruction-level analysis of the vendor libraries
   (`libaptXAdaptiveEnc.so` / `libaptXAdaptiveEnc3.so`) and validated
   bit-exact against them under QEMU ([qemu]); numeric tables are
   caller-injected under SHA-256 gates.
3. **Stack integration** — getting the OS Bluetooth stack to *offer and run*
   the codec. This is the per-platform work below.

aptX Lossless (a.k.a. ULL, `APTX_PROFILE_ULL = 0x06` [dwarf]) is piece 2 for
a *different, newer* codec: the v3/QDSP6-R3 encoder (`aptX3Encode_*` API,
`g_aSelectConfig_ULL` / `g_aSelectConfig_Lossless_48` tables [qdsp6]).
`crates/aptx-r3` covers this v3 lineage as well: payload bit-exact against
the vendor encoder (122/122 tests), with packet framing and double-buffer
roll still in progress (§5).

## 2. Linux path

**Approach: one encoder, native on Linux.** `crates/aptx-r3` is the Linux
encoder too — pure Rust, `no_std`, allocation-free, so it builds for
x86_64/aarch64 hosts with no vendor binary at runtime.

Productization path (see `linux/README.md`):

- Linux consumes `crates/aptx-r3` directly as a Rust library — no C ABI /
  FFI layer on this side (`crates/aptx-enc-ffi` is only for a native C++
  hook layer on Android).
- PipeWire integration — Rust code using `aptx-r3` directly; stock BlueZ
  for codec negotiation; adaptive bitrate driven by PipeWire backlog (R1
  levels: 318/364/427 kbps at 16/14/12 ms; LL 265 kbps).
- Numeric tables: caller-injected from a user-supplied vendor library
  (Snapdragon `dsp` partition or full OTA), checksum-gated extraction.

**Why not wrap Qualcomm's `.so` on Linux instead:** the vendor library is
Hexagon (EM_QDSP6) code — it cannot run on an x86/ARM host without a Hexagon
emulator; only the *tables* are host-portable, and our mirror needs no vendor
binary at runtime.

## 3. Android path

### 3.1 Device classes

| Class | Vendor stack state | Strategy |
|---|---|---|
| Snapdragon (QTI SoC) | QTI BT stack present; aptX Adaptive often compiled but gated (Samsung: `isSupportedCodecSs` hardcodes false for aptX HD; Seh HAL rejects codec type 9) | Un-gate + point at our encoder, or use vendor encoder where already present |
| Exynos / MTK | **No QTI encoder binary on device.** Samsung Exynos phones gate via their own stack; MTK via MTK stack | Our aarch64 encoder + hook (capability injection AND encoder supply — both on us) |

### 3.3 aptXL design

```
┌────────────────────────── Android app/device ──────────────────────────┐
│ LSPosed module (Kotlin) │
│ ├─ hook table per OEM/build (scanned, not hardcoded — runtime │
│ │ instruction-pattern scan; offsets move per firmware build) │
│ ├─ codec-table override: advertise aptX Adaptive vendor capability │
│ │ (19-octet service capability; see negotiation values below) │
│ └─ encoder callback → JNI │
│ │ │
│ ▼ │
│ libaptxforge_enc.so (aarch64 / x86_64) │
│ └─ crates/aptx-android-jni (Rust jni) + crates/aptx-r3 (no_std) │
│ + tables injected from user-supplied vendor.so (never committed) │
└────────────────────────────────────────────────────────────────────────┘
```

- **Encoder backend decision:** the Kotlin side calls JNI symbols exported
  directly from Rust by `crates/aptx-android-jni` (the `jni` crate,
  `Java_..._EncoderBridge_*`), which calls `crates/aptx-r3` directly — no
  generic C-ABI crate or C++ JNI shim in between. `crates/aptx-enc-ffi`
  remains only as the boundary for a native C++ hook layer that must invoke
  the encoder in-process. Pure Rust with an allocation-free core ⇒ builds
  for Android arm64-v8a / x86_64 via `android/scripts/build-encoder.sh`.
- **Hook targets per OEM** (research plan, `android/README.md`):
  Samsung `libbluetooth_jni.so` (Exynos *and* Snapdragon — the gate is
  software for Exynos-era stacks), QTI `libbluetooth_qti.so` (Snapdragon
  reference; field map in `android/README.md`), MTK `libbluetooth.so`
  (unknown — needs a device + IDA/objdump session).
- **Negotiation values** (ADK 6.4 `apps/libs/a2dp/*`): 19-octet service
  capability, QTI vendor `0xD7000000` / codec `0xAD00` (aptX Adaptive),
  `0x0200` (aptX LL), 668-octet coded packets, first-match-wins selection,
  Q2Q-bit inversion. Apple-style blobs in the wild use first-octet company
  IDs — both wire shapes are documented in the negotiation notes.

### 3.4 Deliverable shape: one LSPosed module APK

The artifact is a **single LSPosed module APK** (APK-internal
`META-INF/xposed/module.prop` + `java_init.list`, hooks + encoder JNI `.so`
bundled inside, enabled in LSPosed Manager scoped to `com.android.bluetooth`).
**No Magisk module is shipped** — Magisk/KernelSU + LSPosed on the device are
user-environment prerequisites, not our artifact. Temporary-root research
flows (like Shizuka's DFRoot+KernelSU validation) are the
safe testing path before any persistent install.

## 4. Numeric tables & vendor libraries

Following exactly:

- Source: `adb pull /vendor/dsp/adsp/libaptXAdaptiveEnc.so` (Snapdragon,
 aptX Adaptive capable) or the `dsp` partition of a full OTA `payload.bin`.
- Known-good identity: OnePlus 15 (CPH2749) OTA build, whole-file SHA-256
 `1ac88157…f0c9`, 271424 bytes; section-level identity for `.text`/`.rodata`/
 `.data.rel.ro`/`.data` survives `--strip-all`.
- Every table located by `.dynsym` symbol with expected `st_size`; per-table
 SHA-256 of canonical form must match; anything else rejected.
- **Key provenance fact for our Kalimba RE:** the QMF coefficients our
 `aptXAdaptiveEncode.po` references as externals (`$anInnerCoeffs_32`,
 `$anOuterCoeffs_32`) are exported symbols of this very Hexagon library
 (`anOuterCoeffs_32` st_size 64, `anInnerCoeffs_32` st_size 64, plus 24-bit
 variants). The "coefficients live in a
 third component not on disk" gap is closed for the Hexagon lineage: the
 values are extractable, checksum-gated, from a user-supplied vendor file.
- **`libaptXAdaptiveEnc3.so` (R3/Lossless) status:** the extraction spec
 still lacks the 4-band filterbank, predictor taps, max-bits tables and
 per-channel-config offsets, and our independent extractor matches only
 19 of 75 v2 table hashes (§5). The "missing" quantiser tables are not
 actually new constants: v3 `nu_dq{B}bit16` is exactly v2's table scaled
 left by 8 (`v3 == v2 << 8`, B=2.9), and v3 `nu_q{B}incr16` is
 byte-identical to v2. Lossless table recovery for the genuinely new
 tables is open research (§5).

## 5. Lossless / ULL research track

State of the art:

- Profile/API surface known: `APTX_PROFILE_ULL = 0x06` [dwarf];
 `aptX3Encode_*` family + `aptX3Init`, `g_aSelectConfig_ULL`,
 `g_aSelectConfig_Lossless_48`, `aptX3Encode_SetBER/ForceResync/
 GetOverLap/BitPoolAdjust/GetVersion` [qdsp6 v3 symbols].
- Codec body: implemented in `crates/aptx-r3` (decode complete; encoder
  payload bit-exact vs `libaptXAdaptiveEnc3.so` under QEMU). Packet framing
  and double-buffer roll are the remaining gaps (§5.3).
- Candidate vector sources (not yet exercised): a Snapdragon Sound phone's
  R3 encoder output captured via `btmon`/snoop while playing Lossless-
  certified content; comparison against `libaptXAdaptiveEnc3.so` behavior on
  -device.
- Interim deliverable: the ULL profile/API model + negotiation values
  (§3.3, `android/README.md`) plus the `crates/aptx-r3` bitstream.

### 5.1 First-pass decode of `libaptXAdaptiveEnc3.so` (2026-12-21)

Evidence tier: **[qdsp6-v3]** = instruction-level analysis of the
89,216-byte Hexagon ELF (SHA-256 `72334a9d…5d0b`, build string
`APTX.ADAPTIVE.3.0-00001-SPF-HEX-V66-SDK-4-2-0-C8.CLHDADVO.BIN-9`),
cross-checked against the independent table extractor; **[gap]** = open.
Analysis dumps stay gitignored and no vendor tables are committed.

- **Table inventory [qdsp6-v3]:** `g_FrameTypeMap` is 8 × 8-byte records
 `{u8 frameType; u8 mode; u16; u16; u8 maxBer; u8}` with frame types
 6, 7, 16 (0x10) and 17 (0x11). The selector arrays are `ULL` (2 ids),
 `lowLatency` (3), `lowPower` (1), `HighQuality_48` (6) and
 `Lossless_48` (1). The 8-band max-bits tables are two identical 8-byte
 halves (`96k_{Max,700,600,500,420,240}` plus local
 `{250,320,370,420,520}`). `nu_logTable` is a 32-entry Q22 geometric
 table (0x400000.0x7d4000, ≈×1.0219/step). `g_FixedO1.O4` are the
 order 1–4 fixed predictor taps (Q29). `g_axPackerCfg0ComposerTable` is
 17 × 12-byte records `{u32 huffTable; u8 shift; u8 extraBits; u16
 escMask; u8 idxMask; u8; u16}` over the 2-bit Ecstasy/HL2 tables,
 the 3-bit Llevame table and the 4-bit Mindwarp table (with escape
 extensions 1.12). The 8-band bit-alloc slot map alternates
 `HuffBitAlloc_0_1` / `HuffBitAlloc_2_3`. `cmfbAnlysFilterCoeffsLUT`
 points at the v2-validated 256/128-tap CMFB prototypes.
- **Config / profile selection [qdsp6-v3]:**
 `encodeConfigCtrl_SelectConfig` maps `ctrl[0]` 0/3/5 → HighQuality_48
 (sets `ctrl[0]=3`), 1 → lowPower, 2 → lowLatency, 6 → ULL,
 7 → Lossless_48, 4 → failure; it tests `mask[0] & mask[1]` and an
 optional `maxBer` match from `ctrl[12]`, with a `mask[0]`-only fallback.
 `aptX3Encode_SetBER` clamps BER to 5 and reconfigures compressor +
 framer. `aptX3Encode_SetProfileMode` maps profile 2 → FT6, 3 → FT7,
 6 → FT0x11, 7 → FT0x10 and rejects the rest. `AxFramerSetCfg` maps
 FT6/FT7 modes to framer kinds 4/5/6 and 7/8/9, FT0x10 → kind 10,
 FT0x11 → kind 11.
- **R3 quantizer [qdsp6-v3]:** `AxR3Quantizer_Setup(ctx, B)` selects
 `nu_dq{B}bit16`/`nu_q{B}incr16` for B=2.9 with delta-log ceiling
 `((24-B)<<8)|0xff`; for B>9 it reuses the B=9 tables with shift
 `B-9` and frac mask `(1<<(B-9))-1`. `AxR3Quantizer_Run` binary-searches
 dq against `|x|<<19` (plus `B-9` extra bisections against
 `|x|<<20`), returns `code ^ sign(x)`, reconstructs the clamped
 residual for the DPCM feedback loop, and updates `L` with
 `((incr16[k+1]<<23) + L*0x7f6c00) >> 22` clamped to the ceiling;
 scale is `nu_logTable[(L>>3)&0x1f] >> (24-B-(L>>8))`.
 `DeltaWarmup`/`DeltaUpdate` initialise and decay `L` per band.
- **Block loop / strategies [qdsp6-v3]:** `AxBlockR3Q` is the per-band
 DPCM loop: 64-bit predictor MAC → convergent round → residual → Run →
 scale-factor stats and code/reconstruction queues. `axBlock_R3_LPC`
 owns 0xd4-byte band descriptors, copies the 0x50-byte predictor, picks
 warmup vs update, runs 4-sample sub-blocks and derives per-block scale
 codes. `AxCompressor_RunQuantStrategy` dispatches ids 1.9: 1/2 FIX
 order 1/2, 3 fixed-coef LPC, 4/5 autocorrelation LPC, 6 TRUK,
 7 TRUK_Fix, 8 TRUK_LPC, 9 autocorrelation LPC + TRUK_LPC.
- **Entropy / framer [qdsp6-v3]:** Huffman composer (`TID0`) does table
 setup + bit allocation + chunk-size field + predictor info + per-band
 Huffman with escape fields; frame types 0x10/0x11 use the GRice path
 (`GRiceSetup`/`EntropySearch` → chunk payload size → chunk-size code →
 predictor info → `GRiceWrite`). `AxWriteOverlapLen` encodes overlap
 length but has **no callers** in this library (dead code — every
 reference is an internal self-jump; §5.3); `AxCompressorChunkThresholdUpdate`
 computes rounded chunk thresholds and packet payload counts.

### 5.2 Second-pass decode — Lossless single-band path, entropy and framing (2026-12-21)

Same evidence tier **[qdsp6]**.

- **Lossless is single-band [qdsp6]:** frame types 0x10/0x11 make
 `AxCompressorSetCfg` set `comp[0]=1`, `comp[4]=1` (one band) and the
 extended flag `comp[0x2968]=0x100`; `AxCompressorRun` then feeds input
 samples straight into the compressor (`<<6` Q6 scale) instead of
 running the 8-band CMFB analysis filter used by FT6/7. Adaptive
 (FT6/7) keeps 8 bands and the CMFB filterbank.
- **Exp-Golomb / Rice primitives [qdsp6]:** `AxWriteUExGR` is unsigned
 order-0 Exp-Golomb (`L` zeros, `1`, `L` bits, split form for `L>15`);
 `AxWriteUExGRK` adds `k` raw low bits; `AxWriteExGRK` is the signed
 order-k variant (sign folded via `~s`, 31-bit clamp, raw `k+1`-bit
 suffix). `AxWriteK` measures a write's bit cost by bracketing
 `AxBitBufferGetUnWrote`.
- **GRice setup/search/write [qdsp6]:** `AxGRiceSetup` builds per
 16-sample-block magnitude sums into `desc+0x1048` (64 block slots — the
 `memset` clears `0x200` bytes at 8 bytes/slot; mono input);
 `AxEntropySearch` picks Rice `k` per block with a
 piecewise-log cost estimate; `AxEntropyComposerGRiceWrite` emits block
 header bits and per-band `AxHist_GolombRiceEncode` value/width pairs,
 accumulating a 64-bit bit counter at `composer+0x2a18`.
 The chunk-size field is one `AxBitWr_Write`: `AxComposerWriteChunkSize`
 writes a 1-bit zero or a 4-bit code `0x8.0xf` (jump table over
 `r2 = count`, or `count >> 3` for FT16/17 — §5.3, vendor-verified);
 `AxComposerWriteChunkSize2` is dead code, and the 8-bit `count >> 1`
 field is inlined in `Huff_TID0` behind the `comp[0x2968] != 0` flag.
- **Packet loop [qdsp6]:** `AxCompressorProcess` derives the chunk bit
 budget, per-band level statistics and strategy mask, calls
 `AxCompressorC08Run` (per-band strategy search over ids 1.9, cost
 field `[0x14]` with `[0x24]` guard, copies winner into band
 descriptors and migrates LP coefficients), then dispatches to
 `GRice_C10` (FT16/17) or `Huff_TID0` (FT6/7).
- **Framing [qdsp6]:** `AxFramerBegain` writes the overlap-length prefix
 (or the 5-bit short form `0x20 | type<<6`) and a 9-bit (FT) or 1-bit
 header field; `AxFramerWrOLAHdr` writes the 8-bit framer kind;
 `AxFramerBuildExtendedPacket`/`AxFramerWr2Pkt`/`AxFramerWrPadding`
 handle token bytes and padding length (single byte `n-1`, or `0x80`
 marker + `0xff` runs + tail byte for long pads);
 `AxPackerCfg0_RunAudio_Packet_alignment` rejects packets with ≤11 free
 bits (`0xf016`).

**Remaining gaps [gap]:** exact bitstream bit layouts for framer kinds
4–11 (packet/frame/chunk headers, overlap field, GRice coding, GRice
block header and the four encoded words, `AxEntropySearch` cost/order,
`AxCompressorProcess` statistics), the `getQTableVal` shift-0 branch
anomaly, and the exact public-profile ↔ frame-type mapping beyond the
values above. The `AxWriteExGRK` suffix layout is now settled (sign flag
= LSB of the `k+1`-bit suffix). The Golomb-Rice large-quotient escape
(`q > 18`, branched to at
`0xcdf0`) is now decoded and vendor-verified (§5.3): the path is
selected by the incoming `r3` alone, the incoming `p1` is shadowed by a
same-packet write and provably irrelevant. The Rice parameter selector
`AxHist_calK` (`0xcf2c`) — and its cost helper `AxHist_GolombRiceCalKCost`
(`0xce44`) — have **no callers** in this library (the Lossless k choice
is `AxEntropySearch`, mirrored in §5.3), so they are dead code, not a gap.

**First code slice landed** — `crates/aptx-r3` (independent, `no_std`,
allocation-free): the MSB-first bit writer (`AxBitWr_Write`), the
Exp-Golomb writers (`AxWriteUExGR` / `AxWriteUExGRK` / `AxWriteExGRK`)
and the R3 quantizer (`AxR3Quantizer_Setup` / `Run`,
`AxConvergentRoundS32`, `AxR3Quantizer_DeltaWarmup`,
`AxR3Quantizer_DeltaUpdate`), plus the signed order-k Golomb-Rice encoder
`AxHist_GolombRiceEncode` for quotients `q <= 18` (`unary(q)` followed by
the same `k+1`-bit suffix as `AxWriteExGRK`). Vendor tables are
caller-injected, never committed. (`AxR3CalDeltaLog` / `AxR3CalDelta` are
exported by the vendor library but never called inside it, so they are
left as documented gaps.) The quantizer mirror depends on Hexagon
packet semantics verified against `clang --target=hexagon` and the QEMU
translator: a same-packet write-then-read observes the **old** value
(this fixes the bisection trip count at `min(B,9)-1`), `asr:rnd`
rounding, and `if (cond) jump:nt` branching when `cond` is true. It is
faithful to the disassembly but not yet bit-exactness-validated; the
GRice entropy body and packet framing still need black-box vectors (a
Hexagon-emulator harness or an on-device snoop capture).

### 5.3 Third-pass decode — entropy search, GRice composer, framing (2026-12-22)

The middle-end that turns quantiser codes into a Lossless bitstream. All
**[analysis]**; none reimplemented yet — each is tightly coupled to
composer / bit-buffer state and none can be bit-exactness checked without
the black-box vectors above, so implementing them now would be guesswork.

**GRice composer orchestration — decoded, branch mirrored, sequence verified [qemu 4/4]**.
The Lossless entry is `AxEntropyComposerGRice_C10` (`0xb390`), **live but
dispatched indirectly** — `AxCompressorProcess` reaches it via
`callr r2` at `0xc534` with `r2 = composer[0x2a08]`, a runtime-set
function pointer chosen by frame type (GRice_C10 for Lossless
FT16/17, Huff_TID0 for adaptive FT6/7), **not** a static table; the
`0x12300` byte hit is just its `.symtab` entry. `tools/validate_gricec10`
stubs all 11 PLT slots it calls (4 cases: FT 0x10 / 0x11 / 0x12 /
0x10-small-field) and pins:

* **Op sequence [verified]**: `memset -> GRiceSetup -> EntropySearch ->
 GetUnWrote -> [FT branch] -> GetUnWrote -> WriteUExGR -> GetUnWrote ->
 WriteChunkSize -> PredictorInfo -> GRiceWrite -> GetUnWrote ->
 PointerUpdate`. Every sub-function except WriterBitAllocation /
 PointerUpdate is already mirrored and vendor-verified.
* **FT branch (`comp[0x12a5]`) [verified, mirrored as
 `grice_c10_branch`]**: FT `0x11` -> `AxPackerCfg04_WriterBitAllocation`;
 FT `0x10` -> one `AxBitWr_Write` field, **width 3**,
 `value = (field > 0x16 ? -1 : 0) + field - 0x10` (`field =
 comp[0x22f4]`); any other FT -> no write. The width-3 (not `0x10`)
 result confirmed the same-packet `.new` reading: `if (p1.new) r2 = #3`
 at `0xb414` reads the `p1` of the same packet's `0xb418 p1 =
 cmp.eq(r2, #0x10)`, so the branch fires exactly for FT 0x10 regardless
 of the incoming predicate (EntropySearch's outgoing p1).

The `WriteChunkSize` r0-base question is **resolved** (session-7 round
9, `tools/validate_gricec10drive`): the call packet at `0xb490` commits
`r0 = r16` = **composer** before the callee runs (the post-call packet
slots commit pre-callee — the same rule that hands EntropySearch /
PredictorInfo / GRiceWrite their arguments), so `WriteChunkSize` reads
FT/N from the composer offsets and its internal handle
`r0+0x2280` = `comp+0x2280` = **handleA itself** — the chunk field is
another handleA bit. There is no `comp+0x4500` "handleB" in this drive
(the earlier theory assumed `r0 = handleA`; refuted by all six fixtures:
`comp+0x4500` stays untouched and the chunk bit lands in handleA's
ledger). The full drive is mirrored (`composer::grice_c10_drive`) and
byte-exact against six vendor fixtures: UE marker = `UE(max_k)` from the
entropy search (not always-zero), GRiceWrite's length field collapses
to width 1 in the drive flow (`[0xd] = [0xc] = H` rule), PointerUpdate
writes the buffer header (`buf[8.12] = write − *buf`, not the desc),
GRiceWrite side-effects `[comp+0x2a18] += count&~1`, and the
`[comp+0x2a10]` accumulator adds `u1 − u4` (return-leftover residual
r3 = 0 on all fixtures).

**Per-symbol payload — decoded, mirrored and vendor-verified [qemu]**.
`AxEntropyComposerGRiceWrite` (`0xb210`) is mirrored by `grice_write` in
`crates/aptx-r3` and verified 12/12 by `tools/validate_gricewrite`. The
outer loop runs `iter = 0,1,2,…` while `2*iter < count & ~1`; at every
group boundary (`iter % 32 == 0`) it refreshes `r19 = handle[0xd +
iter/32]` and emits a length field `BitWr_Write(handle, value = 1, width
= handle[0xc] + 1 - r19)` — the value is the constant `1`, the width
carries `r19`. It then loops `comp[4]` symbols reading the symbol-index
bytes at `composer+0x22c8` **in reverse**; a zero gate `table[r4]`
(`composer+0x22f4`) skips the symbol, else two values are encoded:
`value1 = code[iter*2*comp0 + r4]`, `value2 = code[iter*2*comp0 + comp0 +
r4]`, each with `k = r19`, `r3_in = 1` (so GRice-payload escapes always
take path A), contributing four writes per active symbol (the
`word0/width0`, `word1/width1` pairs of the two
`AxHist_GolombRiceEncode` results). The code-array base advances by
`2*comp0` words per iteration. **Two readings hinge on `combine(A, B)`
putting `A` in the high half and `B` in the low half** (verified by a
micro-test): the length-field value (`combine(#0x1, handle)` → low =
handle, high = 1) and the encode `k`/`r3_in` split (`combine(#0x1, r19)`
→ low = `r19` = `k`, high = 1 = `r3_in`).

**Entropy search** — decoded, mirrored and vendor-verified in §5.3
(`AxEntropySearch`, `0xc9cc`); its rate-estimator branch (`-1 +
2*bitlen(value-18)` at `0xca30. 0xca3c`) is `AxEstUExGR`, mirrored as
`est_ue_bits`. The histogram machinery `AxHist_calK` (`0xcf2c`) /
`AxHist_GolombRiceCalKCost` (`0xce44`) has no callers here (dead code).

**Large-quotient Rice escape — decoded and vendor-verified [qemu]**.
`AxHist_GolombRiceEncode` (`0xcdc0`) writes a six-word struct
`[w0, w1, w2, w3, 0, 0]` consumed by two `AxBitWr_Write` calls
(`(value, width)` = `(w0, w1)` then `(w2, w3)`). For `q ≤ 18` (main
path): `[1, q+1, (suffix<<1)|sign, k+1]` — `unary(q)` plus the `k+1`-bit
suffix, exactly the mirrored `write_signed_rice` split. For `q > 18`
there are two escapes, both starting with the `unary(19)` marker:

* **Path A** (`r3_in == 1`): `[1, 20, ((q-18)<<(k+1)) | (suffix<<1) |
 sign, k + 2·bitlen(q-18)]` — the marker plus one combined
 variable-width payload carrying the `q-18` field, the `k`-bit suffix
 and the sign bit.
* **Path B** (`r3_in != 1`): `[0x800|(q-19), 31, (suffix<<1)|sign,
 k+1]` — the 31-bit field is 19 zeros + `1` + 11 raw bits of `q-19`,
 then the usual separate suffix write.

The path is selected by the incoming `r3` **alone**. The packet also
reads an incoming predicate `p1` at `0xcdf0` with no same-packet
producer (llvm-mc refuses to assemble that pattern; this QEMU asserts on
it outside vendor packets), but the vendor packet contains the producer:
`p1 = cmp.eq(r3,#1)` at `0xcdf8` in the same packet. Under packet-level
`.new` semantics that write shadows the incoming `p1` for both the
predicated writes and the branch, and the compare reads the *old* `r3`
(the same-packet write-then-read rule). The `tools/validate_rice` probe
confirms this empirically: 25/25 cases — including p1=0/1 pairs at
identical `(value, k, r3_in)` — match the p1-independent model, with
`r3_in ∈ {0, 1, 7, 31}` and `q ∈ {0 … 18, 19, 25, 2066}`. The mirror
(`encode_words` / `write_rice` in `crates/aptx-r3`) takes `(value, k,
r3_in)` and no `p1`; `vendor_rice_encode_matches` locks the 25 vendor
words. The Lossless payload writer's `r3_in` is settled: `GRiceWrite`
passes the constant `1` at both encode call sites (`0xb2ac`/`0xb2e4`),
so payload escapes always take **path A** — the earlier "handle byte →
path B" reading was a `combine` half-order misread, corrected below.
Still open: the decoder side of the escapes (path A's payload width is
not self-describing from the stream alone) and black-box confirmation
on captured real streams.

**Compound compare-and-jump never writes predicates [analysis, qemu-verified]**.
A probe image (`p1` pre-set true, then a compound `cmp`-false jump that
falls through, then a read of `p1`) shows `p1` unchanged; the mirrored
case (pre-set false, compound `cmp`-true jump taken) likewise. So at the
`0xb2a4` call site `p1` is simply the last *explicit* `p1 =` write in the
call chain (or the reset value) — the earlier "inherited, unresolvable
statically" reading stands, but the mechanism is now pinned: compound
compares consume an internal predicate and leave no architectural trace.
A follow-up probe also shows both disassembler suffixes (`jump:t` and
`jump:nt`) branch when their condition is true — the two encodings
differ only in same-packet `.new` vs. old predicate consumption, not in
branch direction. And a `.new` predicate read requires a same-packet
producer: llvm-mc refuses the pattern otherwise, and this QEMU's
translator asserts on it outside vendor packets (the vendor's own
`0xcdf0` packet is fine because it contains the producer — see the
escape section above).

**Instruction-level GRice decode [analysis, setup vendor-verified]**.
`AxGRiceSetup` (`0x8b50`) takes `(desc, params)` with
`params = [code_ptr, count, row_stride_words]` and produces
`desc[0] = count`, `desc[0x44.]` = the **sign-folded** code
(`v ^ (v>>31)`, the Rice fold — not the absolute value) per row, and a
per-16-row `u64` sum of the folded codes at `desc+0x1048 + block*8`
(the region is `memset` to zero first). Row `i` of block `b` is
`src[b*16 + i*stride]`. The `if (!p0) jump` at `0x8bd4` looks like it
skips the store for one-row blocks, but the qemu probe shows every row
is stored and summed (count % 16 == 1 included) — the mirror stores
unconditionally. `crates/aptx-r3`'s `grice_setup` mirrors this and
`vendor_grice_setup_matches` locks 14 vendor cases (counts 0.257,
strides 0.2, via `tools/validate_grice`).
`AxEntropyComposerGRice_C10` (`0xb390`) calls it with
`code_ptr = comp+0x10 + comp[8]*4`, `count = comp[0x29cc]`,
`stride = comp[0]` — i.e. the quantiser code array — then
`AxEntropySearch` (`0xb3e0`, filling the 0x50-byte local descriptor at
`r29+0x10`) → frame-type branch (`comp[0x12a5]`) → chunk-size/predictor
writes → `AxEntropyComposerGRiceWrite` (`0xb498`) with that descriptor.
`GRiceWrite` loops the band's symbols; per symbol it encodes **two**
values from parallel arrays (`comp+0x10+…` and `+ (comp[0]<<2)`) and
emits four `AxBitWr_Write` calls — the "four encoded words". Both
encode calls (`combine(#0x1, r19)` at `0xb2ac`/`0xb2e4`) pass
`k = r19` — the per-group byte `ptr[0xd + iter/32]` — and `r3_in = 1`,
the constant high half; `ptr = comp+0x2280` is the bit-buffer handle
(the routine's second argument). At every group boundary
(`iter % 32 == 0`) the routine refreshes `r19` from that byte array
and emits one length field `AxBitWr_Write(handle, value = 1, width =
ptr[0xc] + 1 - r19)` — the value is the constant `1` (high half of
`combine(#0x1, handle)`), the width carries `r19`. Symbol-index bytes
are read from `composer+0x22c8` in reverse and gated by `table[r4]` at
`composer+0x22f4`; the code base advances `2*comp0` words per outer
iteration. The full write sequence is mirrored and vendor-verified
below.

**The escape selector, corrected [analysis, qemu-verified]**. The
earlier reading — that the escape path comes from a `framer[0x34]`-
derived handle byte, so real streams take path B — was a `combine`
half-order misread: `combine(A, B)` puts `A` in the **high** half (the
micro-test `combine(#0x5, r18=0xAAAA)` pinned it), and both GRiceWrite
encode calls take `r3_in` from the constant `1` high half. So every
`q > 18` symbol in a Lossless payload takes **path A**; the per-group
byte `ptr[0xd + iter/32]` is the Rice order `k`, not the escape
selector (and not the EntropySearch stack-params `+0xd` byte either —
do not conflate the three). `AxFramerBegain` still matters for the
handle's `[0xc]` field: it copies `framer[0x30]/[0x34]` into
`[0x2288]/[0x228c]` and resets them to `{0, 8}` (`0x7214`), so
`len_width = 8` in normal frames and the per-group length field is
`(1, 9 - k)`.

**Entropy search decoded, mirrored and vendor-verified [qemu]**.
`AxEntropySearch` (`0xc9cc`, a position-independent leaf) takes
`(grice_desc, out)` — the GRiceSetup descriptor (its `+0x44`
sign-folded code array and `[0]` count feed the search) and an output
struct. `tools/validate_entropy` runs 50 cases (counts 0.257 × five
folded patterns); a register-level qemu trace (`-d cpu`) of the
count=16 ramp case pinned the exact arithmetic, and the model now
verifies **50/50**:

* codes are processed in blocks of up to **64** (not 16 — the 16-row
 blocking is GRiceSetup's sum layout), at most 16 blocks (loop bound
 `r7 = 15`; codes past 1024 are ignored);
* per block: budget `r12 = 2n + Σ est(v)` with `est(v) = v` (`v ≤ 18`),
 `20` (`v = 19`), `18 + 2·bitlen(v-18)` (else); `maxbit` = the
 OR-fold's bit length capped at 30; an all-zero block skips the search
 (k = 0);
* the k-search tries `k = 1.=maxbit` with
 `cost(k) = (k+2)·n - k + Σ est(v >> k)`; **whenever `cost(k) ≤ r12`
 the budget ratchets to `cost(k)`** (`0xcba0 if (!p1) r12 = r11`) and
 the block's k becomes `k` — so the block's k is the *last* fitting k,
 compared against a moving budget;
* `out+0xd+i` = that last fitting `k` (the write stores the
 pre-increment `r28` — the increment and the store share a packet, so
 same-packet write-then-read sees the old value; it is `k`, not `k+1`);
 `out+0xc` = max of the per-block k; `out+4` = constant 2;
 `out+8` = `Σ(block final r12) + nblocks·(maxk+1) + 2·bitlen(maxk+1) - 1`
 (`r2` accumulates across blocks because later blocks jump past the
 per-block zeroing).

The `0xcbb0` "linear proxy" form is dead (`p0 = count > 0` is always
true at its branch). `crates/aptx-r3`'s `entropy_search` mirrors this;
`vendor_entropy_search_matches` locks the 50 observed cases.

**Chunk-size field decoded and vendor-verified [qemu]**.
`AxComposerWriteChunkSize` (`0xae30`) reads the frame-type byte at
`base+0x12a5` and the count at `base+0x29cc` (the `+0x29fc` read is
dead), derives `r2 = count` (FT 0x00/0x01) or `r2 = count >> 3`
(logical; FT 0x10/0x11) or `0` (other FTs), and performs exactly one
`AxBitWr_Write(handle = base+0x2280, value, width)`:

* `r2 > 95`: specials `r2 == 96/108/120` write 4-bit codes
 `0xd/0xe/0xf`; everything else writes a 1-bit zero. (The `108` entry
 point sits mid-packet at `0xaf00` and still writes `(0xe, 4)` —
 observed.)
* `r2 <= 95`: `adj = r2 - 36`; a 49-entry jump table (rodata at
 `0xf268` — the base the `add(pc,##0x43f0)` resolves to under qemu; an
 earlier `0xf270` guess made the vendor read a zero gap and self-loop)
 resolves `adj` to a write site; codes `0x8.0xf` appear at
 `adj = 0/12/24/36/48` (i.e. `r2 = 36+12·(code-8)`), all other
 entries write the 1-bit zero.

`tools/validate_chunksize` verifies 18/18 cases (FT 0/1/6/0x10/0x11,
counts 16.1024, flag on/off) against a model that resolves the
library's own table at run time. `AxComposerWriteChunkSize2` is dead
code (no callers); its 8-bit `count >> 1` write is inlined in
`Huff_TID0` behind `comp[0x2968] != 0`. `crates/aptx-r3`'s
`chunk_size_field` / `chunk_size_huff` mirror this with the resolved
table caller-injected (the rodata table is never committed). The
caller-side base question is settled as a non-issue for the mirror:
`GRice_C10`'s call at `0xb480` carries `r17 = composer+0x2280`
(internal handle `composer+0x4500`) while `Huff_TID0` passes the
composer base (handle `composer+0x2280`), but the handle only selects
which bit buffer region the write lands in — it never affects the
`(value, width)` output, so the mirror (which records `(value, width)`)
is base-agnostic. The bit-buffer-region difference is a framing
concern, noted in the orchestration section.

**Predictor-info header decoded, mirrored and vendor-verified [qemu, 11/11]**.
`AxComposerWritePredictorInfo` (`0xaad0`, 864 bytes; called by
`GRice_C10` at `0xb490` and `Huff_TID0` at `0xb090`) takes
`(composer, handle)` — the same argument convention as `GRiceWrite`.
It writes the per-band predictor strategy header in three phases plus a
tail. Composer inputs: `[4]` band count, `[0x21b4]` record-loop count,
`+0x22d4`/`+0x22d8`/`+0x22dc` header words, `+0x22f4` gate table (the
same table `GRiceWrite` gates on), `+0x231c` per-band strategy bytes,
`+0x2324` per-band words, `+0x2344` band records (stride `0xbc` = 47
words; the routine reads words `4+j`/`24+j`, word `44` (`0xb0`) and
words `j`). `tools/validate_predictorinfo` runs 11 synthetic-composer
cases under qemu with op-tagged recorder stubs on the three PLT slots
(`0x3280` BitWr / `0x32e0` WriteUExGRK / `0x32f0` WriteExGRK) and the
strategy jump table extracted from the library's rodata at `0xf248`;
the mirror is `predictor_info` in `crates/aptx-r3`.

* **Call semantics are post-packet [qemu].** A `call` sees the register
 state *after* its packet's writes commit (a same-packet *read* still
 sees the old value). Pinned by the tail write at `0xacdc`
 (`{call; r1 = !cmp.eq(r2,#0); r2 = #1}`): the callee emits
 `(w22dc != 0, 1)`, not the incoming `r1`. This is the general rule for
 every call site below — the packet's argument writes are what the
 callee observes.
* **Phase 1 (mask build, `0xab00`–`0xabb8`):** loop the band count
 `n = composer[4]`, skipping bands whose gate word at `+0x22f4` is
 zero. Per gated band (dense ordinal `r18`): a tentative
 `setbit(r1, r18)` is kept **only** for strategies `{3,4,5,8,9}` — for
 `{2,7}` (`0xab54`) and every other strategy outside `{3,4,5,8,9}`
 (`0xab68`/`0xab70`) the old mask wins, so those bands contribute no
 gate bit even though they are gated. Strategy `{4,5,9}` (`0x230`) sets
 a bit in class mask `r23`, `{2,7}` (`0x84`) in `r24`. Bit 0 of
 `+0x22d8[band]` accumulates into mask `r19` (source word shifts once
 per band; bit position = gated ordinal). Emits **WA** = `(r1, r18)`
 and **WB** = `(r23 | r24, r18)`.
* **Phase 2 (strategy dispatch, `0xabd0`–`0xacb0`):** per band, the
 strategy byte dispatches through the 8-entry jump table at `0xf248`
 (the `pc = addr − 4` convention): **2/7** → one write
 `(w2324[band] − 1, 3)`; **3/6/8** → no write; **4/5/9** → a loop of
 `composer[0x21b4]` iterations, each emitting
 `BitWr(asr(rec[4+j], rec[24+j]) & 0xFF, 8)` then
 `WriteUExGRK(rec[24+j] − 10, 2)` (record words `0x10`/`0x60`).
* **Phase 3 (record walk, `0xad48`–`0xae18`):** reached only via the
 tail's `T3`. Per band, the entry guard is bit `band` of
 `m22d8 − 1` (skip the body when set). Strategies `{1,2,4,5}` (`0x36`)
 emit `BitWr((rec[44] >> 1) & 0x3FFF, 14)`; `{7,9}` (`0x280`) emit
 `WriteExGRK(rec[44], 3)`; then a count-bounded loop
 (`min(count, 4)`, count from `+0x2324[band]` or `[0x21b4]`, selected
 by bit `band` of `m22d4`) emits `WriteExGRK(rec[j], 3)` over words
 `j`. The `m22d4`/`m22d8 − 1` pair shifts right one bit per band
 (`r25:24 = vlsrw(r25:24, 1)`).
* **Tail (`0xacb4`–`0xad50`):** after phase 2, if phase-1 mask `r19` is
 non-zero → **T2** = `(1, 1)` then **T3** = `(r19, r18)` → phase 3;
 else → **T1** = `(w22dc != 0, 1)`, and if `w22dc != 0` → **T3** =
 `(0, r18)` (r19 reset) → phase 3. The `n <= 0` and no-gated-band
 paths fall straight to T1.

`vendor_predictor_info_matches` locks the 11 observed cases. The
`loop0` bound at `0xab00` is `n` bands (the n = 2 cases show no
bands+1 effect). Still open for the *full chain*: what `GRice_C10` /
`Huff_TID0` pass as the composer fields (the orchestration decode).

**Framing / padding / chunk sizing — structural spec [analysis]**. The
framing layer is stateful and intertwined with the composer/bit-buffer,
so — unlike the entropy chain — it has no clean pure-function slice; each
piece below is a multi-round mirror. Map (size, role):

* `AxFramerBegain` (`0x6f30`, 836 B; 3 callers in `aptX3Encode`) — the
 frame opener. **Short form + the overlap-continuation route decoded,
 mirrored and vendor-verified** (§5.3, `tools/validate_framerbegain`
 + `tools/validate_bitwrwrite` + `tools/validate_bitbuffermove`); the
 buffer-management / zero-fill paths are call-log-documented and
 classified. It copies 28 B from its `r2` arg to `framer+0xc`, sets up
 the bit buffer (`AxBitBuffer_SetBuf`), **reserves the buffer's first
 byte** (`framer[0xa0]` = the pre-increment wp — the store reads the
 old `r3` of its packet; the `framer+0x78` handle snapshot captures
 the post-increment wp — the `handle[0x14]` store is same-group with
 the snapshot call and commits before the callee reads), flushes /
 reads the unread count (`AxBitBufferGetUnRead` on `composer+0x2280`),
 and on the short form writes the header preamble
 `framer[0x34] = 5` + `framer[0x30] = 0x20 | ((type_byte << 6) & 0xff)`
 (the `0x7108` store commits with the taken `0x7104` jump — group
 semantics). Then a **header field** gated on `memb(framer+0x2) == 1`:
 for Lossless (FT byte `composer[0x12a5]` with bit 0 cleared `== 0x10`,
 i.e. FT16/17) a 9-bit write of `composer[0x29c8] >> 3`; otherwise a
 1-bit write of 1 + a 9-bit write of `composer[0x29c8]` **unshifted**
 (the `composer[0x29e4]` load at `0x71f0` is dead — same-group
 `r2 = #1` wins; an earlier analysis note wrongly bound the pair to
 `0x29e4`). Finally it copies the in-flight `framer[0x30]/[0x34]`
 (the carry) into the handle's `[0x2288]/[0x228c]`, then the `{0, 8}`
 reset stores share the exit `Flush` call's group and commit first —
 so the exit `Flush` never drains on this path (the carry is handed
 on, not flushed), it only syncs `desc.write_off`. Path selection:
 `r27 = unread >> 3` vs `r2 = r26 − (r26 >> 2)` with
 `r26 = desc[3] − desc[2] − framer[4]` (buffer management — the
 `0x6f6c` load reads the OLD `r18` = the arg3 descriptor, so it is
 `desc[2]`, NOT `framer[0x30]`; the Rf2 fixture pair pins it), then
 `unread == 0` selects the short form; `unread != 0` (the internal
 flush byte-aligns it → always ≥ 8) selects the overlap-continuation
 route: the `0x7140` slot store `acc = (type << 6) & 0xff` (no
 setbit) + the overlap `BitWr_Write(r2'+1, bit_length(r2'+1))`
 ENTERING at `bitpos = 7 − width` (the `0x7198` store is same-group
 with the `0x718c` call and commits before the callee reads), then
 the `BitBufferMove` stitch + the gated header → the in-vivo f2/f3
 carry {0x4, 2}. Buffer management always mutates `r20` to
 `(unread mod 8) − 24` → the `0x7148` sub-path (`BitWr_Write` width-0
 no-op + `BitBufferMove(frame, composer, 7)`).
* `AxWritePadding` (`0x7294`, 108 B) — **dead code (no callers)**: no
 PLT/direct call or jump references it, and `AxFramerWrPadding` (4
 callers) implements the same run-length padding inline. Do **not**
 mirror it; `AxFramerWrPadding` is the live target. (Its structure —
 short `len <= 0xff` writes `buffer[0] = len - 1`; long writes a
 `0x80` marker + `0xff` run + tail byte — matches `AxFramerWrPadding`'s
 inline logic, and its entry `memset(r0, 0, r2)` reads a caller-left
 `r2`, another sign it is an unused export.)
* `AxFramerWrOLAHdr` (`0x7280`, 20 B; caller `aptX3Encode` at `0x4654`)
 — **mirrored and vendor-verified 7/7** (`ola_header` in
 `crates/aptx-r3`, probe `tools/validate_olaheader`):
 `BitWr_Write(handle = r1 + 0x2280, value = kind & 0x7f, width = 8)`.
 The probe pinned a subtlety: the kind byte is read by `memub(r0 + 3)`,
 which **shares its packet** with `r0 = r1 + 0x2280`, so the
 same-packet old-value rule makes it read the *entry* `r0` (the
 caller's handle), not the recomputed handle — a harness must set
 `r0 = handle` (setting only `r1` reads `memub(3) = 0` and silently
 records `value = 0`; the probe hit exactly this before capturing
 `r0`). The input `handle[0x3]` is set by earlier framing.
* `AxCompressorChunkThresholdUpdate` (`0xbb48`, 260 B; ≥5 callers) —
 stateful composer update, **not** a pure function: reads
 `composer[4]`/`[0x1298]`/`[0x12a8]`, writes `composer[0x29d8]`,
 `[0x29f8]`, `[0x29dc]`, `[0x29c4]`, `[0x29d0]` and a **computed
 offset** `composer[r4 & (−r2)]`, with `udiv`/`umod` threshold rounding
 and branches on `composer[4] == 8` / `== 1`. Mirroring it needs a
 composer-state model, not a standalone function.
* `AxFramerWrPadding` (`0x6df4`, 316 B; 4 callers via PLT `0x3580`) —
 **the live run-length padding writer** (the dead `AxWritePadding` is
 its unused twin), **mirrored and vendor-verified under qemu**
 (`framer_wr_padding` in `crates/aptx-r3`, probe
 `tools/validate_framerwrpadding`: the short/long edges, the count
 edges `L = 1/0/-10`, a nonzero consumed offset, the early-exit paths
 and a patterned run-count sweep `L = 255/256/300/511/766/767`). Args
 `(r0 = framer, r1 = ctx, r2 = optional out, r3 = out, r4 = marker
 byte)`; `L = (r0[0x18] + r0[0x4]) − r0[0x14]`. Verified layout:
 `r0[0x18] += r0[0x4]` and `*r0[0xa0] = r4` are unconditional; bail
 (`out3[0x8] = consumed_old`, region untouched) when `L <= 0` or
 `r0[0x8] == 0` — but `r2[0x14] = max(L, 0)` is still written on the
 `L <= 0` bail (its store shares the branch's execution group). On the
 padding path `r0[0x14] = new_total`, `*r0[0xa0] |= 0x80` (a
 read-modify-write that runs *before* the zeroing, so a marker aliasing
 into the region is cleared by it), the region
 `[consumed, new_total)` is zeroed, then `buffer[consumed] = 0x80`
 (written on **both** paths — the store shares the short/long branch's
 group), then: **short** (`L <= 0xff`) writes the tail `L − 1` at the
 region's last byte (overwriting the `0x80` when `L == 1`); **long**
 (`L > 0xff`) writes `R + 1` `0xff` bytes at the region's end with
 `R = (L − 256) / 255` (magic division `×0x80808080 >> 39`, so
 `R = 0` for `L <= 510`) and the tail `(L − 256) − 255·R` just before
 the run. `out3[0x8] = new_total`. It also stores a GOT-loaded global
 pointer into `r1[0x22a0]` — a caller-injected side effect the mirror
 leaves to the caller. The mirror models the marker as a separate byte
 (the aliasing edge case is documented, not modeled).
* `AxFramerBuildExtendedPacket` (`0x6aa0`, 588 B; 1 caller) — since
 **decoded, mirrored and vendor-verified 7/7** (§5.3,
 `tools/validate_framerbuildextpacket`): the Begain prologue +
 Wr2Pkt body + WrPadding-identical inline padding composition, with
 the `minu` and same-group-commit cross-findings above. The
 `AxPackerCfg0*` alignment helpers remain (trivial;
 `AxPackerCfg0_RunAudio_Packet_alignment` at `0x6a80` returns
 `(arg0[0xc] − arg0[0x8] > 11) ? 0 : 0xf016`).
 `AxFramerWr2Pkt` (`0x6cec`, 264 B; 4 callers) is since **decoded,
 mirrored and vendor-verified 6/6** (§5.3,
 `tools/validate_framerwr2pkt`): the unconditional
 `BufMoveWithLimit(framer_desc, composer_desc, -1)`, the packet path
 (`composer[0x29fc] != 0 && framer[0x2] != 1`) with the gated
 composer `Flush` + second move and the `c2290/c2294/c2298` pointer
 bookkeeping, the bookkeeping path (equal-offset zeroing + read/wp
 sync), and two dead same-packet computations (`c2294 = &c2298`;
 the `base+off2` r3) — all pinned empirically.

The exact packet/frame/chunk headers remain the largest open block for a
bit-exact Lossless stream (the chunk-size field and the predictor-info
header themselves are settled and vendor-verified). Probe order: the
trivial `AxFramerWrOLAHdr` first (done — establishes the framing
harness), then `AxFramerWrPadding` (done — the buffer-readback pattern
is established; `AxWritePadding` is dead), then `AxFramerBegain` with a
full composer/framer/bit-buffer fixture.

**Front-end core `AxBlockR3Q` decoded, mirrored and vendor-verified
[qemu, 10/10 variants]**. `AxBlockR3Q` (`0x7ee8`, 524 B; called by
`axBlock_R3_LPC` at `0x8404`/`0x8544` and `axBlock_R3_FIX` at
`0x8864`/`0x89e0`) is the per-band DPCM quantisation loop shared by the
LPC and FIX strategies — the front-end core. Mirrored by
`run_block_r3q` in `crates/aptx-r3` and locked by
`tools/validate_blockr3q` (orders 0.4, the count edges, a patterned
coefficient window, `q ≠ 0` and `L ≠ 0` trajectories, the skip path).

Interface (from the two callers): `r1` = the 20-word band buffer
(`PBUF`): `PBUF[1.6]` = the Run context (`dq`/`incr`/`ctx8`/`max_l`/
`extra_shift`), `PBUF[8]` = bit width `B`, `PBUF[11]` = tap count
`order`, `PBUF[12]` = recon-history base, `PBUF[14]` = coefficient
array base; `r2` = descriptor `{sample ptr, count, stride}`; `r3` = the
elem base (the scratch pair lives at `r3 + 8k + 0xa4`, `k = r5`);
`r4` = the band out-struct; `r0` unused.

Per sample `i` (loop count = `DESC[1]`, verified stack-independent):

1. **Predictor MAC (Q27)** — `acc = Σ_{k<order} hist[i+k] ·
 coef[order-1-k]` (64-bit signed). The history window is
 `[PBUF12 + 4i − 4·order, PBUF12 + 4i)` (oldest first); the
 **coefficient window descends and is fixed for the whole block**
 (tap `k` reads `coef[order-1-k]` — pinned by the `bpat` variant with
 a period-6 pattern; all four samples match). `order = 0` bypasses to
 `acc = 0`; `order = 1.4` each verified (the `loop0` trip-count /
 preamble / peel structure yields exactly `order` products — the
 static "garbage path" reading for `order = 1` was wrong, the vendor
 is clean).
2. **Convergent round** — `v = acc << 5` (64-bit: `r0 = v_low`,
 `r1 = v_high = (acc_lo >> 27) | (acc_hi << 5)`), so
 `q = ConvergentRoundS32(v) = round(acc / 2^27)` ties-to-even — the
 prediction is **Q27**. The CR *exit* `r2` (bit 32 of `v`;
 `0xffff_ffff` on an exact tie with an even integer part) OR-
 accumulates into `r20`.
3. **Residual + scratch** — `residual = sample − q`; the scratch pair
 (write-only state — nothing in the live path consumes it) max-tracks
 `|residual|` (`scratch[0]`) and `|sample|` (`scratch[1]`) using the
 *pre-Run* `p0`/`r5` (verified: `q3` pins `scratch[0] = |residual|`).
4. **Quantise** — `AxR3Quantizer_Run(state = out+0x26c8, ctx = PBUF+4,
 B, &residual, …)` (Run ignores its `r4`/`r5` args — consistent with
 the 65-vector probe); the residual becomes the de-quantised residual.
5. **Reconstruct + queue** — `recon = (q + res') :sat` → code queue
 (`out+0x1030`), recon queue (`out+0x30`) and the history write-back
 (`hist[order+i] = recon`). The Lossless round-trip holds when the
 quantiser is exact for the residual.
6. **Scale stats** — `out[0x1c] |= |sample|`; `out[0x20] +=` the
 post-Run scale; with `d = (sample>>1) − (recon>>1)` and the vendor's
 quirky `xa = d ^ (d >> 31)` (off by one for negative `d` — `~d`, not
 `|d|`): `out[0x18] |= xa` and `out[0x14] += (xa >> 5) & 0x3ffffff`.
 The two reads of `r2` around the `extractu` at `0x80a0` demonstrate
 the same-group old-value rule: `0x18` takes the **raw** `xa` (read
 before the `extractu` commits), `0x14` the post-`extractu` value.

Epilogue: `out[0x24] = (r20 >s 0x3ffffff) ? 1 : 0`. Since `r20` only
ever OR-s `{0, 1, 0xffff_ffff}`, signed this never exceeds the
threshold — the "block overflow" flag is **effectively always 0**
(reproduced faithfully anyway). Unconditional entry writes (all in the
same execution group as the entry/skip jumps — see the group-semantics
finding below): `r20 = 0`, the descriptor save, the scratch zeroing and
`out[0x26d0] = PBUF[3]` (the ctx8 store — verified on the skip path).
Skip path (`DESC[1] ≤ 0`): only `out[0x24] = 0`; queues/stats/state
untouched.

Three cross-cutting ISA findings the probe pinned (each with independent
confirmations):

* **`extractu(Rs, #A, #B)` = `(Rs >> B) & ((1 << A) - 1)`** — the first
 immediate is the *width*, the second the *shift* (the reverse of the
 natural reading). Confirmed by: the round-argument packing (`r1 = 0`
 for `acc = 0x01010100`), the CR tie correction (bit 32 of `v`), and
 the quantiser log-table index (`(L >> 3) & 0x1f` — which also
 retroactively validates the `quant.rs` mirror, whose sweep only ever
 exercised `L ∈ {0, 5}`).
* **`addasl(Rs, Rt, #u) = Rs + (Rt << u)`** (qemu micro-test:
 `0x1000 + (3 << 3) = 0x1018`, negative `Rt` case `0xff0`).
* **Instructions sharing an execution group with a taken jump still
 execute** (the jump commits at group end). This resolves the static
 paradox of the "unreachable" `0x7f60` descriptor save / `r20` zero:
 the entry jump at `0x7f5c` and the skip branch at `0x7f24` do *not*
 skip their group-mates (`0x7f60`, `0x7f28.0x7f30`). Verified
 empirically: the `stacksent` variant (stack pre-filled with
 `0xDEADBEEF`) behaves identically to the descriptor-prefilled one
 (loop count = `DESC[1]` regardless of stack content), and `r20set`
 (incoming `r20 = 0x7fffffff`) yields `out[0x24] = 0` (the zero at
 `0x7f60` executes), while the skip-path ctx8 store is visible in the
 out-struct readback.

`axBlockCostQ` (`0x8b20`, 48 B) has **no PLT callers and no static
pointer reference** (its address appears only in `.dynsym`/`.symtab`) —
presumably an unused export; do not mirror. (Contrast `GRice_C10`, which
is live despite having no PLT callers because `AxCompressorProcess`
reaches it through the runtime pointer `composer[0x2a08]`.)

**Bit-buffer handle ops + `AxFramerBegain` short form decoded, mirrored
and vendor-verified [qemu, 2026-12-22]**. Two probes, both running the
real vendor code under qemu with synthetic fixtures:

* `tools/validate_bitwrwrite` — the five bit-buffer primitives
 (`AxBitBuffer_SetBuf` `0x760c`, `AxBitWr_Write` `0x7658`,
 `AxBitBufferGetUnRead` `0x7a00`, `AxBitWr8BS1_PointerUpdate` `0x7be0`,
 `AxBitWr8BS1_Flush` `0x7bf4`) driven through a 19-variant entry-state
 matrix (acc × bitpos × value × width, including dirty accumulators).
 Pinned model: **MSB-first stream append**; `handle[0xc]` = *free
 capacity* of the accumulator byte (8 = fresh, used = 8 − bitpos); the
 top `bitpos` bits of the value OR-merge into `acc`'s low bits (stale
 low bits **survive** — dirty-acc variants); whole bytes drain at the
 write pointer; a final partial byte stays top-aligned; `bitpos == 0`
 drains first; `width == 0` is a no-op in the mirror (the vendor's
 internal `handle[0xc] = 2·bitpos` garbage is masked by the caller's
 follow-up store on every observed path). Mirrored as
 `aptx_r3::bitbuf::BitBuffer` — `set_buf` / `bitwr_write` / `flush` /
 `pointer_update` / `get_unread`.
* `tools/validate_framerbegain` — `AxFramerBegain` (`0x6f30`) run with
 the **real** bit-buffer functions extracted at run time and its PLT
 slots redirected through **logging trampolines** (record
 `{op, r0.r2, ret, entry acc/bitpos/wp}` then tail-call the real
 function; the trampoline must save/restore `r31` around its inner
 call). Fixtures: `Rshort` / `Rnonlossless` (short form),
 `Rlong8` / `Rlong1` (buffer management), `Rlong8d64` (the `0x7140`
 sub-path). Results (all byte-exact against the emitted
 `vendor_cmp` tests):
 * **Branch semantics re-confirmed**: `if (cond) jump:t` and
 `if (cond) jump:nt` both branch when cond is true — the call log
 falsifies the alternative (it would produce a second
 `BitWr_Write` at `0x718c`). A same-session "correction" to
 standard-inversion semantics was itself wrong; the recorded rule
 stands.
 * **`.new` is packet-scoped**: `0x7134`'s `if (!p1.new)` reads the
 predicate's *pre-cmp* value (the `0x710c` cmp's new value does not
 reach the later packet) — which is why the long-path `r3 = r2 + 1`
 store executes and `framer[0x34] = 8 − (r2+1)` at the `0x7198`
 group store.
 * **Reservation/snapshot packet quirk**: `framer[0xa0]` = the
 *pre*-increment wp (old-value rule), the `framer+0x78` snapshot =
 the *post*-increment wp (same-group store commits before the callee
 reads). Mirrored exactly.
 * **Short-form header**: preamble `bitpos = 5`,
 `acc = 0x20 | ((type_byte << 6) & 0xff)` (the `0x7108` store
 commits with the taken `0x7104` jump); Lossless = one 9-bit write
 of `h29c8 >> 3`, else 1-bit(1) + 9-bit(`h29c8` unshifted — the
 `h29e4` load is dead); carry (`acc`/`bitpos` after the write) →
 `composer[0x2288]/[0x228c]`; the `{0, 8}` reset is same-group with
 the exit `Flush` → **the exit Flush never drains** (carry handed
 on, not flushed); exit bookkeeping zeroes `composer[0x2268/0x226c]`
 and copies `*composer[0x229c]` to `[0x2290]/[0x2294]`.
 * **Path selection**: buffer management (`r27 > r2` AND
 `r26 − 3 ≤ r27`, `r26 = desc[3] − desc[2] − framer[4]`) mutates
 `r20` to `(unread mod 8) − 24` → always the `0x7148` sub-path (a
 `BitWr_Write` width-0 no-op, `framer[0x34] = 7`,
 `BitBufferMove(frame, composer, 7)`, then the `framer[0x40]`-vs-wp
 epilogue gate in the fixture's topology). Without buffer management,
 `unread == 0` → short form; `unread != 0` → the overlap-continuation
 route — MIRRORED (`FramerBegainOut::Overlap`): the `0x7140`
 sub-path (`BitWr_Write(r2'+1, bit_length(r2'+1))` ENTERING at
 `bitpos = 7 − width` + `BitBufferMove` + the gated header — the
 `Rf2c6a0d800e0`/`Rf2c4a40d800e0` fixtures reproduce the in-vivo
 f2/f3 carry {0x4, 2} + stitch bytes byte-exact). The `0x7150`
 zero-fill sub-path (needs `r2' ≥ 127`) and the buffer-management
 route remain classified (`FramerBegainOut::Long`) instead of
 guessed.
 **`BufMoveWithLimit` is since mirrored and vendor-verified 9/9**
 (`tools/validate_bufmovewithlimit`): the limit guard
 (`(limit+1)` unsigned `> 0x801` → `0x800a`; `-1` = no-limit
 sentinel), `limit <= 0` = no-limit, positive cap (the `0xd194`
 predicate reads the `0xd16c` cmp — the `0xd188` compound cmp-jump
 does not write predicates, re-confirming the recorded rule), and
 both clamps.
 **`BitBufferMove` is since mirrored and vendor-verified 10/10**
 (`tools/validate_bitbuffermove`): the mailbox phase (`src[0x0]`/
 `src[0x4]` = pending value/width — an inlined `BitWr_Write`, then
 cleared; width 0 skips the phase *and* the clear; the third call
 argument is dead — `0x7764` sets `r2 = -1` unconditionally), the
 stitch copy (`merged = dst.acc | (src_byte >> dst_used)`,
 `dst.acc = src_byte << dst.bitpos`, `dst.bitpos` constant, unsigned
 `read < write` guard), and the partial-acc merge + same-group src
 reset. The `stitch1` variant reproduces the `Rlong8d64` full-run
 bytes exactly (including the fixture's in-place overlap artifact —
 the real-mode fixture aliases ONE buffer for both handles, so the
 stitch reads its own writes; the in-vivo route has separate
 DATA/ENC_OUT buffers and the mirror takes them separately).
 What remains for the long paths: the buffer-management + zero-fill
 routes — the overlap route is WIRED (`FramerBegainOut::Overlap`,
 the `Rf2` fixtures).
 `AxFramerWr2Pkt` is since mirrored and vendor-verified 6/6 (the
 §5.3 entry above; `tools/validate_framerwr2pkt`).

**`AxFramerBuildExtendedPacket` decoded, mirrored and vendor-verified
7/7 [qemu 2026-12-22]** (`tools/validate_framerbuildextpacket`). The
extended-packet builder composes the three mirrored framers: an
`AxFramerBegain` prologue (desc copy, `SetBuf`, `framer[0x18] =
desc[3] − framer[4]`, byte reservation + snapshot), `consumed += 1`,
the `AxFramerWr2Pkt` body (unconditional `BufMoveWithLimit` + the
gate/bookkeeping block), `*framer[0xa0] = 0x02`, then the
`AxFramerWrPadding`-identical inline padding (zero region, `0x80` head
marker, short/long `0xff` run + tail via the `0x80808080 >> 39` magic
division), `*framer[0xa0] |= 0x80` (→ `0x82`), `consumed = new_total`,
and the caller-desc sync `desc_arg.write_off = consumed`; return 0.
`framer[0x14]`/`framer[0x18]` alias the descriptor copy's
`write_off`/`x` (offsets); the handle wp and `framer[0xa0]` are
absolute. Two cross-findings the 7-variant matrix pinned:

* **`minu` (unsigned min)** in `AxBufMoveWithLimit`: a negative avail
 wraps huge and loses — the `nopad` fixture (`avail1 = −1`,
 `avail2 = 0`) exits cleanly; a signed min would proceed with
 `n0 = −1`. The mirror was fixed + `negavail1`/`negavail2` variants
 added (`tools/validate_bufmovewithlimit`).
* **Same-group commit before the callee**: the `framer[0x18]` store is
 same-group with the `SetBuf` call and commits first — the handle's
 spare sees the ADJUSTED x (`base + desc[3] − framer4`; `f4_nz` /
 `Rf4d32` pin it; every `framer4 == 0` fixture is
 indistinguishable). Both mirrors (`framer_build_ext_packet`,
 `framer_begain`) apply it; `framer_wr2pkt`'s flush condition likewise
 reads the POST-move `framer[0x14]` (the descriptor alias) — the
 `0x6d84` read sits after the `0x6d24` call.

What remains for the framing layer: the `AxFramerBegain`
buffer-management / zero-fill routes (the overlap route is mirrored +
wired; the primitives are all vendor-verified).
 * Mirrored as `aptx_r3::framing::framer_begain` (short + overlap +
 classification); emitted tests: 19 BitBuffer variants + 8
 framer fixtures, all green.

### 5.4 Bit-exact validation harness — technique verified (2026-12-22)

The missing piece for bit-exactness is a way to run the vendor routines
offline and diff their outputs against `crates/aptx-r3`. The bare-metal
qemu loop is now **verified end-to-end** (no hardware):

1. **Toolchain.** The Homebrew LLVM has no Hexagon linker (`hexagon-ld` /
 `ld.lld` absent), so skip linking: `clang --target=hexagon -ffreestanding
 -S` emits assembly, then `llvm-mc -triple=hexagon -filetype=obj` and
 `llvm-objcopy -O binary` produce a flat image.
2. **Boot.** `qemu-system-hexagon -machine virt -bios <flat.bin>` loads the
 image at `0x0` and starts execution at PC `0`. Confirmed with `-d in_asm`:
 a trivial `_start` spin loop decoded and ran (`allocframe` → `jump` →
 self-jump) until killed. The `V66G_1024` machine resets elsewhere, so use
 `virt`.
3. **Observation.** Run with `-monitor unix:<sock>,server,nowait`; a socket
 client reads `info registers` and `xp/<addr>` (guest GPRs and physical
 memory). Verified: a spinning guest reported `pc = 0x8`, `r29/r30 =
 0xfffffff8`, and `xp/4xw 0x0` echoed the image's own bytes. The `virt`
 map (`info mtree`) puts DDR at `0x0-0xffffffff` (the `-bios` image loads
 into it) plus a PL011 UART at `0x1000_0000`, so results can be stored
 anywhere in RAM and read back — or printed over the UART.

**Still to build.** Extract `AxR3Quantizer_Run` + `AxConvergentRoundS32`
bytes from a *user-supplied* `libaptXAdaptiveEnc3.so`, redirect Run's single
`AxConvergentRoundS32@plt` call to a fixed address (a flat image has no
dynamic GOT), place `state` / `ctx` / the injected `dq` / `incr` /
`nu_logTable` in RAM, call Run, and diff the returned code, the reconstructed
residual and the updated `L` / `scale` against the Rust mirror. The harness
extracts from the user's library at run time; no vendor code or tables are
committed. The same loop later feeds the GRice/framing vectors.

**First validation run — quantizer (2026-12-22).** The harness was stood up
end-to-end and `AxR3Quantizer_Run` executed under qemu for a synthetic B=2
case (`dq = [-2^24, 2^24, 3·2^24]`, `incr = [0,5,-3]`, ramp `nu_logTable`,
`L=0`, `scale=2^20`, residual `5000`). Two gotchas had to be solved first:
`-bios` rejects the ~70 KB image (use `-device loader,file=…,addr=0x0`), and
the loader does not seed a stack, so the harness sets `r29/r30` itself. The
run immediately paid for itself — it exposed a real bug: the reconstruction
`asl(r1:0,#0xd)` shares the packet with the `call`, so ConvergentRound sees
`(scale·dq) << 13`, not the raw product. The Rust mirror was missing that
shift; it is fixed and `code` / `recon` / `scale` now match the vendor
(`0` / `33554432` / `1`).

The same harness then resolved the `L` update. Sweeping `inc` and `L_old`
through the probe showed `L = round((inc<<23 + L_old·0x7f6c00) / 2^23)`
(e.g. `(5,0)→5`, `(0,1000)→995`, `(5,100)→105`) — i.e. the vendor's
`asr(v,#22):rnd` rounds over `2^23`, not `2^22` as a literal reading of the
shift field suggests. The mirror had it off by exactly 2×; it now matches on
all four fields, and `vendor_r3_l_update_formula` locks the rounding against
nine probe points.

**Cross-width sweep — quantizer pinned [analysis, qemu-verified].** The
probe grew a `sweep` mode: 13 residuals (zero, ±1, ±5000, ±mid/±top
decision levels, `dq[1]`, `2^30`, `i32::MIN/MAX`) × `B ∈ {2, 3, 5, 9, 10}`
= 65 vendor runs, emitting a paste-ready Rust test
(`vendor_r3_sweep_matches`). The synthetic tables (`gen_vectors`) scale the
level spacing with the table width (`M = 2^(26-min(B,9))`, odd ramp
`M·(2i-1)`, `dq[0] = -dq[1]`) so B=2 reproduces the committed vector and
B ≥ 9 reuses the 9-bit table exactly like the vendor; the data layout is
computed from the table sizes (the 257-entry 9-bit table overflows fixed
offsets). All 65 vectors match on all four fields — the bisection over
wider tables, the `B > 9` extra-bisection / `extra_shift` / `max_l` path
and the extreme-residual `abs:sat` edges are all confirmed. The quantizer
is now bit-exact against the vendor across every exercised width; what
remains for the harness is the GRice/framing middle-end.

### 5.5 Full-library QEMU oracle — the whole encoder boots (2026-12-23)

`tools/qemu-oracle/oracle_probe.py` stands the **entire**
`libaptXAdaptiveEnc3.so` up under `qemu-system-hexagon` (not just
extracted functions), the reference for end-to-end bit-exactness:

* **Load model.** ET_DYN with vaddr == file offset for every loadable
 section → the raw file maps onto [0, ~0x11418]. All 160 relocations
 (73 `.rela.dyn` + 87 `.rela.plt`) are baked into the image at build
 time — the indirect PLT slots (`r14 = pc+##; r28 = memw(r14); jumpr
 r28`) then resolve with no dynamic loader. Imports get stub bodies at
 0x12000+ (byte-wise memcpy/memset, no-ops for the EH/vsnprintf
 slots, and six **trap stubs** for the `__hexagon_*div/mod` helpers
 that log a unique code and spin — an encode run will say which need
 real bodies).
* **Smoke test green:** `_init` + `SizeofAptX3Encode` → `0x3df8` +
 `SizeofAptX3Scratch` → `0x60d8`, trap log clean.
* **QEMU reset contract — bisected, three rules:**
 1. reset PC = 0x0 (marker-store bisect over the monitor socket);
 2. **r29/r30 must be initialised first or NOTHING commits** — a bare
 `store; spin` never writes, silently and deterministically
 (3/3 reruns); either register alone suffices. Every working probe
 already started with `r29/r30 = #…` (as the §5.4 note observed:
 "the loader does not seed a stack") — the silent-non-retirement
 failure mode is what made this worth pinning formally;
 3. the image's ELF-header bytes under the reset path trip the
 translator (`tb->size != 0` assert in `setjmp_gen_code`), so the
 merge overwrites [0,0x70) with the driver `_start` (stack init +
 `jump`); the header is dead weight at runtime (relocations baked
 from the original file).
* **ABI — pinned empirically (marker-bisect).** The wrapper
 (`aptx_adaptive_enc_module.so.1`) resolves the whole API by name
 (`LoadAptxAdaptive3Encoder`, 0x15dd0; table slots +0x08 Init,
 +0x14 Encode, +0x20 Create, …). The naive `combine` reading of
 `aptX3Encode_Create` inverts the arg mapping —
 `Rd:Rd+1 = combine(Rs,Rt)` puts Rt in the LOW register — and the
 marker probe settled the real ABI: `Create(handle, client, capX,
 STATE, tag)` requires fresh `handle[0]==0` (Create stores the STATE
 pointer there), dereferences `client` (`byte[0] → STATE[0x34]`,
 `byte[2] → STATE[0x2c]`, `word[4] → STATE[0x30]`; vendor reads with
 `memub` — Hexagon `memb` sign-extends), takes `tag → STATE[0x33b8]`,
 and **arg4 is the SizeofAptX3Encode (0x3df8) encoder state**, not
 arg1. `aptX3Init` (0x4d00) is a no-arg one-time `axOnce →
 AxCoreInit`; the full boot (`init` + `create`) verifies green with
 zero trap-stub hits. `aptX3Encode(STATE, ioDesc, rates)` (0x3f38):
 arg1 is the Create-arg4 STATE (its offset writes line up with
 Create's), arg3 a rate descriptor validated
 `f0 ≤ f4 ≤ f8 ≤ fc ≤ f10` (all non-zero) with the `0xf014`/`0xf016`
 error family, arg2 an io descriptor (`[8] − [0]` consumed).

### 5.6 Fourth-pass decode — the Process/C08Run orchestration (2026-12-26)

The upstream orchestrator chain, decoded packet-by-packet from
`.scratch/disasm_full.txt` (structure map; the mirror is the next
round). Field offsets are composer-relative.

**`AxCompressorProcess` (0xc1e0)** — one call per encode tick:

1. `N = (pend − [0x29e8]) & (−mask)` where pend = `[0x29e4]`,
 mask = `[0x29f8]` → written to `[0x29cc]` (c248) — the count every
 downstream stage reads (GRiceSetup out1[4], WriteChunkSize,
 GRiceWrite). The pump raises pend; Process consumes it (step 4 of
 C08Run advances `[0x29e8] += N`).
2. `[0x29fc] = 1` iff `([0x29dc] − [0x29e0]) ≤u N` else 0 (c24c-c268)
 — the flag WriteChunkSize reads (dead there) and Huff paths use.
3. FT byte `[0x12a5]`: `FT & ~1 == 0x10` → jump 0xc4c0 directly.
 Otherwise the band max-shift tracker runs (c26c-c310: per-band
 max |code| shift counts into the `[0x21e8]` array, sum →
 `[0x2968] = 0xff` (Huff gate ON) iff the sum is 0, else 0), then
 the c320-c4bc threshold-mask analysis (`[0x2968]` store at c32c,
 `[0x2258]` at c4bc) before joining 0xc4c0.
4. **0xc4c0 (mode-0x10 path)**: r22 = `[0x22f4]`; if the Huff gate
 `[0x2968] != 0` → the reset block: zero `[0x2310] [0x230c]
 [0x12b6] [0x12a2] [0x12b5] [0x12a1] [0x2308] [0x2304] [0x2300]
 [0x22fc] [0x22f8] [0x22f4]` (the last via the post-branch slot
 c514 — the GRiceWrite gate-table base gets cleared EVERY call),
 `[0x21d0] = 0xa`, `[0x21b0] = 8`; then `call C08Run` (c6a8) and
 the mode tail-dispatch: `FT & ~1 == 0x10` → tail jump
 `GRice_C10(composer)` (c6d0), else → `Huff_TID0` (c6ec).
 Gate == 0 → the dead indirect route (`callr [0x2a08]`, c534 —
 `[0x2a08]` is never written by the library; round 8).

**`AxCompressorC08Run` (0x9fc0)** — the quantizer driver:

1. Prologue resets: `[0x21dc] = 0`, `[0x22d8] = 0`, `[0x22dc] = 0`;
 r23 = workbuf = `[[0x2a20]]`.
2. First-call band-table init (iff `[0x21cc] != 0` — Reset leaves it
 0xff): for each of comp[4] bands, init the 0xd4-stride record at
 `C+0x1b10+0xd4·b` (+0x48=8, +0x4c=0xf4, +0x50=0xf4, +0x54=8,
 +0x58=−1); then `memset(C+0x10, 0, comp[4]·0x50)` (the CWBuf
 clear), `[0x22dc] = 0xff`, `[0x21cc] = 0`.
3. Band loop b = 0.comp[4]−1 (r21; the loop bound is comp[4], NOT a
 hardcoded 10 — r20 = 0xa is the strategy-index bound):
 - **TYPE gate**: word `[0x231c+4b] == 0` → skip path (a1a8):
 clear 20 words at stride comp0·4 from
 `r17 = C+0x10+comp[0xc]·4−comp0·0x50` (r17 advances +4 per
 band), `memset(band_record, 0, 0x50)`, record fields
 (+0x50=0xf4, +0x54=8, +0x58=−1), `[0x2324+4b] = 0`, next band.
 - **Quantize path**: `memset(ws+0x40, 0, 0x4f24)` (per-band
 quantizer workspace; ws pointers staged through workbuf
 +0x0/+0x4/+0x8/+0xc); strategy byte `[0x231c+b] = 3`; FT==0x10
 mask logic on `[0x21e0]` (`&= 0xc6`, set bit 9 iff m22d8 == 0,
 bit 4 otherwise, gated by the `[0x21bc]` per-band bit and
 `[0x22d8]`); then the **strategy cascade** (a210-a2fc): scan
 mask bits 1.9 of `[0x21e0]`; for each set bit call
 `RunQuantStrategy(composer, C+0x22d0, wsB, band)`; compare
 costs `wsA[0x14] >u wsB[0x14]`; on a win with `wsB[0x24] == 0`
 the **commit block** (a2a0) toggles `[workbuf+0x4f30]` and swaps
 the workbuf +0x0/+0x4/+0x8/+0xc pointers between the two
 0x2790-stride buffer slots — THIS is the bufA/bufB toggle (the
 round-7 vestigial `[buf+0x14]` seq toggle is a different, dead
 field).
 - **Epilogue** (a2fc-a440): `[0x2924] = ws[0x2684]`;
 `memcpy(C+0x2324, ws+0x2688, 0x40)`; strategy byte
 `[0x231c+b] = ws[0x207c]`; `[0x22d4] |= ws[0x2034]`;
 `[0x21c0] = [0x22d8] | ws[0x2038]`, then `[0x21b8] [0x21bc]
 [0x21c0] &= (that − 1)`; per-band record update
 (+0x60/+0x64/+0x68 = ws[0x26c8]/[0x26cc]/[0x26d0]); strategy
 byte 8 or 3 → `[0x21dc] |= (1<<b)`;
 `axComputeLpCoefficientsBack(composer, composer, b, C+0x21b0,
 ws[0])`; `[0x21c8] = 0`; code write-back: N words copied from
 the ws source pointer into the CWBuf region
 (`C+0x10+comp[8]·4+comp0·4`, stride comp0·4), source pointer
 advanced by N.
4. Exit: `[0x29e8] += N` (a458-a460) — the consumed counter closes
 the pump loop.

**`AxCompressor_RunQuantStrategy` (0x9a80)** — strategy dispatcher:
`memcpy` a 0x698-byte template into ws+0x2030 (the per-strategy cost
struct); the 9ad0-9adc packet computes `r2 = strategy−1` and stores
plain `r2` twice, so hardware packet-start semantics store the stale
`r2 = 0` into `ws[0x2034]` and `ws[0x2038]` (verified with QEMU after
unflipping 0x9ad0); band record pointer `C+0x1b10+0xd4·band`; ws
field resets (+0x4..+0x24); strategy > 9 → 0x9cc4; dispatch table
base **0xf1f0** (`0x9b28`: `pc + 0x56c8`, indexed by `strategy−1`).
Targets:
- 1 → 0x9c74 `axBlock_R3_FIX` variant 1;
- 2 → 0x9c9c `axBlock_R3_FIX` variant 2;
- 3 (and 0/≥10 via `cmp.gtu(strategy−1, 8)`) → 0x9cc4:
  `ws[0x2034] = 1<<band` (`.new`), 0x50-byte record copy to
  `ws+0x26e4`, `axBlock_R3_LPC`;
- 4, 5 → 0x9b40 LPC chain A: the 9b48 packet stores stale
  `r2 = 1<<band` into `ws[0x2034]`; stages the LPC autocorrelation
  descriptor on the stack (base = workbuf+0x4f38, count, stride) and
  runs `AxAutoCorrelationShift` → `AxLpcComputeAutocorrelation_32bFixPt`
  (the 0xa500 fault region documented in §5.3) →
  `AxLpcComputeLpCoefficients_32bFixPt` → shift loop (strategy 5
  skips the loop at 9c04) → `axBlock_R3_LPC`;
- 6 → 0x9d08 `axBlock_TRUK`; the jump packet 9d14-9d18 stores
  `ws[+4] = 1`;
- 7 → 0x9d1c `axBlock_TRUK_Fix`; the jump packet 9d38-9d3c stores
  `ws[+4] = 1`;
- 8 → 0x9d40: 0x50-byte record copy to `ws+0x26e4` +
  `axBlock_TRUK_LPC`, then `ws[+4] = 1` and the jump packet
  9d68-9d6c stores `ws[0x2034] = 1<<band`;
- 9 → 0x9d70 LPC chain B: stale store `ws[0x2034] = 1<<band`;
  chain → `axBlock_TRUK_LPC`.
The jump-packet stores on 6/7/8 execute on hardware and in QEMU (a
jump packet's non-branch slots execute in parallel with the jump);
QEMU verified post-exit `ws[+4] = 1` on all three and
`ws[0x2034] = 1<<band` on strategy 8.

**Gap status**: the Process outer path, the C08Run reset/skip paths
and the cascade/commit structure are fully decoded above AND mirrored
+ vendor-validated (`process.rs`, round 11: the caseP1/caseP2 Process
fixtures match byte-exact — N computation, flag, reset block, record
init/skip patterns, CWBuf clear, consumed advance, and the composed
GRice_C10 ledger). Round-11 pins: the record init pattern is seven
(0xf4, 8, −1) triples at rec+0x50+0xc·k (empirical — the loop's
static packet mapping is opaque); the skip-clear range is
base+4k·comp0 for k=0.19 (the add+store packet stores through the
PRE-increment r2); and with small comp[0xc] the skip clear can run
through the composer header itself (observed: comp[4] zeroed → band 1
never ran; comp[8] zeroed → src collapsed — vendor behavior, fixture
avoids it with comp[0xc]=0x40). The strategy HANDLERS' block internals
(`axBlock_R3_LPC` 0x8250, `axBlock_TRUK`, the LPC coefficient
functions, and how they drive the already-mirrored `AxBlockR3Q` core
at 0x7ee8) are the remaining quantizer decode. The workspace struct
offsets pinned this round (ws+0x14 cost, +0x24 valid,
+0x2030/34/38/4c, +0x207c strategy byte, +0x2684/+0x2688/
+0x26c8.d0 outputs, +0x4f30 toggle, +0x4f38 LPC base) are the
mirror's field map.

**Round 12 update (corrected)** — the RunQuantStrategy strategy map
is the 9-entry table at **0xf1f0** (round 12 misread the base as
0xf1f8 and the post-jump slots): 1/2 → `axBlock_R3_FIX` variants 1/2;
3 (and 0/≥10) → escape body 0x9cc4 → `axBlock_R3_LPC`; 4/5 → LPC
chain A → `axBlock_R3_LPC`; 6 → `axBlock_TRUK`; 7 →
`axBlock_TRUK_Fix`; 8 → record copy + `axBlock_TRUK_LPC`; 9 → LPC
chain B → `axBlock_TRUK_LPC`. The entry stores 0 into
ws[0x2034]/ws[0x2038] on hardware, and the jump-packet stores
(`ws[+4] = 1` for 6/7/8, `ws[0x2034] = 1<<band` for 8) do land.
The oracle c=8 config's live quantize state: bands=1, N=8, TYPE[0]=6,
mask=0x1c0 (strategies 6/7/8 armed), w22dc=0, cnt21b4=7, commit
toggle 0 — the full readout in `tools/qemu-oracle/README.md` round 12.
The record fields corroborate the round-10 decode (init triples + the
quantize epilogue's ws[0x26c8]/cc/d0 → rec+0x60/64/68). With mask
0x1c0 the only handlers exercised are TRUK, TRUK_Fix and TRUK_LPC,
all of which are mirrored in `truk.rs` / `trukfix.rs` / `truklpc.rs`.

Next: the quantize-path mirror against a TYPE>0 fixture reproducing
that state (the LPC-chain static packet mapping is opaque — the
fixture route is the plan), then the end-to-end stream diff against
the captured oracle streams.

### 5.7 Fifth-pass decode — the aptX3Encode feed orchestration (2026-12-27)

The `aptX3Encode` (0x3f38) feed path, decoded packet-by-packet
(rounds 15j-15o; the mirror is `crates/aptx-r3/src/pipeline.rs`).
State fields are WS_STATE-relative (`r17`); the composer is embedded
at `state+0x8e8`. Entry: `r17 = WS_STATE`, `r18 = io`, `r16 = desc`;
the validation chain is the sorted desc pointer chain; `io == 0`
routes to the 0x404c flush block (Begain → Process loop → Wr2Pkt →
OnChunkComplete → WrPadding — NOT in the target stream: the c8f4
frame trace shows the FEED path writing ENC_OUT).

**The Mode X feed is TWO nested loops** (state[0x32a8] != 0):

```text
0x41a0: state[0x32dc] = 1; the N pipeline:
 diff = state[0x14] − state[0x10] (the 0x41d0 divsi3 quotient is
 DISCARDED — witness-pinned)
 n_raw = GRiceByte? diff : diff>>3 (state[0x1b8d]&~1 == 0x10)
 state[0x32d8] = n_raw; aligned = n_raw & −state[0x32e0];
 state[0x32b4] = min(aligned, state[0x32b0])
0x4224: state[8] == 1 → BPA (gate: no-op at [C+0x2968]=0x100) +
 state[0x4c/0x50/0x54] = 0x400 + ComprRun#1(C, state+0xc);
 != 1 → the Loop B gate; ret != 0 → the rotate exit
0x428c: [state+0x1b8c] == 0xff → the budget block (0x42a0):
 st50 += st4c; budget = (0x33400 + NEWst50·410) >> 10 (before the
 st4c = 0x400 reset); st70 = 0; st54 = st68; st5c = 0; st6c = st68
 else → 0x43fc: state[0x74] += (state[0x2b54]−state[0x2b50])·8 +
 the udivsi3 pair → the st54 writer (0x4580/0x45a4)
0x45b0: Wr2Pkt → OnChunkComplete → state[0x10] = state[0x28];
 state[8] = 0; state[0x35] = state[9]; SetCfg ×2;
 ChunkThresholdUpdate; [state+0x32c8] = 0; WrOLAHdr
0x4660 (Loop B): body runs while state[0x32c4] >gts [state+0x32c8]
 (0x467c: <= finalizes): BPA + ComprRun#2(C, state+0x2c) →
 ret == 0 → the 0xff budget#2 (0x46c0: st4c = st5c, st54 = 0 form)
 or the 0x4710 udivsi3 clone → Wr2Pkt#2 → OnChunkComplete#2 → loop
0x47b4 (finalize): GetFramerType → WrPadding → return 0 → the flag
 resets ([state+0x32c8] = 0, *local[0x20] = 1, two byte clears)
```

Mode Y (state[0x32a8] == 0) is the packet-side route (0x42f0):
GetUnRead → BuildExtendedPacket → SetCompression_do → the 0x4460
CheckConfig prep (the divisor formula's compute site:
`state[0x70] = (st40·205 + (st6c+st68)·410) >> 10`; st68 tracks st40;
`state[0x5c] = (unread·614 + (old st60+old st5c)·205) >> 10` — the
0x4494 sum forms BEFORE the st60 overwrite) → CheckConfig → the
alignment repeat → Begain#2: return 0xf011 → WrPadding → exit with
the sentinel (the packet chain does NOT run on that call); any other
return → the 0x4224 loopback.

**Witness status**: the N pipeline is vendor-witness-pinned end to
end (c8f4: 0x40/0x60000 → 0x32d8 = 0xbff8 → 0x32b4 = 8 = the c=8 N;
the st32 dump {8,8,8,0,8,8,0,0,0,1,0xbff8,1,8,1,0x44000,0} matches
every field). The st4c/st50/st54 WRITE CHAIN across loop iterations
is statically ambiguous (the 0x4580 >>10 quotient is overwritten
before its store; the post-frame witnesses st54 = 0x1fcd/0x1562,
st50 = 0x4000/0x2800, st4c = 0x16db/0x12d2 are not yet uniquely
produced by any single decoded path) — the gdbstub single-step
harness (`tools/validate_gricec10drive/step_caseq.py`) is the
planned resolver. The BitPoolAdjust body is a no-op in the target
flow ([C+0x2968] = 0x100 → early return).

### 5.8 Session layer — the cross-frame accumulator chain (2026-12-28)

`crates/aptx-r3/src/session.rs` (`LosslessSession`) owns the
cross-frame chaining state of the Lossless route. Every GRice_C10
drive updates two composer accumulators — `[C+0x2a10] += u1 − u4`
(the 0xb4bc block) and `[C+0x2a18] += count & ~1` (GRiceWrite's
side effect) — and the round-16f Z2 watchpoint over the healthy
2-frame run pinned the exact ledger:

```text
stop #9:  acc2a10 0x00→0x40   (f0's sole drive)
stop #10: acc2a10 0x40→0x80   (f1 drive#10 — the caseG3 fixture)
stop #11: acc2a10 0x80→0xc0   (f1 drive#11 — the Loop B second run)
smp2a18:  0x8→0x10→0x18 (+0x8 per drive — the SAME adder twice)
```

This retires the round-16d "second sample-counter adder" mystery
(one adder, called twice) and matches the c8p16c per-frame handle
dumps (f0-post `0x40/0x8`, f1-post `0xc0/0x18`). Frame 1 runs the
drive TWICE (the feed orchestration's Loop B); the two f1 drives
receive different register states, so drive#11's inputs are not
fixture-ified yet — the session accepts both real drive reports
(`sync_drive`) and capture-level deltas (`apply_watchpoint`). The
f1 payload is 9 bytes at the composer data buffer (drive#10's 8 +
drive#11's 1 — round 16f), i.e. the 16b "9 effective bytes".

The round-16s gdbstub trace (re-run 2026-12-28) corroborates the
16w parity from the other side: the vendor's handle bitpos word
through the caseG3 drive ends at `acc=0x90, bitpos=2, write=+9` —
exactly the mirror's post-drive state — and `handle[0xd] = 0` at
every stop (the GRiceWrite k source is the EntropySearch output
buffer's per-block k, not the handle byte).

**The ENC_OUT roll DECODED (round 18 — `wr2pkt_probe.py`, the Z0
breakpoint at the `AxFramerWr2Pkt` entry 0x6cec over the healthy
4-frame run):** the payload's "two shifted copies" (round 15z) are
NOT a bufA/bufB roll — they are the TWO `Wr2Pkt` calls per frame:
the main packet chain (return address 0x45bc) and the Loop B second
call (0x479c). Both take the bookkeeping path (gate=1, c29fc=1), and
each performs the unconditional `buf_move` of the composer pending
window `[ro..wo]` into the framer buffer at the framer write cursor:

```text
per frame (steady state):
  Begain      framer wo → 3 (reserved enc[0] + header drain enc[1..3])
  drive#1     43 bits; 6 drains → comp wo=6, write=+6
  Wr2Pkt#1    comp[0..6] → framer[3..9]   (wo 3→9); the move
              consumes the whole pending window → the bookkeeping's
              ro==wo branch zeroes both offsets and parks the handle
              at read=write=base
  WrOLAHdr    BitWr_Write(handleA, handleA[3]&0x7f = 0, 8): the 8-bit
              write from write=base+0 drains acc into data[0] (the
              PARKED byte) and advances write→+1; bitpos survives
  drive#2     43 bits; 5 drains (write +1→+6, wo→6)
  Wr2Pkt#2    comp[0..6] → framer[9..15]  (wo 9→15)
  finalize    WrPadding: enc[1] = 0x81, marker enc[15] = 0x80
```

So the final 16-byte packet = `[00 reserved] [81 padding header]
[00] [drive#1 payload ×6] [parked acc + drive#2 payload ×6] [80
marker]`.

The interlude **park** is DECOMPOSED into two vendor-verified
primitives (no separate writer): the Wr2Pkt#1 bookkeeping zeroing
(the move consumes the whole pending window, so `ro == wo` → both
offsets zeroed, handle parked at base — `framer_wr2pkt` already
models this) + `AxFramerWrOLAHdr` (0x7280), whose disassembly is the
tail call `BitWr_Write(handleA, memub(handleA+3) & 0x7f, 8)` — in the
target flow the mailbox high byte is 0, so it writes 8 zero bits from
the parked handle, draining `acc` into `data[0]`. The parked byte
becomes the first byte of the Loop B move (the two ENC copies differ
by it). The drive-entry trace also pinned: f0 runs ONE drive through
the Loop B site only (its state[8]!=1 gate route skips the main chain;
Begain cursor wo=2, not 3), the per-frame Begain carries are
{acc=0x10, bp=4} (f0/f1) and {acc=0x4, bp=2} (f2/f3), and every drive
writes 43 bits on the current image — the old-image caseG3's 64-bit
shape does not carry over. The drive-input re-capture on the 294-flip
image (`.scratch/drive_entry2.log`): code matrix [0x10, 0×7]
(unchanged structural front), m22d4/m22d8 = 0 (the old 5/5 came from
the 0x9ad0 quirk perturbing the RQS entry stores), strats = 6, the
band record all-zero, cnt_21b4 counting down 9,9,8,7,6,5,4 per drive.

The roll is replayed BYTE-EXACT in the mirror:
`replay::tests::roll_replay_enc_out_exact` (the 16-byte steady-state
packet) and `roll_replay_f0_single_move` (f0's 9-byte packet) run the
captured states through the mirrored `framer_wr2pkt` + the
bookkeeping sync + the `ola_header`-shaped 8-bit write.

**The full frame runs end-to-end through the mirror**:
`session::tests::session_current_image_f2d1` / `..._f2d2` verify the
re-captured 43-bit drive fixtures (payload bytes + exit handle state
exact on the first run), and `session_full_frame_payload_to_enc`
chains the whole steady-state frame — Begain (the overlap route,
computed from the f2 entry capture: no seeded carry anywhere) →
drive#1 → Wr2Pkt#1 → park → drive#2 → Wr2Pkt#2 → finalize — through
the mirrored primitives and lands the vendor FINAL
`04008100 24498020 10040092 80922409` byte-exact. The productized
executor is `encoder::SteadyFrameEncoder::run_frame` — the same chain
as a reusable API: it owns the buffers/handles/descriptors + the
`LosslessSession` ledger and chains frames (the f2→f3 test runs the
capture stream with NO seeded carry — frame N+1's Begain sees frame
N's drive#2 residue + the Wr2Pkt#2 park automatically). The quantize
front (PCM → io ring → pump → CWBuf → C08Run → the code matrix/pred
fields) stays caller-driven (`FrameInputs`) until its end-to-end
wiring is witness-verified; the f0 transient (Loop B only, the 9-byte
packet) remains a replay fixture. The Begain exit's
composer park is part of the chain: the `0x723c`–`0x7250` bookkeeping
zeroes the sdesc offsets and stores `*composer[0x229c]` (the data
base) at `[0x2290]/[0x2294]` = the handle's read/write, overwriting
the flush's wp++ / the stitch's read++ (the `postbegain.log` @0x4540
capture: every Begain exit parks the composer at {carry, +0, +0} —
the drive#1-entry seed follows directly; the `data[0]` flush byte
survives in the data region, the pointers do not).

**The PointerUpdate decode (0x7be0) resolved the wo-sync invariant
and the buf[8..12 "discrepancy"]** — one unified formula:
`delta = write − *handle[0x1c]; *(handle[0x1c]+8) = delta` (the
`AxBitWr8BS1_Flush` tail carries the identical store). The target is
whatever the desc pointer addresses: in the real runs
`handle[0x1c]` = the composer desc struct, so delta = write −
desc.base lands at desc+8 = **wo — the wo sync** that makes
wo = write−base at every Wr2Pkt entry, and buf[8..12] stays zero
(not a disagreement). In the validator fixtures `handle[0x1c]` =
BUFA, so the same formula reads buf[0..4] and writes buf[8..12] —
the old "delta word" was the aliasing-layout artifact. The mirror
keeps both targets: `BitBuffer::pointer_update` (fixture) +
`pointer_update_desc` (real run — the full-frame test's wo sync).

The transient frames are fixture-exact too
(`session_current_image_f0d1` / `..._f1d1` / `..._f1d2`): f0's drive
carries the frame-0 init's w22dc=0xff → the pred value-1 writes →
44 bits (the steady frames' 43 + 1); f1 drive#1 exits {acc=0x48,
bp=1, write=+5} — the 0x48 is the byte the park commits at data[0]
(the f1 drive#2 seed); f1 drive#2 (post-park seed {acc=0, bp=1,
write=+1}) drains 6 bytes at buf[1..7]. The f1d1 fixture pinned a
capture subtlety: the payload is the DRAINED window — the capture's
data[5]=0x24 is f0's stale leftover and never enters the move
(comp[0..5]). f3's drives reproduce the f2 payloads byte-identically
(steady state).

The run also refreshes the reference stream: the 294-flip
hardware-accurate image (0x9AD0 unflipped) produces
`OUT: 04008100 24498020 10040092 80922409` — the stale
`c8f4_old_patched` stream (`04808100 8410c221 …`) was captured on
the 295-flip image where the 0x9ad0 packet-start quirk still
perturbed the RQS entry stores. Per-frame OUT0: f0 `0x85108100`,
f1 `0x82108100`, f2/f3 `0x04008100`.

**The Begain carry chain — FULLY resolved (round 18)**: the carry
(the composer handle seed at drive#1) depends on `GetUnRead` AFTER
the Begain-entry flush. f0/f1 park fresh/parked ({acc=0, bp=8},
read==write) → GetUnRead=0 → the SHORT path, and the mirror
reproduces the captured carry {acc=0x10, bp=4} exactly (pre-occupy
{0x20, bp5} + the 9-bit header V = h29c8>>3 = 1 → drain 0x20, carry
0001<<4 = 0x10 — pinned by `replay::tests::begain_front_localization`).
f2/f3: the previous frame's drive exits {acc=0, bp=6} / {acc=0x40,
bp=4} (the in-vivo capture) → the Begain flush DRAINS the residue to
a whole byte (write→+1) → GetUnRead = 8 → the overlap-continuation
route — now MIRRORED (`FramerBegainOut::Overlap`): the overlap
prefix `BitWr_Write(2, 2)` ENTERS at bitpos = 7−width = 5 →
{0x10, 3}; the `BitBufferMove` stitch merges the flushed byte's top
3 bits into the prefix byte (f2 0x10 / f3 0x12 — the capture's
enc[1] = 0x12 confirms); the 9-bit header V = h29c8>>3 = 1 from bp=3
→ the captured carry **{acc=0x4, bp=2}** — `Rf2c6a0d800e0` /
`Rf2c4a40d800e0` fixture-exact (the arg3 desc capture `desc[2] = 0`
— `.scratch/begain_desc.log`; the write-pointer ledger closes:
short exits +2, overlap exits +3).

## 6. Repo layout

```
aptXL/
 README.md this repo
 LICENSE MIT
 Cargo.toml Rust workspace
 crates/
 aptx-r3/ independent encoder reimplementation: bit writer +
 reader, Exp-Golomb writers, R3 quantizer,
 Golomb-Rice encoder/decoder, entropy search,
 GRice composer, framing
 aptx-android-jni/ Android JNI exports (Rust jni crate → libaptxforge_enc.so)
 aptx-enc-ffi/ C-ABI boundary for a native C++ hook layer
 aptx-bench/ benchmark harness
 tools/
 validate_r3/ vendor quantizer qemu probe (see its README)
 validate_rice/ vendor Golomb-Rice encoder qemu probe
 validate_grice/ vendor GRice-setup qemu probe
 validate_chunksize/ vendor chunk-size field qemu probe
 validate_entropy/ vendor EntropySearch probe
 validate_gricewrite/ vendor GRice payload-writer probe
 validate_predictorinfo/ vendor predictor-info header probe
 validate_olaheader/ vendor framer-kind header probe (framing seed)
 validate_gricec10/ vendor GRice_C10 orchestration probe
 validate_blockr3q/ vendor block-R3 quantizer probe
 qemu-oracle/ full-vendor-encoder QEMU oracle (findings ledger)
 docs/
 ARCHITECTURE.md this file
 linux/
 README.md native verification + PipeWire plugin plan
 android/
 README.md single-APK LSPosed module design + per-OEM
 hook field maps + Gradle project
```
