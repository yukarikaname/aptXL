# PipeWire plugin — the boundary plan

The encoder side is DONE and productized: `crates/aptx-pwcodec` is the
codec session (PCM s16 in → 16-byte A2DP media packets out) over the
witness-exact `aptx-r3` chain (ring slot → pump → quantize Process →
code write-back → Begain/drive/Wr2Pkt → packet; rounds 18/19). What
remains is the plugin shim that hands that session to PipeWire.

## The one C boundary (by PipeWire's design, not encoder FFI)

PipeWire loads codecs as **spa plugin modules** — a C ABI vtable
(`spa_module` / plugin factory / codec info + process callbacks). That
ABI is PipeWire's loading contract; it is NOT FFI into the encoder —
the encoder stays pure Rust (`aptx-r3` is `no_std`, allocation-free)
and the shim only moves buffers across the boundary.

Two shapes, decided in the Linux verification round:

1. **Rust cdylib implementing the spa module ABI directly** — zero C,
   but the vtable layouts must be pinned against the exact PipeWire
   headers (they version per release);
2. **Thin C shim (~200 lines) linking a Rust `staticlib`** — the shim
   implements the spa ABI in C and calls a small exported Rust surface
   (`aptx_pwcodec` session new/push); the encoder itself never sees C.

Either way the Rust API is the contract; the choice is packaging.

## Wiring sketch

```text
BlueZ endpoint (codec negotiation: aptX / aptX Adaptive / Lossless)
  → PipeWire media endpoint → SPA codec plugin (the shim)
    → CodecSession::new()            (steady-window attach — f2 entry
                                      capture: composer residue {0,6},
                                      countdown 7; see the crate docs)
    process callback (chunk of s16 stereo)
      → CodecSession::push(pcm, out) (slot staging; one packet per
                                       completed 0x780-byte slot)
      → out fragments → the A2DP media stream
```

- Slot = 480 stereo frames = 10 ms @ 48 kHz = one 16-byte media packet.
- The f0/f1 transients (Loop B, 9-byte packets) are not mirrored —
  the replay fixtures pin them; a production attach should either skip
  them (start mid-stream, as the session does) or grow the Loop B
  mirror as the next RE item.
- The consumed-words-per-slot accounting (the oracle's 16 pumped vs
  480 advanced per frame) is the next oracle round's item — the
  session emits one packet per completed slot regardless
  (`crates/aptx-pwcodec` module docs).

## The ABI investigation (2026-12-29, pinned to PipeWire 1.6.12)

Completed against the owner's Fedora 45 box (pipewire 1.6.12, bluez
5.88, BT adapter present) + the upstream sources at tag `1.6.12`:

- **Entry symbol**: a codec plugin exports exactly one public symbol,
  `spa_handle_factory_enum` (`SPA_HANDLE_FACTORY_ENUM_FUNC_NAME`,
  `spa/support/plugin.h`); the plugin body is `media-codecs.c`'s
  `#ifdef CODEC_PLUGIN` skeleton + the `MEDIA_CODEC_EXPORT_DEF(basename, ...)`
  codec list. Factory name = `MEDIA_CODEC_FACTORY_NAME(basename)`.
- **Private interface version**: `SPA_VERSION_BLUEZ5_CODEC_MEDIA` is
  **16** at 1.6.12 (17 on master — the struct grows per release; the
  build MUST pin the host's version or the loader rejects the plugin).
- **Loader**: `codec-loader.c` dlopens `bluez5/libspa-codec-bluez5-*`
  from the spa plugin dir (`/usr/lib64/spa-0.2/bluez5/` on Fedora;
  user-level `~/.local/lib/spa-0.2/bluez5/` also works — the script
  install shape).
- **The upstream aptX reference EXISTS**: `a2dp-codec-aptx.c` (MIT,
  Wim Taymans) implements aptX / aptX HD / aptX-LL(+duplex) with
  **libfreeaptx** as the encode/decode backend — Fedora simply does
  not build it. It pins everything we need: the caps structs
  (`a2dp_aptx_t`/`a2dp_aptx_hd_t`/`a2dp_aptx_ll_t`, vendor ids
  0x4f/0x1, 0xd7/0x24, 0xa/0x2), `fill_caps`/`select_config`/
  `enum_config` (S24 format, freq choice pods), the RTP header for HD
  (12 bytes, pt=96), frame sizes (classic 4 B, HD 6 B), `codesize`
  (24 B), the `max_frames`/`need_flush` packet loop, and
  `get_block_size`. Our plugin = this structure with the libfreeaptx
  backend replaced by the Rust `CodecSession`.
- **Host state**: no aptX plugin shipped (the gap we fill); LDAC/
  AAC/OPUS/SBC present; pipewire+wireplumber run as USER services.

### The landscape (2026-12-29 survey) — the route is validated, the
### plumbing priors are free

Upstream's aptX plugin backend (libfreeaptx, LGPL-2.1+) covers
**classic aptX + aptX HD only** — no Adaptive, no Lossless
(confirmed by the library's own docs). But three active 2026
projects do exactly what this repo does (Rust encoder + spa codec
plugin), and they hand us the priors we were about to spend rounds
on:

- **theacrat/aptx-linux** — pure-Rust encoder ("bit-exact against
  the vectors"), spa cdylib on `SPA_VERSION_BLUEZ5_CODEC_MEDIA` 16 /
  PipeWire 1.6.x (the version we pinned), tested BlueZ 5.87 +
  WirePlumber 0.5. THE key prior: PipeWire 1.6 loads codec plugins
  from a FIXED filename list and only offers codec ids in
  `enum spa_bluetooth_audio_codec` — Adaptive is in neither. Their
  slot mechanism (ADR 0002/0004): install as
  `~/.local/lib/spa-0.2/bluez5/libspa-codec-bluez5-aptx.so` (the
  user dir wins the load order), BORROW the aptX / aptX-HD codec
  ids, and dlopen the real system plugin for passthrough of the
  codecs we don't replace. This solves the negotiation problem
  without patching PipeWire.
- **AKS-Logic/aptx-adaptive-linux** — Auto+LL+HQ profiles; LL =
  48 kHz **348-byte frames**, Hi-Res = 48 kHz **656-byte HQ frames**
  via a "vendored R2 encoder under QEMU" — the same oracle
  methodology as this repo, one encoder generation behind (R2 vs
  our R3). Tested on a Bose QC Ultra. Their frame sizes are the
  real-audio packetization ground truth.
- **arkq/openaptx PR #12** — the bluez-alsa author's Adaptive
  attempt (2026-09), not yet hardware-tested.

Differentiation: none of them ships Lossless (FT 0x10), and
none has instruction-level vendor-bit-exact validation of the R3
family (theirs is vector-exact or R2-vendored). The plan absorbs
their plumbing (slot/borrow/passthrough, frame sizes) with our
encoder.

Deep-dive (2026-12-29, `.scratch/aptx-adaptive-ref` = AKS-Logic
clone; theacrat's repo went private — its ADRs survive in the
survey cache):

- **Two plumbing shapes, one winner for us.** AKS-Logic PATCHES
  PipeWire (new codec ids 0x301-0x304 in `enum
  spa_bluetooth_audio_codec` + type-info rows + in-tree plugin
  files) and BlueZ. theacrat patches NOTHING: the plugin installs
  as `~/.local/lib/spa-0.2/bluez5/libspa-codec-bluez5-aptx.so`
  (the user dir wins the `SPA_PLUGIN_DIR` load order), borrows the
  `APTX_HD` (owner) + `APTX` (alias) ids, exports two
  `media_codec` entries per endpoint following PipeWire's own
  `sbc`/`sbc_xq` pattern (ADR 0003), and at factory init dlopens
  the real system aptX plugin to pass the codecs it doesn't replace
  through (aptx_ll ×2, ll_duplex ×2, …). Our stated goal is STOCK
  BlueZ + PipeWire → the theacrat shape is the one we adopt.
- **Real-audio frame timings (AKS, measured on air, Bose QC
  Ultra):** LL = 360-byte wire frames / 10.0 ms (σ 0.01 ms), HD =
  668-byte / 12.0 ms at the top ladder row, adaptive = 672-byte at
  high level. theacrat: LL 265 kbps, HQ 364→427 kbps adaptive
  climb; R2 44.1/96 kHz offline-tested. These are the
  packetization targets for our R3 output mapping (the degenerate
  oracle capture's 16-byte packets were the silent-route stub).
- **Encoder provenance, both clean-room:** AKS ships a C port
  matching frozen reference packets (44/44 parity) with the
  reference packets generated by a vendored R2 encoder UNDER QEMU —
  the same oracle methodology as this repo, one generation behind
  (R2 vs our R3, and no Lossless). theacrat's build EXTRACTS the
  numeric tables from the device's `libaptXAdaptiveEnc.so`
  (R1/R2.x, `/vendor/dsp/adsp/`) with a checksummed spec — same
  caller-injected-tables constraint we already honour.
- Sample rates: AKS advertises 44.1/48/96 kHz (96 kHz gated on the
  sink caps 0x20 bit); theacrat's checkpoint is 48 kHz stereo only.
  Our R3 route is capture-verified at 48 kHz — matching theacrat's
  scope, ahead of nobody else's Lossless claim.

### Runtime bring-up (2026-12-29, the owner's Fedora box)

The first plugin `.so` is BUILT and LOADED by stock PipeWire:

- `crates/aptx-pw-plugin`: the C half (vendored 1.6.12
  `media-codecs.c` skeleton + our `codec_aptx_r3.c` — the owner/alias
  entries on the borrowed `APTX_HD`/`APTX` ids) + the Rust half
  (`CodecSession` behind a four-function C ABI). Built in the
  distrobox `dev` container (pipewire-devel + bluez-libs-devel).
- **The rustc cdylib version-script gotcha** (found via a fake-cc
  linker trace): rustc links cdylibs with a generated
  `--version-script` export whitelist — C symbols outside it are
  demoted to local and `dlsym` never sees them (`#[no_mangle]` Rust
  exports DO make it). Fix: the vendored entry is compile-time
  renamed (`-Dspa_handle_factory_enum=r3_codec_plugin_enum`) and
  re-exported through a Rust forwarder. The C objects go in as
  direct link args (an archive's members would all be dropped —
  nothing references them at link time).
- **Loaded**: after the installer's drop-in, the wireplumber process
  maps list `libspa-codec-bluez5-aptx.so` alongside the system
  codecs — the handle is KEPT, which proves the interface-version-16
  check passed and both codec entries registered (the loader only
  retains handles with ≥1 codec). A `ctypes` dlopen + `enum` call
  returns rc=1 with a live factory before that.
- **The SPA_PLUGIN_DIR gotcha** (the hard way): the env var REPLACES
  the whole plugin search path — it is NOT prepended. A user-dir-only
  value starves the system plugins and wireplumber SEGVs at startup
  (`can't make support.system handle` → NULL deref in
  `wp_core_constructed`). The installer's drop-in lists the user dir
  FIRST (it wins the aptx slot), then the system dir.
- Still open for the runtime: an Adaptive headset to pair (endpoint +
  profile verification needs a real sink), and the v2 passthrough
  dlopen of the system aptX plugin.

### The honest blocker before the shim produces usable audio

The upstream plugin's encode contract consumes S24 PCM and emits
wire-format aptX frames. Our `aptx-r3` chain is byte-exact against
the vendor binary **for the oracle's capture route** — but the
oracle's quantize front never received real producer-driven audio
(the round-12 finding: "no sample data reaches the quantizer input
in ANY mode"; the captured code matrix `[0x10, 0×7]` is the degenerate
route). So the packetization mapping (our frame output → RTP-framed
MTU-sized packets for real earbuds) can be WRITTEN now but cannot be
VALIDATED until a real-audio oracle round drives the vendor `.so`
through the full producer call pattern and captures real adaptive
frames. That round is the next RE campaign; the shim scaffolding
(vendored 1.6.12 headers, `build.rs` cc, the Rust export surface,
`codec_aptx_r3.c`) follows it directly.

## Verify (owner's Fedora box)

```sh
./linux/verify-native.sh              # the Rust gates (proven recipe)
# then, with the PipeWire headers installed:
#   build the shim per the chosen shape above,
#   load:  pw-metadata / wireplumber codec preference aptX
#   check: the encoded stream matches the capture
#          (04008100 24498020 10040092 80922409 for the planted ramp).
```