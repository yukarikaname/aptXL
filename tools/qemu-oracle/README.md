# qemu-oracle — full-vendor-encoder QEMU oracle

Boots the **whole** user-supplied `libaptXAdaptiveEnc3.so` under
`qemu-system-hexagon` with an independent load model, so the mirrors can
later be validated end-to-end (feed PCM → capture the aptX stream)
instead of only function-by-function.

Nothing proprietary is stored here: the library bytes are read at run
time from the path given on the command line.

## Status — boot sequence verified 2026-12-23

`oracle_probe.py smoke` runs `_init`, `SizeofAptX3Encode` (0x4880) and
`SizeofAptX3Scratch` (0x48a0) through the baked PLT/GOT:

    image: 0x11418 bytes, 160 relocations applied
    SizeofAptX3Encode  = 0x3df8 (expect 0x3df8) OK
    SizeofAptX3Scratch = 0x60d8 (expect 0x60d8) OK
    trap log = 0x0 (0 = no trap stub hit)

`oracle_probe.py create` runs the full boot — `aptX3Init()` (one-time
global init via `axOnce` → `AxCoreInit`) + `aptX3Encode_Create` — and
verifies the state writes:

    init = 0x0, create_ret = 0x0, handle[0] = STATE,
    STATE[0x2c] = client[2], STATE[0x34] = client[0],
    STATE[0x33b8] = tag, trap log = 0 — boot sequence: OK

## Load model

* The library is ET_DYN with **vaddr == file offset** for every
  loadable section — the raw file maps onto [0, ~0x11418] (bss
  zero-fills past EOF).
* The PLT slots are indirect (`r14 = pc+##; r28 = memw(r14); jumpr
  r28`) — `.plt` is never touched: all 160 relocations (`.rela.dyn`
  73 + `.rela.plt` 87) are **baked into the image** at build time.
  Internal symbols resolve to their vaddr (base 0); the 11 imports
  resolve to stub addresses at 0x12000+.
* Stub bodies: byte-wise memcpy/memset (+ the aligned-memcpy variant
  as an alias), no-op vsnprintf/__cxa_finalize/
  __register_frame_info_bases. The six `__hexagon_{u}div*`/mod/divsf3
  helpers are **trap stubs** (unique code → TRAP_LOG 0x13000, then
  spin) — an encode-path run will show which are really needed, and
  those get real bodies.

## QEMU reset contract (empirically pinned — bisect evidence)

1. **Reset PC = 0x0.** Marker-store bisect: a store+spin at 0x0 runs;
   a second marker at 0x14 never fires when the 0x0 path jumps away
   (RESULT read back over the monitor socket).
2. **r29/r30 must be initialised first — nothing commits otherwise.**
   A bare `store; spin` at 0x0 NEVER writes, silently and
   deterministically (3/3 reruns); initialising *either* r29 or r30
   as the first instructions makes it work. Every working probe
   (beprobe et al.) starts `r29/r30 = #...` — that is why they always
   worked; the failure mode (silent non-retirement, not a crash) is
   what made it tricky to find.
3. **The image's ELF header must not sit under the reset path.** The
   non-instruction bytes at [4,0x40) trip the translator
   (`Assertion tb->size != 0, setjmp_gen_code`) when reached. The
   merge therefore **overwrites [0,0x70) with the driver `_start`**
   (r29/r30 init + `jump START`); nothing at runtime references the
   header (relocations were baked from the original file).
4. One flat binary is loaded at `addr=0x0` (the proven beprobe model —
   llvm-mc sections start at VMA 0, so absolute `.org` values cannot
   be loaded separately; merging avoids that entirely).

## Memory map

| Region      | Address  | Content                          |
|-------------|----------|----------------------------------|
| image       | 0x00000  | whole .so (relocations baked); [0,0x70) = `_start` |
| stubs       | 0x12000  | memcpy/memset/no-ops/traps       |
| TRAP_LOG    | 0x13000  | trap code (0 = clean)            |
| RESULT      | 0x13100  | smoke results                    |
| driver      | 0x14000  | `_start` body (stack init + calls) |
| stack       | 0x30000  | r29/r30 (grows down)             |
| heap        | 0x40000  | reserved for Create/Encode bufs  |

## ABI — pinned empirically (marker-bisect, 2026-12-23)

The wrapper (`aptx_adaptive_enc_module.so.1`) loads the library via
`LoadAptxAdaptive3Encoder` (0x15dd0) + dlsym; its table maps the whole
API: `+0x08 aptX3Init`, `+0x14 aptX3Encode`, `+0x18/0x1c` the Sizeof
fns, `+0x20 aptX3Encode_Create`, plus SetBER/SetProfileMode/
GetCurrentParameters/GetConfig/SetBitRate/SetCompression/ForceResync/
SetMarker/GetDlistV30/GetOverLap/SetDebugDir/Destroy.

**`aptX3Init()`** (0x4d00): no args; one-time `axOnce(OneTimeInit)` →
`AxCoreInit` (global table init); returns 0. No trap stubs needed.

**`aptX3Encode_Create(handle, client, capX, STATE, tag)`** (0x48e0) —
the disassembly's `combine` reads invert the naive arg mapping
(`Rd:Rd+1 = combine(Rs,Rt)` puts **Rt in the low register**); the
marker probe settled it:

* `handle` (arg1): needs `handle[0] == 0` (fresh); Create stores the
  STATE pointer there.
* `client` (arg2): dereferenced — `byte[0] → STATE[0x34]`,
  `byte[2] → STATE[0x2c]`, `word[4] → STATE[0x30]` (vendor reads with
  `memub`; note Hexagon `memb` SIGN-extends).
* `capX` (arg3): zeroed OK; rides into
  `axCapExchange_Process(STATE+0x44, capX)`.
* `STATE` (arg4): the encoder state — **this** is the
  `SizeofAptX3Encode` (0x3df8) struct, NOT arg1. Create leaves ~65
  non-zero init words (0x44/0x48, 0x54/0x58 = 0x49a, 0x8e0 = 0xe666,
  0x8e8..0x8f4, 0x1b88..0x1ba0, 0x23e8..0x251c, …).
* `tag` (arg5) → `STATE[0x33b8]`.
* Returns 0 on success, 0x8002 on bad args (null handle/client/STATE,
  or `handle[0] != 0`).

**`aptX3Encode(STATE, ioDesc, rates)`** (0x3f38) — arg1 is the
Create-arg4 STATE; arg3 is a 5-word rate/watermark descriptor; arg2
is the io descriptor `{read@0, advanced@4, limit@8}`. Error exit
returns `r23` (init 0x8002). Empirical error taxonomy
(`encode` mode):

* all-zero rates → `0x8002`;
* passing shape: `f0 ≤ f4 ≤ f8 ≤ fc ≤ f10`, all non-zero, **and**
  `f0 == f8`, `fc − f0 > 0xb`, `f10 − fc > 0x3f` (violations →
  `0xf014` / `0xf016` — the `AxPackerCfg0_RunAudio_Packet_alignment`
  error family, which the encode path also calls inline at 0x4134);
* `state[0x14] = io[8] − io[0]` (consumed) — confirmed by the
  post-call state diff.

**Setters (empirical).** `aptX3Encode_SetBitRate(STATE, rate)`:
`STATE[4] = rate`, `STATE[0] += 1` on change, ret 0 (the disassembly's
packet pairing misleads here — the oracle settles it).
`GetConfig(STATE, out)`: `out[0] = STATE[0x1b8d]`.
`GetCurrentParameters(STATE, out)`: `out = {byte STATE[0x34], byte
STATE[0x2c], word STATE[0x30]}` — the client-descriptor shape
(`byte[0]` profile, `byte[2]` channels, `word[4]` rate).

## Encode path — DSP runs, output mechanism pinned [qemu-verified 2026-12-23]

`encode` mode runs the verified driver loop: init → create (client
ch=2) → SetBitRate → **4 frames**, each = `SetProfileMode(6, 0)`
(arm) → restore `desc[2]` → advance io → plant 960-sample PCM at
ring+limit → `aptX3Encode(STATE, io, desc)`. Result: **4×ret 0,
canary RETURNED, trap log clean.**

### The 5-word descriptor is an OUTPUT-BUFFER descriptor, not rates

`desc[0]` is the **output buffer ADDRESS** — the encoder writes its
header word there (verified three ways: f0=44100 → writes at 0xac44;
f0=48000 → 0xbb80; f0=ENC_OUT → ENC_OUT). Entry validation (all
non-zero, ordered) + `f0 == f8`, `fc − f0 > 0xb`, `f10 − fc > 0x3f`
(violations → 0xf014/0xf016). The earlier "rate ladder" reading was a
fixture coincidence — 44100/48000 passed the checks as numbers and
landed as .text addresses.

**The encoder mutates `desc[2] ← desc[3]`** (a write-cursor advance).
A second call without restoring `desc[2]` hits `f8 == fc` → **0xf016**
— that was the mystery second-call failure. The driver loop restores
it per frame.

### DSP gating — SetProfileMode(profile, 0)

`state[8] == 1` arms `BitPoolAdjust` + `AxCompressorRun` (the 0x4244
gate; the else-branch at 0x4660 bails on the chunk-threshold compare
with a fresh state — that is why earlier runs showed zero DSP state
change). `state[8] = 1` comes from **`SetProfileMode(profile, 0)`** —
the enable==0 path (0x4b5c → 0x4b10); enable≠0 takes the immediate
SetCfg path instead. The encode consumes the arm (state[8] back to 0).
Profile map: p2→6, p6→0x11, p7→0x10 (r17); `state[0x34] = profile`.

With the arm in place the compressor genuinely runs: 9 band triples
`{0xf4, 8, -1}` at `state[0x2454+]`, bit pool at `state[0x4c/0x50/0x54]`
(0x400), compressor config at `state[0x8e8..]` (8→1, 0xa0→0x14),
framer config + rate echo at `state[0x3310..0x33b0]` (framer base
confirmed: Create calls `AxFramerCreate(state+0x3310)` and
`AxCompressorCreate` → `state[0x32f0]`).

### Ground-truth flow trace + first packet-shaped output [qemu 2026-12-23]

`-d in_asm` on a single armed frame gives the real control flow:
ConvDataToBuf#2 → post-align → **GetUnRead** (framer[0]≠1 → 0x4360,
NOT the BEP gate) → DSP gate → BitPoolAdjust → **CompressorRun** →
post-compressor (`state[0x1b8c] == 0xff` during the run!) → **jump
0x45b0: AxFramerWr2Pkt + AxCompressorOnChunkComplete + OLAHdr** →
CheckConfig → divsi3 → FramerBegain (ret ≠ 0xf011 → loop back to the
DSP gate). BEP (0x43e0) and the rate-adapt block (0x43fc) do NOT fire
in this configuration. After Wr2Pkt: `state[0x10] = state[0x28]`,
`state[8] = 0` (disarm — matching the per-frame re-arm loop).

**The OUT buffer now receives structured encoder output**:
`7f 00 20 81 | fc 0f ff 9f | 80 80 00 00` + sentinels
(`0xfffffffd`/`0xffffffff` at +0x7f8/0x7fc) — Wr2Pkt wrote it. The
composer bit-buffer handle is live (acc=0xc0, bitpos=6, wp advanced
1 byte) — the GRice writer chain runs but emits ~nothing, because
**the PCM never reaches the compressor**:

* `AxCompressorRun`'s SECOND ARG is `state+0xc` (NOT the io
  descriptor!) — its conversion loop reads from
  `state[0xc] + state[0x10] + state[0x24]·k` (ring base + read
  offset; block = `state[0x24]` = ch<<2) and writes the PCM into the
  composer input buffer at `composer+0x10 + composer[8]<<2`
  (= state+0x8f8 + idx·4).
* After a run: `state[0xc] = 0x780`, `state[0x10] = 0xfffff880`
  (= −consumed) → their sum = **0** → the loop reads address 0
  (image garbage). Planting `state[0xc] = ring` from the driver is
  overwritten by the encoder; the f0≠f8 descriptor path gives the
  same result. **The writer of state[0xc]/state[0x10] is still
  unidentified** — that is the remaining gap between "packets flow"
  and "real packets".
* **Input-independence proven** (decisive, 2026-12-23): three runs
  with different ring PCM patterns (0x6100 / 0x1234 / 0x7fff fills)
  all produce the IDENTICAL composer data (0xffc7f42 / 0x809fff) —
  the compressor consumes nothing but the fixed garbage at the read
  address. The 0xffc7f42 pair is the initial-pattern output, not
  encoded audio.
* **THE state[0xc] WRITER IS FOUND** (2026-12-23): `AxConvDataToBuf`
  call #2 (0x410c) takes **r0 = state+0xc** (stack[0x30], set at
  0x400c) — the out struct IS state[0xc..0x24]! So
  `state[0xc] = io[0]`, `state[0x10] = io[4]−io[0]`,
  `state[0x14] = io[8]−io[0]`, `state[0x18] =
  memw(ring−io[0]+0xc)−io[0]`, `state[0x1c] = ring−io[0]`. AxCompressorRun's
  conversion loop reads `state[0xc]+state[0x10]+state[0x24]·k` =
  **io[4] + 8k** — io[4] must be the ABSOLUTE PCM pointer (the
  fixture's 0 → reads address 0 → the input-independence evidence).
* **The chunk-threshold chain**: `aptX3Encode_SetCompression(STATE,
  c1, c2)` → `axCompressorSetCompression(state+0x8e8, c1, c2)` →
  `composer[0x1298] = c1` (= state[0x1b80]); `AxCompressorChunkThresholdUpdate(composer)`
  (0xbb48) then derives the thresholds: state[0x32ac]/[0x32b0]/[0x32b8]
  = 120, state[0x32c0]/[0x32c4] = 240 (for c1 = 1920). With the
  threshold alive, **loop0 actually iterates (120×) over the PCM at
  io[4]+8k** — and the DSP path reaches `__hexagon_umodsi3` (trap
  3) — the first helper demand from the real DSP.
* **umodsi3 implemented** (0x12c00; clang-verified `(r0, r1) → r0`
  remainder; 4/4 vectors green). TRAP_STUBS now: divdi3=1,
  moddi3=2, divsf3=3.
* **The 0xf015 gate**: AxCompressorRun calls `AxCompressorProcess`
  only when `min(state[0x32c4] − state[0x32c8], state[0x32b0]) <= r3`
  (r3 = state[0x32cc] + loop count); otherwise it returns 0xf015
  (set at 0xc868). Statically the fixture should pass
  (min(240−0, 120) = 120 ≤ r3 = 120) but returns 0xf015 — the
  accounting mutates during the call (SetCompression_do at 0x43ac
  runs in the GetUnRead path before the DSP). Forcing the call with
  a NOP patch (0xc88c) makes encode hang — AxCompressorProcess
  infinite-loops on the still-degenerate accounting/input.
* Pre-encode accounting (Create + SetBitRate + client-rate +
  SetProfileMode(6,0) + SetCompression(1920,0) + ChunkThresholdUpdate):
  32ac=120, 32b0=120, 32b8=120, 32c0=240, 32c4=240, 32c8=0,
  32cc=0, 32d4=1, 32e0=2. Post-encode: 32cc=30, 32a8=2, 32dc=1.
* **THE FT-BYTE GATE** (in_asm-decoded): AxCompressorRun's 0xc768
  check `(FT & ~1) == 0x10` picks the conversion path; FT =
  `state[0x1b8d]` (composer+0x12a5), whose ONLY writer is
  `AxCompressorSetCfg(composer, cfg)` (0xb90c: FT = cfg). With
  FT = 0 (fresh), the run took the 0xc800 analysis-first path with
  count minu(state[0x32d8]=0, …) = 0 → 0xf015. **Planting
  state[0x1b8d] = 0x11 flips the run onto the conversion path**:
  loop0 iterates 120× over the PCM at io[4]+8k, the 0xf015 gate
  passes (min(240−0,120) = 120 ≤ r3 = 120), and **AxCompressorProcess
  IS CALLED** — encode ret goes 0xf015 → 0 and the OUT buffer gains
  fresh content (0x2000 at +0). The DSP→Process chain is alive.
* Remaining hang: after Process, the encode's Begain/DSP loop
  (0x454c: Begain ret ≠ 0xf011 → back to 0x4224) never terminates —
  the packet-boundary accounting (Begain's 0xf011 return) is not
  reached, and the composer bit-buffer data region is still empty
  (Process wrote nothing there yet). **Next slice**: (1) what makes
  Begain return 0xf011 (the packet-complete condition), (2) what
  feeds the composer bit buffer inside Process (the GRice chain
  needs the quantized subframes — check the Process call's inputs /
  the {0xf4,8,-1} band triples' role).
* `AxEncodeSetupInputAudioBlockQueued` takes **(composer, io)**, not
  (state, io) — its internals read composer[0x12a5] (= the FT byte
  state[0x1b8d]) and composer+0x29f0 (= state[0x32d8]).
* `state[0x1b8c]` (word) == 0xff during the run — set in the
  0x4360/SetCompression_do region (the only writer of
  composer[0x12a4] is `axCompressorSetCompression_do`, which copies
  composer[0x1290]).

### The full entropy chain decoded (2026-12-23, in_asm + bisects)

* **Begain's 0xf011** (the DSP-loop terminator at 0x454c) fires ONLY
  when the composer bit buffer has unread bits:
  `r20 = AxBitBufferGetUnRead(composer+0x2280)`; `r20 != 0` →
  BitBufferMove → return 0xf011. Empty buffer → loop forever.
* **AxCompressorProcess tail-jumps to the entropy coders**:
  `jump AxEntropyComposerGRice_C10` (0xc6d0) / `jump
  AxEntropyComposerHuff_TID0` (0xc6ec) after `AxCompressorC08Run` —
  that is why `call`-greps found no callers.
* **Process's C08 gate**: `composer[0x2968]` (state[0x3250]) ≠ 0 →
  C08Run path; == 0 → `callr state[0x32f0]` =
  **AxBitAlloc_Run_MonoMusic** (0x52d0 — Create stores it there; the
  FT=0x11 path is trivial: composer[0x22f4] = 2; the FT=0x10 path is
  the real bit allocation).
* **The gate's opener**: Process's NON-FT path (FT ∉ {0x10,0x11})
  writes `composer[0x2968] = mux(composer[4] == 0, 0xff, 0)` — the
  gate opens ONLY when composer[4] == 0 at that moment (plant
  state[0x8ec] = 0).
* **AxCompressorSetCfg(composer, cfg)** (0xb8b4): FT = cfg (0xb90c);
  p1 path (cfg − 0x10 ≤ 2): band table {0xf4, 8, −1} stride 0xd4 at
  composer+0x1b60 (**the {0xf4,8,-1} triples' origin**), thresholds
  state[0x32ac]/[0x32b0] = 0x100, composer[4] = 1, composer[0] = 1,
  composer[0x29f8] = 8. FT=0x11 → profile 6 (ULL), 0x10 → profile 7.
* **SetupInputAudioBlockQueued(composer, io)** (0x3d8c):
  `state[0x32d8] = (io[8]−io[4]) / io[0x18] >> 3` (analysis blocks)
  and `state[0x32b0] = 0x40`. Verified: block 0xf0 → 1 block,
  0x60 → 2, 1 → 240.
* **SetProfileMode re-arm is a NO-OP** when `state[0x34] == profile`
  (identity check at 0x4a78) — the arm must be planted directly
  (state[8] = 1, state[9] = mode) or state[0x34] changed first.
* **encode's 0x45e8** calls `AxCompressorSetCfg(composer, state[9])`
  — FT mutates mid-loop (this is where the C08Run/GRice/Huff TBs in
  an earlier trace came from: phase A's own Begain loop after the
  internal SetCfg set FT = 0x11).
* **loop0's store base** = `composer+0x10` (0xc7c0: `r3 += composer+0x10`
  — easy to miss; NOT an absolute address): converted PCM lands at
  state+0x94c+4k with my fixture (composer[8] = 0x14, composer[0] = 1,
  state[0x32cc] = 1).
* **Current blocker — r29 corruption, pinned to the instruction**:
  the hung phase-B config's PC (read via monitor `info registers`) =
  **0xba78** (a nop inside `AxCompressorSetCfg`, right after its
  memset), with **r29 = 0xffffffc0 / r30 = 0xffffffd0** — SetCfg was
  entered with a stack pointer ≈ −0x30 (two allocframes from r29 = 0).
  So some call in phase A's Begain-loop chain clobbers r29 (or
  underflows it). Ruled out: `CmfbPRPDAnalysis_Create` is balanced
  (dealloc_return at 0x62c8); `AxCWBuf_Reset` is a leaf; SetupQ/encode
  frames balance. The HVX lead weakened: the HVX prototype filter
  (`CmfbAnalysis_RunPrototypeFilter_256tap`, 0x62cc — `vaddw`/`mpy`)
  was NEVER translated in any trace (the analysis path runs other
  code), so QEMU HVX support is not (yet) implicated. QEMU CPUs:
  v5..v66; llvm-mc rejects HVX syntax without a CPU flag.
  **Next tool**: QEMU gdb stub (`-s`) + a hardware watchpoint on r29
  (or entry/exit r29 canaries patched into each chain function) to
  catch the clobberer red-handed. Also still open: the bit-buffer
  handle reading all-zero in the hung runs (suspect a mid-pipeline
  reset), and getting the composer buffer to actually fill so Begain
  sees unread bits and returns 0xf011.

### io/ring contract (verified)

io = `{read@0, written@4, limit@8, ring@0x10, block@0x18}`
(`AxConvDataToBuf`, 0xd200 — pure descriptor translation:
`out[8] = io[8]−io[0]`, `out[0xc] = memw(ring+0xc)−io[0]`,
`out[0x10] = ring−io[0]`). The 0x4120 gate needs `ring[0xc] > io[8]`
→ `state[0x24] = client[2] << 2`; the 0x44ec division
`(state[0x14]−state[0x10]) / state[0x24]` is then well-defined.

### Division stubs + ISA notes

Real `__hexagon_divsi3`/`__hexagon_udivsi3` (shift-subtract,
clang-verified C ABI `(r0, r1) → r0`; 5 vectors green incl. C-trunc
negatives). They clobber r4–r8 — safe per the same-packet/reload
contract at every vendor call site (documented; a harness holding
live values in r4+ across a div call breaks — it did, once).
Hexagon assembler gaps: no `sub(rX, #imm)`, no `cmp.ge`, no `cmp.ne` —
use `add(#-imm)` and complemented `cmp.gt`/`cmp.eq`.

### The io/budget/gate machinery decoded (2026-12-23, session 3)

**io descriptor = RING-RELATIVE OFFSETS, not pointers**: io[0] read offset,
io[4] written/consumed offset (the ENCODER advances it during processing at
0xc860: `io[4] += blocks * block << 3`), io[8] limit. The driver plants PCM
at ring+old_limit and advances io[0]/io[8] per frame (the committed loop);
SetupQ computes avail = io[8] - io[4].

**SetupInputAudioBlockQueued is a PER-FRAME producer API** (verified by
disassembly 0x3d8c): writes composer[0x29f0] (state 0x32d8, "anblk") =
(io[8]-io[4]) when FT&~1 == 0x10 else ((io[8]-io[4])>>3) & -block, and
composer[0x29cc] (state 0x32cc) = min(avail_blocks, budget). Calling it
once is NOT enough — anblk drains to 0 (CompressorRun 0xc850 decrements it
per processed block) and every later frame goes idle.

**The processing budget** = composer[0x29c8] (state 0x32b0). Writers:
axCompressorSetCompression_do (0xbdc0), ChunkThresholdUpdate (0xbc3c),
axCompressorSetTotalBands (0xb7b0 — no callers found). The budget comes
alive via **aptX3Encode_SetCompression(state, level)** (0x4c34):
level=1 -> composer+0x1298 = 1, budget = 8 (the mux(p0,8,2) path with
composer[4]==1). With budget=0 the Process-call gate at 0xc88c
(`min(state[0x32c4]-state[0x32c8], budget) > r3 -> skip`) still CALLS
Process (min=0 <= r3), but Process internally processes 0 blocks.

**encode's chunk-complete epilogue** (0x45c0-0x4614): OnChunkComplete ->
state[8]=0 (arm consumed) -> SetCfg(composer, state[9]) -> FramerSetCfg ->
ChunkThresholdUpdate -> divsi3. encode ALSO calls SetCompression_do at
0x43ac every frame unless `memb(r27) == memb(0x19a)` (0x436c skip; r27 =
stack-saved pointer, 0x19a is a .dynstr byte — unresolved).

**The C08Run death, fully pinned**: C08Run 0x9ff4 loads
`r23 = memw(composer+0x2a20)` — a band-structure pointer with NO writer
anywhere in the library or the wrapper (all 10 references are reads;
0x2a20 = state+0x3308). The 10-band loop (0xa260-0xa294, `tstbit(r19, r24)`
with r19 = composer[0] band bits — SetCfg's p1 path sets composer[0]=1)
dereferences `memw(r23+8)`/`memw(r23+0xc)` -> with r23=0 the fault address
IS 0x8/0xc -> QEMU lands in a non-retirement freeze at pc=0x8/0xc with all
registers frozen (the "pc=0x8 hang" of session 2 was THIS). Two RunQuantStrategy
call sites: 0xa240 and 0xa274 (real RQS = 0x9a80, size 1088 — the old
0x9b44 map entry was wrong). NOPing either call alone does not save the run.

**QEMU cpu-dump r29 is UNRELIABLE for this target**: a healthy completing
16-frame run shows r29 = garbage in all 1643 dumps. The session-2 "r29
stack corruption" conclusion was chasing a logging artifact. The real
freeze mechanism is the null deref above (pc = fault address).

**The bit-buffer plumbing** (bodies live at 0x7600-0x7d00, INSIDE the old
"Begain range" — the hot TBs 0x760c/0x7658/0x7bc0/0x7bf4 are SetBuf /
AxBitWr_Write / GetUnWrote / Flush bodies, NOT Begain internals):
handle = composer+0x2280 (state+0x2b68): +0x4 carry, +0x8 byte accumulator,
+0xc bit position, +0x10 read ptr, +0x14 write ptr, +0x1c desc ptr.
SetBuf(handle, desc): +0x10 = desc[0]+desc[4], +0x14 = desc[0]+desc[8].
AxBitWr_Write writes bytes to *handle[0x14] and advances it per byte
(0x76b4). Data base = state+0x33c0 (desc at state+0x2b4c =
{0x473c0, 0, 0, 0xa38}). **GetUnRead(handle) = ((write-read)<<3) +
handle[4] + (8 - bitpos)** (0x7a00-0x7a18).

**Current stall state** (16 frames, gate-NOP, per-frame SetupQ,
SetCompression(1), arm per frame): frames 0-2 process (dat0 evolves
ffc7f42 -> f0b4004 -> f0b405c; OUT header word 0x7f002081 -> 0x4161a8b ->
0x405c108b), frames 3-15 idle despite budget=8 + anblk=0xf0 refreshed.
desc[2] advances once (f8 <- fc = +0x800). ENC_OUT holds only the header
word + 0x80 + sentinels 0x3000000/0xffffffff at +0x7f4..0x7fc. No packet
payload yet. Open: why processing stops at frame 3; whether chunk-complete
ever fires; what zeroes ENC_DESC in the hung runs.

### The QEMU stale-write quirk — root cause of the C08Run death (session 3)

**Mechanism**: in QEMU 11.1.4 (homebrew, all -cpu models tested), a
0xB-major ALU-imm word with **bit15=0** commits its destination write only
at **TB end** — a plain read of that register **within the same TB** sees
the STALE value. (.new reads see it fine; cross-TB reads see it fine.)
Real hardware commits per packet, so vendor code (compiled by Qualcomm's
assembler, which emits the bit15=0 form) is correct on silicon but reads
stale values under this QEMU.

**The evidence chain** (all qemu-verified):
- `aptX3Encode_Create` 0x492c: `r20 = add(r18,#0x8e8)` (word 0xb0925d14)
  computes the composer pointer; 0x4938: `memw(r18+0x3308) = r20` stores
  it (plain read!) — the store wrote the stale 0.
- state[0x3308] (= composer[0x2a20]) is the **band-structure base** that
  C08Run loads at 0x9ff4 (`r23 = memw(r16+0x2a20)`) and its 10-band loop
  dereferences (`memw(r23+8)`, `memw(r23+0xc)`, …). With r23=0 the fault
  address IS 0x8/0xc — the "pc=0x8 freeze" of the hung configs was this.
- Patching just 0x492c to the bit15=1 encoding (0xb092dd14,
  disassembly-identical per objdump) made the store stick
  (state[0x3308] = 0x448e8 ✓).
- Minimal repros: plain-write + plain-read in one TB → stale; .new read →
  fresh; bit15=1 write + plain read → fresh.
- The desc store at 0x494c (`= r2.new`) always worked because of the
  explicit .new read — that asymmetry was the clue.

**Systematic patch** (`patch_qemu_stale_writes` in oracle_probe.py): flip
bit15 on all 0xB-major bit15=0 words in .text [0x3700,0xd31c).
472 candidates; objdump mnemonic-comparison before/after: **462 identical,
10 excluded** — 3 genuinely change meaning (0x76a8/0x77d4/0x792c: bit15
is an operand bit in those store bundles inside AxBitWr_Write/AxBitBuffer
Move) and 7 only shift a `:endloop0` label (0x53b8/0x54fc/0x5518/0x55e0/
0x5854/0x5918/0x59f4). **WARNING 1**: flipping bit15 is NOT universally
decoder-safe — QEMU's `decode_fill_newvalue_regno` asserts on 16 of the
462 (bisect-verified: 0x422c/0x4234/0x423c/0x4244/0x4940/0x4af4/0x4e60/
0x4e68/0x62b8/0x7704/0x7708/0x7724/0x78b0/0x7c14/0xb0a4/0xc764).
**WARNING 2**: one more word is SEMANTICALLY toxic — 0x4c3c
(`r0 = add(r0,#0x8e8)`, the SetCompression return-value computation)
shares a bundle with the axCompressorSetCompression call: hardware reads
the OLD r0 (the state argument); the flipped read picks up the call's
pending return and SetCompression breaks (pc=0x4c40 freeze). It is not a
quirk victim (r0 is committed cross-TB), so the flip was never needed.
**Final set: 445 flips** (472 − 10 − 16 − 1). Post-patch verification:
state[0x3308] = composer deterministic across runs; the bit-buffer handle
initializes correctly; a 4-frame producer-contract run COMPLETES
(canary OK) with budget=8 alive — the first productive encode frames in
this project's history.

**Also corrected this session**: the session-2 "r29 stack corruption"
conclusion was a **logging artifact** — QEMU's cpu-dump r29 is garbage
even in healthy completing runs. The real freeze mechanism is the null
deref above (pc = fault address), not stack corruption.

**QEMU flakiness**: identical images sometimes complete and sometimes
stall early (memset-stub jumpr / loop) — host-load or TCG-cache related.
Experiment drivers should retry (fresh QEMU process = fresh luck); the
committed-body runs are mostly reliable, minimal ad-hoc bodies less so.

### The frame-2 death — RESOLVED (session 5): our own quirk patch split the packet

Root cause (repro-verified, see `QEMU_JUMP_PACKET_UNFLIPS`): bits[15:14]
of every word are the Hexagon **packet parse bits** — QEMU's
`is_packet_end()` (target/hexagon/cpu_bits.h, upstream) treats PP==0b00
(duplex) or PP==0b11 as packet terminators. The stale-write bit15 flip
turns a PP=0b01 (mid-packet) 0xB-major word into PP=0b11 — an EARLY
packet end. A format-2 conditional jump (`if (cmp…new) jump:t/nt`,
major 0x2) in the same original packet then computes its target from the
SUB-packet base: `target = packet_base + field*2` (field = dist/2 + 6,
llvm-mc-verified) — landing +4/+8/+12 past the true target.

The frame-2 death was exactly this: the flip at 0xc4d0
(`r22 = add(r22,#0x4c)`) split packet [0xc4d0..0xc4dc]; the Process gate
jump at 0xc4dc landed at **0xc524 instead of 0xc520**, skipping
`r0 = r16` — MonoMusic was called with r0 = 0x10 (leftover clrbit value)
instead of the composer, and the r2 = 0x473c0 loop-count spin was the
downstream cascade. Fix: the 99 flip-candidate words sharing a packet
with a later jump are left at the vendor encoding (per-site verified: no
plain read of the word's destination between the word and the jump —
`.new` reads are fresh under the deferred-write quirk anyway).
Flips: 445 → 346.

**jump:nt polarity corrected**: `jump:nt` = jump if the condition is
TRUE — identical to `jump:t` (repro V1-V4: both jump on TRUE, fall on
FALSE; QEMU is CORRECT here). The session-4 note "`jump:nt` = jump if
FALSE" is retracted. Consequences: (1) the 0xc4dc gate takes the
MonoMusic path when gate==0 and the reset path when gate!=0; (2) in
MonoMusic, **FT==0x11 → trivial path** (composer[0x22f4] = 2 at 0x53ec),
**FT≠0x11 → the real band-allocation loop** (0x52f4→…→0x54e0) — the FT
gate reading in the entropy-chain section above has this backwards.

### Session 5 — r29/r30 (SP/FP) init bug; framer buffer lands in ENC_OUT

**The driver ran with r29 = 0 the whole time.** QEMU 11.2.0 drops the
immext-form `r29 = ##imm` write in the FIRST packet of the driver's
_start block (0x14000) — r29 (architectural SP, HEX_REG_SP=29) read back
0 at body entry, while `r30 = ##imm` (FP) in the second packet committed
fine, and the identical sequence one packet later (0x14010/0x14014)
committed fine (tests T1/T4/T17/T24, 2026-12-24). With r29 = 0, every
vendor allocframe landed at 0xffffff80+ (high memory, writes absorbed):
encode's stack[0x34..0x50] framer-desc struct was garbage, and
SetCompression's apparent "r29 zeroing" was a measurement artifact (its
callee clobbers r4 — the capture stored through a stale r4; the call
packet [call; r0=add; allocframe(#0)] + deallocframe restores r29/r30
correctly, cpu-trace-verified). Fix: DOUBLE r29/r30 init in the _start
block (covers both plausible head-jump targets); r29 = 0x30000 now
persists through the whole chain incl. encode.

**Post-fix the pipeline is materially healthier**: encode's Begain builds
the framer bit-buffer desc from stack residue that is now meaningful
RAM — desc B = {0x5e000, 0, 2, 0x800, 0x1000, …} — **base = ENC_OUT**;
handle B (framer+0x28) gets rp/wp/end inside ENC_OUT, and the first real
output bytes land at ENC_OUT[0..1]. GRice/Exp-Golomb payload writes go
to handle A (composer+0x2280, data region): data[0] evolves
(0xffc7f00 family, matching session 3's dat0 trajectory). C08Run
survives and runs its band loop; ChunkSize2 writes 10 bands; standard
4-frame regression green (rets 0x0×4, canary RETURNED, trap 0).

**The "major-0x7 commit order" theory was WRONG — retracted (M8b,
2026-12-24)**: a hand-built 3-word packet `[r18=r2 (major 0x7);
r21=add(r17,#c) (major 0xB); memd-save-pair]` run under QEMU shows the
store saving the OLD r18/r21 sentinels — QEMU's default same-packet
semantics ARE hardware-faithful (plain reads, including store operands,
see packet-start values; writes commit at packet end). The real danger
is the bit15 flip itself: flipping a word to PP=11 SPLITS the packet at
that word, so every later slot runs as the next packet and sees all
pre-split writes as fresh. A flip is therefore unsafe whenever a later
slot of the original packet plain-reads a register written by an
earlier slot (self or cross). An exhaustive scan of all 346 flips found
exactly 8 such words (`QEMU_SAME_PACKET_UNFLIPS`) — all CROSS reads, all
in function prologues whose save-store captured the slot-0 move's NEW
value instead of the caller's register: Flush+0xc (0x3e0c), Begain+0xc
(0x6f3c), two RQS-adjacent prologues (0x97a4, 0x992c), C08Run's
descriptor-init block (0xa104 — the old-value stores at 0xa108 must keep
the packet-start r0/r1; the fresh ones feed the NEXT packet's stores),
GRiceWrite+0xc (0xaadc), SetCfg+0x4 (0xb8b8), Process+0xc (0xc1ec).

**create_ret = 0x448e8 was OUR corruption, not a QEMU divergence**:
the 0xb8b8 flip made SetCfg's prologue save store the composer arg
instead of the caller's r16, and the epilogue restore round-tripped it
out through Create's return. With 0xb8b8 unflipped, create_ret = 0 —
re-verified as an INDEPENDENT success status (planting r16 = 0xBEEF
before the call leaves it 0), so the strict `create_ret == 0` check is
restored. Flips: 346 → 338.

### Session 5b — the packet machine decoded (instruction-level trace)

Ran the 1-frame experimental contract under `-d nochain,cpu` (1.4 GB log,
1.6 M TB dumps; `trace_run.py`) and mapped the whole framer/packet path:

**Bit-buffer field layout (disassembly-verified)**: SetBuf(h, d):
h[0x10] = d[0]+d[4] (rp), h[0x14] = d[0]+d[8] (wp), h[0x18] = d[0]+d[0xc]
(end), h[0xc] = 8 (bitpos), h[4] = h[0] = h[8] = 0, h[0x1c] = d,
h[0x20] = AxBitRd_LoadN. GetUnRead(h) = ((h[0x14]−h[0x10])<<3) + h[4] +
(8−h[0xc]). WrWrite dereferences h[0x14] and advances it (+1/byte);
read64 advances h[0x10].

**Composer field identities**: composer+0x2264..0x2270 = the data
descriptor (ddesc, state+0x2b4c = {0x473c0, c2268, c226c, 0xa38});
composer+0x2280 = handle A; composer+0x2290/0x2294/0x2298 = handle A's
rp/wp/end. framer+0x28 = handle B, so framer+0x3c = B.wp and
framer+0x40 = B.end — Begain's "framer[0x3c] = old+1" is B.wp += 1 (the
header-byte slot), and the 0x71bc gate compares B.end vs B.wp.

**0xf011 semantics corrected**: `if (!(B.end >u B.wp)) → return 0xf011`
— 0xf011 means "B full → finalize the packet"; return 0 means "flush
partial data, reset A, keep compressing". encode loops on 0 (0x454c →
0x4224) and finalizes on 0xf011 or on its own budget path (0x42ec →
0x45b0). Frame 0 completed a FULL cycle: header byte into B
(B.wp = 0x5e002), Flush, A reset, Wr2Pkt, WrPadding (0x80-fill up to
0x5e7f8 = desc[3] boundary), desc[2] writeback +0x800, ret 0.

**The `A.wp = 0x46b81` "anomaly" is a vendor sentinel**: ALL THREE
packet-completion paths (Begain 0x70b8-0x70d0, BuildExtPkt
0x6bd4-0x6be4, Wr2Pkt 0x6dd4-0x6de0) store `A.wp = composer+0x2298`
(= &A.end, 0x46b80) and `A.end = ddesc[0]+ddesc[0xc]`; a later
WrWrite's +1 makes it 0x46b81. NOT corruption. The frames-1+ freeze
then follows deterministically: GetUnRead(A) = ((0x46b80 − rp)<<3) is
negative; the gate `r27 <= r26−r26/4` passes trivially for negatives →
0x7060 → header logic with negative r2 → Write(fake handle) + Move with
negative unread → nothing progresses (frames 1-3 snapshots identical).

**Two handles, not one**: encode's budget gate (0x42f0) calls
GetUnRead(state+0x3250) — a SECOND bit-buffer handle — and stores the
result to state[0x3c]; a zero-initialized handle yields 8 (= 8−bitpos).
Handle A (composer+0x2280) is the compressor's OUTPUT buffer: the
driver-side SetBuf(handleA, ddesc) is what makes GRice payload land in
the data region (data0 evolves 0x3ff0ff21...); without it the
compressor output has nowhere to go and frame 0 produces header-only
output. Begain #1's Write at 0x718c is called with r0 = the unread
value (a leftover, no r0 setup on any path into it) — under QEMU it
writes into ELF-header space (0x10/0x14/0x34, inert).

### Session 5d — dead APIs, the flush artifact, and the frame-1 corruption

**Dead code in the producer stack**: SetupQ (0x3d8c), OnPacketComplete
(0x3d60) and aptXEncode_Flush (0x3e00) have NO callers inside the .so
(no PLT relocations, no direct calls) and are NOT dlsymed by the module.
state[0x32a8] therefore stays 0 in the real flow: encode always takes
the 0x410c path (ConvDataToBuf + Packet_alignment + stack[0x34] check),
and the driver-side SetupQ call in our experimental contract is
optional. The io==NULL branch (0x3fec → 0x404c marker latch + entry
Begain + drain + Wr2Pkt + WrPadding + `state[0x32a8]=0` reset) is
likely never exercised by the producer either.

**The io=NULL "flush" experiment was a harness artifact**: the
ConvDataToBuf call at 0x3fac runs BEFORE the io==NULL check — with
io=NULL it reads from address 0, which on real hardware is undefined
but on the oracle is the mapped driver head → state[0xc..0x24] gets
filled with ELF/driver-head words → downstream corruption → the stale
read `r17 = r23` at 0x40bc (r23 = 0x8002, encode's entry error-code
register) → the call-packet slot `r2 = r17` at 0x40c4 commits before
the callee → BitPoolAdjust gets r2 = 0x8002 → `memw(0x8046)` UNALIGNED
→ misaligned-access exception (QEMU's vector target unverified; the
observed result is a permanent stall re-executing the pc=0x8 TB —
234K identical dumps; `-d nochain,exec` + transition analysis pinned
the fault in one run).

**Call-packet slot semantics confirmed in the wild** (QEMU == hardware):
writes from slots after a `call` in the same packet commit before the
callee runs — 0x7190 `r0 = r18` hands Write the REAL handleB (not the
leftover unread value), and 0x40c4 `r2 = r17` feeds the next call's
argument. Vendor code depends on this everywhere.

**Frame-1 corruption mechanism (the freeze, fully traced)**: frame 0
ends with the vendor sentinel A.wp = &A.end (0x46b80, +1 from a later
WrWrite → 0x46b81). Frame 1's compressor payload then goes through
Write(handleA) → **lands in the COMPOSER region instead of the data
region** (silent corruption — frame 1 churns 521K TBs vs frame 0's
5.5K, data0 never changes, frames 1-3 snapshots identical). Begain's
0x7090 re-sync block would fix A, but it sits behind the 0x7078/0x7010
gates which the negative-unread value (0xffffbe08 → gate trivially
passes) jumps over via 0x7060. OPEN: what re-syncs A.wp between frames
on hardware.

**Frame 0 actually produced a near-complete packet** (SetBuf contract):
header byte via handleB (B.wp = 0x5e002), then Wr2Pkt's
AxBufMoveWithLimit(descB ← ddesc, −1) moved the 7 payload bytes from
the data region to ENC_OUT+2 and advanced descB[8] 2→9 + c2268 0→7 —
note descB (the move cursor) and handleB.wp (the header cursor)
DIVERGE by design; packet size accounting must consult descB.

**handle2 decoded**: encode's budget gate (0x42f0) reads
GetUnRead(state+0x3250) where state+0x3250 = composer+0x2968 — a
bit-buffer header whose fields are maintained by AxWriteK/AxHuffTable-
Setup (rp@+0x2978 zeroed, bitpos@+0x2974 = 2/0) and whose wp@+0x297c
has NO writer. UnRead(handle2) = carry + (8−bitpos) = 8 in our runs —
possibly the normal steady value, not corruption. stack[0x3c] is only
written at 0x434c (= stack[0x40], on the UnRead==0 && consumed==
available path).

Tooling: `exp_snap.py` (32-word per-frame snapshots, committed vs
experimental vs +flush contracts, EXP_WHICH/EXP_NO_SETBUF env knobs),
`trace_run.py` (`-d nochain,cpu|exec` TB trace, watch-range parser,
EXP_UNTIL frame truncation).

OPEN (next slice): what re-syncs handle A between frames on hardware —
the 0x7090 re-sync block is unreachable when the gate passes (negative
unread jumps straight to 0x7060), and no API in our repertoire
SetBufs handle A. Candidates: a producer API we haven't identified, a
Create-time init we're skipping, or a hardware gate difference.

### Session 5c — the producer side: aptx_adaptive_enc_module.so.1

The research tree also holds the producer module (`qdsp6/aptx_adaptive_enc_module.so.1`,
not stripped) and the SDK-level `libaptXAdaptiveEnc.so`. The module
dlopens `libaptXAdaptiveEnc3.so` and dlsymes exactly 19 functions:
GetVersion, aptX3Init, aptX3Destroy, **SetBER**, **aptX3Encode**,
SizeofAptX3Encode/Scratch, **aptX3Encode_Create**, DestroyEnc,
**SetProfileMode**, GetCurrentParameters, GetConfig, **SetBitRate**,
**SetCompression**, **ForceResync**, **SetMarker**, GetDlistV30,
GetOverLap, SetDebugDir. **SetupQ / Flush / SetBuf are NOT dlsymed** —
they are internal-only or reached through struct function slots.

**Per-frame contract** (`aptx_adaptive3_enc_process` @ 0xb020, 10 KB):
a 2-iteration per-channel loop gates on `struct[8] > struct[4]` and
`struct[0x30] != struct[0x34]` — the module mirrors the encoder's own
entry rejection (desc[8]==desc[0xc] → 0xf016) — then calls
`*(struct+0x28)(state_ch, struct, struct+0x28)`, stashing the return in
me+0x22c. Post-encode it validates the packet: "Packet type is %d.
Packet size is %d. Payload size is %d" / "bad size (should be %d)".
Stereo = TWO encoder instances (per-channel state pointers at me+0xc4 /
me+0xc8). The per-channel client struct is rebuilt every frame:
client[0..1]=0, client[2]=me[0x248]<<2 (channels — matches enc3's
"byte[2] → state[0x24] = ch<<2"), client[3]=3, client[4]=-0x60 (ch0) /
-0x40 (ch1), client[7]=me[0x231].

**Param INIT** (inside process, on parameter change): 2-channel loop ×
{SetCompression(state_ch, value∈{0,2,3}), a 3-arg call (state, me20c/2,
me21c/2)}, then per-channel **SetMarker** ("setting marker bits (0x%04X)
for left/right channel").

**The three missing-API semantics (enc3 side, disassembly-verified):**

- `aptX3Encode_SetMarker(state, m)` @ 0x4ca0: `memb(state+0x1b78) += 1`
  (marker counter); `memb(state+0x1b88) = m`; ret 0; NULL → 0x8002.
- `aptX3Encode_ForceResync(state)` @ 0x4c60: `memb(state+0x1b78) += 1`;
  `memb(state+0x1b89) = 1`; ret 0.
- `aptX3Encode_SetBER(state, level)` @ 0x3724: clamp level to 0..5;
  scan an 8-entry × 8-byte config table (GOT-based) keyed by the
  state[0x1b8d] byte; on entry match with `level > threshold` call
  AxCompressorSetCfg(composer, …) + AxFramerSetCfg(framer, …).

**Marker latch in encode** (0x4054-0x4070) and Flush (0x3e18-0x3e34):
when `state[0x1b78] != state[0x1b8c]`, encode copies the marker byte
`state[0x1b88]` into the working field `state[0x1b9c]`. state[0x1b8c]
has NO writer in .text (always 0), so the latch is dormant until
SetMarker bumps the counter. Encode also reads state[0x1b8d] at its
0x41a0 block (r20) — the SetBER key byte.

**Payload counters c2268/c226c (ddesc[4]/ddesc[8])**: written by
MonoMusic_96k (=2), zeroed/copied by Begain's 0x7020 block, read by
Wr2Pkt (c2290 = c2264+c2268). They track data-region bytes written vs
pending — the sync source for handle A's rp/wp after packet completion.

OPEN: the frames-1+ freeze (negative UnRead after Wr2Pkt's
`A.wp = &A.end` sentinel) — on hardware either the producer's
per-frame flow re-syncs A before the next Begain, or the c2268/c226c
payload counters keep A.wp ≥ A.rp. Next experiment: oracle + real
SetMarker/SetBER calls + per-frame ddesc counter observation.

## Session 5e — .new-read split flips, framer[2] one-shot, composer[4] bound

**`.new`-read packet-split flips (40 words, `QEMU_NEW_READ_UNFLIPS`).**
QEMU clears `regs_written` per packet (translate.h `clear_pkt_ctx`,
source-verified v11.2.0) and `analyze_packet` marks all packet writes
before gen, so a `.new` read is legal iff its producer is written
SOMEWHERE in the same packet (order-independent). The bit15 stale-write
flip splits packets; a split separating a `.new` consumer from its
producer aborts QEMU. An exhaustive scan (patched-boundary walk,
packet-level write sets) found 35 violations — ALL flip-induced, ZERO
genuine vendor cross-packet `.new` reads (llvm-mc itself rejects "New
value register consumer has no producer"). The 40 unflip words restore
the vendor packet. First caught live: 0xa36c/0xa370 splitting
[0xa368 `r2 = or …` … 0xa374 `store r2.new`] in C08Run's band-loop
tail. Flips 338 → 298; regression green.

**framer[2] mode flag (state+0x3312) — `EXP_PROFM`.** SetProfileMode's
profile-change path arms via the routine at 0x48c0 (`if (state[9] !=
arg) { state[8]=1; state[9]=arg; framer[2]=1 }`). framer[2]==1 selects
Wr2Pkt's sane 0x6d44 path (A.wp = c2264+r6) and Begain's 0x7020
counter-sync; framer[2]==0 → sentinel path. The exp contract never
called SetProfileMode — the frame-0 bug. With `EXP_PROFM=1`, frame 0 is
sane (A.rp=0x473c0, A.wp=0x473c1, A.end=0x47df8, payload in data
region).

**framer[2] is ONE-SHOT — consumed by encode.** `c4_probe.py` per-frame
readback: frame 0 enters with framer[2]=1, leaves it 0; frame 1 enters
with framer[2]=0 and hangs. Planting framer[2]=1 before each encode is
NOT sufficient (frame 1 still hangs) — the real bound corruption is
below.

**composer[4] band-loop bound ← pointer (frame-1 hang root cause).**
C08Run's band loop (head 0xa114, exit 0xa454 `if (composer[4] > r21)
loop`, r21 = band index) must terminate on a SMALL count. The prologue
computes stack[0x8] = r18 + 0x24 (0xa0fc) with r18 = r16 + 0x22d0
(0xa0b4, when p1 = composer[4] > 0), and the normal-path body writes
composer[4] = stack[0x8] on every active-band iteration (0xa15c). With
r16 = composer (0x448e8) that is composer + 0x22f4 = 0x46bdc — a
POINTER, confirmed by direct readback (composer[4]=0x46bdc) and by the
stall trace's r18=0x46bb8 (= composer+0x22d0, r23=composer, r20=0xa,
r21=0x1cde, pc=0xa1b4). The exit test compares 0x46bdc > r21 (always
true) → runaway loop. r20 is reset to the constant 10 at 0xa0d4 (the
true band count), but the exit reads the clobbered composer[4], not
r20. axCompressorSetTotalBands (0xb7a0, `memw(r0+4)=r1`) is the
semantic count writer but is dead (no callers, no relocation).

**Zero-fill vs normal band path.** Per band r21 C08Run reads
composer[0x231c + r21*4] (stack[0x20] = r18+0x4c): > 0 → normal path
(quant/encode, writes composer[4]=stack[0x8]); ≤ 0 → zero-fill (0xa1a8,
memsets the band, does NOT touch composer[4]). Frame 0 completes
(composer[4] stays 8 → loop exits); frame 1 hangs — likely frame 0
leaves positive entries in the per-band enable array so frame 1 takes
the normal path and clobbers composer[4].

**Committed contract is a stub, not real encode.** Without SetBuf,
handle A is never initialized (A.end=0 all frames); encode takes a
trivial path and emits 2-3 byte stubs (B.wp=0x5e002/3). It completes 4
frames but produces no real packet. The exp contract (SetBuf) reaches
the real DSP and must be fixed to run multi-frame.

OPEN (blocker): keep composer[4] a small count at the 0xa454 exit test
so the band loop terminates. Candidates: (a) the producer's real
per-frame contract differs (SetMarker / chunk-threshold gating keeps
the enable array empty on early packets); (b) C08Run is reached only
after BitPoolAdjust arms a full packet, which needs input the current
io/desc contract doesn't supply; (c) a residual QEMU artifact. Next:
read composer[0x231c..] after frame 0; trace frame-1's first C08Run
call; revisit the producer module's per-frame encode wrapper.

## Session 5f — watchpoint dissection: mode chain, Huff FT-shift, degenerate normal path

**Tooling: `watchpoint_catcher.py`** — QEMU gdbstub (`-S -s`) hardware
watchpoints (RSP `Z2`) + `-d in_asm`. Calibrated facts: `$g` words are
byte-swapped; register layout r0-r31 = words[0..31], **pc = words[41]**;
QEMU re-fires the SAME write on plain continue (rollback+re-execute), so
each benign stop must be skipped with `z2` → `s` (single-step) → `Z2` →
`c`. Caveat: TBs translated during the z2 window may keep running without
watchpoint checks (possible missed-write window after each skip).

**SetProfileMode profile→mode mapping (0x4a60, full body decoded).**
profile 6 → mode **0x11** (0x4ac0), 7 → 0x10, 2 → 0x6, others → 0x7;
arming path (0x4b40): `framer[2]=1; state[8]=1; state[9]=mode`;
`state[0x34]=profile`. Early-return when profile unchanged (0x4a78).
encode tail (0x45b0-0x45ec, after Wr2Pkt/OnChunkComplete): consumes
state[8], copies **state[0x35] = state[9]**, calls
**SetCfg(composer, mode)** + FramerSetCfg(framer, mode, state[0x1b7a]).

**AxCompressorSetCfg (0xb8b4) — the composer[4]=1 provenance.** Early-
return when the mode byte is unchanged (0xb8cc). Mode≠6/7 path (0xb9c8):
**mode byte = composer[0x12a5] (COMPOSER-relative, 0x45b8d — NOT
state+0x12a5!)**, `composer[4] = 1`, `composer[0] byte = 1`,
`composer[0x2968] = 0x100` (p1=mode<0x12), `composer[0xa] word = 0x100`
(**overlaps composer[8] upper half / composer[0xc] lower half**),
`state[0x12a8] = 0xa`. Mode==6 path additionally: composer[0x1280]=7,
composer[4]=8, composer[0x29c4/c8/d8]=0x40, composer[0]byte=8,
state[0x12b5]=1. So composer[4]=1 after frame 0 is SetCfg's LEGITIMATE
init (mode 0x11), not corruption.

**MonoMusic mode dispatch (0x52d0).** mode==0x11 → 0x53ec:
`FT[0] = clamp(memuh(composer[0x2a00]+0x38) >> 3, 2, 0x10)` and return
(observed FT[0]=0xa after BPA, 0x10 without). mode==0x10 → 0x5770
(falls into MonoMusic_96k). BitPoolAdjust (0x3ab8) writes
composer[0x2c] (word) + composer[0xc] (HALFWORD — the 0x14/0x40 values
seen in composer[0..0xc] snapshots).

**Huff_TID0 shifts the FT delay line (0xafc0-0xafc8) — the "BandW"
writer.** Per packet (in Wr2Pkt), `loop0` copies **FT[i] → FT[i-19]**
(`memw(r7-0x4c) = FT[i]`, r7 walks FT from composer+0x22f4). The
C08Run band-loop "BandW" base composer+0x231c = **FT[10]** — a 19-slot
pipeline of per-packet allocation state (rate-control reservoir).
C08Run's p0 gate reads FT[10+r]; caught live via watchpoint:
stop pc=0xafc0, r22=FT=0x46bdc, r21=0xfffff880 (−0x780).

**Degenerate normal path (flag composer[0x21e0]=0) — full mechanism.**
When a band's FT[10+r] > 0 but the strategy flag word is 0:
1. 20KB memset via call-packet new-value slots: 0xa13c `r1:0 =
   combine(#0, r19)` commits BEFORE the callee → memset(composer+0x40,
   0, 0x4f24) — zeroes BandW/FT[0..]/N/toggle but NOT composer[0..0xc].
2. Pointer table (r19 RELOADED to stack[0x2c] at 0xa134 — the old
   [8]=C+0x40 mismatch explained): composer[0..0xc] = {C+0x40,
   C+0x22f4, C+0x40, C+0x27a0} → **composer[4] = C+0x22f4 = 0x46bdc** —
   exact match with the old hung-run measurement.
3. Strategy scan (0xa21c-0xa238, bits 0..8) exhausts → NO
   RunQuantStrategy → composer[4] never restored to a count.
4. memcpy 285KB: len = composer[8] = C+0x40 (**address-as-length** —
   only sane if composer sat at a low address; hardware therefore never
   executes this path in this configuration), src = composer[8]+0x2688
   via call-packet slot at 0xa318.
5. Exit test `composer[4] > r21` → runaway (observed r21=0x1cde+,
   ~105 TB/band through zero-fill bands).

**Frame-1 encode call chain (watchpoint run, complete).** encode →
ConvData ×2 → GetUnRead → CheckConfig → Begain [SetBuf(handleB,descB);
Flush(handleA); GetUnRead(handleA); BitWr_Write; BitBufferMove(handleB,
handleA); BitWr_Write ×2; Flush; composer[0x2288/0x228c] = handleB
wp/end] → BitPoolAdjust → ComprRun → Process [zeroes FT[0..7] via
r22=composer+0x22f4; chunk loop writes composer+0x21e8+4i] → MonoMusic
→ C08Run. AxCompressorRun branches on mode&~1==0x10 (0xc76c chunk math
vs 0xc800).

**composer[4] watchpoint run (0x448ec) — the init chain, live.**
#1-4 driver memset(0x40000,0,0x20000); #5-8 second memset(0x40000,0,
0x3df8=SizeofAptX3Encode); **#9 pc=0xb930: SetCfg(mode 7) → composer[4]
= 8** (Create→AxCompressorCreate default mode 7 — the c5[create]
{8,8,0xa0,0xa0} provenance); **#10 pc=0xb9c8: SetCfg(mode 0x11) →
composer[4] = 1** (frame-0 encode tail; r23=0x11 = mode); **#11 pc=0xa15c:
frame-1 band-0 pointer-table write → composer[4] = 0x46bdc** (r22=
0x46c04 = BandW[0] addr, r2 = 0x46bdc); #12-13: pc=0 — the runaway
self-corrupts and dies (not a true infinite loop; ~290K bands max, but
the 285KB memcpy + walking zero-fills trash the workspace first).
**So frame 0 runs with mode 7 in the producer too** (SetCfg(0x11) only
happens in encode's tail) — mode timing is NOT the producer delta.

**C4_PRESETCFG experiment (SetCfg(composer,0x11) before frame 0).**
Frame 0 turns pathological: composer[4]=1 at its C08Run, and the tail
effects zero the handle/composer fields (A.wp=0, data0=0, OUT0=0,
B.wp=0; FT region ends up {1,1,0x14,0x14,composer}); frame 1 then hangs
ELSEWHERE (composer[4]=0 → C08Run skips the band loop entirely via
p1-false → 0xa458). Cause: with mode 0x11 active from frame 0, Begain's
mode-dependent BitWr_Write/BitBufferMove run against handleB whose
descriptor was never configured — the producer's framer-side setup
(FramerSetCfg + Packet_alignment) is missing from our contract. Not the
fix; reverted (knob stays off by default).

**The FT[10] source chain.** Huff's shift writes FT[10] ← FT[29]
(r7 = C+0x2368 caught at the stop). So the true seed question is who
writes FT[29] (C+0x2368) — next watchpoint target 0x46c50. Stage-
bisection (extra BPA/MonoMusic calls after frame 0) flips frame 1
between hang and complete — the trigger depends on bitpool state
(r3 = memuh(composer[0x2a00]+0x38); FT[0]=0xa with BPA first, 0x10
without) and on FT[0].

**Watchpoint stop histories (C4_ZC4=1 runs, full print).** BandW[0]
(0x46c04): #1-8 init memsets (two passes, r1=0), #9-12 the 20KB
normal-path memset reaching the watch word, **#13 pc=0xa15c pointer-
table write (frame-1 band-0 NORMAL path — p0 read BandW[0] > 0)**,
#14 0xa33c readback, #15-17 type-byte stores (bands 1-3), #18-37
zero-fill loop0 stores (bands ~2224-2247 — the runaway walk), #38
**Huff_TID0 FT-shift write with r8=0 (FT[29]=0 → FT[10] ← 0), r31=
0xc8a0 — Huff is called from AxCompressorRun directly**, then pc=0
crash stops. FT[29] (0x46c50): only init memsets + the 285KB memcpy
(pc=0x12018, r31=0xa31c — the normal-path copy, a CONSEQUENCE) —
**FT[29] is never non-zero written**. So the BandW[0]>0 value that
sent frame-1 band 0 down the normal path has NO observable writer —
the Z2 watchpoint (armed from the first instruction, re-armed after
every skip) missed it in both runs.

**Type-byte / band-word aliasing (structural).** Type bytes live at
C+0x231c+r (byte stores: zero-fill writes 0 at 0xa1f4; normal path
writes 3 at 0xa160 or composer[8][0x207c] at 0xa344) while the p0 gate
reads WORDS at C+0x231c+4w. Type bytes 0-3 all live inside band 0's
p0 word: ONE normal-path band 0-3 poisons band 0's p0 word (>0) for
every later frame — a cross-frame contamination channel. (In these
runs frame 0 was all zero-fill, so this is not the observed trigger —
but the mirror must model the byte/word overlap exactly.)

**Stage replay (bisect_probe.py, full trace order incl. Packet
_alignment / GetUnRead / CheckConfig with recorded args): CLEAN.**
No stage writes BandW[0]; MM (mode 0x11) writes FT[0]=0xa; ComprRun's
Process zeroes FT[0..7] and the band-0 zero-fill walk zeroes
composer[4] (c4: 1→0) — loop terminates. CheckConfig (0x38d8) decoded:
the mode-set API — state[0x35]=0x10/0x11/param + SetCfg(composer,
mode) + FramerSetCfg + ChunkThresholdUpdate + state[8]/state[0x32c8]
writes; encode calls it per-frame with (state, 0x198, 0x7f7, 0x17fc).

**OPEN (the last mile).** The BandW[0]>0 seed write is invisible to Z2
watchpoints in every configuration tried (clean, ZC4, staged replay
clean). Candidates: (a) a store QEMU's TCG watchpoint misses (call-
packet newvalue commit path? TB caching across z2/Z2 cycles?); (b) the
seed arises from state our driver never creates (the producer's
per-frame io/desc refresh at encode 0x4150-0x417c — io[4], desc[8],
desc[0xc] — which the stage replay skipped and which feed Begain's
BitWr_Write landing points); (c) frame-0 Huff shift count differs
(frame-0 Huff never wrote 0x46c04 in any run — count < 29 there).
Next probes: watchpoint with WP_NOSKIP + value filter; replay WITH the
encode-inline io/desc updates; trace frame-0 Huff loop count.

## Session 6 — the frame-1 blocker SOLVED: the gate reads FT[0..9], not
## "BandW"; mode 0x11 is hardware-impossible; sane multi-frame runs at
## mode 0x6/0x7

**Tooling validation first.** C4_SEEDTEST (driver stores a known
BandW[0]=0xa after frame 0) — the Z2 catcher stops on it (pc=0x146f0):
Z2 IS reliable for plain stores at 0x46c04. gdbstub 'm' memory reads
also work (QEMU hexagon returns CONTIGUOUS hex, no commas — the parser
must not split on ','); watchpoint_catcher now dumps four ground-truth
regions per stop, plus a WP_VALFILTER mode (read the watch word after
each stop; rollback semantics ⇒ the stop pc brackets the previous
store). z0 software breakpoints are REJECTED (E22) — no bp ladder on
this stub.

**Stop-dump ground truth (C4_ZC4 run).** At stop #13 (pc=0xa15c):
r23=0x448e8=C, r20=0xa, r21=0, BandW region zero, composer[4]=1,
[C+0x2a20]=C. At #14: composer[4]=0x46bdc COMMITTED (the a15c store
landed during the skip dance) and the word at 0x46c04 = 3 (a160's
type-byte store committed). So: a15c writes **composer[4]** ←
stack[8]=C+0x22f4 (a POINTER) — the runaway band bound — and the
"pointer table" {C+0x40, C+0x22f4, C+0x40, C+0x27a0} is simply
composer[0..0xc] filled by the normal path (r23=C because **Create
itself sets [C+0x2a20]=C** at 0x4938 — the stale-write-flip site).
a344 then overwrites the type byte with 0 (the word reads 0 again at
#15). The "invisible seed write" never existed: **no store to
0x46c04 before the gate ever needed to exist.**

**The gate-base correction (the key unlock).** The 0xa104 unflip
comment documents that a108's stores read PACKET-START r0/r1 =
r18+0x24 / r18+0x658 committed from the previous packet. So
stack[0x20] = C+0x22f4 = **&FT[0]** — the p0 gate reads
memw(FT[0] + 4*band) = **FT[band] for bands 0..9**, NOT FT[10+band].
The earlier "BandW[r] = C+0x231c+4r = FT[10+r]" naming was off by 10:
C+0x231c is the TYPE-BYTE region (FT[10..19] bytes; type bytes 0-3 live
inside FT[10]'s word — but the gate never reads FT[10..] for bands
0..9, so the "cross-frame type-byte poisoning" theory is moot). The
Huff_TID0 delay-line shift FT[i-19]=FT[i] (i=19..29) feeds exactly
FT[0..10] ← FT[19..29] — i.e. the Huff history feeds the band gates.

**Seed identity + hardware-impossibility argument.** In mode 0x11,
MonoMusic writes FT[0] = clamp(memuh(composer[0x2a00]+0x38)>>3, 2,
0x10) — ALWAYS ≥ 2 — before C08Run runs. So band 0's gate (FT[0]) is
always true ⇒ the normal path always runs ⇒ a15c always writes
composer[4] ← stack[8], and stack[8] is a POINTER under BOTH packet
semantics (hardware packet-start: caller r0 = C; QEMU fresh: C+0x22f4)
⇒ the band bound explodes ⇒ 20KB memset + 285KB memcpy (address-as-
length) + self-corruption. **Hardware would break identically** — so
the producer can never run mode 0x11 (or 0x10, which dies the same
way) through this C08Run configuration. The producer must run the
mode-0x6/0x7 family, where MM's default branch leaves FT[0]=0 ⇒ gates
false ⇒ zero-fill ⇒ sane.

**Profile matrix (C4_PROFILE knob).** SetProfileMode(profile,0) →
state[9]=mode: 6→0x11 (frame-1 DEATH), 7→0x10 (DEATH), 2→0x6 (SANE),
0/others→0x7 (SANE). Modes 0x6/0x7: SetCfg takes the 6/7-family path
(composer[4]=8 stable), MM default leaves FT[0]=0, all 8 bands
zero-fill. **First sane multi-frame oracle run: 4 frames (C4_NFRAMES=4,
C4_PROFILE=0), all ret=0, c2a20 intact (0x448e8), composer[4]=8 across
frames 1-3, B.wp advances (0x5e002→0x5e004), st3c 0xa→0xc.** Frames
complete without crash — the frame-1 hang blocker is RESOLVED.

**Producer-side evidence.** aptx_adaptive_enc_module.so.1 dlsyms the
full aptX3Encode API surface (Create/Destroy/SetProfileMode/
GetCurrentParameters/GetConfig/SetBitRate/SetCompression/ForceResync/
SetMarker/GetDlistV30/SetBER). Its strings: "CAPI_V2_PARAM_ID_APTX_
ADAPTIVE_ENC_PROFILE - PARAMETER DEPRECATED !!!!!", PROCESS() calls
aptXEncode_SetBitRate ("set to desired value %d kbps"), and
"Final bitrate after all limiting conditions in Kona is %d bps"
(Kona = Snapdragon 865; the Xiaomi-12X patch tarball is alongside).
⇒ the modern flow is bitrate-driven, profile deprecated — consistent
with the producer running a sane mode family. The exact profile/
bitrate the producer used is still open (next: find the SetBitRate
call-site values; our contract uses 0x5d000).

**Readback layout fix.** NFRAMES=4 exposed slot collisions (frame c5
slots @0x120+i*0x20 vs dumps @0x100+i*0x80 vs pre-enc @0x170 — the
"BandW0(pre-enc)=0x448e8" for f0 was c5[frame3]'s c2a20 word). New
collision-free layout: frame c5 @0x140+i*0x20 (_C5F), dumps
@_DUMPS=0x140+N*0x20+0x20, pre-enc @_PRE=_DUMPS+N*0x80+0x20, stages
@_PRE+0x80; phase c5 slots (0x80+) remain clobbered by fields f1+
(cosmetic — phase signal lives in the c4 lines).

**The zero-output root cause — a 9th packet-structure unflip (found
post-commit via output capture).** 4-frame runs completed but produced
~12 bytes (ENC_OUT: header 0x8100 + 2 words). Output capture
(c4_probe now reads ENC_OUT/ddesc/data regions) + SetupQ (0x3D8C)
decode: SetupQ computes its OWN N at state[0x29cc] from
io[8]-io[4] masked by -state[0x29f8] (both fields have NO vendor
writer — caller-injected; C4_NSEED=1 injects 1/0x10000 — N stayed 0,
so SetupQ's N is not the consumed one). The CONSUMED N is
state[0x32b4] = [C+0x29cc], written ONLY by encode's compression-setup
block at 0x41a0 — reached via the conditional jump at 0x414c
(`if (r23.new==0) jump 0x41a0`) where r23 = r0 plain-read at 0x4148 =
**packet-start r0 = Packet_alignment's return**. The packet
[0x4138..0x414c] ends at the jump; 0x4138/0x4140/0x4148 were flipped
(not in any unflip list — scan miss): the split made 0x4148 see the
fresh r29+0x34 (never 0) so the jump could NEVER fire, N stayed 0, and
every Huff/Rice N-consumer idled. Fix: +0x4138/0x4140/0x4148 to
QEMU_JUMP_PACKET_UNFLIPS (flips 298→296; jump-packet unflips
99→101... net -2 words flipped). Result: **N = 2** (was 0) — the block
now executes; regression green. N=2 is still far below the ~960
8-byte blocks of a 4×0x780-byte feed: N's inputs
((state[0x14]-state[0x10])>>3 & -stack[0x28], clamped by
state[0x32b0]) are contract-wrong — next investigation.

**N-input scan (post-commit, C4_RATE/C4_COMP knobs).** N's formula
fully decoded from the 0x41a0 block:
`N = clamp((state[0x14]-state[0x10])>>3 & -state[0x32e0],
state[0x32b0])` (stack[0x28] = &state[0x32e0] — the mask is the VALUE
at 0x32e0, dereferenced at 0x4200). Observed: state[0x14]=0x780,
state[0x10]=-0x780 → r0=480; mask state[0x32e0]=2; cap
state[0x32b0]=2 → N=2 (the 0x4218 clamp). SetBitRate scan
(0x40000/0x5d000/0x7d000/0xa0000): cap/N/output IDENTICAL — the rate
does not drive the cap at these values. SetCompression scan: value 0 →
cap=0/N=0; values 1/2/3 → cap=2/N=2. Cap writers (scan):
axCompressorSetTotalBands (dead), the bc3c/bdc0 distribution-function
tails (SetBitRate/compression family). **cap=2 is the ceiling via
these knobs — the producer's larger N (if any) must come from a
different input (sample rate / [C+0x2a00] budget struct / per-frame
client rebuild).**

**Mode 0x10 also hardware-impossible.** MonoMusic_96k (0x5774) writes
FT[0] = clamp(r19>>3, 2, 0x10) at 0x5894 (r21=0x22f4) — same ≥2 floor
as mode 0x11 → frame-1 gate true → same runaway. Matches the
profile-7 death exactly. The default MM branch (mode 0x7/0x6) does NOT
write FT[0] — it reads [[C+0x2a00]+0x38] (bit budget), [[C+0x2a00]+0x30],
sample-rate markers 0xac45/0xbb81 (44.1k/48k!), [C+0x2250]/[C+0x2258],
a GOT-based table, and loops composer[4] times over the chunk array
[C+0x21e8+4i]. **The sane producer flow must run the default MM.**

**Begain's counter block (0x7020) decoded.** Gated by byte [C+0x29fc]
and framer[2]==1: when c2268 != c226c keep r6=c2268 else zero both;
[C+0x2290] = c2264 + r6 (the Wr2Pkt payload target). In our runs
c2268/c226c (ddesc4/ddesc8 fields) stay 0 — the payload counters that
would drive Wr2Pkt output are never seeded in mode 0x7 (5c attributed
the =2 write to MonoMusic_96k, which the hardware-impossibility
argument now rules out for the producer — the real writer is OPEN).

**THE RUNAWAY WAS OUR FLIP ARTIFACT — C4_R23 BREAKTHROUGH.** The
hardware-impossibility argument above is RETRACTED: Create's 0x4938
store (`memw(r18+0x3308) = r20`) shares its packet with 0x492c;
hardware's packet-start read stores the STALE r20 = the producer
module's register at the Create call — a benign >=0x27a4 working
buffer. Our bit15 flip at 0x492c makes QEMU store C itself, so
C08Run's normal path (a144-a15c) corrupts composer[4] <- pointer ->
runaway. C4_R23 injects [C+0x2a20] = 0x38000 (free 32KB scratch)
after Create to mimic the hardware buffer: **mode 0x11 (profile 6)
now survives all 4 frames** — composer[4]=1 stable, FT[0]=0xa
(MM), BandW[0]=1, c226c (ddesc[8]) = 1 SEEDED, N/cap/mask all 8,
A.wp advances +2. No crash, no corruption of composer state.

**New blockers (mode 0x11, C4_R23=1).** (1) Frames 2/3 return
0x8002 (encode entry rejection) — desc/io state drift: encode's
4164-417c rewrite desc[2]/desc[3] from stack[0x3c]/[0x40] (Packet
_alignment outputs) every call; our per-frame restore covers desc[2]
only, and the io advancement pattern diverges after frame 1.
(2) The normal path's 20KB memset (dest C+0x231c per register trace,
len 0x4f24) covers the framer/handleB/data region (0x47310-0x47df8)
— B.wp reads 0 after frame 1; the producer re-initializes handleB
per frame via Begain's SetBuf(handleB, descB), our contract does
C4_SETBUF once. (3) [C+0x2a20] itself is inside the memset range —
reads 0 after frame 1 (frames 1-3 survived: table stores land at
0x0-0xc, harmless in our image). (4) ENC_OUT reads 0 after frame 1.

**THE 10th UNFLIP — call-packet newvalue splits (a NEW hazard class),
and mode 0x11 goes FULL-PIPELINE.** The desc-zeroing watchpoint (Z2 on
0x4c000) caught the writer: the memcpy stub with r31=0xa31c — C08Run's
normal-path buffer export at 0xa314. Its call packet carries newvalue
slots 0xa318 (r1 = src fix) and 0xa31c (r2 = #0x40, the LENGTH);
call-packet semantics commit them before the callee. The bit15 flip at
0xa318 (PP 01→11) split the packet after 0xa318, so the callee saw the
OLD r2 = memw(r23+8) — a pointer used as length (0x38040 = 229KB with
r23=0x38000; the historical "285KB memcpy, address-as-length" was the
same bug with r23=C). The sweep from C+0x2928 across desc/framer/
handleB/data/ENC_OUT explained EVERYTHING previously attributed to
"the 20KB memset's collateral" — desc[0]/[4]/[0x10] zeroed → 0x8002
entry rejections on frames 2/3; B.wp=0; OUT zeroed. The 99+3-word
scan missed this class (it checked .new reads and jump targets, not
call-packet slot commits). Unflip 0xa318 (flips 296→295) + C4_R23:
**mode 0x11 survives 4 frames FULL-PIPELINE — all ret=0, desc intact
across frames ({5e000,5e000,5e800,5e800,5f000} every frame — entry
checks pass), OUT = {0x8100, 0x8002} header+payload, data region
seeded (0xffc0020/0x00809fff), B.wp=0x5e004, st3c 0xa→0xf, N=cap=8.**
Regression green at 295 flips. Remaining output gap: ddesc4/ddesc8
(c2268/c226c payload counters) still 0 — the Wr2Pkt seed is the last
open link.

**ComprRun (0xc734) decoded — the producer's pump.** r17 = the
INTERNAL io struct = state+0xc (ConvData#2 translates ENC_IO into it;
encode passes it to ComprRun, not ENC_IO). Mode dispatch at 0xc768
(`mode&~1 == 0x10`): path A (modes 0x10/0x11) copies blocks from the
internal io ring into the band structures with <<6 scaling and
`pending += r2` (store at 0xc7f8); path B (modes 0x6/0x7) calls
**CmfbPRPDAnalysisFilter8Bands** (the front-end analysis filter —
key mirror target!) and pumps `pending += min(remaining,
cap-pending)` (store at 0xc84c), `remaining [C+0x29f0] -= r18`,
`io[4] += r18*block*8`. Watchpoint on state[0x32cc] (pending) caught
both stores live (#9 path B frame 0, #11 path A frame>=1) plus
OnChunkComplete's decrements (#10/#12).

**The pump/cap/flush cadence.** With SetCompression=1: cap
[C+0x29c8]=2 → per feed frame pending += min(60, 2-0) = 2, then C08Run
a458 sets consumed += N=2 → at flush time pending == consumed → the
io==0 flush's Process loop (while pending&-mask > consumed) SKIPS →
Wr2Pkt emits nothing (OUT = {0x9000, 0x80} header+padding, ddesc[1]/[2]
= 1/1). The cap (2, from the SetCompression distribution family) and
the feed/flush cadence are what choke output — the producer's actual
cadence (flush frequency, cap source) is the next parity question.
Per-frame ENC_DESC readback added (desc_dump): mode 0x11 + C4_R23 +
the 0xa318 unflip keeps desc intact across all 4 frames.

**Huff_TID0 (0xaf4c) CORRECTION — not an FT delay-line shift.** Loop
count = **composer[4]** (0xaf74 r7 = memw(r16+4); 0xafac skip when
<=0; 0xafb0 loop0(0xafc0, r7)). The body copies FT[k] ->
[C+0x22a8+4k] (Process's r22 field region — 0xc1ec r22 = C+0x22a8)
and processes the value (r8 = FT[k], compares vs 2/3, running max
r3...). The earlier "FT[10] <- FT[29] shift" reading came from the
runaway-run context and is WRONG — the mirror must encode: per
composer[4] bands, export FT[k] to the 0x22a8 field array + process.
Mode 0x11 (composer[4]=1): one iteration, FT[0]=0xa exported, FT[0]
itself untouched — matches the dumps.

**Output chain state (mode 0x11, C4_R23).** Post-ComprRun encode:
BuildExtendedPacket (0x43e0) fires only when
`stack[0x40]+stack[0x3c]-3 <= GetUnRead(handleA)>>3` (0x4318) —
handleA bits come from the coding functions' BitWr writes. A.wp stuck
at +1 and 12-byte OUT => no bits were written => the quantize->code
chain (RQS mask bands -> GRiceWrite/BitWr -> handleA) never produced
in our runs. The 0x2970/0x2974/0x2978 fields (Huff_TID0 prologue
resets: [0x2970]=0, [0x2978]=0, [0x2974]=&c2264) are its working
slots. Next: trace where BitWr_Write is called from in the feed path
and what gates it (RQS mask r19 source, N, chunk data).

**Begain tail (0x7170-0x7240) decoded.** Per frame it writes bits:
BitWr_Write (0x718c, header-ish value from `extractu(max(r6,-0x11)+r5,
29,3)<<3`), then the marker block gated by `memb(io+2) == 1`: mode
0x10/0x11 → r19 = cap [C+0x29c8] >> 3; modes 0x6/0x7 → r2 = PENDING
[C+0x29e4] written at 0x71f4 then r2=1; both converge at BitWr_Write
(0x7200). Then [C+0x2288]/[C+0x228c] = io[0x30]/io[0x34], Flush
(handleA), io resets. BitWr_Write call sites in the whole library:
only Begain's tail (0x718c/0x71f4/0x7200) + two tail-jumps at
0x6a2c/0x6a70 — the entropy coders do NOT go through BitWr_Write
(they write buffer memory directly or are never reached). So the
per-frame header bits exist, but the BuildExtendedPacket threshold
(`stack[0x40]+stack[0x3c]-3 <= unread_bytes`) never trips in our
runs — the gap between our 12-byte OUT and a real stream is the
quantize->code->buffer chain (RQS mask source r19, GRiceWrite region
0x8xxx, and what makes unread bytes accumulate past the threshold).

**Coder call map + ring writer caught (mode 0x11 + C4_R23).**
LIVE chain: Huff_TID0 (0xaf4c, called from ComprRun 0xc89c) →
WriterBitAllocation (0x73d4, plt 0x3690; call at 0xb050 with
(composer, r17, r17)) → GolombRiceEncode (0x7400, on the
composer[4]==1 path gated at 0x73f0) / the 0x7420+ path (r23=0xff
flag etc.) → BitWr_Write. DEAD in this flow (no external callers):
AxEntropyComposerGRiceWrite (0xb210 — only self-call at 0xb498),
GRice_C10 (plt 0x3540), EntropySearch (plt 0x36d0, only 0xb3e0).
Huff's 0xb06c gate: [C+0x2968]==0 → WriteChunkSize path (not the
BitWr_Write(N) path); our runs have [C+0x2968]=0 → WriteChunkSize.
BitWr_Write (0x7658) handle semantics: [0x8]=byte accumulator,
[0xc]=bit offset, [0x14]=WRITE POINTER; a byte commits to *wp and
wp++ only when ≥8 bits accumulate. Ring watchpoint (0x473c0) caught
the ONE ring writer: WriterBitAllocation's tail call (r31=0x74b0,
handleA r17=0x46b68) — a couple of bytes (A.wp=+1). The main coding
loop (Huff 0xb0c4-0xb1a0, BitWr_Write ×3/iteration) is gated at
0xb0b4 by `r2 > 0` with r2 = WritePredictorInfo's return — it
returns <=0 in our runs (predictor/quantize output empty?), so the
loop is skipped and no payload bits reach the ring. Huff_TID0's
export loop CONFIRMED live (watchpoint stop pc=0xafc0, r7=FT base,
r31=0xc8a0): FT[k] -> [C+0x22a8+4k], count = composer[4].

**Cap/mask/threshold chain fully decoded (SetCfg + CTU).**
AxCompressorChunkThresholdUpdate = 0xbb48 (NOT SetCfg — the function
boundary confused the earlier scan): cap [C+0x29c8] = min(dist,
2^[C+0x12a8]); mask [C+0x29f8] = (composer[4]==1) ? 8 : 2 (matches
dumps: mode 0x11 -> 8, mode 0x7 -> 2); r17 = 96/12; also writes
[C+0x29dc]/[C+0x29c4]/[C+0x29d0]/[C+0x29d8]. SetCfg's mode 0x10/0x11
path (0xb9c8): composer[4]=1, byte(composer[0])=1, cap=0x100,
[C+0x29c4]=[C+0xa]=0x100, **[C+0x12a8]=0xa** — then CTU (CheckConfig
/ encode-tail 0x3d04 variant) re-clamps cap to mux(composer[4]==1,
8, 2): **cap = 8 (mode 0x10/0x11) or 2 (mode 0x6/0x7) by design** —
small per-frame pump units, not the output bottleneck by itself.
SetCfg mode 6 path (0xb948): composer[4]=8, cap=0x40, thresholds
0x40, memset — CTU later re-clamps. axCompressorSetCompression
(0xbb00): [C+0x1298] = value (threshold source); the 0xb7c0 setter
([C+0x12a8]=r4) has NO visible callers (dead or pointer-reached).

**Chunk entries [C+0x22d0+4k] (stride 4 — NOT 0x24; ab88 r5+=4) have
NO writer anywhere in the vendor .text** (watchpoint on chunk[0]
0x46bb8: zero hits across 4 frames; literal-offset scan: reads only).
They are consumed by WritePredictorInfo (0xaad0: per composer[4]
entries, entry==0 -> band skipped; type bytes [C+0x231c+band], masks
0x230/0x84/0x108) and by encode's tail re-seed at 0x44d0 (gated by
state[8]==1: N = chunk[0] clamped <= 0x1e0, then the 0x44e4-0x453c
second N computation, then **Begain at 0x4530 — the FEED path calls
Begain**, resolving the earlier confusion). RQS (0x9a80) writes the
double buffer (r23+0x40 region), READS the chunk base (r19) only.
WritePredictorInfo returns 0 when all entries are 0 -> Huff's coding
loop (b0c4-b1a0, BitWr_Write x3/iteration) is skipped -> no payload
bits. The chunk seeder is caller-side (producer module) or an
untriggered path — TOP OPEN QUESTION.

**Chunk-seeder hunt results (all negative).** (1) axCapExchange_Process
= 0x5cc0 and encodeConfigCtrl_SelectConfig = 0x4da0 are INTERNAL to
libaptXAdaptiveEnc3.so (exported T symbols, PLT-called from Create
0x493c/0x4960) — CapExchange writes 2 words to state+0x44 from capX;
SelectConfig is the client[0]-profile + capability-table selector
writing config bytes back into the client struct. Neither touches
chunk entries. (2) The producer module's process (aptx_adaptive3_
enc_process @ 0xb020) calls the encoder via a dlsym table pointer
(0xb464 callr r4, r0 = per-channel state_ch) and validates the
write-back desc words (stack 0xc4-0xd4) — but contains NO stores to
the encoder state workspace (no 0x2xxx/0x3xxx offsets in the whole
function). (3) No literal or r18-based store to C+0x22d0 exists in
the vendor .text. **The chunk entries [C+0x22d0+4k] have no writer
in either binary** — either the seeding lives in the CAPI host-side
framework (not in our research tree) or zero chunks are normal and
the payload path does not need them.

**WritePredictorInfo type-byte classification decoded**: type byte
[C+0x231c+band]; t-2 > 7 (unsigned) -> skip; else table jump; masks
0x230 (bits 4,5,9) / 0x84 (bits 2,7) / 0x108 (bits 3,8) classify —
**type 3 (the normal-path byte) lands in 0x108** -> r24 mask ->
per-band BitWr_Write predictor data (abf4-abfc). In our runs every
type byte is 0 (zero-fill; mode 0x11 band 0's a160 type-3 is
overwritten by a344 with the buffer value = 0) — so WPI writes
nothing and returns 0, skipping Huff's coding loop. The real
bottleneck is upstream: **no quantization data reaches the buffers**
(ComprRun pump copies only min(cap-pending, ...) = 2-8 units/frame;
RQS mask = [C+0x21e0]&0xc6|bit4/9 = 0x16 -> bands 1,2,4 — NOT the
gate-passing band 0).

**Data-flow readbacks (session 6 round 2) — the gap is now exact.**
Extended c4_probe readbacks (composer head C+0x10..0x310, RQS output
regions buffer+0x2030, export source, buffers) at modes 0x11 and 0x7:

- Mode 0x11: RQS RAN — outA (0x38040+0x2030) word[19] = [0x38040+
  0x207c] = **1** — and 0x207c is EXACTLY the type-byte source a340
  reads (r4 = [r23+8]; memub(r4+0x207c)) → a344 wrote type byte 1 →
  BandW[0]=1 explained. outB has the RQS idx slots (+0x2034/+0x2038)
  and 0xa/+4 markers. BUT: WPI classifies only type (t-2) <= 7, i.e.
  t ∈ {2..9} — **type 1 is skipped**, so WPI still returns 0 and the
  coding loop stays off. The payload path needs [buffer+0x207c] ∈
  2..9 from real quantization.
- Mode 0x7: RQS output regions ALL ZERO (RQS never ran there — no
  gate-passing band), composer head empty.
- **No sample data reaches the quantizer input in ANY mode.** The
  internal io (state+0xc) advances (io[0] = 0x1e00 = 4×0x780 — input
  consumed) but io[4] = -0x780 (negative!) — ConvData#2 computes
  io_int[4] = ENC_IO[4]-ENC_IO[0] (0xd210), and our driver's per-frame
  io[4]=io[0] then io[0]=old-limit pattern makes "consumed" negative.
  The producer's io/desc refresh cadence differs — **the remaining gap
  is the producer's per-frame call pattern (io advancement, desc
  cursors, cadence), not any encoder-internal mechanism.**

**OPEN (next).** (0) WritePredictorInfo (0xaad0) return-value logic
and RunQuantStrategy (0x9a80) outputs — the last link: what makes
the coding loop fire. (1) Where the producer's payload counters
(c2268/c226c) and chunk array [C+0x21e8] get seeded — the default-MM
chunk loop and [C+0x2a00] budget struct are the leads; the producer
rebuilds the client struct per frame (5c: client[3]=3, client[4]=
-0x60/-0x40, client[7]=me[0x231]) and calls SetMarker/ForceResync —
our contract lacks all of these. (2) The io==0 flush path's Process
loop count ([0x32cc] & -mask) is 0 in our runs — find its seeder.
(3) Sample-rate parity: our contract's ENC setup vs the producer's
44.1k/48k markers.

**Session 7 — C4_IOPT pointer-model io + the pump gate solved.**
The ComprRun path-A copy gate is `min([C+0x29c8]-[C+0x29e4],
(io_int[8]-io_int[4]) & ~7)` and its copy source is `io_int[0] +
io_int[4]` — with the old offset-model io (io[0]=consumed count
0x1e00) the source lands in the image header (zeros) and the
quantizer input never fills. C4_IOPT switches ENC_IO to absolute
ring pointers (io[0]=ENC_RING+i*frame, io[8]=io[0]+0x60000 so the
"available" term is huge, io[4]/io[0x10]=io[0]). Internal-io dump
confirms ConvData#2 computes io_int = {0x52780, 0, 0x60000,
-0x52780, …, io_int[0x18]=8}.

**ISA semantics resolved by QEMU micro-tests (.scratch/isa_test*.py).**
`addasl(rD, rM, #imm) = rD + (rM << imm)` (verified (5,7,#2)=33,
(45,48,#3)=429). `insert(rD, rM, #a, #b)` =
`(rD & ~(((1<<a)-1)<<b)) | ((rM & ((1<<a)-1)) << b)` — the FIRST
immediate is WIDTH, the second is LSB, and rD is READ (all 8 matrix
cases fit). This makes the vendor pump stride expression
`r18 = insert(r3,#2,#0)` = `(io_step & ~3) | (r3 & 3)` decodable.

**encode (0x3f38) argument decode + frame-0 TB path mapped.**
`r17:16 = combine(r0,r2)` → r16=desc, r17=state, r18=io. Entry
validation: desc[0]/[4]/[8]/[0xc]/[0x10] all non-zero and
monotone non-decreasing else early exit; desc[0]==desc[8] →
0x4034 conv-jmp → ConvData#1 (AxConvDataToBuf, 0x3fac). The
`-d nochain,cpu` TB trace (.scratch/tb_path.py, 1 frame, mode 7)
gives the exact path: desc-validate → ConvData#1 → state[8]==1
gate (0x4010) → **state[0x32a8]==0 → ConvData#2 (0x410c, io_int +
desc)** → PktAlign (0x4134, returns 0) → align-path (0x41a0) →
0x42f0 → packet build … 0x4540 → 0x4224 (state[8] gate) → BPA
(0x426c) → **AxCompressorRun (0x4278) with r0=composer (0x448e8),
r1=io_int (0x4400c)** (TB register dump) → ret 0 → … → 0x4660 →
0x47b4 tail → **0x4158: io[4] += state[0x10]** → desc update
(0x4164) → return. So io[4] is ENCODER-managed; our driver's
io[4]=io[0] pre-call pattern is wrong.

**AxCompressorRun (0xc734) fully decoded — frame 0 was a path-B
no-op all along.** Mode byte [C+0x12a5] clrbit0 == 0x10 → path A
(block copy), else path B (CmfbPRPDAnalysisFilter8Bands). Frame 0
runs with mode 7 → path B → count = minu([C+0x29dc]-[C+0x29e0],
cap) = 0 → nothing copied, nothing written (this explains every
"pump never runs" readback). Path A: count = min(cap-pending,
(io_int[8]-io_int[4])&~7); word_i = mem[io_int[0]+io_int[4]+i*r18]
<< 6 → dest = C+0x10 + [C+8]*4 + pending*byte0*4 + i*byte0*4,
byte0 = memub(C+0), r18 = (io_int[0x18]&~3)|(r3&3); after:
pending += count, budget [C+0x29f0] -= count, io_int[4] +=
io_int[0x18]*count. Tail gates AxCompressorProcess and does
[C+0x29e0] += [C+0x29e8].

**Pump budget field map + writers.** cap [C+0x29c8]=state+0x32b0
(=8), pending [C+0x29e4], consumed [C+0x29e8], budget
[C+0x29f0]=0xc000, mask [C+0x29f8]. CTU (0xbb48): mask =
(composer[4]==1)?8:2 → [C+0x29f8]; [C+0x29d8]=ceil([C+0x1298]/8)
(skipped when composer[4]==8); cap = min(round_up(ceil(c/8),mask),
1<<[C+0x12a8]). axCompressorSetTotalBands(composer, bands, byte0,
r3, r4) writes [C+4]=bands, [C+0x29c4]=[C+0x29c8]=[C+0x29d8]=r3,
byte[C+0]=r2, [C+0x12a8]=r4 — scan-verified NO internal callers and
NOT in the producer's dlsym set → cap=8/byte0 defaults are
internal. OnChunkComplete (0xb740): AxCWBuf_Reset, pending -=
[C+0x29e8], consumed reset, tail memcpy when pending≠0. C08Run tail
(0xa458): [C+0x29e8] += [C+r25]. SetupQ rewrites the budget every
frame (0x3dc8/0x3de0) — budget readbacks are non-monotonic by
design.

**Producer call set (module dlsym map, .scratch/mod_calls.py).**
The A3 table: GetVersion, aptX3Init, aptX3Destroy, SetBER,
aptX3Encode, Create, Destroy, SetProfileMode, GetCurrentParameters,
GetConfig, SetBitRate, SetCompression, ForceResync, SetMarker,
GetDlistV30, GetOverLap, SetDebugDir, CloseDebugFiles — the module
NEVER calls axCompressor* internals directly. In process, the
function table lives at client+0x4298: [0] = the primary vendor fn
(4 call sites; two pairs with client[0xc4]/client[0xc8] and
rounded/2 halves of client[0x210]/[0x20c]/[0x21c]), [0x160] =
client[0x43f8], [0x164] = client[0x43fc]; input sample conversion
runs through a callback struct ([r29+0xa8]→field 0, arrays at
[r29+0xb8], 20-byte stride). Module string: **"aptX codec expects
24 or 32 bits per sample"** — our 16-bit halfword planted PCM is
the wrong input format; the producer converts via that callback.

**state[0x32a8] flag semantics.** Cleared by aptXEncode_
OnPacketComplete (0x3d60: [0x32d4]=1, [0x32c8]=0, byte[0x32a8]=0,
byte[0x3312]=0) and by the flush tail (0x3ec0 block); the feed path
branches on it at 0x401c (==0 → ConvData#2 route). Not set anywhere
in the library scan — producer-side or flush-tail (r21) only.

**System incident + workload migration.** Two long QEMU runs hung
the Mac: the `-d nochain,cpu` TB trace wrote a 1.2GB log in ~6s
(I/O storm on the external drive — confirmed cause) and a
watchpoint-catcher run hung it again (inasm.log only 237K —
mechanism unidentified). .scratch purged (2GB freed), tb_path.py now
self-deletes its log. QEMU workloads move to the remote itx.lan
distrobox (homebrew qemu 11.2.0 is the standard bottled formula, so
the Linux side can match it); itx.lan was unreachable (powered off)
at migration time.

**Session 7 round 2 — the pump WORKS; the tail explains every
"missing" writeback; the buffer-rotation mechanism is found.**

**call-packet newvalue semantics (triple-verified).** In a packet
containing a call, the call executes LAST — the packet's own newvalue
slots commit r0/r1 BEFORE the callee runs, and the callee's return
overwrites r0. Consequences: SetupQ's `{call divsi3, r0=io[8]-io[4],
r1=io[0x18]}` = **divsi3(avail, bytes_per_unit) = available UNITS**
(not a discarded division — 0x60000/0x780 = 204 = the observed 0xcc
budget, reproduced in isolation by .scratch/sqw_test.py); encode's
0x4278 call gets (composer, io_int) from its own packet slots;
PktAlign gets the desc-conversion stack struct. This is the 10th
unflip hazard class acting as intended vendor convention, not a bug.

**ISA semantics (QEMU micro-tests, .scratch/isa_test*.py).**
`addasl(rD,rM,#imm) = rD + (rM << imm)`; `insert(rD,rM,#a,#b)` =
`(rD & ~(((1<<a)-1)<<b)) | ((rM & ((1<<a)-1)) << b)` — first
immediate is WIDTH, second is LSB, rD is read. All 8 matrix cases fit.

**SetupQ (0x3d8c) formula decoded.** N_base = avail/io[0x18] via
call-packet divsi3; budget [C+0x29f0] = N_base (mode 0x10/0x11) or
N_base>>3; N [C+0x29cc] = min(N_base & -mask, cap). divsi3 stub
clobbering r2-r8 is BENIGN (the newvalue slots consume r2/r3 before
the callee).

**The pump path-A copy EXECUTES (mode 0x11).** TB set: 0xc76c (path A
entry) + 0xc798 (count>0 continuation) present with PRESETCFG/frame
1; 0xc76c absent in mode-7 frame 0 (path B). Every "missing"
writeback readback is explained by the TAIL, not by absence:
budget [C+0x29f0] is rewritten post-ComprRun at 0x44fc/0x4518
((state[0x14]-state[0x10])[>>3 if byte[state+0x2c]∉{0x10,0x11}]) and
again at 0x4628/0x4640 (divsi3 quotient [>>3]); io_int[4] is
restored by 0x45cc (state[0x10] = state[0x28]); pending is drained
by OnChunkComplete (pend -= consumed, consumed written by C08Run
tail); byte[C+0x29c0] ("crumb", ComprRun entry writes 2) is CLEARED
every frame by the 0x47b4 tail block (AxGetFramerType → WrPadding →
state[0x32d4]=1, state[0x32c8]=0, byte[0x32a8]=0, byte[0x3312]=0).
**Readback stride bug found & fixed**: pump block was written at
i*0x40 but read at i*0x60 — all frame≥1 pump readbacks until today
were shifted garbage (the "frame-1 pathology" was an artifact).

**WPI (0xaad0) classification fully decoded.** Entries = FT[band] at
[C+0x22f4+4k] (the C+0x22a8..0x231c region is ONE array — Huff_TID0
export dest = WPI entries = C08Run a120 gate = "chunks"); control
bitfield [C+0x22d8] (NO writer found — caller-injected class, like
state[0x29f8]/[0x29c8]) supplies per-band subflags (r19 accumulator);
type bytes from [C+0x231c+band]: {4,5,9} (mask 0x230) → include +
r23 accumulator; {2,7} (0x84) → EXCLUDE + r24; {3,8} (0x108) →
include; everything else incl. type 1 → EXCLUDE. BandW[0] = 1 ⇒ r1 =
0 ⇒ return 0 ⇒ Huff loop dead — the last link, now fully mapped.

**BandW[0] = 1 provenance + the buffer-rotation mechanism.**
C08Run prologue: r19 = memub(composer+0) = byte[C+0] = band-select
mask (create: 8 → band 3; post-frame-0: 1 → band 0). The a21c loop
tests bands 1..composer[4] — **band 0 is NEVER RQS'd by the loop**.
Setup-era C08Run (mask=8) RQS'd band 3 → wrote the stale type bytes
still sitting in outA(+0x207c=1)/outB(+0x207c=3). The per-band a120
section (gate: FT[band] > 0) does memset(0x4f24) + desc[8]=r1 arg +
desc[0xc]=r0 arg + desc[0]/[4] + provisional BandW[band]=3 (a160);
the tail a340/a344 then OVERWRITES BandW[band] with the type byte at
desc[8]+band+0x207c. **Process passes (r0=desc[8], r1=desc[0xc]) and
C08Run's a144/a14c write desc[8]=r1, desc[0xc]=r0 — C08Run ROTATES
the two buffer pointers on every band pass** (verified: driver-side
C4_SWAPDESC pre-encode swap is neutralized inside the call; post-frame
desc8=0x38040/descC=0x3a7a0 restored). RQS (0x9a80, called at a240/
a274, args (composer, 0, …)) picks its output buffer internally via
the [desc+8]/[desc+0xc] +0x14 sequence counters (a278-a280) — the
writer of those counters is the next open thread.

**Dead-code list extended (scan-verified).** AxComQr3 (0x9ef0, the
toggle/sequence manager: A_seq>B_seq && B[0x24]==0 → flip toggle +
process) — no callers, no pointer dispatch (0xa28/0xd88 = symtab
entries only). C08Run's toggle block a2a0-a2fb — nothing jumps to it
(a25c/a294/a298/a238 all exit to a2fc). byte[C+0x29c0] writers:
ComprRun c758 (=2) and the 0x47b4 tail (=0) only.

**Frame-1 route divergence.** After ComprRun returns 0: 0x4290
p1 = ([state+0x1b8c] == 0xff) — frame 0 took 0x42a0 (sentinel match);
frame 1 took **0x43fc** (udivsi3×2 + state[0x74] update + 0x444c gate
→ 0x4580 bitpool math: state[0x54] = ((desc-related)*0xcd +
state[0x50]*r25)>>0xa). The 0x43e0 BuildExtendedPacket block
(framer[0]==1 route) exits via 0x43f4 (state[8]==1 → 0x4164 desc
update + return) — it cannot reach 0x43fc. framer[0] (state+0x3310)
writer still unknown. state[0x1b8c] seeder unknown.

**C4_COMP=1920 sweep: catastrophic.** cap→480, pending→480=cap
(permanent throttle), consumed=0, composer head reads zero, OUT
header changes (0x2300). The compression value couples into
buffer/N/reset setup beyond CTU's cap formula — 1920 is not the
producer's value, and the contract needs the buffer-seeding links
before large caps are testable.

**Module producer facts (aptx_adaptive_enc_module.so.1).** dlsym set
= aptX3Encode_{Init?,Create,Destroy,GetVersion,GetCurrentParameters,
GetConfig,SetBitRate,SetCompression,SetProfileMode,SetMarker,
ForceResync,GetDlistV30,GetOverLap,SetBER,SetDebugDir,
CloseDebugFiles} + aptX3Init/aptX3Destroy — **never axCompressor*
internals**. process()'s function table = client+0x4298 (framework
callbacks: [0] called with (client[0xc4]/[0xc8], rate-ish halves);
[0x160]=client[0x43f8], [0x164]=client[0x43fc]); input sample
conversion runs through callback structs ([r29+0xa8]→field0, 20-byte
stride entries — matching AxCWBuf_Reset's byte[C]*20 math); module
string: "aptX codec expects 24 or 32 bits per sample" — the 16-bit
halfword planted PCM is the wrong format. No direct store to
client[0x4298] found in-module (framework-populated).

**Machine safety.** watchpoint_catcher.py now has a wall-clock
deadline (WP_DEADLINE, default 90s) + 4MB recv-buffer cap + main-loop
deadline check — the 0x44948 run completed under guard (22 stops,
deadline kill, NO hang). Stops captured: vendor memset from
SetCfg/Begain-era caller zeroing C+0x60 region (per-frame input
buffer reset — benign design), and **AxLpcComputeAutocorrelation
(a5e0/a5e8) writing through r16=0x44948 = C+0x60 — the LPC analysis
runs ON the pump buffer, proving pump data reaches the quantizer
front-end.**

**Session 7 round 3 — MODE 0x10 (C4_PROFILE=7) brings the quantizer
alive; PLT labels are shifted; the last gate is buffer selection.**

**PLT stub labels are systematically shifted by one entry.** The
builder-baked GOT is ground truth: 0x11390=WriteChunkSize(0xae30),
0x11394=WriterBitAllocation(0x73d4), 0x11398=**WPI(0xaad0)**,
0x1139c=AxBitWr8BS1_PointerUpdate(0x7be0), 0x113a0=AxGRiceSetup.
Stub→slot via `entry_addr + imm` (pc base = immext address). Huff_TID0
sequence corrected: **0xb050 WPI call** → gate [C+0x2968]==0 →
0xb088 WriterBitAllocation else 0xb078 BitWr_Write(N) → 0xb090
PointerUpdate → N&~1 + C+0x22a8 export base. WPI's return is
overwritten at 0xb060 (r0=r17) — the return path is NOT a visible
gate there; the real Huff gating must be re-examined (second WPI call
site at 0xb44c).

**The C08Run toggle block is ALIVE (a284-a2f8), not dead.** Gate:
seqA = [desc[8]+0x14] > seqB = [desc[0xc]+0x14] AND [desc[0xc]+0x24]
== 0 → toggle [desc+0x4f30] flips and desc[4]/[8]/[0xc]/[0] get
rewritten from the mux(0x2790) selection. AxComQr3 (0x9ef0) is the
extracted dead twin. **RQS receives the buffer pointer as r2 via the
call-packet newvalue at a244 (desc[8]) / a270 (desc[0xc])** — call#1
quantizes into bufA, call#2 into bufB; RQS resets [buf+0x14]=0 (9b24,
bands<9 path) and writes output at buf+0x2030+band (9a90/9ac8, band
stride 0xd4 = r23). The +0x14 sequence INCREMENTER is still unfound —
with both seqs 0 the toggle never fires on its own (frame 0's
desc8=0x0 readback suggests a toggle fired with a broken r6 base).

**Mode 0x10 = the pump+RQS configuration.** Pre-loop snapshot (new
_PRERQS readback): byte[C+0]=8 (band-3 mask), composer[4]=8, types
0/0, seqs 0/0, subflags 0. During frame 0: band loop selects band 3
(tstbit(8,3)) → RQS#1/#2 run on the pump data → **[bufA+0x207c]=6,
[bufB+0x207c]=8**, idx slots 5/5 (A) and 1/7 (B); band-0 tail (FT[0]
=0x10>0) reads desc[8]=bufA → **BandW[0]=6** → WPI excludes (6 ∉
{2,3,4,5,7,8,9}) → r1=0 → Huff dead. Frame-0 tail SetCfg(0x10) then
collapses byte[C+0]→1 and composer[4]→1, killing the RQS loop for all
later frames (loop tests bands 1..composer[4] — **band 0 is NEVER in
the RQS loop by construction**; band 0 rides the a120/tail path).
**[C+0x22d8] = 5 (subflags bands 0+2) IS written in mode 0x10** —
the "no-writer" field has a writer after all (Process band-write
block c5f0-c668 via computed offsets). **OUT words appeared:
ENC_OUT[1]=0x42084700, [2]=0x80** (= data-region word0 — real
encoder output content, though B.wp still claims 4 bytes). flag
[0x21e0]=0x1c0, st3c evolves 0xa→0xb, st54/st4c = 0x1efd7/0x99cc8
(0x4580 bitpool path values).

**Mode matrix so far.** mode 7: 8 bands + mask 8, path-B pump (no
copy) — RQS quantizes stale/zero data (setup-era type 1/3 fossils).
mode 0x11: pump path A works, but composer[4]=1 + byte[C+0]=1 →
empty RQS loop → stale types. **mode 0x10: pump path A + 8-band
setup → REAL quantization of pump data (types 6/8)** — the only mode
where the quantizer front-end runs on live data. Remaining gaps:
(a) band-0 type must come from a WPI-includable buffer (bufB has 8!)
— the seq/toggle rotation or Process's buffer argument order; (b)
byte[C+0]/composer[4] post-SetCfg collapse to 1 kills multi-band RQS
— producer parity for mask/bands evolution; (c) 32-bit sample format;
(d) cadence (8 units/frame); (e) WPI→Huff return gating re-examination
(return not consumed at 0xb050 site).

**Session 7 round 4 — SetCfg mode logic + Huff_TID0 chain EXECUTES.**

SetCfg (0xb8b4) band/mask logic decoded: p1 = (mode-0x10 < 2) →
[C+0x2968] = 0x100 and the b9c8-b9cc COLLAPSE path (composer[4] = 1,
byte[C+0] = 1); mode==7 → bands = 8 (guarded); mode==6 → the full
8-band init (bands=8, byte[C+0]=8, memsets, AxCWBuf_Reset,
CmfbPRPDAnalysis_Create, band-table loop: 8 entries × 0xd4 stride at
C+0x1b68 writing {r19,0,8,0xf4,…,-1} — matches the C+1b60 readback
pattern). **Modes 0x10/0x11/7 all collapse to bands=1/mask=1 via
SetCfg** — the 8-band state until now was Create's init.

**[C+0x2968] = the Huff_TID0 gate, armed by SetCfg**: 0xb068
`[C+0x2968]==0 → WriterBitAllocation else BitWr_Write(N)`. With
SetCfg(0x10/0x11) arms = 0x100 → BitWr path. **TB evidence: Huff_TID0
runs — 0xaf4c/0xb020/0xb050(WPI call)/0xb078(BitWr_Write)/0xb090
(PointerUpdate) all translated; 0xb088 (WriterBitAllocation) NOT.**
**The encoder DOES emit output through BitWr_Write** (B.wp =
ENC_OUT+4; ENC_OUT[1]=0x42084700=[data0], [2]=0x80 — content beyond
the wp claim). WPI's return is discarded at 0xb060 → **WPI's r1 is NOT
the Huff gate** — WPI's side effects (r19 subflags / r23 / r24
accumulators / ad08+ exit path) are the next link, plus the
GolombRiceEncode gate.

**Structural mode contradiction → producer mode-cycling.** Pump modes
(0x10/0x11, clrbit→0x10 → path A) collapse bands to 1 → C08Run's RQS
loop (bands 1..composer[4]) is empty → no in-frame RQS. Multi-band
modes (7/6: bands 8) → path B (no pump copy). The module string
"SetBitRate() set to desired value %d kbps, **System mode is %d,
Latency state is %d**" + per-frame SetBitRate calls ⇒ **the producer
cycles modes per call based on bitrate/latency state** — resolving
this needs the module process() mode-state machine (the remaining big
static task).

Mode 0x10 frame-0 recap (the only mode with live quantization so far):
Create-init bands=8/mask=8 → band loop selects band 3 → RQS#1/#2 on
pump data → [bufA+0x207c]=6 / [bufB+0x207c]=8 → band-0 tail reads
bufA → BandW[0]=6 → WPI excludes band 0 (but Huff chain still runs via
BitWr_Write) → tail SetCfg(0x10) collapses bands/mask to 1 and arms
[C+0x2968]=0x100. [C+0x22d8]=5 subflags written (Process band-write
block c5f0-c668).

**Session 7 round 5 — count=0 root cause chain SOLVED (two contract
bytes); the rate-control bitpool is the next gate.**

Watchpoint on pend [C+0x29e4] (stop pc=0xc7f0 = store−8 rollback ⇒
committing store = c7f8): **post-jump packet slots DO execute in QEMU
(hardware-faithful; no flip gap)** — but r2=0/r21=0 at the stop ⇒
**count = 0**: the pump gate min(cap−pend, avail-ish) evaluated 0
because **cap [C+0x29c8] = 0 during the first feed's ComprRun** (the
readback cap=8 comes from the TAIL CTU at 0x4600, after the pump).

Chain, fully decoded:
1. **Create copies byte[capX+0] → state[0x34]** (0x499c, r19 = caller
   config block). Our zeroed capX ⇒ state[0x34] = 0.
2. **CheckConfig (0x44b4, before ComprRun) requires state[0x34] == 7**
   (0x38e8) to run its full path — else early exit, **no CTU, cap
   stays 0**. Fix: C4_S34 (arm state[0x34]=7 post-Create).
3. CheckConfig's mode byte = memb(state+0x1b8d) = **composer+0x12a5
   itself** (0x45b8d). p1 = (state[0x3c]>>3 > ([C+0x129c]−3)*614>>10);
   **[C+0x129c] = SetCompression's r2 arg** (0xbb24) — our driver
   passed no r2 ⇒ 0 ⇒ r19=−3 ⇒ p1 TRUE ⇒ the mode==0x11 branch
   (SetCfg+FramerSetCfg+CTU at 0x3974-0x398c) SKIPPED. Fix: C4_COMP2
   (SetCompression r2 ≥ 3 flips p1 FALSE).
4. With both fixes: budget changes 0xc000→**0x1800** (CheckConfig
   path live), st54/st4c = 0x1b22e/0x868c8 (0x4580 bitpool math with
   real [C+0x129c]) — **but mode reads 0x0 after frame 0**: CheckConfig
   0x3974's SetCfg receives mode 0 because **state[0x70] = 0** — the
   rate-control bitpool.
5. **Bitpool math (0x4460 block, right before CheckConfig)**:
   state[0x70] = ((state[0x40]*205 + (state[0x6c]+state[0x68])*410)
   >> 10); state[0x5c] = ((state[0x3c]*614 + (state[0x60]+state[0x5c])
   *205) >> 10) — r25 = 0x19a = 410. Fresh state ⇒ all zero ⇒
   state[0x70] = 0 ⇒ CheckConfig's udivsi3/SetCfg(mode 0) ⇒ mode dies.
6. **state[0x6c] = [state+0x1b8c] after ComprRun** (0x42e8) — and
   [state+0x1b8c] = **byte[C+0x12a4]**, written ONLY by
   axCompressorSetCompression_do (0xbc6c: memb(r16+0x12a4) = r3) —
   the same field the 0x4290 route gate reads (==0xff sentinel).
   0x383c ([state+0x40] = r2) belongs to aptXEncode_GetCompression
   (0x37e0). Next: SetCompression_do callers + r3 values + pool
   seeding — the producer's rate-control state machine.

Contract deltas this round: C4_S34 (state[0x34]=7 post-Create),
C4_COMP2 (SetCompression r2), plus round-4 witness blocks (_PRERQS
pre-loop snapshot, pump desc8/descC readbacks, stride bug fix 0x40→0x80
— **all frame≥1 pump readbacks before this fix were shifted garbage**),
C4_TYPE3/C4_SWAPDESC injection knobs (swap neutralized by C08Run
a144/a14c — documented).

**Session 7 round 6 — THE PUMP RUNS; first capturable stream.**

Chain of fixes this round (each watchpoint/step-proven):

1. **Division ABI definitively settled — stubs were RIGHT.** The
   "r2 reads after divsi3" were call-packet NEWVALUE OPERAND slots
   (e.g. 0x3d98 packet = {call, r0 = io[8]−io[4], r1 = io[0x18]};
   0x44ec packet = {call, r0 = sub(r2,r3)}): callee sees packet-
   committed r0/r1, return overwrites r0 (quotient). Module evidence
   agrees (0x11d70 combine(r0,r17) reads r0 = quotient; library 0x387c
   `r0 = r2` is the GetCompression return move). umodsi3 sites
   (0xbc08/0xbd70) chain udiv→umod on r0. No stub change.
2. **SetProfileMode (0x4a60) decoded — the state[0x8]/state[0x9]
   writer.** Profile 7 → target mode 0x10 (0x4acc); gate 0x4a78
   returns 0 when profile == state[0x34] (**C4_S34 armed BEFORE the
   call short-circuited it — moved after**; SetProfileMode itself
   writes state[0x34]=7 at 0x4aec). Path (mode byte 7, r2=0):
   0x4af8 (2>1) → 0x4b28 → 0x4b10 → 0x4b40: framer[2]=1,
   **state[0x8]=1, state[0x9]=0x10**. Tail SetCfg(state[0x9]) then
   keeps the mode byte alive across frames (readback mode=0x10 both
   frames, was 0x0).
3. **CheckConfig (0x38d8) fully decoded**: r19 = [C+0x129c]−3;
   r17 = ((r19*64)/[C+0x1298])>>10; p1 = (state[0x3c]>>3 > r17).
   p1 → 0x39a0 (SetCfg 0x11 + CTU, gated mode==0x10); else
   low16(r19*64) > 42 → needs mode byte == 0x11 AND
   ((r19*64)/c)/r19<<10 > 40 → SetCfg 0x10 + FramerSetCfg + CTU
   (0x3974-0x398c). state[0x70] is DEAD here (overwritten by udiv).
4. **The cap→pump chain**: encode 0x44d4 writes **cap ← min(
   [C+0x29d0], 0x1e0)** (the "N-reseed" block; cap = 0x472b0 proven
   by watchpoint r22/r23). [C+0x29d0] = chunk threshold = c & −mask
   (c = [C+0x1298] = SetCompression r1; mask = 8 when composer[4]==1),
   written ONLY when N > capbound = 1<<[C+0x12a8] (CTU 0xbbd8/0xbc1c,
   SetCompression_do 0xbd40/0xbd8c). c=1 → 1&−8 = 0 → cap=0 → pump
   count=0 forever. **C4_COMP=8 → chunkthr=8 → cap=8 → pump copies 8
   words/frame** (budget 0xc000→0xbff8, pend cycle + OnChunkComplete
   drain; PCM<<6 words land in the C+0x60 pump region).
   [C+0x12a8] written ONLY by axCompressorSetTotalBands (0xb7c8) —
   dead in the .so; the producer's client must call it (cap=0 →
   capbound=1 here).
5. **SetCfg collapse vs full-init**: mode 0x10/0x11 → collapse path
   0xb9c8: bands/mask←1, **cap←0**, [C+0x12a8]←0xa, Huff gate
   [C+0x2968]←0x100. Any other mode (6) → FULL INIT at 0xba2c:
   memset(C+0x10,0,0x1280), band table 8×0xd4 (0xf4/8/−1 pattern),
   AxCWBuf_Reset, CmfbPRPDAnalysis_Create, cap/N/0x29d8←0x40, mask=8.
   New knob **C4_INIT6** (SetCfg(6) before PRESETCFG) — the driver had
   never run full-init.
6. **LPC fault dissected (gdbstub single-step + `-d int`)**: C08Run's
   band gate a128 reads the TYPE WORD [C+0x231c+4b] > 0 (not FT);
   bands = 10 hardcoded (a0d4 r20=0xa); per active band:
   RunQuantStrategy (→axBlock_R3_LPC→AxBlockR3Q→AxR3Quantizer_Run)
   THEN axComputeLpCoefficientsBack (0x98c0; desc[4] = N slot,
   desc[8] = stride = 1 hardcoded, desc[0] = [C+0x2a20]+0x4f38) →
   AxLpcComputeAutocorrelation_32bFixPt. Its gate a4cc reads **stale
   R9** (packet read-before-write — hardware-faithful in QEMU):
   accumulate iff lag ≤ count. Address formula at a500
   (memw(R10+R0), R10 = count−lag−1 ABSOLUTE): **count+3·lag_post−1**
   — odd on the 2nd accumulate iteration for ANY count≥2 (25 for
   N=8) → HEX_CAUSE_MISALIGNED_LOAD (cause 0x20; PRM: any unaligned
   access exceptions) → EVB=0 vector storm (2M exceptions/8s, PC=8 =
   ELF header). gdbstub note: QEMU hexagon 'g' regs are BYTE-SWAPPED
   and **PC = index 41** (hexagon_regnames: r0-r31, sa0, lc0, sa1,
   lc1, p3_0, c5, m0, m1, usr, pc).
   The shipped product cannot fault here ⇒ the producer's device flow
   differs (library version / N / type gating) — unresolvable offline.
7. **STATE_ARTIFACT_WORKAROUNDS (oracle-only deviation)**: 0xa500
   patched 0x3a8ac00f→0x3a93c00a = the same function's proven
   base-relative inner-loop addressing memw(R19+R0) (R19 =
   base+stride*4, committed in the preceding packet). Aligned,
   in-buffer. **Streams under this patch are NOT bit-exact until
   producer parity is proven.** Inert for the standard regression
   (pump dead there ⇒ LPC never reached; smoke/create/encode all
   green after the patch).
8. **FIRST CAPTURABLE STREAM**: canary 0xdeadbeef, 2 frames complete;
   ENC_OUT = 04008100 8410c221 90244902 10c22100 24490284 00000080 —
   overlapping byte patterns (21 c2 10 at OUT[1]/OUT[3]) = packed
   Huff/Rice-style payload; data0 varies per frame (0x42380400 /
   0xc2210090). BandW[0] = 6 still (bufA type; the bufB-type-8
   selection gap remains). C4_POOL knob added (state[0x40] seed);
   C4_SLEEP knob (readback delay).

Contract deltas this round: C4_S34 ordering (post-SetProfileMode),
C4_INIT6, C4_SLEEP, C4_COMP semantics (c → chunk threshold → cap),
STATE_ARTIFACT_WORKAROUNDS (0xa500).

**Session 7 round 7 — multi-frame determinism; toggle vestigial;
producer architecture pinned from module strings.**

1. **C4_COMP=64 + patch completes** (sleep=30 needed — QEMU timing,
   not a hang): canary 0xdeadbeef, budget 0xc000→0xbfc0 (64 words/
   frame), OUT = 15 words incl. 0xaaaa…/0x5555… Rice-pattern groups
   around a `04004095 00540000` separator.
2. **4-frame run (c=8) deterministic**: mode=0x10 + budget 0xbff8
   stable all frames; BandW=[6 0…] ×4; data0 settles (frame0
   0x42380400 → frames1-3 0xc2210090); header word evolves per frame
   (0x8a188100 → 0x4008100 → 0x4808100 ×2); payload words stable
   frames 1-3 (8410c221 90244902 10c22100 92244980); OUT[5]=0x80 =
   the WrPadding short-tail marker (mirror: framer_wr_padding).
3. **The buffer toggle is VESTIGIAL in this library version** — the
   "BandW[0] should be 8 from bufB" hypothesis is DROPPED; type 6
   (bufA) is vendor-consistent. Evidence: C08Run a278-a28c toggles
   desc[8]/desc[0xc] only when seqA > seqB && bufB[0x24]==0, where
   seq = [buf+0x14]. RunQuantStrategy's reset block (9af8-9b24,
   strategy ≤ 8) ZEROES [buf+0x14] among {0x4,0x8,0x10,0x14,0x18,
   0x1c,0x20,0x24}; axBlock_R3_LPC 835c/8548 zero it too; a full
   library sweep of `+#0x14) =` writers finds NO incrementer of
   buf+0x14 (the 0x76xx hits are AxBitBuffer_SetBuf's own struct).
   seqA == seqB == 0 forever ⇒ toggle never fires ⇒ desc[8] stays
   bufA ⇒ a340 type read = [bufA+0x207c] = 6.
4. **RunQuantStrategy (0x9a80) = strategy dispatcher**: jump table at
   9b28-9b3c over r2; handlers include a TAIL jump to axBlock_R3_LPC
   (9cfc), axBlock_TRUK (9d08), axBlock_TRUK_Fix (9d34); a SECOND LPC
   autocorrelation call site at 9bcc (stack desc r29+0xc0, r1=0,
   r3 = N+1) with AxLpcComputeLpCoefficients_32bFixPt right after
   (9bf8). Strategy loop in C08Run: a260-a2f8, r24 = 0..9, runs each
   strategy on bufA (a274) then bufB (a270/a274 second call).
5. **Producer architecture pinned (module strings + disasm)**:
   - "client" = **libaptXAdaptiveEnc3.so itself** — the module
     (LoadAptxAdaptive3Encoder, 0x15dd0) dlopens
     "libaptXAdaptiveEnc3.so"/"libaptXAdaptive3.so" and dlsyms the
     18 R3 symbols. The oracle drives the right library.
   - Builds: research .so = APTX.ADAPTIVE.3.0-00001-SPF-HEX-V66-
     SDK-4-2-0-BIN-9_20210924 (QuIC LLVM Hexagon Clang 8.2.03);
     module = APTX.ADAPTIVE.2.2-…-BIN-30_20211111. Version-mismatch
     hypothesis for the LPC fault WEAKENED (same 3.0-00001 family).
   - **SetCompression is an INIT-time call**: aptx_adaptive3_enc_init
     a9d8: r4 = [me+0x43f8] (slot +0x38), r0 = [me+0xc4] (channel
     state), **r1 = [me+0x20c]>>1, r2 = [me+0x21c]>>1** (a9d0/a9d4
     asr#1). me+0x20c/0x21c computed in init from framework params
     via float math (divsf3/sf2w around a30c-a334, r2 = 48000
     present) — device/session dependent, not fixed constants.
   - Module process(): call#1 = **GetOverLap** (slot +0x48, me+0x4408
     via [r29+0xa8], real template io); then io[8]←io[0], io[4]←io[0]
     (b2fc/b308 tick conversion); call#2 = encode via [me+0x5c30+
     ch*20] (bc2c). io template = me+0x5c38..0x5c4c (b0cc:
     r22 = r20+0x5c38).
   - **Rate control is per-process**: "aptXEncode_SetBitRate() set to
     desired value %d kbps, System mode is %d, Latency state is %d";
     "leftOverSamples more than threshold Bitrate reduced to %d kbps".
   - **State machine**: STATE_ENCLEVEL_1→2→3→4→{4_UP1,4_UP2,4_UP3}→
     5_SETTLE_1/2/3→5_LOSSLESS→5_DOWN1/2/3, + 5_HQ, + MONO_TO_
     STEREO/STEREO_TO_MONO cross-fades (applyHqEncoderLevel,
     "entry/exit HQ state level %d, rfLevelCap %d").
   - Input format: 24/32-bit FIXED samples, 96/48/44.1kHz, stereo or
     mono ("expects 24 or 32 bits per sample"; Q-format Q%d).

**Session 7 round 8 — entropy dispatch architecture; GRice_C10 drive
mirrored; GRice_C10 PROVEN LIVE in the current stream.**

1. **The entropy dispatch has two routes** (AxCompressorProcess):
   - Per-band flag `comp[0x2968]` (the Huff gate byte SetCfg arms to
     0x100 for modes 0x10/0x11): `c4dc if ([0x2968]==0) → c520
     dispatch via callr [comp+0x2a08]`; else `c4e0 band-reset block →
     c510 → c6a8 C08Run`.
   - **`comp[0x2a08]` is NEVER written by the library** (single read
     at c52c) — the indirect-dispatch route is dead unless a caller
     arms it. Our flow (flag=0x100) never reaches c534.
   - After each C08Run call the Process band block **tail-jumps by
     mode byte**: `c6b4 clrbit(mode,0)==0x10 → tail jump
     GRice_C10(composer)` (c6d0), else → `tail jump Huff_TID0`
     (c6ec). Mode 0x10/0x11 ⇒ GRice_C10.
2. **GRice_C10 live-proof**: watchpoint on handleA acc (C+0x2288 =
   0x46b70) during the c=8 encode: BitWr_Write(handleA=0x46b68,
   **width 3**) — the FT-0x10 field write signature — plus follow-up
   payload writes. The current OUT stream therefore contains the
   GRice_C10 drive output.
3. **GRice_C10 fully decoded → mirrored** as
   `crates/aptx-r3/src/composer.rs::grice_c10_drive` (commit 468c22b):
   - out-struct contract: out[0]=src (CWBuf = comp+0x10+comp[8]*4),
     out[4]=count (N slot), out[8]=stride (band-mask byte) — committed
     by the call packet's newvalues (b3c4/b3d0/b3dc); GRiceSetup's r2/r3
     args are dead (body re-reads out, 0x8b70/0x8b94/0x8b9c, and writes
     workbuf[0]=count back, 0x8b74); EntropySearch reads count from
     workbuf[0], folded from workbuf+0x44.
   - ~~out[0x18] = stack[0x1c] is ALWAYS 0~~ **REFUTED round 9**:
     out2[0xc] (r29+0x1c) is the entropy search's MAX-K byte (0xcc2c
     writes it) — caseA max_k=3, caseB max_k=9. WriteUExGR(handleA,
     max_k) = UE(max_k) (0x7c30: standard Exp-Golomb; r1==0 →
     BitWr_Write(1,1) at 0x7c84).
   - ~~Two-handle routing (handleB = comp+0x4500)~~ **REFUTED round
     9**: SINGLE handle. b488 commits r0 = r16 = composer before
     WriteChunkSize runs (post-call packet slots commit pre-callee —
     the same rule that hands EntropySearch/PredictorInfo/GRiceWrite
     their args); its internal handle r0+0x2280 = comp+0x2280 =
     handleA. Every bit of the drive lands in handleA; comp+0x4500 is
     untouched in all six fixtures.
   - ~~b484 delta = −0x2280~~ **REFUTED round 9**: delta = r19−r0_old =
     handleA−handleA = 0 (PredictorInfo ignores r2 anyway).
   - BitWr_Write returns its handle (r0 pass-through, 0x774c/0x7758)
     ⇒ r19 = handleA.
   - u1−u4 (GetUnWrote ×4) = bits written ⇒ `[comp+0x2a10] += u1−u4`
     (64-bit accumulator; the b4b4 residual r3 = GRiceWrite's
     return-leftover — 0 on all five gw-bearing fixtures, so the plain
     wrapping-i64 model is exact there).
   - New primitive `BitBuffer::get_unwrote` (0x7bc0:
     `bitpos + ((spare−write)<<3) − bitoff`), unit-tested.
   - FT 0x11 (WriterBitAllocation) deferred (DriveError variant).
4. Next: the drive validator (vendor GRice_C10 with REAL sub-functions
   under qemu vs the mirror on one fixture) — **DONE round 9** (see
   below).

**Session 7 round 9 — the drive validator: six-fixture byte-exact
parity; three round-8 claims refuted.**

`tools/validate_gricec10drive/gricec10drive_probe.py` runs the vendor
GRice_C10 (0xb390) with its REAL sub-functions (no PLT stubs) on
synthetic composer fixtures (C=0x18000, workbuf/BUFA/BUFB/SRC below
STACK) and reads back handleA (11 words), BUFA/BUFB bytes, the
[comp+0x2a10] accumulator, the [comp+0x2a18] sample counter and
workbuf[0]. Six fixtures (caseA-F: counts 0/2/16, both FT branches,
both pred values) — all done=True, trap=0. The mirror
(`composer::grice_c10_drive`) replays each fixture byte-exactly
(88/88 green). Findings:

1. **Packet-commit rule extended**: a call sees the register state
   AFTER the whole packet commits — including the "post-call" slots
   (b494's `r1:0 = combine(r17,r16)` hands PredictorInfo/GRiceWrite
   handleA; b488's `r0 = r16` hands WriteChunkSize the composer;
   ace0/ace4 inside PredictorInfo commit r1/r2 before its internal
   BitWr_Write call). Reads inside the packet still see old values.
2. **UE marker = UE(max_k)** — out2[0xc] is the entropy search's max-K
   byte (0xcc2c). caseA: max_k=3 → "00100"; caseB: max_k=9 →
   "0001010" (both bit-exact in the mirror replay).
3. **Single-handle drive**: WriteChunkSize(composer, max_k) — r1 never
   read; FT/N from composer offsets; handle = comp+0x2280 = handleA.
   comp+0x4500 ("handleB" theory) untouched in all six fixtures.
4. **GRiceWrite length field = BitWr_Write(handleA, 1, 1) in the drive
   flow**: isolated it emits width = handle[0xc]+1−handle[0xd+g]
   (12/12 verified with injected bytes), but the vendor BitWr_Write's
   [0xc] WORD carries self-propagating garbage in the drive flow with
   [0xd] = [0xc] = H (free capacity) at every group read → width 1.
   Empirical rule, 6/6 fixtures; the mirror feeds grice_write
   len_width = H, k_bytes[g] = H. Groups g ≥ 1 (count > 128) reuse the
   rule unverified (real-flow N stays small).
5. **PointerUpdate (0x7be0) writes the BUFFER header, not the desc**:
   `*base+8 = write − *base` (word 0 of the buffer = the header/data
   word), returns the delta. All six BUFA+8 readbacks match
   (caseA (BUFA+1)−4, caseB (BUFA+1)−2, caseE (BUFA+1)−0x21, fresh
   cases BUFA−0). The old desc.write_off model was wrong.
6. **GRiceWrite side effect**: `[comp+0x2a18] += count&~1` (positive;
   early-exit adds 0) — b360-b374. caseB cnt=16 ✓.
7. **WriteChunkSize FT logic re-check**: the mirror's chunk_size_field
   (masked==0x10 → count>>3) matches the vendor-verified 18/18
   probe matrix — the ae58 `if (!p0) r3 = #0` static read was a
   misread; empirical behavior stands.
8. caseF was the chunk-target discriminator: ft=0/count=0 → 3 bits
   (UE "1" + chunk "0" + pred "0") in handleA, acc=0x80/bitpos=5 —
   only the chunk→handleA reading fits.

Next: the upstream Process/C08Run orchestration mirror (the last big
RE chunk), then end-to-end stream diff against the captured oracle
streams.

**Session 7 round 10 — Process/C08Run structure map decoded** (full
detail: `docs/ARCHITECTURE.md` §5.6). Headlines:

1. Process computes N = (pend−[0x29e8]) & (−mask) → [0x29cc] every
   call; C08Run advances [0x29e8] += N on exit — the pump loop closes.
2. The mode-0x10 reset block clears [0x22f4] (the GRiceWrite
   gate-table base AND the FT field word) EVERY call via the c510
   post-branch slot; [0x21d0]=0xa, [0x21b0]=8.
3. C08Run's band loop bound is comp[4] (NOT a hardcoded 10 — r20=0xa
   is the strategy-index bound); TYPE word [0x231c+4b] gates each
   band; the skip path (TYPE==0) clears 20 stride-comp0·4 words +
   record fields + [0x2324+4b].
4. The strategy cascade (mask [0x21e0] bits 1..9 → RunQuantStrategy
   → cost compare ws[0x14] → commit) contains the REAL bufA/bufB
   toggle at workbuf+0x4f30 (swaps the 0x2790-stride buffer slots) —
   distinct from the round-7 vestigial [buf+0x14] seq toggle.
5. RunQuantStrategy: 0x698-byte template memcpy → ws+0x2030, jump
   table → axBlock_R3_LPC/TRUK/TRUK_Fix tail jumps; handler 0 stages
   the LPC autocorr descriptor (base = workbuf+0x4f38 — the 0xa500
   workaround region).
6. Workspace field map pinned: ws+0x14 cost, +0x24 valid, +0x2034/38
   strategy−1, +0x207c strategy byte, +0x2684/+0x2688/+0x26c8..d0
   outputs, +0x4f30 toggle, +0x4f38 LPC base.

Next: process.rs mirror of the outer paths + a vendor Process fixture
(type bytes 0 → skip path) validation, then the strategy-handler /
block-internals decode.

**Session 7 round 11 — process.rs mirrored; the vendor Process chain
validates byte-exact (caseP1/caseP2).**

`crates/aptx-r3/src/process.rs::compressor_process` mirrors the
Process mode-0x10 outer path + the C08Run reset/first-call-init/skip
paths, composing the byte-exact GRice_C10 drive with the composer-
enforced overrides (field = post-reset [0x22f4], count = N, stride =
comp0, pred.n_bands/w22dc from the post-C08Run state). The probe
(`tools/validate_gricec10drive`, process mode) calls the vendor
Process (0xc1e0) on two fixtures — all fields match:

- caseP1 (d21cc=0): N=2, consumed=2, flag=1, [0x21d0]=0xa,
  [0x21b0]=8, reset block zeroed, records = skip fields only,
  handleA ledger == vendor caseA (acc=0x20, BUFA[0]=4, acc=11).
- caseP2 (d21cc=0xff): init ran ([0x22dc]=0xff → pred (1,1) → ledger
  == caseD acc=0x60), CWBuf cleared, records carry the init pattern.

New facts pinned:

1. **Record init pattern (empirical)**: seven (0xf4, 8, −1) triples at
   rec+0x50+0xc·k (words 20..40) — the static packet mapping of the
   a038 six-iteration loop is opaque (the [0xc]-word garbage story
   again); the vendor's memory is the ground truth.
2. **Skip-clear range = base + 4k·comp0 for k = 0..19** — the packet
   {a1b4 r2 += r26, a1b8 memw(r2) = 0} stores through the
   PRE-increment r2 (same-packet reads see old values). The naive
   k=1..20 reading landed one word high; the readback proved k=0..19.
3. **Skip-clear self-overlap hazard (vendor behavior!)**: with
   comp0xc=0/comp0=1 the clear range (base C−0x40) runs THROUGH the
   composer header: k=17 zeroed comp[4] (the band loop reloaded it at
   a44c → band 1 never ran → rec1 unwritten) and k=18 zeroed comp[8]
   (GRiceSetup's src collapsed to the cleared CWBuf → max_k=0 →
   UE(0)). Observed live; the fixture uses comp[0xc]=0x40 so the range
   lands in the dead zone C+0xc0..C+0x150. The mirror models the
   skip-clear region as a separate slice — documented constraint.
4. [0x22d4] = 0 unconditionally (a0ac) — PredictorInfo's m22d4.
5. The flag [0x29fc]: for FT&~1==0x10 the c260 jump BYPASSES the !p1
   zeroing at c268 → the flag is unconditionally 1 in the mode-0x10
   flow.

92/92 Rust tests green; the eight probe cases (A-F + P1/P2) all OK.
Next: the strategy-handler / block-internals decode (the quantize
path), then the end-to-end stream diff.

**Session 7 round 12 — the oracle c=8 quantize-path state read out;
the RunQuantStrategy strategy map decoded.**

c4_probe gained the quantize-state readbacks (TYPE words
[C+0x231c..0x2344], w22dc, cnt21b4, per-buffer strategy bytes
ws+0x207c). The c=8 config's live state:

- **bands = 1** (composer[4] = 1), **N = 8** per frame, TYPE[0] = 6 > 0
  → band 0 quantizes every frame (the 0xa500 LPC-fault region is on
  this path — the workaround's relevance confirmed).
- **mask [C+0x21e0] = 0x1c0** → strategies 6, 7, 8 armed; the
  [C+0x21bc] band-0 bit is set → the per-band mask update (a184-a20c)
  is skipped, the mask survives.
- **w22dc = 0, cnt21b4 = 7**; BandW[0] = 6 (the strategy byte).
- **Strategy map** (jump table at 0xf1f8, 7 valid entries; every
  target = handler+8 because the dispatch packet's post-jump slots
  {9b40 r2 = 1<<band, 9b44 stack[0xc] = r18} always execute):
  - 1 → escape body 0x9ccc: ws[0x2034] write + 0x50-byte memcpy →
    axBlock_R3_LPC.
  - 2/3 → LPC chain 0x9b48: AutoCorrelationShift → CWBuf scale loop →
    AxLpcComputeAutocorrelation_32bFixPt (the 0xa500 region) →
    LpCoefficients_32bFixPt → per-coefficient low-bit clearing
    (cnt21b4 iterations, shift saved at ws+0x2734) → axBlock_R3_LPC.
  - 4 → 0x9d10: ws[4] = 1 + return (post-slot pattern).
  - 5 → axBlock_TRUK_Fix.
  - 6 → 0x9d48: axBlock_TRUK_LPC; epilogue post-slots ws[4] = 1 and
    ws[0x2034] = 1<<band.
  - 7 → 0x9d78: the LPC chain (as 2/3) → axBlock_TRUK_LPC (0x9e9c).
  - 8 → table[7] = 0 → jumpr 0xf1f8 — ANOMALY: stratB[0] = 8 proves
    the call was entered (9b08 wrote the strategy byte before the
    dispatch) and the run survived (trap=0, canary returned). Open
    empirical fact; the table region executing as code under QEMU is
    the leading explanation.
- **ws field evolution** (multi-frame + commit-swap): outA
  (bufA+0x2030): [0x2034]=5, [0x2038]=5, [0x2054]=0x10, [0x207c]=6 —
  strategy 6 ran first (a240 site, wsA) ✓; outB: [0x2034]=1,
  [0x2038]=7, [0x207c]=8 — strategy 6's post-slot (1<<band) and
  strategy 8's entry writes both visible. The commit toggle
  (workbuf+0x4f30) reads 0.
- **Record corroboration of round 10**: rec0 +0x5c/+0x60/+0x64 carry
  the init triple (0xf4, 8, −1); +0x60/+0x64/+0x68 were then
  overwritten by the quantize epilogue (8, −1, 0xdc7 =
  ws[0x26c8]/[0x26cc]/[0x26d0]) exactly as the a3a0-a3d4 decode says.
- workbuf = 0x38000; wsA = workbuf+0x40 = 0x38040; wsB =
  workbuf+0x27a0 = 0x3a7a0 (the 0x2790-stride commit slots hang off
  workbuf+0x10).

Next: the quantize-path mirror (cascade + handlers + TRUK_LPC/R3_LPC
calls) against a TYPE>0 fixture reproducing this state, then the
end-to-end stream diff. The LPC-chain static packet mapping is opaque
(the recurring stale-read/slot hazard) — the fixture route is the plan.

**Session 7 round 13 — the quantize path runs under the drive
validator (Q_DIRECT mode); the Process-route gate anomaly is OPEN.**

`tools/validate_gricec10drive` gained the quantize fixture (bands=1,
pend=8/mask=−8 → N=8, TYPE[0]=1, strategy mask [C+0x21e0]=0x10 →
strategy 4, comp0xc=0x40 dead-zone skip-clear, wsA 0xAA prefill) and
two env switches: `Q_DIRECT=1` calls C08Run (0x9fc0) straight;
`Q_INIT=1` arms the first-call init. Pre-call captures verify every
fixture value at call time (TYPE=1, field=0x10, comp4=1, mask=0x10,
d21bc=0, d2310=0).

Direct-C08Run run — the FULL quantize path executes:

1. Gate: TYPE[0]=1 > 0 → quantize; `memset(wsA, 0, 0x4f24)` erases
   the 0xAA prefill.
2. Preamble (a144-a15c): workbuf+0 = wsA, workbuf+4 = C+0x22f4 (the
   write-back source), workbuf+8 = wsA, workbuf+0xc = workbuf+0x27a0
   — the wbptrs readback matches exactly.
3. Cascade → RunQuantStrategy(strategy=4, wsA): the 0x698 template
   memcpy (ws+0x2030+k ↔ C+0x22d0+k — ws[0x2054] = 0x10 = the field
   word), ws[0x2038] = 3 (strategy−1), ws[0x207c] = 4 (strategy
   byte).
4. Epilogue: [C+0x231c] = 4 (the strategy byte write-back), and
   [C+0x22d4] = 0x2ff50 = ws[0x2034] — a STACK descriptor pointer:
   the vendor ORs the pointer into m22d4 (garbage-in-value, real
   vendor behavior; 0x2ff50 = RQS r29+0xc0).
5. N=0 (direct call — Process computes N) → no code write-back (SRC
   untouched), consumed += 0. rec0 words 22/37 = −11 — LPC-back
   (axComputeLpCoefficientsBack) writes; decode pending. Strategy 4's
   expected ws[4]=1 (9d18 post-slot) is NOT observed (wsA[1] = 0) —
   a later writer (LPC-back?) or a dispatch-index subtlety; open.

OPEN ANOMALY: the SAME fixture routed through `AxCompressorProcess`
takes the SKIP path — the gate reads TYPE ≤ 0 despite the pre-call
captures, wsA keeps the 0xAA prefill, rec0 carries the skip triple,
TYPE ends at 0; the direct call quantizes. Static analysis is
exhausted (the Process reset block does not write [C+0x231c];
p1/stack[0x20]/r18 paths are identical; the C08Run composer argument
is proven correct by the rec0 writes landing at C+0x1b10). Needs a
store watchpoint on [C+0x231c] during the Process run. The oracle
c=8 flow (init armed, gate demonstrably works: TYPE[0]=6 → LPC
fault) is unaffected.

Also pinned: the skip-clear self-overlap hazard fired a SECOND time
with comp0xc=0 (the range C−0x40..C+0x10 zeroed comp[0]/comp[4]/
comp[8]/comp[0xc] live — comp[4]=0 killed band 1 via the a44c
reload; comp[8]=0 collapsed GRiceSetup's src to the cleared CWBuf →
max_k=0 → UE(0)). Fixtures use comp0xc=0x40.

Next: the watchpoint bisect of the Process-route gate anomaly, then
the quantize-path mirror (cascade skeleton + RunQuantStrategy entry
fields + epilogue are ready to mirror; LPC-back and the block
handlers remain).

**Session 7 round 14 — the gate anomaly is SOLVED: the gate reads
FT[0+band]; Process's zero-clear explains the skip; the c520 dispatch
route reproduces the oracle c=8 quantize witnesses (fixture X1).**

New tools (tools/validate_gricec10drive): `wp_caseq.py` (Z2 watchpoint
on [C+0x231c] — UNRELIABLE on caseQ: 8 identical stuck stops at
pc=0xa1f0, readback never changed; abandoned), `step_caseq.py`
(gdbstub single-step with per-TB register logging — the decisive
instrument), `trace_caseq.py` (-d nochain,cpu TB+register log).

1. **Single-step ground truth — the gate address.** The preamble's
   double-store packet (a104 R0=R18+0x4c | a108 store) is SAME-PACKET
   (M8b semantics, 0xa104 in QEMU_SAME_PACKET_UNFLIPS — hardware-faith
   old-value reads): the a108 store writes r29+0x20 = packet-start R0 =
   R18+0x24 = **C+0x22f4 = FT[0]**, while the fresh R0/R1 (R18+0x4c /
   R18+0x54) flow to r29+0x18 / r29+0x1c via a110/a10c. Verified by
   step trace: at a118 r2=0x1a2f4; at a124 r2=0x0 = [FT[0]]. So
   **the p0 gate reads FT[0+band] = [C+0x22f4+4·band]** — CORRECTING
   the round 6-8 note "C08Run's p0 gate reads FT[10+r]": that was an
   inference (its watchpoint evidence at 0xafc0 was the Huff_TID0
   WRITER side). C+0x231c = FT[10] = **BandW = OUTPUT** (the epilogue's
   per-band strategy byte; r29+0x18 feeds the band loop's R22 =
   C+0x231c+band byte pointer). The round-13 fixture had placed the
   gate value in the OUTPUT slot — wrong slot, hence the "anomaly".

2. **The Process-route skip is legitimate vendor behavior.** Process's
   P0 path (mode byte & ~1 == 0x10 → c260 jump c4c0) checks
   [C+0x2968]: ≠0 → the zero-clear block c4e0-c51c wipes
   **FT[0..7] = C+0x22f4..0x2310** (r22 = C+0x22a8+0x4c; the +0 store
   at c514 runs as a post-jump same-packet slot after the c510 jump),
   plus [C+0x21b0]=8, [C+0x21d0]=0xa, mode bytes 0x12a1/a2/b5/b6 —
   then jumps c6a8 → C08Run's gate reads FT[0]=0 → SKIP. The caseQ
   process run's "gate sees ≤0 despite TYPE=1" was the zero-clear, not
   a QEMU bug. (MEM trace: [C+0x22f4] 0x10→0 between Process entry and
   the c6a8 call.)

3. **The c520 dispatch route — how quantize survives.** [C+0x2968]==0
   → c4dc jumps c520: `r0 = composer; r2 = [C+0x2a08]; callr r2` —
   C08Run with NO zero-clear, gate reads FT[0] as-is. Fixture X1
   (`Q_DISPATCH=1`: gate word 0, [C+0x2a08]=0x9fc0) → **the
   process-route quantize runs**. [C+0x2968] writers: b510/b56c/
   b714/b730/b91c + the !P0 analysis path c32c (r18 = mux(p1,0xff,0));
   the oracle flow's value history at gate time is an end-to-end
   instrumentation task.

4. **Process's dispatch path calls C08Run TWICE.** Call#1 via the c520
   callr (r31=0xc540); Process's tail c540-c6a8 runs; call#2 via c6a8
   (r31=0xc6b0). consumed=16 = two epilogues × [C+0x29cc]=8
   (=(pend−consumed) & −mask, computed once at Process entry c248).

5. **Process's tail writes the strategy mask.** c578 `r2 = #0x1c0`
   (HARDCODED immediate — bits 6,7,8); the mode-byte switch c580-c59c
   (0x10 → r4=0, mask stays 0x1c0; 0x11 → r2=0xe, r4=0xff/0 variants);
   c5d4 `[C+0x21e0] = r2`. Also: c54c [C+0x21b0]=8, loop0(8)
   [C+0x21e4+4k] bit-writes gated by the [C+0x21e8] table (c550-c574),
   c5bc [C+0x21b4] = [C+0x21d0]−1, c5c8 [C+0x21c4]=r5, c5cc
   [C+0x21d0]=r3, c5dc [C+0x21d8]=r4, c5e0 branch → c5f0
   [C+0x21cc]=0xff. So the oracle's round-12 "mask 0x1c0 armed" was
   Process's tail OUTPUT, not a cascade input.

6. **memset(wsA, 0, 0x4f24) proven via the callee TB.** TB(0x12100)
   entry: r0=wsA, r1=0, r2=0x4f24, r31=0xa140 — the post-call slot
   a13c (`r1:0 = combine(#0,r19)`) COMMITS BEFORE THE CALLEE
   (post-call-slot rule); the TB(0xa130) entry dump (r0=C+0x231c,
   r1=C+0x2324) is pre-packet state and a red herring.

7. **X1 reproduces the oracle c=8 round-12 witnesses EXACTLY**:
   wsA {0x2034=5, 0x2038=5, 0x2054=0x10, 0x207c=6} (strategy 6
   TRUK_LPC), wsB {0x2034=1, 0x2038=7} (strategies 7/8 + cost
   compare), BandW [C+0x231c]=6, mask 0x1c0, template FT[0]=0x10.
   Dynamics: call#1 mask 0x10 → strategy 4 → wsA (erased by call#2's
   memset(wsA)); the tail sets mask 0x1c0; call#2 → first match 6 →
   wsA, 7/8 → wsB. The oracle's FT[0]=0xa final readback = the
   mode-dispatch/BPA clamp writer (post-Process).

Open details (mirror-phase): (a) oracle outB[0x207c]=8 vs X1's 0 —
multi-frame/commit dynamics; (b) X1 wbptrs workbuf+0=0x8, +4=0x1a314
vs round-13 direct 0x21040/0x1a2f4 — tail/epilogue overwrites after
the a144-a15c staging; (c) wsA+4=0x10 writer; (d) exact scan→handler
mapping (mask bit → strategy argument), cost compare ws[0x14], commit
block workbuf+0x4f30; (e) the cascade mask-update block a160-a20c
(BandW[band]=3 at a160; [C+0x21bc] band-bit-0 + mode-0x10 → skip via
a18c p0→a210; else-branch r19 = setbit(and(mask,0xc6), 9|4) gated by
[C+0x22d8]==0).

Next: decode the cascade scan + RunQuantStrategy entry + epilogue +
Process tail into the quantize mirror (process.rs), validate against
X1's full witness set, then the end-to-end stream diff.

**Round 14 addendum — the cascade, the RunQuantStrategy entry, the
epilogue and the band loop decoded to mirror-ready form.**

Cascade second loop (a260-a2f8): for each remaining masked strategy
(r24 = match..9): `p1 = !tstbit(mask, r24)`; if set →
`RQS(r0=C, r1=C+0x22d0, r2=memw(r23+0xc)=wsB, r3=strat, r4=band)`
(a270-a274), then the cost compare: `r3 = wsA[0x14]`,
`r4 = wsB[0x14]`; if `wsA >gts wsB` and `wsB[0x24] != 0` → the
COMMIT block (a2a0-a2f0): toggle = memw(r23+0x4f30) flips;
workbuf+4 = wsA+0x1030+(0x2790|0), workbuf+8 = workbuf+0x10+(0x2790|0),
workbuf+0xc = workbuf+0x10+(0|0x2790), workbuf+0 = wsA+0x30+(0x2790|0)
— the 0x2790-stride commit slots, the real bufA/bufB toggle. If the
commit block runs, the loop continues at a2f4 (r24++).

RunQuantStrategy entry (0x9a80): args r0=C, r1=C+0x22d0, r2=ws,
r3=strategy, r4=band. `memcpy(ws+0x2030, C+0x22d0, 0x698)` — the
template. Then **ws[0x2034] = ws[0x2038] = strategy−1** (BOTH — the
round-13 pointer-in-0x2034 is a later writer, not the entry),
r3 = ws+0x2030+band, r23 = band·0xd4, r24 = ws+0x26e4; p0 =
cmp.gtu(strategy−1, 8) (out of range → 0x9cc4); the resets are
**ws** fields (r16 = ws — an earlier note misread them as composer):
ws[+4] = ws[+8] = ws[+0x10] = ws[+0x14] (cost) = ws[+0x18] =
ws[+0x1c] = ws[+0x20] = ws[+0x24] (valid) = 0; if !p0: r25=0x21b4,
r27=0x29e4, r5=ws+0x30, r26=ws+0x2734 (LPC shifts);
**memb(r3+0x4c) = strategy** → ws[0x207c+band] = strategy (the
strategy-byte write). Dispatch: table at 0xf1f8 (r3 = pc+0x56c8),
r2 = table[strategy−1] (relative) + base, jumpr; post-jump slots
9b40 (r2 = 1<<band) + 9b44 (save r18=C) always execute.

**Jump table (0xf1f8) — the ACTUAL targets** (raw rel, target =
base+rel, no +8): 1→0x9ccc (escape), 2/3→0x9b48 (LPC chain),
4→0x9d10, 5→0x9d24, 6→0x9d48, 7→0x9d78, 8→0xf1f8 (the table itself —
the round-12 anomaly), 9→0x800f1f8 (garbage — never scanned: the
scan bound is r20=10 with strategies 1..9 and bit 9 would crash the
vendor). 0x9d10 = combine + jump 0x9ea0 (bare return); 0x9d24 stages
r2=ws+0x10, r3=ws+0x1030, r0=r1=C+0x22d0, r2=band, r3=C, r4=ws and
CALLS axBlock_TRUK_Fix; 0x9d48: r2=0x50, r20=r5, CALLS
axBlock_TRUK_LPC, then the static post-slots 9d60-9d6c
([ws+4]=1, [ws+0x2034]=1<<band) — **which X1 shows did NOT land**
(wsA[0x2034] = 5 = the entry value, wsA+4 = 0x10 from unknown
handler internals): packet-boundary uncertainty at 9d68 — the mirror
records the op without the post-slot writes (empirical over static).
Handlers still to decode: axBlock_TRUK_Fix, axBlock_TRUK_LPC, the LPC
chain (2/3/7 — 0x9d78 writes ws[0x2034] = r29+0xc0, a stack
descriptor), the escape (1), axComputeLpCoefficientsBack, and the
epilogue-return 0x9ea0 (bare restore).

**Open (handler-internals round)**: (a) round-13's direct-run
wsA[0x2034] = 0x2ff50 (a frame descriptor) under bare strategy 4 —
writer unidentified (LPC-back? — X1's call 2 shows 5, so not
unconditional); (b) X1 wsA+4 = 0x10 writer; (c) the 9d60-9d6c
packet question. X1 remains the validation target; its witnesses are
the entry/epilogue/tail-structural ones.

Epilogue (a2fc-a460), complete:
1. `[C+0x2924] = ws[0x2684]` (a2fc-a30c).
2. `memcpy(C+0x2928, ws+0x2688, 0x40)` (a310-a31c — dst = the
   packet-start R1 slot C+0x2928; the export-memcpy).
3. `BandW[band] = memub(ws+0x207c+band)` (a33c-a344 — the strategy
   byte write-back, via the r22 byte pointer = C+0x231c+band).
4. `[C+0x22d4] |= ws[0x2034]` (a348-a358 — the m22d4 OR quirk).
5. `[C+0x21c0] = [C+0x22d8] | ws[0x2038]` (a35c-a374); then
   r5 = ~that value: `[C+0x21b8] &= r5`, `[C+0x21bc] &= r5`,
   `[C+0x21c0] &= r5` (a378-a38c — clear the bits just set).
6. `memcpy(C+0x2344 + band·0xbc, ws+0x26d4, 0xbc)` (a384-a394 —
   the per-band record block) and `ws[0] = ws[0x10]` (a390/a39c).
7. Per-band record triple (a3a0-a3d4): `[C+0xd4·band+0x1b60/0x1b64/
   0x1b68] = ws[0x26c8/0x26cc/0x26d0]` — overwrites the skip triple
   (round-12 corroboration ✓).
8. `BandW[band] == 8 || == 3` → `[C+0x21dc] |= (1<<band)`
   (a3d8-a3ec — stack[0x24] = 1<<band from a218).
9. LPC-back: `axComputeLpCoefficientsBack(C, C, band, C+0x21b0,
   workbuf+0)` (a3f0-a3fc — r3 = C+0x21b0 pointer, r4 = the staged
   workbuf+0 value).
10. `[C+0x21c8] = 0` (a408).
11. Code write-back (a40c-a440): N = [C+0x29cc]; if N > 0:
    dst_i = r27 + [C+8]·4 + [C+0]·4·(i+1), src = [workbuf+4 + 4·(i+1)],
    i = 0..N−1 (r27 = C+0x10+band·4); workbuf+4 advances by 4N.
12. Band loop tail (a444-a460): r27 += 4; r17 += 4; band++; loop
    while [C+4] > band (→ a114); then `consumed += [C+0x29cc]`
    (a458-a460), restore + dealloc_return.

**Session 7 round 15 — the strategy sweep (Q_MASK/Q_N knobs), the
write-back ground truth, and the packet-slot resolution.**

The probe gained `Q_MASK` (the cascade mask word — first match wins),
`Q_N` (arms [C+0x29cc] so the DIRECT run executes the N-sample loops
and the code write-back), comp8 = 0x3bfc (write-back → SRC), the TRUK
src-descriptor words ([C+0x22d0] = stride byte 4; src at
C+0x22e0+16i = 0x1000..0x8000), and the extended readbacks (ws+0x30
recon, ws+0x1030 code, wsB windows, ws+0x26c8).

1. **The code write-back is ZERO-BASED on both sides** (ground truth:
   SRC[0] = [C+0x22f4], SRC[3] = [C+0x2300], SRC[7] = [C+0x2310],
   workbuf+4 advanced by 4N = 0x20): dst_i = r27+comp8·4+comp0·4·i,
   src_i = [stage1+4·i]. The static reading (`memw(r2++4)`, the a42c
   add) suggests +1 offsets — the vendor memory says otherwise; the
   mirror now matches the measurement.

2. **The sweep** (Q_DIRECT, N=8, one fixture — BandW / ws[0x2034] /
   ws[+4] / code / rec / [C+0x2924]):
   - strat 4 (bare): 4 / 0x2ff50 / 0 / 0x7fff,0x3f×7 / triple at
     20-22 + 35-37 + 49/50 / 0x10.
   - strat 5 (TRUK_Fix): 5 / 0x2ff50 / 0 / same code / triple at
     20-22 + 38-40 + 51/52 / 0x10.
   - strat 6 (TRUK_LPC): 6 / **5 (the entry value)** / **1** / code
     all zero / rec ALL ZERO / 0x0.
   - wsB: ZERO in all three runs — no template trace ⇒ the second
     loop's RQS never ran in the direct runs, yet X1 (process route,
     mask 0x1c0) shows it ran (wsB {1,7}). OPEN.

3. **The packet-slot question RESOLVED empirically**: 9d64
   ([ws+4] = 1, BEFORE the 9d68 jump) LANDS (strat 6: ws[+4] = 1);
   9d6c ([ws+0x2034] = 1<<band, AFTER the jump) and 9d3c (the same
   pattern after the 9d38 jump) are DEAD (next packet). The mirror
   now writes [ws+4] = 1 for strategy 6 only; X1's wsA[0x2034] = 5
   and the sweep's strat-6 entry-value retention both confirm.

4. **Decoded handler structures** (static): axBlock_TRUK (0x90cc —
   the quantizer core; called ONLY at 0x9d08, the R3_LPC tail-call
   fall-through): shift = 30−FT[0] ([C+0x22f4] — the gate word IS the
   quantizer shift); per sample q = src>>shift → ws[0x1030+4i],
   recon = q<<shift → ws[0x30+4i], cost ws[0x14] += extractu(
   sign^src, 26, 5), ws[0x1c] |= abs(src), ws[0x18] |= recon,
   ws[0x20] += ws[0x26cc]; then the tail block (export/flag analysis
   over ws[0x2684..0x26c8]). axBlockCostQ (0x8b20 — trivial: 16-word
   sum → out[0], OR → out[4], out[0xc] = 0; src = arg1+0x658). The
   LPC chain (0x9b48): ws[0x2034] = r29+0xc0 descriptor at entry,
   AutoCorrelationShift, then the N-loop copy [C+0x22e0+band·4+16i]
   >>[C+0x29e4] → workbuf+0x4f38. The escape (0x9cc4/0x9ccc):
   ws[0x2034] = 1<<band + memcpy(ws+0x2030, C+0x22d0, 0x50) +
   axBlock_R3_LPC tail call. axComputeLpCoefficientsBack (0x9798):
   [C+0x21d4] = [C+0x21dc]; the N-loop shift-copy from arg4; the
   copy-back; AxLpcComputeAutocorrelation_32bFixPt (the 0xa500
   region); memset(record, 0, 0x50); AxLpcComputeLpCoefficients_
   32bFixPt.

Open (next round): (a) the second loop's wsB silence in the direct
runs vs X1; (b) the strat-4/5 descriptor + code + rec write set (the
LPC-back path — the autocorrelation / LPC-coefficients internals);
(c) the TRUK_Fix/findBestPredictor effect (the rec triple offset
shift 35-37 → 38-40); (d) X1 wsA+4 = 0x10 vs direct 1.

**Round 15b — (a) SOLVED: the second loop starts at match+1.**

`a248: r2 = add(r24,#0x1); a250: r24 = and(r2,#0xff)` — after the
first-match call, r24 = match+1, so the second loop (a260) scans
match+1..9: the matched strategy does NOT re-run on wsB. That
explains every sweep data point: masks 0x10/0x20/0x40 (match 4/5/6,
no higher bits) → no wsB call → wsB zero; X1's mask 0x1c0 (match 6)
→ s=7 (LpcChain) + s=8 (TableAnomaly) → wsB {0x2034=1, 0x2038=7}
with byte 8. The mirror's second loop now starts at first+1; the X1
op ledger is 6 ops: [Trivial(A), LpcBack, TrukLpc(A), LpcChain(B),
TableAnomaly(B), LpcBack].

(c-bis) **The LPC-back callees decoded (structure)**:
AxLpcComputeAutocorrelation_32bFixPt (0xa48c): per band-index pass,
64-bit accumulate `r13:12 += mpy(r15, r14)` over the descriptor's
[desc+0] buffer (workbuf+0x4f38) with stride desc[8]·4; the
a500-region load `r15 = memw(r10 + r0)` (the workaround site);
results: zero-sum → r9 = 0x3f, else normamt(r13:12); store r13:12 at
r18+(arg3−1)·8 (r18 = arg0 = workbuf+0x5f88); the a570 path
(arg3 == 0) scales arg0 in place via AxConvergentRoundS32 and
byte-splits through r16 (arg4) with the 0xff00ff mask.
**0x3f = the sweep's code-region value** (ws[0x1030+4..] = 0x3f×7) —
the autocorrelation fallback is in the write chain; the exact pointer
path ws+0x1030 ← descriptor → workbuf region is still open.
AxLpcComputeLpCoefficients_32bFixPt (0xa5f8): Levinson-Durbin-style
recursion into a local coefficient buffer (r29+0x18) with
AxSatIntRmS64DivS32 + saturation clamp at ~2^30 (the a72c p1 →
a64c early return: memset(record, 0, 0x50) + [arg1] = 0); then
**record[i] = −coeff[i]** (a84c/a860 — the rec triple writer?), the
gain → [r29+0x10] target (a878, skipped when gain == 0), and the
r21-count loop structure. findBestPredictor (0xa8b0): a
loop0(3) min-selection over the r29+0x0 candidate pairs (the
predictor index the TRUK_Fix path stores).

Still open: (b) the exact ws+0x1030/ws[0x2034]/ws[0x26c8..] write
chain (descriptor → workbuf+0x4f38 region → ??? — the 0x7fff value
and the triple (0x162, 0xa600, −0xb)); (c) the TRUK_Fix rec-offset
shift 35-37 → 38-40; (d) X1 wsA+4 = 0x10.

**Round 15c — the end-to-end diff target located and scoped.**

`.scratch/c8f4.log` (the C4_INIT6 c=8 capture) holds the REAL
stream: ENC_OUT = `04808100 8410c221 90244902 10c22100 92244980
00000080` + zeros (6 non-zero words), with the round-12 quantize
witnesses (mask 0x1c0, rqs outA {0x2034=5, 0x2038=5, 0x2054=0x10,
0x207c=6}, outB {1, 7, 0x10, 8}). `.scratch/c8.log` is a STALE
capture (mask 0xe — the mode-0x11 tail value — strategy bytes 1/3,
OUT[0] = 0x2000 + zeros: the frozen-frames state).

The diff target therefore exists, but the 6 words are the OUTPUT
CHAIN's product (framer/OLA header + the Rice/GRice payload packing
into ENC_OUT) — not yet modelled: the drive validator (round 9)
pinned the handleA bit-state + op ledger, and process.rs pins the
composer side, but the ENC_OUT word assembly (AxFramerWrOLAHdr /
Wr2Pkt / flush orchestration) is the missing layer. Next round:
model the output chain against c8f4.log's 6 words, then the full
mirror-chain diff.

**Round 15d — the output chain: first pieces decoded.**

AxFramerWrOLAHdr (0x7280, 5 words — complete):

```text
r0 = composer + 0x2280            ; handleA
r2 = memub(handleA + 3)           ; the header byte source
r2 = #0x8                         ; width
post-slot: r1 = r2_old & 0x7f     ; value = handleA[3] & 0x7f (the
                                   ; packet-start old value)
jump AxBitWr_Write(handleA, value, 8)   ; tail jump
```

i.e. **WrOLAHdr = BitWr_Write(handleA, handleA.byte[3] & 0x7f, 8)** —
one header byte through the already-mirrored bit-buffer primitive
(round 8). AxWritePadding (0x7294) decoded alongside: memset(0) then
the 0x80/0xff run-length padding writes (memb = 0x80 first, then
0xff runs of ≤0x1fe, then the tail count byte) — the WrPadding
stage.

The per-frame ENC_OUT[0] evolution (c8f4.log): f0 0x8a188100 →
f1 0x04008100 → f2/f3 0x04808100 (bit 19 sets f1→f2; st3c
0x0→0x1→0x6→0x6; BandW0(pre-enc) 0x0→0x6 from f1 — the strategy-6
byte). The final B.wp = 0x5e003 (handleB wrote 3 words) yet 6 words
are non-zero ⇒ words [3..5] come from a DIFFERENT writer (a direct
store or the padding/framer path) — open.

Still to decode (next round): Wr2Pkt, the payload write orchestration
(who puts words [1..5]), the flush, and the per-frame OUT0 rewrite
mechanism; then the mirror-chain diff against the 6 words.

**Round 15e — AxFramerBegain (0x6f30) decoded: the per-frame output
orchestrator.** Structure (~210 words):

1. `memcpy(framer+0xc, arg2, 0x1c)` — the 0x1c-byte header template
   copy; then `AxBitBuffer_SetBuf` on the framer handle (framer+0xc/
   +0x28, size from [arg2+0xc] − [framer+0x30]).
2. `memcpy(framer+0x78, framer+0x28, 0x28)`; `[framer+0x3c]++` (the
   frame counter).
3. **`Flush(handleA)` + `GetUnRead(handleA)`** — drain handleA
   (r20 = unread bits; r27 = unread>>3); the size gates choose
   `AxBufMoveWithLimit` (move the accumulated packet bytes, limit
   −1) — [C+0x22a0] = the GOT-loaded move limit.
4. The packet accounting block: compare [C+0x226c] vs [C+0x2268];
   [C+0x2290] = [C+0x2264] + (mismatch ? [C+0x226c] : 0); zero the
   pair when equal; the variant at 0x7090 (framer type == 1 + the
   [framer+0x18] > [framer+0x14] gate) re-Flushes handleA first and
   moves again, then [C+0x2290] = [C+0x2264]+[C+0x2268],
   [C+0x2294] = [C+0x2264]+[C+0x226c].
5. The header bit accounting: r2 = unread>>3 (bytes); [C+0x12b4]
   byte << 6 & 0xff into [framer+0x30]/[framer+0x34] via the
   setbit(5)/popcount-ish loop (0x710c-0x7188) — the OLA header
   bit-width computation; `AxBitWr_Write` for the header bits;
   [framer+0x34] = 8 − width.
6. The **0xf011 sentinel** (0x71ac): "B full → finalize" (round 12's
   anomaly — the completion path).
7. Mode-dependent field: framer+2 == 1 → mode byte re-read;
   mode&~1 == 0x10 → r19 = [C+0x29c8]>>3; else → Write(pend
   [C+0x29e4]) + r1 = 1. Then **`BitWr_Write(handleA, r19, 9)`** —
   the 9-bit budget field.
8. `[C+0x2288]/[C+0x228c] = [framer+0x30]/[framer+0x34]` (the write
   counts); **`Flush(handleA)` #3** — the flush into ENC_OUT;
   [C+0x2268]/[C+0x226c] = 0; [C+0x2290]/[C+0x2294] = [[C+0x229c]].

So the ENC_OUT words = the handleA bitstream: the GRice/Rice payload
BitWr_Write calls (round 9's validated ops) + this header/budget
frame + the Flush word-packing. AxFramerWr2Pkt (0x6cec, 66 words —
decoded alongside): the [C+0x22a0] = GOT-limit store, the same
accounting block, the Flush+Move route when framer type != 1 and
[framer+0x18] > [framer+0x14], and the [C+0x2290]/[C+0x2294]
pointer setups ([C+0x2290] = C+0x2294 address, [C+0x2294] =
C+0x2298 address — the desc pointer chain).

Next: the framer struct layout + the Flush word-packing (how the
handleA bits become ENC_OUT words) + the payload BitWr_Write call
sequence per frame → the framer.rs mirror → the 6-word diff.

**Round 15f — the transport layer: Flush confirmed, AxBuf mirrored.**

AxBitWr8BS1_Flush (0x7bf4) re-confirmed against the mirror:
`bitpos != 8 → *wp = acc; bitpos = 8; acc = 0; wp++`; then
`desc = handle[0x1c]; return wp − desc[0]; desc[8] = return` —
exactly the mirror's `flush()` (round 8).

AxBufMove (0xd060) / AxBufMoveWithLimit (0xd144) — the packet
transport. **framing.rs ALREADY mirrors the output chain** (session
6 + the `validate_framerwr2pkt` / `validate_framerbegain` tools):
`buf_move_with_limit` carries the data plane AND the vendor-verified
UNSIGNED minu semantics (the BEP nopad fixture pinned that a signed
min would be wrong: avail1 = −1, avail2 = 0 → the vendor exits
without moving). A brief `bitbuf.rs::AxBuf` offset-only duplicate
(signed min) was REMOVED as redundant/weaker — framing.rs is
canonical. New facts from this decode: the desc = {[0] base, [4]
read, [8] write, [0xc] end}; limit > 0x800 → the 0x800a sentinel;
limit ≤ 0 → ALL (the −1 call sites); the DST desc lives at C+0x2264
in the Process flow (the accounting block reads the same words), the
SRC desc at framer+0x28.

**The remaining output-chain gap is therefore NOT the primitives —
it is the ORCHESTRATION**: the per-frame sequence wiring
(Begain → payload BitWr_Write calls → Wr2Pkt → padding → flush) and
the state hand-off across the 4 captured frames, against c8f4.log's
6 words. The dedicated validators (frmbeg_probe / wr2pkt_probe)
pinned the primitives standalone; the end-to-end run is the next
round.

Framer struct landmarks (from Begain): +0xc = the 0x1c-byte handle
template copy; +0x28 = the SRC AxBuf desc; +0x30/+0x34 = the header
bit-width counters (also the AxBuf write side); +0x3c = the frame
counter; +0x2 = the framer type byte (1 → the Wr2Pkt/Begain Flush
route); +0x18/+0x14 = the flush gate pair.

**Round 15g — AxCompressorRun (0xc734, 99 words) decoded: the
per-frame engine.**

```text
ComprRun(C, io):
  [C+0x29c0] = 2                       ; the breadcrumb (harness-pinned)
  if (mode&~1 == 0x10):                ; the GRice path
    q = divsi3([io+8], [io+0x18])
    n = min([C+0x29c8] − [C+0x29e4], (q − [io+4]) & −8)
    if n > 0:
      loop i in 0..n:
        dst = C+0x10-region word (comp0/comp8 strides, insert() bits)
        [dst] = [io_data + io[4] + i·stride] << 6   ; PCM → Q6
      [io+4] += [io+0x18]·n; pend += n; [C+0x29f0] −= n
  else:
    n = minu([C+0x29f0] budget, cap − pend)
    CmfbPRPDAnalysisFilter8Bands(dst=C+0x10+..., n)
    pend += n; budget −= n; [io+4] += [io[0x18]·n·8]
  tail:
    n2 = minu([C+0x29dc] − [C+0x29e0], cap)
    if !(n2 >gts r3): AxCompressorProcess(C)   ; → C08Run → quantize
    [C+0x29e0] += [C+0x29e8]                    ; consumed roll-forward
```

The harness's per-frame chain: encode entry **0x3D8C**
(AxEncodeSetupInputAudioBlockQueued)(composer, ENC_IO) → ComprRun →
AxCompressorProcess (0xc1e0 — the process.rs mirror). The framer
chain (Begain/Wr2Pkt/padding/flush → ENC_OUT) hangs off the 0x3D8C
encode level, NOT inside ComprRun. Next: decode 0x3D8C's frame
sequence → the pipeline.rs orchestration → the 6-word diff.

**Round 15h — the encode-level map: 0x3D8C decoded, aptX3Encode
sized, the 0x404c frame sequence confirmed.**

0x3D8C (29 words, complete): the N/budget feeder —
`available = [io+8] − [io+4]`; `[C+0x29f0]` (budget) = available;
mode&~1 == 0x10 → `N = available & −[C+0x29f8]` else
`N = (available >> 3) & −mask`; `[C+0x29cc] = min(N, cap
[C+0x29c8])` — the N the Process/C08Run consume (the harness's
"Nslot" read).

**aptX3Encode = 0x3f38..0x4800 (2258 bytes, ~565 words)** — the
orchestrator (Sizeof 0x4880 = the smoke-test constant). The harness
calls it per frame as (WS_STATE, ENC_IO, ENC_DESC); io == 0 selects
the OUTPUT/flush path.

**The 0x404c frame sequence — CONFIRMED** (matches the harness's
C4_FLUSH comment):

```text
407c: AxFramerBegain
40a8: AxCompressorProcess        ; LOOP: while r18 > [r17] — several
                                 ; Process calls per frame possible
40c0: aptXEncode_BitPoolAdjust   ; 0x3ab8 — NOT yet mirrored
40c8: AxFramerWr2Pkt
40d4: AxCompressorOnChunkComplete ; NOT yet mirrored
40e0: AxGetFramerType → 40f4: AxFramerWrPadding
40f8: flag resets ([r20] = 1, [r26] = 0)
410c: AxConvDataToBuf            ; the io≠0 convert path
```

So the pipeline.rs orchestration needs exactly TWO new primitives —
**BitPoolAdjust (0x3ab8)** and **OnChunkComplete** — everything else
(framer_begain/wr2pkt/wr_padding/ola_header, compressor_process, the
GRice drive) is already mirrored. The full aptX3Encode decode
(565 words: the io≠0 convert/N/compressor/packet-build paths) is the
remaining package before the 6-word diff.

**Round 15i — OnChunkComplete mirrored; BitPoolAdjust scoped OUT
for the target flow.**

OnChunkComplete (0xb740, 24 words) + AxCWBuf_Reset (0xcc80, 8 words)
decoded and MIRRORED (`process::on_chunk_complete` +
`ChunkCompleteInputs`, unit-tested): AxCWBuf_Reset writes
[C+8] = [C+0xc] = comp0·0x14 — which retro-corroborates the round-11
skip-clear base (C+0x10+comp0xc·4−comp0·0x50 = C+0x10 exactly);
then consumed → 0, pend → remaining = pend−consumed, and the CWBuf
FIFO compaction memcpy(base, base+consumed·comp0·4,
remaining·comp0·4) with base = C+0x10+[C+8]·4 — the same CWBuf front
the ComprRun pump copy writes and the C08Run write-back reads.

**BitPoolAdjust (0x3ab8, 146 words): the gate makes it a NO-OP in
the oracle c=8 flow.** The call site (0x40c0) passes r0 = r19 = the
composer (r0 = r19 is the Process call's post-slot at 0x40ac); the
body's first test is `[r19+0x2968] == 0 → body; != 0 → early return`
(0x3adc). The target flow runs [C+0x2968] = 0x100 (SetCfg arms it
for modes 0x10/0x11) → **BitPoolAdjust returns immediately** — its
146-word body (the bitpool management for the [C+0x2968]==0 path)
is OUT of the critical path for the 6-word diff. The pipeline
wire-in records the gate check only.

The remaining package before the 6-word diff: the aptX3Encode
io≠0/io==0 path decode (565 words — which blocks run for the feed
vs the flush; the 0x404c block is one of the two) + the pipeline.rs
wiring.

**Round 15j — aptX3Encode mapped: the entry, the two paths, and the
full call graph. The FEED path writes ENC_OUT (the frame trace:
B.wp 0x5e002→0x5e003→3, OUT0 evolves per frame — the c8f4 run was
4 feed frames; the 0x404c block is NOT in the target flow).**

Entry (0x3f38): `r17 = WS_STATE, r18 = io, r16 = desc`;
`r19 = C = state+0x8e8`, `r20 = state+0x2c`, `r27 = state+0x1b8c`.
The validation chain = the sorted desc pointer chain
(desc[0] ≤ desc[4] ≤ desc[8] ≤ desc[0xc] ≤ desc[0x10], all non-zero;
any failure → 0x4180 exit). `desc[0] == desc[8]` → the 0xf014
sentinel + skip the conv. `io == 0` → **the 0x404c block** (the
flush/output path). io≠0 → the conv + mode branch (0x4010: r2==1/0
→ 0x410c ConvDataToBuf; else → 0x411c).

The call graph (address order):

```text
0x3fac ConvDataToBuf            (entry conv, desc[0]!=desc[8])
-- the 0x404c block (io==0 flush) --
0x407c AxFramerBegain
0x40a8 AxCompressorProcess      (loop while r18 > [r17])
0x40c0 BitPoolAdjust            (no-op: [C+0x2968]=0x100)
0x40c8 AxFramerWr2Pkt
0x40d4 AxCompressorOnChunkComplete
0x40e0 AxGetFramerType → 0x40f4 AxFramerWrPadding
-- the io≠0 feed path --
0x410c ConvDataToBuf            (mode branch)
0x4134 AxPackerCfg0_RunAudio_Packet_alignment
0x41d0 divsi3
0x426c BitPoolAdjust            (2nd site)
0x4278 AxCompressorRun          (the feed compressor)
0x42f0 AxBitBufferGetUnRead
0x43ac axCompressorSetCompression_do
0x43e0 AxFramerBuildExtendedPacket
0x4414/0x4430 udivsi3
0x44b4 aptXEncode_CheckConfig
0x44ec divsi3
0x4530 AxFramerBegain           (2nd site)
0x4550 AxGetFramerType
0x4560 AxFramerWrPadding
0x45b0 AxFramerWr2Pkt
0x45c0 AxCompressorOnChunkComplete
0x45e8/0x45ec CompressorSetCfg / FramerSetCfg
0x4600 AxCompressorChunkThresholdUpdate
0x4614 divsi3
0x4654 AxFramerWrOLAHdr
0x4694 AxCompressorRun          (2nd site)
```

So the feed path runs TWO ComprRun calls + Begain + the packet
chain — and every primitive in it is already mirrored EXCEPT the
path conditions (which blocks run under which state) and the
Packer-alignment/BuildExtendedPacket/CheckConfig internals. The
0x4530-0x4694 chain is the second packet sequence (its exact
trigger needs the 565-word decode).

Next: the aptX3Encode path conditions (the 0x4000/0x4150/0x41a0/
0x42f0/0x43xx branch structure) → the pipeline.rs wiring → the
6-word diff.

**Round 15k — the feed-path branch skeleton + the compressor-call
core decoded.**

Entry → feed branch (io≠0): `desc[8] == desc[0xc]` → exit;
sentinel r23 = 0xf016; `state[8] == 1 && state[0x32a8] != 0` →
r2 = io[8]−io[0] → 0x411c; else → 0x410c ConvDataToBuf(local[0x30]
= state+0xc, io) — **state+0xc is the input AxBuf desc** (the
ConvDataToBuf dst; its fields double as ComprRun's "io"). The
desc[0]==desc[8] entry path: available = desc[0xc]−desc[0] must be
> 0xb AND desc[0x10]−desc[0xc] > 0x3f → the 0x3fac conv.

0x411c (the shared tail): p1 = !(local[0x40] > local[0x3c]);
state[0x2c] byte → r0 = ·4; if !p1 → state[0x24] = r0 → Packer
alignment(local[0x34]); its return 0 → 0x41a0 (continue), else →
0x4150. 0x4150: state[8]==1 → skip; else io[4] += state[0x10]
(the io read advance); then the desc ROTATION: desc[8] =
desc[0]+local[0x3c], desc[0xc] = desc[0]+local[0x40]; exit r0 =
r23 (the sentinel or the Packer/ComprRun return).

**The 0x41a0 core** (Packer-return-0 path): `[state+0x32dc] = 1`;
`state[0x32a8] == 0` → 0x42f0 (the GetUnRead branch); else
r0 = [state+0x14] − [state+0x10] (after a divsi3 whose quotient
appears discarded — open), r3 = r0>>3; GRice mode
(`[state+0x1b8d]&~1 == 0x10`) keeps r0, else r0 = r3;
`state[0x32d8] = r0` (non-GRice); **r4 = r0 & −state[0x32e0]**
(the alignment mask), clamped down to state[0x32b0] when
r4 >gts it; `state[0x32b4] = r4`. `state[8] == 1` →
state[0x4c/0x50/0x54] = 0x400, BPA(C, state+0x2c, 1) (the gate →
no-op), **ComprRun(C, state+0xc)**; ret ≠ 0 → the 0x4150 rotate +
exit; ret == 0 → continue at 0x428c (the packet chain: GetUnRead →
SetCompression_do → BuildExtendedPacket → CheckConfig → Begain#2 →
WrPadding → Wr2Pkt → OnChunkComplete → SetCfg ×2 →
ChunkThresholdUpdate → WrOLAHdr → ComprRun#2). `state[8] != 1` →
0x4660 (the alternate path).

Open: the divsi3 quotient question at 0x41d0; the 0x42f0 branch
(the state[0x32a8]==0 route); the 0x43xx-0x4694 packet-chain
internals; the 0x4660 alternate path.

**Round 15l — the packet-chain entry decoded (0x428c-0x4400): the
st54 writer, the budget formula, the GetUnRead/BuildExtendedPacket
and SetCompression_do gates.**

After ComprRun#1 returns 0:
- `[state+0x3250] == 0xff` → **the budget block + a DIRECT jump to
  Wr2Pkt (0x45b0)** — Begain#2/GetFramerType/WrPadding skipped:
  `state[0x50] += state[0x4c]`; `state[0x4c] = 0x400`;
  **`state[0x60] = (0x33400 + (state[0x50]+state[0x4c])·410) >> 10`**
  (the rate-control budget — the same 410-weight/>>10 shape as
  CheckConfig's); `[state+0x70] = 0`; **`[state+0x54] = [state+0x68]`**
  (THE st54 writer — the harness witness 0x1562 = 5474 = state[0x68]);
  `[state+0x5c] = 0`; `[state+0x6c] = state[0x68]`.
- else → 0x43fc (the r1 = state[0x32c8] route).

The 0x42f0 branch (state[0x32a8] == 0): GetUnRead →
`[state+0x3c] = unread`; `r4 = unread >> 3` (bytes);
framer byte state[0x3310]: ==1 → `r2 = local[0x40] + (−3 −
local[0x3c])`; **if !(r2 > r4) → BuildExtendedPacket(C, framer,
local+0x34)** (r23 = 2), then the state[8] exit routes; else the
framer[0] re-arm (state[0x3311] → state[0x3310]) + the unread==0
route (the byte-3 write at local[0x34]+local[0x38] + the
state[0x14]/state[0x10] compare → the 0x4360 continue or the
rotate+exit).

0x4360: the compression compare — `[state+0x1b84] == [state+0x1b98]`
→ **SetCompression_do(C)**; then the field shuffle
(`[0x5c]→[0x60]`, `[0x68]→[0x6c]`, zero `[0x5c]/[0x64]/[0x68]/[0x70]`)
+ `[state+0x4c] == 0` → 0x4460, else → **CheckConfig (0x44b4)**.

Open: 0x4460; the CheckConfig→Begain#2→WrOLAHdr→ComprRun#2 segment
(0x44b4-0x4694); the 0x4660 alternate path.

**Round 15m — 0x4460 decoded: the CheckConfig prep block + THE
LOOPBACK STRUCTURE (the feed is a loop, not a straight line).**

0x4460 (the CheckConfig prep): `state[0x74] = 0`;
**`state[0x70] = (state[0x40]·205 + (state[0x6c]+state[0x68])·410)
>> 10`** — the rounds 6-8 CheckConfig divisor formula, pinned to its
COMPUTE site; `state[0x60] = state[0x5c]`;
`state[0x6c] = state[0x68]`; **`state[0x68] = state[0x40]`** (the
st54 refill — state[0x68] tracks state[0x40]);
`state[0x5c] = (unread·614 + (state[0x60]+state[0x5c])·205) >> 10`
(unread = [state+0x3c] from GetUnRead). Then **CheckConfig(state)**.
The state[8]==1 route first clamps `[state+0x32b4] =
min(state[0x32b8], 480)`. Then the alignment repeat (r0 =
[state+0x14]−[state+0x10] after the divsi3; GRice mode keeps r0,
else r0>>3; r4 = r0 & −state[0x32e0]; clamp vs [state+0x32b4] →
state[0x32b4]) → **Begain#2(C, framer, local+0x34)**.

**THE LOOPBACK**: Begain#2's return == **0xf011** (the round-12
"B full → finalize" sentinel) → the finalize chain (GetFramerType →
WrPadding → … → WrOLAHdr → ComprRun#2 at 0x4694). ANY OTHER return
→ **jump 0x4224** — redo state[0x54/0x50/0x4c] = 0x400 → BPA (the
gate no-op) → **ComprRun at the SAME 0x4278 site**. So the feed is
a LOOP: {N-compute → ComprRun → packet chain (GetUnRead →
BuildExtendedPacket → SetCompression_do → CheckConfig prep →
Begain)} × k, until Begain returns 0xf011 → the finalize chain.

Open: the 0x4560-0x4694 finalize segment (WrPadding → Wr2Pkt →
OnChunkComplete → SetCfg ×2 → ChunkThresholdUpdate → WrOLAHdr →
ComprRun#2); the 0x4660 alternate path (state[8] != 1).

**Round 15n — the COMPLETE feed structure: TWO nested loops, and the
0xf011 finalize is an EXIT not the chain tail.**

The 0xf011 path (Begain#2 return): WrPadding → r23 = 0xf011 → the
state[8] rotate-exit — it does NOT run the Wr2Pkt chain. The
0x45b0-0x465c chain belongs to the MAIN loop instead. The full feed
is:

```text
0x41a0 (Mode X entry, state[0x32a8] != 0):
  state[0x32dc] = 1
  r0 = divsi3-tail(state[0x14], state[0x10]); GRice? keep : r0 >> 3
  state[0x32d8] = r0                                  (0x41fc)
  r4 = r0 & -[local[0x28]]; state[0x32b4] = r4;
  clamp: state[0x32b4] = min(·, state[0x32b0])        (0x4214-0x4220)
0x4224 (the loopback site):
  p1 = state[8] == 1; local[0xc]=st+0x68, local[0x1c]=&st[0x4c],
  local[0x18]=&st[0x2b54], local[0x14]=&st[0x2b50]
  !p1 → 0x4660 (Loop B)
  BPA(C, &st[0x2c], 1) (gate no-op); st[0x54]=st[0x50]=st[0x4c]=0x400
  ComprRun#1(C, state+0xc) @ 0x4278
  ret != 0 → rotate exit; ret == 0 → 0x428c:
    [state+0x1b8c] == 0xff → BUDGET: st[0x50] += st[0x4c];
      st[0x4c] = 0x400; st[0x60] = (0x33400+(st[0x50]+st[0x4c])·410)>>10;
      st[0x70] = 0; st[0x54] = st[0x68]; st[0x5c] = 0; st[0x6c] = st[0x68]
      → 0x45b0
    else → 0x43fc: state[0x74] += (state[0x2b54]−state[0x2b50])·8;
      udivsi3 ×2 (÷ state[0x32c8], ÷ st[0x38] halfword); q' != 0 →
      0x4580 (min(r0, st[0x58]) prep) / q' == 0 → st[0x54] = &st[0x4c]
      → 0x45b0
0x45b0: Wr2Pkt(C, framer); *local[0x1c] = r3
0x45c0: OnChunkComplete(C); state[0x10] = state[0x28]; state[8] = 0;
  state[0x35] = state[9]; SetCfg(C, st[0x1b7a]);
  FramerSetCfg(state+0x1b40, st[0x1b7a]); ChunkThresholdUpdate(C);
  [state+0x32c8] = 0; divsi3-tail → GRice mask r3 → WrOLAHdr
  → falls into 0x4660
0x4660 (LOOP B GATE): state[0x32c4] > [state+0x32c8] → 0x47b4 else:
0x4680: BPA; ComprRun#2(C, local[0x10]) @ 0x4694
  ret != 0 → rotate exit; ret == 0 → 0x46ac:
    [state+0x1b8c] == 0xff → BUDGET#2 (0x46c0, st[0x54] = 0 form) → 0x4790
    else → 0x4710 (the 0x43fc udivsi3 chain clone) → 0x4790
0x4790: Wr2Pkt#2(C, framer); *local[0x1c] = r3
0x47a0: OnChunkComplete#2(C)
0x47a8: state[0x32c4] > [state+0x32c8] → 0x4680 (Loop B REDO) else 0x47b4
0x47b4 (FINALIZE): GetFramerType → WrPadding(C, framer, st[0x24], local+0x34)
  r23 = 0; [state+0x32c8] = 0; *local[0x20] = 1; *local[0x2c] = 0;
  *local[0x24] = 0 → rotate exit r23 = 0
```

Mode Y (state[0x32a8] == 0, the 0x42f0 branch) is the packet-side
route: GetUnRead → BuildExtendedPacket → SetCompression_do → the
CheckConfig prep (0x4460)/CheckConfig → alignment repeat → Begain#2:
0xf011 → WrPadding → exit r23 = 0xf011; else → 0x4224 (which drops
into Loop B when state[8] != 1).

**Corroboration**: the c8f4 st32 dump (0x32b0..0x32ec) = {8, 8, 8, 0,
8, 8, 0, 0, 0, 1, 0xbff8, 1, 8, 1, 0x44000, 0} — state[0x32b0] = 8 =
the clamp, state[0x32b4] = 8 = the alignment output (= the c=8 N),
state[0x32e0] = 8 = the mask (−8 → 8-align), state[0x32dc] = 1 = the
0x41a0 flag. The oracle stream runs **Mode X** (state[0x32a8] != 0)
with N = 8 throughout.

Open for the wire-in: the divsi3/udivsi3 argument conventions (the
0x41d0/0x4414/0x4430 triples — single-step harness will settle);
what sets [state+0x32c8] non-zero (Loop B gate input); local[0x28]/
local[0x22] pointer identities.

**Round 15o — the N pipeline is VENDOR-WITNESS-PINNED, and
pipeline.rs lands.**

The c8f4 per-frame witnesses settle the 0x41a0 arithmetic without
single-stepping: sqw f1 `st: 10=0x40 14=0x60000` + st32
`[0x32d8] = 0xbff8` + flow `n32b4=0x8` — exactly
`(0x60000 − 0x40) >> 3 = 0xbff8` → `0xbff8 & −8` → clamp to
`state[0x32b0] = 8`. The `>> 3` (non-GRice-byte) branch, the mask,
and the clamp are all confirmed on the oracle stream; the divsi3
quotient at 0x41d0 is definitively DISCARDED (the sub result feeds
the N pipeline, not the quotient).

`crates/aptx-r3/src/pipeline.rs` lands the orchestration mirror:
- `FeedState` — the decoded WS_STATE field set (0x8/0x9/0x10/0x14/
  0x24/0x28/0x2c/0x3c/0x40/0x4c/0x50/0x54/0x58/0x5c/0x60/0x68/0x6c/
  0x70/0x74/0x2b50/0x2b54/0x32b0/0x32b4/0x32b8/0x32c4/0x32c8/0x32d8/
  0x32dc/0x32e0/0x1b8c/0x1b8d);
- `compute_n` — the 0x41a0 N pipeline (witness test: 0x40/0x60000/
  mask 8/clamp 8 → 0x32d8 = 0xbff8, 0x32b4 = 8);
- `budget_block` / `budget_block_loop_b` — the 0x42a0/0x46c0 blocks
  (ordering pinned: the 410-multiply uses the NEW st50, before the
  st4c reset — a real ordering bug the shape test caught);
- `checkconfig_prep` — the 0x4460 block (the 205/410/614 mixes);
- `feed_frame` — the Mode X op-sequence recorder (the two loops, the
  0xff selector, the Loop B gate, the finalize).

The st4c/st50/st54 WRITE CHAIN across iterations stays open (the
0x4580 >>10 quotient is overwritten before its store; the post-frame
witnesses st54 = 0x1fcd/0x1562, st50 = 0x4000/0x2800, st4c = 0x16db/
0x12d2 are not yet uniquely produced by any single decoded path) —
recorded as `FeedOp`s, values caller-driven pending the single-step
harness.

**Round 15p — THE UNIFICATION: state[0x32b0..0x32ec] IS the composer
C+0x29c8..0x2a04; SetupQ and Flush fully decoded.**

`0x8e8 + 0x29xx = 0x32xx` exactly: the "state[0x32xx]" orchestration
fields ARE composer fields —

```text
state[0x32b0] = C+0x29c8  cap          (witness 8)
state[0x32b4] = C+0x29cc  N            (witness 8)
state[0x32b8] = C+0x29d0  chunkthr src (witness 8)
state[0x32c0] = C+0x29d8  CTU out      (witness 8)
state[0x32c4] = C+0x29dc  CTU chunkthr (witness 8 — THE "no-writer"
              mystery solved: CTU writes it via the composer offset)
state[0x32c8] = C+0x29e0  gate zero    (witness 0)
state[0x32cc] = C+0x29e4  pend         (witness 0)
state[0x32d0] = C+0x29e8  consumed     (witness 0)
state[0x32d4] = C+0x29ec  flush flag   (witness 1 — Flush writes it)
state[0x32d8] = C+0x29f0  budget       (witness 0xbff8)
state[0x32dc] = C+0x29f4  flag         (witness 1)
state[0x32e0] = C+0x29f8  mask         (witness 8)
state[0x32e4] = C+0x29fc  Process flag (witness 1)
state[0x32e8] = C+0x2a00  pointer      (witness 0x44000)
```

Every c8f4 witness lands: the Loop B gate compares chunkthr (CTU-
written, 8) vs [C+0x29e0] (0) → body runs; the budget witness pair
(SetupQ 0xCC → post-encode 0xbff8) is ONE field written twice —
SetupQ's quotient, then the encode N-pipeline's n_raw overwrite.

**`AxEncodeSetupInputAudioBlockQueued` (0x3d8c) — fully decoded**
(the harness "SetupQ"; 28 words):

```text
budget = (io[8] − io[4]) / io[0x18]        → [C+0x29f0]
  witness: (0xb2000−0x52000)/0x780 = 204 = 0xCC ✓ exact
n_src  = (io[8] − io[4]) >> 3   (non-GRice; GRice byte keeps raw)
N = min(n_src & −[C+0x29f8], [C+0x29c8])   → [C+0x29cc]
  witness: min(0xc000 & −8, 8) = 8 ✓
```

The same N-pipeline shape as 0x41a0 (diff → >>3 → & −mask → min
cap) — the feeder and the feed loop compute N identically from
different diff sources (io descriptor vs io_int).

**`aptXEncode_Flush` (0x3e00) — fully decoded** (86 words):

```text
[state+0x1b8c] == [state+0x1b78] → skip; else [state+0x1b9c] =
  [state+0x1b88]                       (flag copy gate)
[state+0x32a8] != 0 (Mode X) → SKIP Begain
else Begain(C, framer, desc)
Process drain: while (([C+0x29e4] & −[C+0x29f8]) > [C+0x29e8]):
  Process(C)                            (pend-aligned > consumed)
BPA(C, state+0x2c, 0) → Wr2Pkt → OnChunkComplete → GetFramerType →
WrPadding(C, framer, desc, type)
[C+0x29ec] = 1; [C+0x29e0] = 0; [state+0x32a8] = 0; framer[2] = 0
```

Flush CLEARS the Mode selector + the framer one-shot — the harness's
per-frame re-arm (state[8]=1, framer[2]=1) exists because Flush
consumes them. The 0x3d60 reset helper writes the same tail
([C+0x29ec]=1, [C+0x29e0]=0, mode/framer2 = 0). Also decoded:
`GetAnalysisProcessed` (0x3f00) = [C+0x29e4] − [C+0x29e8] (pend −
consumed); `GetOverLap` (0x3f20) = (GetUnRead + 0x2b68 + 7) >> 3.

**Harness-repro note**: c8p.log (the healthy 2-frame capture, OUT
`04008100 8410c221 90244902 10c22100 24490284 00000080`) and c8f4
(4-frame) share words 1-3 exactly; words 0/4 differ (frame-count-
dependent header/padding evolution). The current c4_probe.py knob
set does NOT yet reproduce c8f4's f0-sqw io[8] = 0x60000 (vs 0x52000
in c8p/check2) — the knob-set archaeology is deferred; c8p is the
healthy reference in the interim.

**Round 15q — THE KNOB SET IS FOUND: c8p reproduced 6/6, c8f4
reproduced 5/6. The harness re-anchors.**

The c8f4 f0-sqw io[8] = 0x60000 was a RED HERRING (c8p and every
sibling capture show 0x52000 — c8f4's was the outlier; the capture
era's driver variant). The full healthy knob set:

```text
C4_INIT6=1 C4_PRESETCFG=1 C4_S34=1 C4_POOL=85 C4_R23=1
C4_PROFILE=7 C4_COMP=8 C4_COMP2=51 C4_IOPT=1
C4_NFRAMES=2|4 C4_SETBUF=1 C4_RESTORE=1 C4_SLEEP=30
```

The three load-bearing discoveries:

1. **C4_R23** seeds `[C+0x2a20] = 0x38000` (the workbuf pointer).
   Without it the workbuf = garbage (C itself) and the encoder dies
   silently (canary 0x0, all-zero OUT).
2. **C4_PROFILE=7** — SetProfileMode's profile→mode map decoded
   (0x4a60): profile ≤5 → mode 7/6; **profile 6 → 0x11; profile 7 →
   0x10** (0x4ac0/0x4acc). With state[0x1b8d] (= the mode byte
   [C+0x12a5], 0x8e8+0x12a5) ∉ {6,7,0x10,0x11} the 0x4b40 block
   writes state[8]=1/state[9]=mode + framer[2]=1 (no SetCfg); the
   mode-0x10 family reaches it via the 0x4afc/0x4b00 gates.
3. **C4_COMP2=51** — with `[C+0x129c] >= 9` the CheckConfig p1
   condition goes FALSE → the 0x3948 path (mode==0x11 → SetCfg
   0x10 + state[9]=0x10 via memh 0x1000) fires on f0 and the 0x39a0
   ping-pong (mode==0x10 → SetCfg 0x11) is gated off on f1+. With
   COMP2=0 the mode oscillates 0x11↔0x10 per frame (mask 0xe vs
   0x1c0 alternating).

The mode byte [C+0x12a5] = state[0x1b8d] unification (0x8e8 +
0x12a5) also resolves the N-pipeline fork: the flow runs mode
0x10/0x11 → GRice → the divsi3 QUOTIENT survives (r0 = diff/
state[0x24], state[0x24] = state[0x2c]·4 = 8) → 0x5ffc0/8 = 0xbff8
— pipeline.rs `compute_n` updated to the divisor form; the non-GRice
quotient>>3 branch is modelled but unobservable in this flow.

Also decoded this round: **axCompressorSetCompression (0xbb00)** —
[C+0x1290] = a CHANGE COUNTER (incremented once per c-change and
once per comp2-change vs the stored [C+0x12ac]/[C+0x12b0]);
**axCompressorSetCompression_do (0xbc4c)** — `[C+0x12a4] =
[C+0x1290]` (the 0x428c budget-selector byte; the harness flows
select the NON-budget 0x43fc route since the counter is 1/2, not
0xff). And **state[0x32a8] has NO non-zero writer in the library** —
the 0x42f0 branch is ALWAYS taken; the 0x41c4-0x4220 N-compute is
dead code; the live alignment is the 0x44b8-0x4530 repeat (the
"Mode X/Y" labels of rounds 15k/n were mislabels — the route is
0x42f0 → 0x4360 → CheckConfig → Begain#2 → 0x4224 loopback).

**Repro status** (`.scratch/c8p_check5.log`, `.scratch/c8f4_check.log`):
2-frame OUT = c8p EXACT (6/6 words + data region + st32 dump + all
pump/sqw witnesses); 4-frame OUT = c8f4 5/6 (words 0-3,5 exact —
`04808100 8410c221 90244902 10c22100 24490284 00000080` vs target
`...92244980...`; word 4 + the f0 data0 + st54/st50 remain: the
rate-accumulator write chain of round 15o, single-step territory).

**Round 15r — the word-4 root cause ISOLATED: the LPC/predictor
record writes. The sweeps are negative; the blocker is the
documented LPC parity gap.**

The full-capture diff (c8f4.log vs the 4-frame run) narrows to ONE
region: the band record at C+0x1b10 (0xd4 stride). Both runs carry
the init triple {0xf4, 8, −1} at record+0x5c/60/64, but from
record+0x68 on:

```text
c8f4:  {0xdc7, 0x35d000, −0x11} {0xe0c, 0x416800, −0x11}
       {0xdc7, 0x35d000, −0x11}      (LPC/predictor values)
mine:  {0xf4, 8, −1} {0xf4, 8, −1} {0xf4, 8, −1}
                                  (init pattern — never overwritten)
```

Everything else matches: rqs outA/outB (the cascade state), FT,
flag 0x1c0, N=8, the pump blocks (dest60), the sec buf / buf-wide
LPC state (18400000/79404000/da40c000/...), the desc chain, st32.

**The causal chain**: the record writes hold the LPC coefficients
the DPCM feedback reads on frames ≥1 → the quantizer residuals
differ from data[1] on → the Rice/GRice symbols differ → the data
region tail + ENC_OUT word 4 differ. (Word 4 = data[1] bytes 1-3 +
data[2]'s low byte — the packing is identical; the PAYLOAD diverges.)
The st54/st50 rate accumulators are observers of the same state,
not the cause.

**Sweeps (all negative for word 4)**: C4_COMP2 ∈ {9, 16, 51} (the
toggle-gate range), C4_RATE=0x60000 (384k), the PRE-ROUND-12
harness (`.scratch/old_harness/` — c8f4.log predates the round-12
strat readbacks, so the capture era's driver was tested directly),
C4_FLUSH (destroys the OUT in this config — not the mechanism).
The .so/image is identical (same 295 flips + workaround + size +
160 relocations).

**Attribution**: the record writes are the axComputeLpCoefficients-
Back / LPC-autocorr path (0x98c0/0xa4e0 region) — the exact path
the 0xa500 workaround patch governs ("streams under this patch are
NOT bit-exact until producer parity is proven") and the documented
offline-unresolvable LPC producer-parity gap. The c8f4 capture's
record values are capture-era execution state (its f0-sqw io[8] =
0x60000 anomaly marks the same one-off driver variant). The
single-step harness on the LPC record-write gate (stale-R9 at
0xa4cc) is the remaining instrument; until then **c8p 6/6 is the
reproducible vendor reference and the mirror-side end-to-end diff
targets the c8p words**, with c8f4 word 4 flagged LPC-blocked.

**Round 15s — the replay boundary state captured; the wiring path
mapped.**

`crates/aptx-r3/src/replay.rs` lands: `ComposerOut` + `FramerModel`
+ `run_framing_chain` wiring the five mirrored primitives in the
vendor's per-frame order (Begain → payload injection → Wr2Pkt →
WrPadding → OLA), with the payload as a raw `(value, width)` bit
list. Two mechanics tests pin the reserved-byte + 9-bit Lossless
header structure (drain 0xa2, carry bitpos 4) the words[3..5]
anatomy relies on.

The c4_probe capture gains the boundary state (post-run, 2-frame
c8p config — `.scratch/c8p_chdr.log`):

```text
chdr C+2264: desc {base 0x473c0, ro 0, wo 0, x 0xa38};
  handle {word0 0, bitoff 0, acc 0x90, bitpos 2,
          read 0x473c0, write 0x473c0, spare 0x47df8};
  sdesc 0x46b4c (= C+0x2264); tail 0x7560 (GOT global)
framer 3310: [0]=1 [1]=1 [2]=0 (gate consumed) [3]=0x0a (OLA kind);
  desc {base 0x5e000 = ENC_OUT, ro 0, wo 0x800, x 0x800};
  handle {read 0x5e000, write 0x5e003 = B.wp, spare 0x5e800};
  +0x44 = 8; framer+0xc self-pointer 0x4731c
```

The anatomy confirms: the framer desc writes ENC_OUT directly
(base 0x5e000, write_off 0x800 — the packet front), the framer
handle's wp = ENC_OUT+3 (the bit-buffer front — the 3 handle bytes
00 81 80 = ENC_OUT bytes 0-2), and the composer handle parks at
read == write == 0x473c0 (drained). The wiring path for the
end-to-end diff is mapped: the X1 fixture (process.rs) provides
the quantize state + handle_a; `grice_c10_drive` writes EVERY
payload bit into handle_a (= comp+0x2280 — the exact handle
Wr2Pkt consumes); `replay.rs` takes it from there. The remaining
work is the single-harness threading (process → drive → replay) on
the oracle c=8 config, then the ENC_OUT diff against the c8p words.

**Round 15t — THE THREADING RUNS: the first end-to-end mirror
orchestration execution.**

`process::tests::threading_payload_to_enc_out` lands the single-
harness threading (106/106): the X1 fixture → compressor_process
(the drive writes the payload bits into handle_a) → flush (drains
the in-flight acc, syncs desc.write_off) → `framer_wr2pkt` (the
composer's pending bytes → the framer buffer; the packet path
fires, c2298 = Some) → `framer_wr_padding` (the 0x80 marker +
tail) → `ola_header` → the ENC_OUT word assembly + the diff
count vs the c8p capture.

The mechanics are asserted (payload bits flushed > 0; every moved
byte verified; the marker + tail stamped). The word DIFF is the
progress meter: the payload words cannot match until the code
matrix is vendor-derived — the fixture's synthetic `[4;16]` ≠ the
ramp-PCM quantize output. The probe's SRC capture (Q_SRC, 16
words, post-quantize) is the extraction point for the real code
matrix; the c4_probe config's comp[8] target is the oracle-run
equivalent. The structural words (0 = header, 5 = padding tail)
need the Begain front + the capture's h29c8/type inputs wired
through the same harness.

**Round 15u — the Begain front LOCALIZED: the post-run boundary
inputs cannot produce the vendor header byte — a mid-frame capture
gap, proven by back-solve.**

`replay::tests::begain_front_localization` wires framer_begain
with the boundary-state inputs (h29c8 = 8, type = 0x0a from
framer[3], ft = 0x10, unread = 0, gate = 1) at the vendor's real
addresses (desc base 0x5e000). The mechanics pin: the reserved
byte (00), the header drain (acc = 0x20 | (0x0a<<6 & 0xff) = 0xa0,
bitpos 5 → top-5-bits 00000 → drain 0xa0, carry bitpos 4, wp =
0x5e002).

**The back-solve**: the vendor's ENC_OUT[1] = 0x81 (word0
0x04008100 LE). For the Lossless 9-bit header path, byte1 =
acc | (header >> 4) with acc ∈ {0x20, 0x60, 0xa0, 0xe0} (the
(type<<6)&0xff ∈ {0,0x40,0x80,0xc0} rule) — the top 3 bits of
0x81 are 100, and NO valid acc has top-3 100 (acc = 0x80 would be
needed; unreachable). The non-Lossless path (1-bit + 9-bit) drains
0xb0 first — also ≠ 0x81. So the vendor header byte is UNREACHABLE
from the post-run boundary h29c8/type: the Begain-time inputs
(mid-frame state, or a cross-frame carry from the previous
frame's Begain) differ from the post-run values.

**The instrument this pins**: a per-frame capture of [C+0x29c8]
(h29c8) and [C+0x12b4] (type_byte) — plus the Begain-time carry
(composer[0x2288]/[0x228c]) — sampled at the frame's Begain
moment, not post-run. The c4_probe field block (12 words at
R+0x40+i*0x30) is the extension point. Until then the structural
words (0 and 5) stay localized-but-unmatched, and the payload
words stay code-matrix-blocked (the probe SRC capture with the
ramp PCM planted is the parallel path).

**Addendum — byte1 = 0x81 is STABLE across all frames** (the
OUT0 evolution: f0 0x8a188100 → bytes 00 81 18 8a; f1+ 0x04008100
/ 0x04808100 → bytes 00 81 80 04). Byte 0 (00, the reservation)
and byte 1 (0x81) never change; byte 2-3 vary (frame state). So
0x81 is a DETERMINISTIC header byte from stable inputs — not
carry noise, not a one-frame artifact. Combined with the back-
solve (the short-form pre-occupied model cannot emit it for ANY
type byte), the vendor's Begain header write must run a path or
with inputs the post-run boundary does not carry: the candidate
resolutions are (a) a fresh-acc (bitpos 8) header write — a 9-bit
V with V>>1 = 0x81 needs V = 0x102/0x103, i.e. h29c8 ∈ [2064,
2079] if Lossless (>>3) or h29c8 = 258/259 if not; or (b) the
long/overlap path (unread != 0 at Begain — the mirror's Long
variant does not yet model the overlap machinery). The Begain-
time capture settles which.

**Round 15v — the watchpoint FIRES on the header drain: acc = 0x20
(type&3 = 0), cap = 8, and the drain is NOT the final 0x81.**

`watchpoint_catcher.py 0x5e001` (ENC_OUT[1], the header byte) with
the healthy knob set + the new dump regions (C+0x29c8 cap; the
FRAMER handle at framer+0x28 = 0x47338 — the header write's target,
not the composer handle). Stops 1-4 = the driver's ENC_OUT zeroing
(pc 0x12114, benign). Stop #5 = the first ENCODER write: pc
0x76a8 (AxBitWr_Write's drain), r31 = 0x720c (Begain's header-write
region), and the framer handle at the drain:

```text
framer handle 0x47338: word0 0, bitoff 0, acc 0x20, bitpos 0,
  read 0x5e000, write 0x5e001, spare 0x5e800, desc 0x4731c
cap (C+0x29c8) = 8;  composer handle acc 0 / bitpos 8 (fresh)
```

Three findings:

1. **acc = 0x20** — the pre-occupy with type&3 = 0, NOT 0x0a (the
   framer[3] = 0x0a OLA kind is a DIFFERENT field from the
   type_byte = [C+0x12b4] that feeds the pre-occupy). The
   localization test's type = 0x0a assumption was wrong; the real
   type gives acc = 0x20.
2. **cap = 8 at the drain** → V = cap>>3 = 1 → the drain writes
   acc | (V>>4) = 0x20 | 0 = 0x20.
3. **The drain is NOT 0x81**: acc = 0x20 has bit 5 set; 0x20 | x
   always has bit 5 set; 0x81 has bit 5 CLEAR. So the header drain
   writes 0x20 (or 0x20|bits), and the FINAL ENC_OUT[1] = 0x81 is
   written by a LATER write — the header write sequence is more
   complex than the single-drain model (a subsequent write revisits
   ENC_OUT[1], or the handle's bit-merge spans it).

**The instrument refinement this pins**: trace ALL writes to
ENC_OUT[1] in a FULL run (the catcher kills at the first
interesting stop — it must log every stop to completion), because
the final byte is NOT the first drain. The acc = 0x20 / cap = 8 /
type&3 = 0 facts are pinned; the write-sequence completion is the
next step.

**The carry insight**: the short-form exit Flush NEVER drains (the
in-flight header bits are CARRIED to composer[0x2288]/[0x228c],
not flushed) — so the header's 4 trailing bits live in the carry,
and the [1] drain byte (0x20) is a side effect. The final
ENC_OUT[1] = 0x81 is therefore most plausibly a LATER payload
write (Wr2Pkt's buf_move at the framer desc's write_off, or the
handle's next phase) OVERWRITING the header drain — the two-front
structure colliding at ENC_OUT[1]. The full-run write trace will
separate the header-drain write from the payload write.

**Round 15w — the SRC code-matrix location PINNED: comp[8] = 0x14
→ src = C+0x60; the matrix is [0x10, 0×15].**

c4_probe gains the comp[8] capture ([C+8]). The healthy 2-frame run
reads **comp[8] = 0x14** → src = C+0x10 + 4·0x14 = **C+0x60** — NOT
C+0x10 (the earlier guess). The "ahead C+0x10" capture (whose `nz`
labels are C-relative: `0x10 + 4·i`) already covers C+0x60 at
index 20: the word there = **0x10**, and indices 21+ (C+0x64..) are
ZERO (the whole 504-word region has only 5 nonzeros: +0x44=1,
+0x54=0x12, +0x58=0x12, +0x5c=0x7fff7f00, +0x60=0x10). So the
vendor's post-run code matrix = **[0x10, 0, 0, …]** — a single
nonzero word (0x10) at the front.

The drive consumed src[0..count] = [0x10, 0×7] (count = 8) as the
code matrix. The 0x10 first word is NOT a ramp-quantize zero (the
ramp's first sample is 0) — so either the code matrix is not the
per-sample quantizer output, or the write-back wrote a header/flag
word at src[0]. The meaning needs the quantize-mode probe's SRC
capture (Q_SRC) to disambiguate; the LOCATION (C+0x60) is pinned.

The neighbors are telling: C+0x54/C+0x58 = 0x12/0x12 and
C+0x5c = 0x7fff7f00 (the round-14 "0x7fff triple" family) sit
immediately before src — the code-matrix region is embedded in the
LPC/predictor record area, consistent with the round-15r finding
that the record writes (the word-4 root cause) live here.

**Round 15x — the 0x81 WRITER IDENTIFIED: the finalize WrPadding,
not the Begain header. The two-round "header byte" chase is
definitively closed.**

The full write trace on ENC_OUT[1] (watchpoint + WP_VALFILTER,
12 stops) decodes the per-frame write sequence:

```text
#1-4  driver ENC_OUT zeroing (pc 0x12114, benign)
#5    f0 Begain header drain   pc 0x76a8  r31=0x720c → writes 0x20
#6-8  Wr2Pkt payload move      pc 0x12018 (memcpy stub)
                                    r31=0xd1a4 (buf_move_with_limit)
#9-10 finalize WrPadding       pc 0x6e1c/0x6e70
                                    r31=0x47d0 (return into
                                    aptX3Encode finalize 0x47cc)
#11   f1 Begain                pc 0x7894  r31=0x71ac
#12   f1 header drain          pc 0x76a8  r31=0x720c
```

The WP_VALFILTER byte reads pin the values: before stop #6 the word
is 0x20 (the header drain), and before stop #11 (f1 Begain) it is
**0x81** — set by stop #10, the **finalize WrPadding** (pc 0x6e70,
r31=0x47d0 = the return into aptX3Encode's finalize block at
0x47cc). So:

1. **The Begain header drain writes 0x20** (confirmed — matches the
   mirror's verified model) and is a TRANSIENT side effect.
2. **The Wr2Pkt payload move (buf_move → memcpy) writes ENC_OUT[1]**
   — the payload lands here, overwriting the header drain.
3. **The finalize WrPadding writes the final 0x81** — the padding
   tail/marker contribution at ENC_OUT[1].

**ENC_OUT[1] = 0x81 is NOT the Begain header** — it is the
payload/padding pipeline's output. The two-round "header byte 0x81
unreachable" chase (rounds 15u/15v) was a MISATTRIBUTION: 0x81 was
never the header. The Begain header model (drain 0x20, bits CARRIED)
is correct and watchpoint-verified; the structural-word-0 analysis
must treat ENC_OUT[1..] as the payload-move + padding region, with
the header living in the carry (composer[0x2288]/[0x228c]).

The payload model is now CONFIRMED at the byte level: ENC_OUT =
[reserved 00] + [payload via the Wr2Pkt buf_move] + [finalize
WrPadding tail]. The 6-word diff's payload words (1-4) therefore
reduce to reproducing the Wr2Pkt move's source bytes — the drive
payload (code matrix + drive state), the round-15w blocker.

**Round 15y — the code-matrix front word 0x10 is STRUCTURAL
(input-independent); the pump region and the code matrix COINCIDE
at C+0x60 (in-place write-back).**

The quantize-mode probe (Q_DISPATCH/Q_INIT/Q_MASK=0x1c0/Q_N=8, the
X1 replica config) captures Q_SRC post-quantize:

```text
SRC nonzero: [(0, 0x10), (3, 0x3000), (7, 0x4000)]
```

SRC[0] = 0x10 — the SAME front word as the oracle's code matrix
([0x10, 0×15], round 15w) — but the probe's CWBuf is the FIXTURE
input, not the ramp. So **SRC[0] = 0x10 is input-independent →
STRUCTURAL** (a header/flag word the write-back prepends, not a
quantized sample). The probe's SRC[3]=0x3000 / SRC[7]=0x4000 are
fixture-dependent codes; the oracle's ramp produces ZERO codes
(index 1+ all zero — ramp → shift 14 → zeros, as predicted).

The code-matrix structure: **word 0 = structural 0x10, words 1+ =
the per-sample codes** (oracle: all zero). The drive's GRiceSetup
consumes [0x10, 0×15] with the structural front.

The coincidence: the pump dest (C+0x60, "dest60") and the code
matrix src (comp[8]=0x14 → C+0x60) are THE SAME region — the
quantizer writes the codes in-place over the pumped PCM<<6 words
(post-run C+0x60 = the code matrix, the PCM gone). dest60[0] = 0x10
= the structural word, confirming the in-place overwrite.

So the oracle payload's code-matrix input is fully characterized:
**[0x10 (structural), 0, 0, …] — a structural front + all-zero
codes.** The remaining payload blocker is the DRIVE STATE (pred/
gw/count/k_bytes/chunk_table), not the code matrix.

**Round 15z — the payload→ENC_OUT mapping is a DOUBLE-BUFFER/ROLLING
structure, not a simple copy.**

Byte-level alignment of the captured data region (the drive output /
composer desc buffer at 0x473c0) against ENC_OUT:

```text
data(12): 90 00 21 c2 10 84 02 49 24 00 00 00
enc (24): 00 81 00 04 | 21 c2 10 84 02 49 24 90 | 00 21 c2 10 84 02 49 24 | 80 00 00 00
```

The payload bytes appear at TWO shifted offsets: enc[4..11] ≈
data[2..8]+data[0] and enc[12..19] = data[1..8]. The payload is
written twice with a 1-byte shift — the bufA/bufB double-buffer
(desc8=0x38040, descC=0x3a7a0) rolling into ENC_OUT, with the
reserved byte (enc[0]=00) + the 0x81 header-region byte + the
0x80 padding marker (enc[20]) framing it.

So the 6-word diff's payload words are NOT a direct copy of the data
region — they are the double-buffer roll. Reproducing them requires
modeling the bufA/bufB → ENC_OUT move sequence (the Wr2Pkt buf_move
per front + the buffer toggle), on top of the drive-state extraction.
This is the precise remaining frontier: (1) the drive state (pred/gw)
for the payload bytes, (2) the double-buffer roll for the
payload→ENC_OUT layout.

**Round 16a — `AxCompressorRun` (0xc734) decoded: the encoder's input
front door; the engine mirrored, the copy addressing flagged for a
pump-time watchpoint.**

`crates/aptx-r3/src/compr_run.rs` lands the mirror of the per-frame
engine (117/117). The decoded structure:

```text
entry:  r16 = composer C, r17 = io struct (state+0xc)
  [C+0x29c0] = 2                       (breadcrumb)
  mode = [C+0x12a5]; (mode & ~1) != 0x10 → the 8-band CMFB path
                                          (0xc800, NOT mirrored)
GRice/Lossless path (the oracle's route):
  avail = io[8] − io[4]
  n     = min(cap − pend, avail & ~7)   (cap [C+0x29c8], pend [C+0x29e4])
  if n > 0: pump loop (n iters): *dst = (*src) << 6
    io[4] += io[0x18]·n;  [C+0x29f0] -= n;  pend += n
Process trigger (0xc864):
  r = min([C+0x29dc] − [C+0x29e0], cap)
  if r <= pend+n → AxCompressorProcess(C);  [C+0x29e0] += [C+0x29e8]
```

The oracle c=8 config is cap-bound: n = min(8−0, 0x5ffc0) = 8 = N —
the pump copies 8 PCM<<6 words per frame (matching the
"C4_COMP=8 → pump copies 8 words/frame" round-7 finding).

**The copy addressing is NOT statically decodable**: the pump loop
body (0xc7a4–0xc7d0) uses `loop0` hardware-loop semantics, an
`insert(r3,#2,#0)` bit-field op, `addasl`, and register reuse across
the loop boundary; the per-iteration source/dest offsets do not resolve
from static analysis. AND the captured pump witness (`dest60`) is
POST-RUN — the quantizer's in-place write-back (round 15w) already
overwrote the pumped PCM with the code matrix, so the witness cannot
validate the pump output either.

The mirror therefore separates the **reliably-decoded engine** (mode
split, `pump_word_count`, `pump_counters`, `process_triggers`, the
`PCM<<6` `pump_copy` contract) from the **opaque addressing** (the
`src_word`/`dst_word`/`stride` are caller-supplied parameters, not
guesses). Pinning them needs a **watchpoint on the CWBuf during the
pump** (before the quantizer's in-place overwrite) — the instrumentation
that would close the input front door's last gap.

**Round 16b — drive-state capture COMPLETE; the first mirror-side
data-point diff runs: 8 mirror bytes vs the vendor's 9, structurally
close (overlapping byte sets, one-bit residue).**

`c4_probe.py` gained the two capture regions no prior window covered —
the symbol-index bytes at `C+0x22c8` (the chunk region started 2 words
late at 0x22d0) and the band-0 record block at `C+0x2344` (the 0xbc-byte
vendor block; the type-word region ended one word into it) — plus a
labeled `drive:` readback block. The healthy knob set re-run
(`.scratch/c8p16b.log`) reproduces **c8p 6/6 EXACT** with trap 0x0, and
the full drive state is now captured:

```text
pred: n_bands=1  cnt_21b4=8  m22d4=5  m22d8=5  w22dc=0
      gates=[0x10,0,…]  strats=[0x06,0,…]  w2324=[0,0]
      rec block (0x2344): [36]=1 [40]=0x12 [41]=0x12 (rest 0)
gw:   nsym=1  len_width=2  k_bytes=[0x02,0,…]   (the drive's empirical
      len_width=bitpos / [0xd]=bitpos rule — the capture CONFIRMS both,
      matching the watchpoint witness "bitpos 2")
      sym window @0x22c8: all zero EXCEPT byte@0x22d4=0x05 — which IS
      the m22d4 word itself (one word serves both fields; the mirror
      feeds the documented base byte[0]=0x00 → table[0]=0x10 ≠ 0 →
      band 0 admitted; the 0x05 alternative reading → table[5]=0 →
      skipped — the capture cannot disambiguate, documented in-test)
code: workbuf+0x44 folded array captured directly (wide 0x38000 scan:
      +0x44=0x10, rest zero in-window) → [0x10, 0×15], same as src.
```

`process.rs::threading_captured_drive_state` feeds ALL of the above
into the drive (recorders widened: pred_ops 4→64, gw_ops 8→64 — the
captured state admits more phases than the zero-state fixtures) and the
drive runs END-TO-END. The first data-point diff:

```text
mirror flushed (8B):  08 70 84 21 00 92 49 24
vendor data (9 eff):  90 00 21 c2 10 84 02 49 24
```

Prefix 0, BUT the byte sets overlap ({00,21,84,49,24} in both) and
0x92 vs 0x90 is ONE BIT — the drive mechanics are structurally right.
The residual is the known-unmirrored pieces: the Begain 0x20
pre-occupy/header bits (not in this single-call fixture) and the Rice
value details. This converts the payload frontier from "unknown shape"
to "8 concrete bytes with a documented 1-bit-class residue" — the
diff now has a target to close instead of a mystery to chase.

**Rounds 16c/16d — the handle input-state capture + the seeded re-run:
the residual is now QUANTIFIED (40 bits + one 0x8 counter adder), and
the payload LENGTH matches.**

16c: `c4_probe.py` gained a per-frame composer-handle block (16 words:
handleA's 11 words at `comp+0x2280` — the round-9 validator layout —
plus the `[comp+0x2a10]`/`[comp+0x2a18]` u64 accumulators). The healthy
re-run (`.scratch/c8p16c.log`, OUT still 6/6, trap 0x0) captured:

```text
f0 post (= f1's drive INPUT): acc=0x40 bitpos=4 read=write=0x473c0
   spare=0x47df8 d0=0x46b4c d1=0x7560 | acc2a10=0x40 smp2a18=0x8
f1 post:                      acc=0x90 bitpos=2 | acc2a10=0xc0
   smp2a18=0x18   (cross-checks the 16b chdr readback: 0x2288=0x90,
   0x228c=0x02 ✓ — the "len_width" there was the post-run bitpos)
```

16d: `threading_captured_handle_seed` re-runs the 16b fixture seeded
with the f0-post handle state (`acc=0x40, bitpos=4`, `acc=0x40`,
`smp=0x8`) — the input-faithful drive:

```text
                    mirror(seeded)   vendor f1-post   residual
acc2a10             0x98 (+0x58)     0xc0  (+0x80)    40 bits
smp2a18             0x10 (+0x8)      0x18  (+0x10)    one 0x8 adder
payload length      12 bytes         12-byte window   MATCHES
payload values      40 57 08 42 …    90 00 21 c2 …    prefix 0
```

The seed moved the mirror from 8 bytes to the vendor's 12-byte LENGTH
(the fresh-handle run undershot) — the input state was indeed part of
the residual. What remains is now two concrete, measured gaps: (1) the
vendor's frame-1 drive wrote **40 more bits** than the mirror (candidates:
the UE-marker/chunk-field writes or the symbol-byte-0x05 reading — the
16b ambiguity, now with a bit budget to test against); (2) a **second
sample-counter adder** vendor-side (+0x10 vs the mirror's +count&~1).
The handle acc/bitpos readings are NOT comparable at this cutoff (the
mirror reads post-drive; the capture is post-full-encode) — recorded,
not asserted.

**Round 16e — the drive validator runs the CAPTURED state (caseG): the
two 16d residuals COLLAPSE into one hypothesis (the frame runs the
drive portion TWICE), and the mirror-vs-vendor diff narrows to bytes
1, 4-11 on identical input.**

`validate_gricec10drive_probe.py` gained caseG — the GRice_C10 fixture
seeded with the exact 16b/16c-captured frame-1 input (code matrix
[0x10,0×15], cnt21b4=8, m22d4=5, m22d8=5, strat0=6, rec block, handle
acc=0x40/bitpos=4, accumulator seeds 0x40/0x8; the `extra` fixture dict
mechanism; the CLI case-name dispatch fixed — case names silently
no-oped before). Vendor result (done=True, trap 0x0):

```text
BUFA[0:12] = 40 87 08 42 10 09 24 92 C8 68 F9 BD   (12 bytes)
acc2a10    = 0x40 → 0x80   (ONE drive's delta = 0x40)
cnt        = 0x8  → 0x10   (delta = +0x8 = count&~1 — the mirror's
                            model matches the vendor EXACTLY here)
wb0        = 8 (GRiceSetup count write-back ✓)
handleA    = acc/bitpos UNCHANGED (0x40/4), write +8 — the drive's
             writes advance `write` WITHOUT touching acc/bitpos on
             this path; the real-run acc=0x90/bitpos=2 evolution
             comes from OTHER passes (Begain/flush), confirming the
             16d "not comparable at cutoff" note.
```

**The two-drive hypothesis**: the real frame-1 deltas (acc2a10 +0x80,
smp +0x10) are EXACTLY 2× the fixture's single-drive deltas (0x40,
+0x8). The real frame 1 runs the drive portion TWICE — which also
retires the 16d "second sample-counter adder" as a separate mystery
(same adder, second call). The 15z double-buffer roll then explains
why the data window shows only 12 bytes (one drive's payload; the
other drive's bytes live in the other buffer / were drained). 
Verification path: a watchpoint counting GRice_C10 (0xb390) entries
during the real frame 1 — the next QEMU round.

**The mirror divergence narrows**: on IDENTICAL input (caseG), the
mirror's 12-byte payload matches the vendor's at bytes 0, 2, 3
(`40 _8_ 42`… positions 0,2,3) and diverges at 1, 4-11:

```text
vendor:  40 87 08 42 10 09 24 92 C8 68 F9 BD
mirror:  40 57 08 42 1c 10 20 40 cb 88 f7 00
```

The six synthetic fixtures (counts 0/2/16, both FT branches, both pred
values) did NOT cover this input class (pred-rich + seeded handle +
[0x10,0×15] matrix) — the divergence lives in the pred/GW region the
fixtures never exercised together. Next: op-level diff on caseG input
(the validator can dump the vendor's per-stage writes via a BitWr_Write
watchpoint; the mirror already records pred_ops/gw_ops).

**Round 16f — WATCHPOINT-CONFIRMED: frame 1 runs the drive TWICE; the
"second adder" retires; f1's payload is 9 bytes = 8 (drive#10) + 1
(drive#11).**

Z2 watchpoint on `[comp+0x2a10]` (0x472f8 — the drive's `acc += u1−u4`
store; pc 0xb4bc = GRice_C10's b4b4 block) over the healthy 2-frame
run (`.scratch/wp16f.log`): THREE interesting stops —

```text
stop #9:  acc 0x00→0x40   (f0's sole drive — the 16c capture's f0-post
                           acc2a10=0x40 pins the attribution)
stop #10: acc 0x40→0x80   (f1 drive 1)   r22=0x472b0 r23=0x472b4
stop #11: acc 0x80→0xc0   (f1 drive 2)   r22=0x472c4 r23=0x10
```

Each drive adds EXACTLY 0x40; the final 0xc0 = the capture. **The
two-drive hypothesis is CONFIRMED** — and the two f1 drives receive
DIFFERENT register states (r22/r23 differ), so they are not identical
calls (16g op-diff material).

**The "second sample-counter adder" is RETIRED**: smp [comp+0x2a18] at
the stops runs 0x8→0x10→0x18 = +0x8 per drive — the same adder, called
twice. One hypothesis, both 16d residuals.

**The write-pointer evolution closes the byte count**: the composer
handle (0x46b70 dumps) shows write 0x473c0 → 0x473c8 (drive#10: 8
bytes) → 0x473c9 (drive#11: 1 byte) → reset to 0x473c0 (the post-run
flush drain). **f1's payload = 9 bytes at 0x473c0..0x473c9 — exactly
the 16b "9 effective bytes"** (`90 00 21 c2 10 84 02 49 | 24`); the
12-byte data window was 9 content + 3 zero pad.

**Byte-level preview for 16g**: real f0 `data0=0x42088710` → bytes
`10 87 08 42`; caseG BUFA[0:4] = `40 87 08 42`; mirror 16d = `40 57
08 42`. Bytes 2-3 agree EVERYWHERE; byte 1 diverges mirror-only
(0x57 vs 0x87); byte 0 differs fixture-vs-real (0x40 vs 0x10 — the
front-bit placement: field-write/UE/Begain pre-occupy entanglement).
The op-level diff targets exactly these bits.

Guard note: exit=3 = the WP_DEADLINE (106s) after a junk stop #12
(pc=0, run-end rollback) — all evidence was captured before it.

**Round 16g — the vendor's per-write sequence CAPTURED (acc watchpoint,
60 stops, clean exit): the function-attributed stage map, Begain's
handle writes, and the pred↔ExGRK interleave.**

Z2 watchpoint on the composer handle's acc word (0x46b70 = comp+0x2288)
over the healthy 2-frame run (`.scratch/wp16g.log`, 60 interesting
stops = MAX_STOPS, exit 0). Callers (r31) attributed via the function
map:

```text
#10  AxFramerBegain (0x6fb0)      f0 pre-occupy write   r2=0x10
#11-15  GRice_C10 field era (0xb434/0xb470/0xb490, r7=0xf)
                                   f0 values r2=1,2,2,6,5
#16-19  WritePredictorInfo (0xabb0/0xabbc/0xad3c/0xad54, r7=0x1)
#20-32  WritePredictorInfo (0xadfc) ↔ AxWriteExGRK (0x7d28)
                                   ALTERNATING — pred writes and
                                   ExGRK writes interleave
#33-55  AxEntropyComposerGRiceWrite (0xb288/0xb2cc/0xb2d8/
        0xb324/0xb330, r7=0x0)     ~23 acc-touches — the write bulk
#56  Begain → AxBitWr8BS1_Flush (0x7c10, r2=0x473c0) — the flush
#57  AxFramerBegain                f1 pre-occupy        r2=0x4 (!)
#58-62 GRice_C10 field era         f1 values r2=1,1,7,4,3 (≠ f0)
#63-68 pred era + ExGRK            (trace ends at MAX_STOPS)
```

Findings:

1. **Begain writes the composer handle's acc** before the drive
   (f0: 0x10, f1: 0x4 — DIFFERENT pre-occupy values per frame) and
   flushes it after (via AxBitWr8BS1_Flush). The mirror's single-call
   fixture has NEITHER — the front-door bits the 16b/16d residuals
   kept pointing at are literally these Begain writes.
2. **No acc-touching write from AxWriteUExGR (0x7c30) in this config** —
   the mirror's assumed "UE marker between field and pred" produces no
   acc change here (max_k=0 → the "1" bit, or it flows through ExGRK);
   the ExGRK (0x7cac) writes interleave with pred instead.
3. **Stop count ≠ op count**: one AxBitWr_Write touches acc at several
   internal pcs (0x7678/0x7698/0x76a8/0x774c); ops = caller-grouped
   runs. The f0 field era = 3 ops (not 5 stops).
4. The two frames' field-era values DIFFER (f0: 1,2,2,6,5 vs f1:
   1,1,7,4,3) — consistent with 16f's "the f1 drives are not identical
   calls".

Next (16h): group the mirror's pred_ops/gw_ops the same way on the
caseG input; diff the stage ORDER and the r2/r7 parameters; fold the
Begain pre-occupy (0x10/0x4) + flush into the fixture. The f1 drive
trace was truncated at MAX_STOPS — a higher cap completes it if the
diff needs it.

**Round 16h — the mirror's op structure on caseG input, pinned; a
16g attribution CORRECTED; the residual is now "+24 bits, located in
the pred/GW region".**

`threading_caseg_op_structure` (120/120) runs the mirror drive on the
caseG input and pins the per-stage budget:

```text
mirror:  field 3 bits (FieldWrite{0, width 3} — the watchpoint decode's
         "width 3 FT-0x10 field write signature" ✓)
         UE    3 bits (max_k=1 → UE(1)="010")
         chunk 1 bit  ((0,1) fallback)
         pred  8 ops  (4 BitWr + 4 ExGrK — the interleave IS modeled)
         GW    17 RiceWrites ((1,1),(1,1),(32,6),(1,1),(0,6)×…)
         total u1−u4 = 0x58 = 88 bits
vendor:  0x40 = 64 bits per drive (16f/caseG)
         → the mirror writes 24 bits TOO MANY
```

**16g attribution CORRECTED**: the "field era" callers re-read against
the function map — 0xb434 = the field-write return, **0xb470 = the
WriteUExGR (UE marker) return**, 0xb490 = the chunk write. The vendor's
3 "field era" ops ARE field→UE→chunk — the mirror's order matches
exactly. ("No WriteUExGR acc-writes" was a misread of r31's link-chain
semantics: r31 at an inner BitWr_Write stop holds the OUTER frame's
return address, so the UE write's stops carry 0xb470, not a 0x7cxx
caller.)

**The +24-bit surplus is located in the pred/GW region**: the mirror
emits 8 pred ops + 17 GW writes; the vendor's pred era ran ~4 ops +
the 0xadfc↔0x7d28 interleave and the GW era ~23 acc-touches ≈ 10-11
ops. Candidate causes (16i): (a) the vendor's EntropySearch max_k may
be 0 (UE 1 bit vs 3 → −2); (b) the GW Rice-write count (17 vs ~10) —
the vendor's workbuf carries f0 residue (the fold + the PCM-like
words at +0x70..0x88 in the 16b wide scan) that feeds EntropySearch /
GRiceWrite, while caseG's workbuf was zero-filled. Test path: pre-seed
caseG's workbuf with the captured residue, re-run the validator, and
diff the BUFA bytes + the era op counts.

**Round 16i — caseG2 REFUTES the workbuf-residue hypothesis; the GW
write COUNT matches the mirror (17 = 1 + 4×4); the new lead is the
missing Begain pre-occupy in the caseG handle seed.**

caseG2 (the validator's `wb_pre` mechanism) = caseG + the captured
fold-tail residue (workbuf+0x70..0x88, the PCM-like words). Result:
**BUFA byte-identical to caseG** (`40 87 08 42 10 09 24 92 C8 68 F9
BD`, acc delta 0x40, cnt 0x10) — the vendor's EntropySearch/GRiceWrite
do not read the fold tail beyond `count` (or it cannot affect the
output). Hypothesis (b) DEAD.

The GW loop, partially decoded from 0xb210: symbol-indexed reads
(`value1 = code[sym]`, `value2 = code[sym+comp0]`, `table[sym]` gate),
ONE length-field write per 32-iteration group
(`BitWr_Write(handleA, 1, len_width+1−k)` at b284), and TWO
GolombRiceEncode calls × 2 writes each per admitted symbol = 4 writes.
For nsym=1/count=8: 1 + 4 iterations × 4 = **17 — the mirror's exact
count**. Hypothesis: the GW write count is NOT the surplus (the ~10-op
era guess in 16h was a mis-grouping of acc touches).

**The new lead (16g re-read)**: the real drive#10's input handle had
**Begain's pre-occupy write applied** (the acc watchpoint saw Begain
store r2=0x10 for f0, 0x4 for f1 BEFORE the drive) — caseG seeded the
raw f0-post state (acc=0x40/bitpos=4) WITHOUT it. The byte 0/2/3
matches between caseG and the mirror were on a SHARED WRONG SEED. The
real f1 payload (`90 00 21 c2 …`) comes from drive#10 with the
Begain-occupied handle + drive#11 with the post-drive#10 handle.

Next (16j): decode Begain's composer-handle write (AxFramerBegain
0x6f30..0x7280, the acc store the watchpoint caught), seed caseG3
with it, re-run, and diff against the real f1 payload bytes. The
+24-bit surplus may largely BE the seed difference — measure before
assuming.

**Round 16j — Begain's store DECODED (a transfer, not an origin);
the true drive#10 seed reproduced; the mirror went from prefix-0 to
FIVE BYTES EXACT.**

The 0x7210-0x7220 disassembly: Begain **copies the framer handle's
(acc, bitpos) onto the composer handle** — the header bits the framer
accumulated transfer to the drive's handle — then flushes and resets
the framer (acc=0, bitpos=8):

```asm
7210:  r2 = memw(r17+0x30)   ; framer acc      (r17 = framer base)
7210:  r3 = memw(r17+0x34)   ; framer bitpos
7218:  memw(r16+0x2288) = r2 ; composer handle acc  ← framer's
7220:  memw(r16+0x228c) = r3 ; composer handle bitpos ← framer's
7224:  call AxBitWr8BS1_Flush
7228:  memw(r17+0x30) = #0x0 ; framer reset
722c:  memw(r17+0x34) = #0x8
```

The 16g stop-#57 dump (rollback = pre-store) gives the full f1
transfer: framer {acc=0x4, bp=0x2} → composer handle; the composer
handle pre-transfer was {acc=0, bp=8, read=write=0x473c1} (the flush
had drained 1 byte). **The TRUE drive#10 input seed = {acc=0x4,
bitpos=0x2, write=+1, spare headroom 0xA40}** — caseG's {0x40, 4, 0}
was wrong on all three fields.

caseG3 (the validator's `h_woff` seed): **BUFA[1..9] = `04 21 c2 10
84 02 49 09`; post-drive handle {acc=0x90, bp=2} = the real f1-post
handle EXACTLY**; acc2a10 delta 0x40/drive and cnt +0x8/drive — all
consistent with the two-drive real run.

**Fixture-vs-real-run**: `21 c2 10 84 02 49` — SIX bytes exact
(real c1..c7 = `00 21 c2 10 84 02 49`); residuals: the front byte
(0x04 fixture vs 0x00 real) and the write advance (8 vs 7 bytes at
the SAME 64-bit delta) — the flush-ordering / acc-drain question, a
separate bucket from the model residual.

**Mirror-vs-vendor on the true seed** (`threading_true_seed_payload`,
121/121): the mirror's first FIVE payload bytes equal the caseG3
vendor's (`04 21 c2 10 84`); the true seed absorbed 14 of the 24
surplus bits — the mirror now writes 74 vs the vendor's 64 (**+10
bits**), and the divergence starts at byte 6 (`84 21 0b …` vs
`02 49 09`) — the pred-ExGrK k-width region (the mirror's pred
emits ExGrK(0, k=3) ops; the vendor's encodings there are narrower).

Next (16k): the pred ExGrK k source — where the vendor's k comes
from at pred time (handle[0xd+g]? the rec block? a different field),
and whether the +10 bits collapse when the k matches.

**Round 16k — k=3 disasm-confirmed; the +10-bit surplus is localized
100% to GW (mirror 43 bits vs vendor 33; pred matches exactly).**

The pred disassembly (0xad90-0xae1c) settles two things:

1. **k=3 is correct at BOTH pred ExGRK sites** — the packet-commit
   rule puts `r2 = #0x3` (0xadc8 / 0xadf4, same packet as the call)
   in the callee's view: `WriteExGRK(rec[0xb0], 3)` and
   `WriteExGRK(rec[j], 3)`. The mirror's hardcoded k=3 stands.
2. **The "pred↔ExGRK interleave" of 16g was ExGRK's INTERNAL
   structure**: 0xadfc = the Phase-3 loop's ExGRK call return,
   0x7d28 = the BitWr_Write return INSIDE AxWriteExGRK — not separate
   pred writes. The vendor's pred era = 4 BitWr + 4 ExGRK = the
   mirror's 8 ops exactly.

The mirror's full op list under the true seed (evidence dump):

```text
pred: 4×BitWr(·,1) + 4×ExGrK(0, k=3)   = 4 + 20 = 24 bits
gw:   (1,1),(1,3),(0,4) + (1,1),(0,4)×7 = 43 bits
rest = chunk(1) + pred(24) + GW(43) = 68   (mirror total 74)
vendor rest = 58 → vendor GW = 58−1−24 = 33 bits
```

**The +10-bit surplus is ENTIRELY in GW** (43 vs 33); pred matches
exactly (24=24). The bit streams agree for the first 40 bits and
diverge at GW write #5 (mirror `(0,4),(1,1)` = `1000 0100 …` vs the
vendor's `0000 0010 …`) — the vendor's zero-code Rice encodings are
narrower. `threading_true_seed_payload` now pins the GW width sum
(43) as the regression meter.

Next (16l): the vendor's GW zero-code encoding — decode
AxHist_GolombRiceEncode + the two-write structure for code=0 /
code=0x10 at the captured k, versus the mirror's `encode_words`
model. The 10 bits are 8×(0,4)→narrower (or a skip) — the disasm
will say which.

**Round 16l — THE k/len RULE MEASURED: r19 = 0 always (the high byte
of the bitpos word); the old "[0xd]=[0xc]=H" doctrine had the right
length-field outcome but poisoned the encode k with H — that was the
+24/+10-bit surplus. The bit budget now MATCHES the vendor exactly.**

`AxHist_GolombRiceEncode` (0xcdc0) decoded: k = r2 (quotient = v>>k,
remainder mask = 2^k−1), output = 4 words → two (value, width) writes.
The GW call's `r3:2 = combine(#0x1, r19)` puts r19 in r2 (k) and 1 in
r3 (r3_in) — the mirror's call structure was right; the FILL of r19
was wrong.

**caseG3z (the all-zero-matrix probe) settles k by direct
measurement**: delta 46 = field(3) + UE(1, max_k=0) + chunk(1) +
pred(24) + GW(17); GW(17) = len(1) + 4×[enc(0, k=0)×2] — **k=0 is the
only consistent order**. caseG3's 33-bit GW then decomposes exactly
with k=0 + a 1-bit length write: 1 + [enc(16,0)=18 + enc(0,0)=2] +
3×4 = 33 ✓. The vendor's `handle[0xd+g]` = the HIGH byte of the
bitpos word = 0 for every bitpos ≤ 8; `handle[0xc]` reads 0 at GW
time.

The old doctrine ("[0xd] = [0xc] = H, width collapses to 1") had the
right length-field OUTCOME but fed `k_bytes[g] = H` into the encodes —
inflating every Rice width. **That was the +24/+10-bit surplus all
along.**

The mirror fix (`composer.rs`, measurement-corrected docs):
`k_bytes[g] = 0`, `len_width = 0`. Results:

```text
wrong-seed run:  u1−u4 = 0x40 = the vendor's delta EXACTLY (was 0x58)
true-seed run:   GW = 33 = vendor, total = 64 = 0x40 = vendor,
                 acc2a10 = 0x80 = vendor (was 0x8a)
payload:         00 04 21 c2 10 84 | 00 02 09 a8   (mirror, 10 fl)
                 00 04 21 c2 10 84 | 02 49 09 ec   (vendor caseG3)
                 → SIX bytes exact (was five); byte 6+ = GW CONTENT
```

The mirror's own bitpos reads 3 at GW time vs the vendor's 0 — a
tracking discrepancy recorded for 16m (the measured value 0 is used).
Pins updated: 16d (acc 0x80, flushed 9), 16h (u1−u4 0x40, acc 0x80),
true-seed (gw_bits 33, acc 0x80, flushed 10, six-byte parity).
caseG3z added to the validator. 121/121 + 6/6 green.

Next (16m): the GW CONTENT diff at byte 6+ — the vendor's later-
iteration value reads (does r24 advance per iteration? the symbol
re-read?) and the suffix/sign details; plus the bitpos tracking
discrepancy. Then the flush-ordering bucket → the double-buffer roll
→ the first full mirror-side 6-word ENC_OUT diff.

**Round 16m — the GRiceWrite loop fully decoded (structure MATCHES);
the byte-6+ divergence localized to the ACC/BITPOS DRAIN TIMING; a
vendor write-past-pointer artifact found for the flush bucket.**

The full loop decode (0xb210-0xb354) settles the structure:

1. **b340: `r24 = r27 + (r26<<2)` — the codebase advances 2·comp0
   words per outer iteration** (r27 = r24 + comp0·4 recomputed each
   iteration) — the mirror's `iter*2*comp0 + sym` matches exactly.
2. **Symbols read high-to-low** from symbase+nsym+3 (r23 decrements,
   r17 = nsym+1 counts) — nsym=1 → one read at symbase+4 = sym[0] ✓.
3. **The value-2 encode's write shuffle** (b2e0-b324: out2 words
   rearranged into the canonical slots) settles into the same
   (word0, width0, word1, width1) order the mirror pushes.

The mirror's exact GW ops under the true seed (k=0): `(1,1)` len +
`(1,17),(0,1),(1,1),(0,1)` + `(1,1),(0,1)`×12 = 33 bits — the
structure is right; the bytes still diverge at byte 6.

**The root cause: the acc/bitpos drain timing.** The mirror's bitpos
= FREE CAPACITY (bitpos==0 → acc full → drain first, 0x765c). With
the seed acc=0x4/bitpos=2 and 31 pre-GW bits, the mirror's capacity
ends at **3** — its first GW write does NOT drain. The vendor's
byte[handle+0xc] reads **0** at GW time — its first GW write DOES
drain a full acc first. Byte-boundary shift from the first GW write →
the byte-6+ divergence. (The seed acc=0x4 drains as payload byte 1 =
0x04 in both — the first-6-byte match confirms the seed handling up
to that point.)

**A vendor artifact for the flush-ordering bucket**: caseG3's BUFA
[9..12] = `ec e0 3d` nonzero BEYOND the write pointer (+8) — the
vendor writes past the pointer via the acc-drain / PointerUpdate
path. The fixture-vs-real-run residual (front byte 0x04 vs 0x00, 8
vs 7 write advances, same 64-bit delta) lives here.

Next (16n): decode the vendor's AxBitWr_Write acc handling (0x7658)
to fix the bitpos evolution / seed semantics so the drain timing
matches — then the payload should align end-to-end, and the
flush-ordering + double-buffer roll follow.

**Round 16n — the seed sweep REFUTES the seed hypothesis; the
divergence is in the WRITE MECHANICS, with two concrete candidates.**

`AxBitWr_Write`'s tail decoded (0x772c): the FITS path is
`bitpos -= width; acc |= value << (bitpos−width)` — identical to the
mirror's fits path. The DOESN'T-FIT path (0x7694) differs:
`bitpos = 0; acc |= value>>width (≡ 0 for small values); drain the
OLD acc UNCHANGED`, then place the WHOLE value into the fresh acc at
(8−width). The mirror instead SPLITS the value: the top `cap` bits
OR into the old acc, the low bits into the fresh acc — identical for
value=0, divergent for nonzero values.

The seed bitpos sweep (acc=0x4 fixed, bp ∈ 0..7, mirror vs the
vendor's full 8 caseG3 bytes):

```text
matches = [2, 2, 6, 2, 2, 1, 1, 2]   (bp = 0..7)
```

bp=2 (current) and bp=3 tie at SIX bytes; none reach eight. The
arithmetic closes it: the vendor's bitpos=0 at GW time requires
seed ≡ 1 (mod 8), but bp=1 matches only 2 bytes — **no seed both
preserves bytes 0-5 AND lands bitpos=0 at GW**. The write path must
evolve bitpos differently.

Two mechanism candidates for the fix (16o):

1. **Doesn't-fit placement** — vendor: drain old acc unchanged +
   whole value → fresh acc at (8−width); mirror: value split across
   the drain boundary. Divergent for every nonzero doesn't-fit write.
2. **Width>8 byte-loop** — the (1,17) GW write: the mirror's cap/take
   loop vs the vendor's byte-extraction loop (0x76b4-0x7728).

**Round 16n (cont.) — candidate 1 REFUTED by the standalone test;
the width>8 byte-loop and the UE-width assumption are the remaining
targets.**

The doesn't-fit reinterpretation was implemented and immediately
refuted by `vendor_bitwr_write_matches` case **w5_ab_5** (bitpos=5,
width=5, value=0x1f): the vendor lands `(acc=0, bitpos=8, write+1)` —
the value went INTO the old acc (0xab|0x1f=0xbf) and drained:
**cap == width is a FIT** in the vendor, not a doesn't-fit. The old
cap/take split model is the vendor-exact one for width ≤ 8 (12/12
standalone) — reverted, 121/121 green. (The static 0x7664 reading
`p0 = bitpos > width` is predicate-dependent via the caller's p0 at
0x7660 — the standalone test outranks the static read.)

Remaining 16o targets:

1. **Width>8 byte-loop** — the (1,17) GW write's path (0x76b4-0x7728)
   is NOT covered by the standalone tests (max width 8). The mirror's
   cap/take loop places the value's low "1" bit at `1 << (8−rem)`;
   the vendor's byte-extraction loop + tail (0x772c: `acc |= 1 << 7`,
   bitpos=7 for the tail) may place it differently — and the (1,17)
   write's bits span exactly the byte-5/6 boundary where the payloads
   diverge.
2. **UE width** — the "UE(1) = 3 bits" assumption is circular: the
   delta-64 decomposition fits several (UE, GW) splits. caseG3z pins
   UE(0)=1 (delta 46), but UE(1) is unmeasured. A direct probe
   (caseG3 with max_k forced, or a UE-only fixture) would settle it.

The bitpos phase fact stands either way: mirror 3 vs vendor 0 at GW
time, with bytes 0-5 identical — the phase error accumulates in a
write whose BYTES happen to coincide (a value=0 write's drain timing,
or the width>8 write's zero bytes) while its bitpos outcome differs.

**Round 16o — UE(1)=3 RESOLVED by delta analysis (no probe needed);
the width>8 fixed-split model REFUTED by w5_20_9; the byte-6+
divergence is NOT in BitWr_Write's tested mechanics.**

1. **UE(1) = 3 bits, proven from the existing two runs.** The
   caseG3/caseG3z delta difference isolates it cleanly: Δdelta =
   64−46 = 18; the only GW difference between the runs is iter0's
   value1 (enc(16,0)=18 vs enc(0,0)=2) → ΔGW = 16; so ΔUE = 18−16 =
   2 → UE(1) = UE(0)+2 = 3 (UE(0)=1 pinned by caseG3z). GW=33 and
   UE=3 are both confirmed — the decomposition ambiguity is closed.

2. **The width>8 fixed-split model (drain + full bytes + tail) was
   implemented and refuted by the standalone test's OWN width>8 case,
   w5_20_9** (bitpos=5, width=9, value=0x20): the vendor lands
   (acc=0, bitpos=4, write+1) — which the OLD cap/take loop matches
   exactly (5 bits → old acc → drain → 4 bits → fresh acc). The fixed
   model gives (0, 7, 2). Reverted, 121/121 green.

3. **The vendor's width>8 path is p0-DEPENDENT** — the 0x7660
   conditional (`r2 = width − bitpos` when the caller's p0 is clear)
   changes the 0x7664 fits test, so the path (and the split) varies
   with the caller's predicate state. No fixed model captures it; the
   cap/take loop is the vendor-exact one for every standalone-tested
   case. (Capturing p0 in the GW flow needs a predicate watchpoint —
   not exposed by this gdbstub.)

**The caseG3z isolation test settles it: the divergence is the
(1,17) width>8 write — the pre-GW phase is PROVEN correct.**

`threading_cg3z_isolation` (122/122) runs the mirror on the caseG3z
input (all-zero code matrix → NO width>8 GW write; every GW write is
(1,1)/(0,1)). Result: the mirror matches **EVERY drive-written byte**
(`00 04 47 08 42 1a aa` — 7/9), proving the pre-GW writes
(field/UE/chunk/pred) AND the zero-code GW writes are vendor-exact.
The byte-7 "divergence" is a flush-boundary artifact: the mirror's
flush drains the pending acc (0xa0 = the vendor's OWN post-drive acc
value) while the vendor validator reads BUFA pre-flush.

caseG3 (with the (1,17) write) matches only 6/9; caseG3z (without it)
matches 7/9 — **the divergence is isolated to the (1,17) width>8
write**. The "pre-GW bitpos phase 3 vs 0" framing was a symptom, not
the cause: the (1,17) write's p0-dependent vendor path (0x7660) places
its bits differently than the mirror's cap/take loop (which w5_20_9
shows is correct for width=9 but is untested for width=17 in the GW
flow's p0 context).

The next empirical step (16p): a watchpoint on the vendor's
BitWr_Write during caseG3, capturing the (1,17) write's entry/exit
bitpos and stored bytes IN THE GW FLOW — the p0 context that decides
its path. With that, the width>8 model closes and the payload aligns
end-to-end; then the flush-ordering bucket → the double-buffer roll →
the first full mirror-side 6-word ENC_OUT diff.

**Round 16p — the (1,17) microprobe: cap/take is PROVEN vendor-exact
at EVERY entry bitpos; the width>8 hypothesis is retired; the
divergence is the ENTRY BITPOS (the phase), not the write.**

`tools/validate_bitwrwrite/bitwr_probe.py` gained the g17_bp0..8
sweep — the vendor's `AxBitWr_Write(handle, value=1, width=17)` at
every entry bitpos (width=17 > 16 → deterministic doesn't-fit for both
p0 branches, so the probe's call-site p0 is irrelevant; the result IS
the GW-flow ground truth):

```text
entry bp | post-write acc | bitpos | wp    (buf after write+flush)
    0    |     0x80       |    7   |  +3    00 00 00 80
    1    |     0x0        |    8   |  +3    00 00 01
    2    |     0x2        |    1   |  +2    00 00 02
    3    |     0x4        |    2   |  +2    00 00 04
    4    |     0x8        |    3   |  +2    00 00 08
    5    |     0x10       |    4   |  +2    00 00 10
    6    |     0x20       |    5   |  +2    00 00 20
    7    |     0x40       |    6   |  +2    00 00 40
    8    |     0x80       |    7   |  +2    00 00 80
```

**The mirror's cap/take loop reproduces this table EXACTLY** (traced
for B=0,1,2: same acc/bitpos/wp; the pattern acc=1<<(B−1), bitpos=B−1,
wp+2 for B≥2 is cap/take's drain-and-pending behavior). The width>8
byte-loop model (16o) is DEFINITIVELY retired — it gave acc=0x80/
bitpos=7/wp+3 at B=2, refuted by the table's B=2 row (0x2/1/+2). A
width>=16 byte-loop attempt was also tried and reverted this round: it
fixed w8_5aa5_16 but broke the true-seed bit budget (rest 60 vs the
vendor's 58).

**So the (1,17) write mechanics are correct; the byte-6+ divergence
is the ENTRY BITPOS** — the mirror enters (1,17) at bitpos=2 (GW-start
3, minus the len write), and the table shows the result depends
sharply on the entry bitpos (B=2 → wp+2/acc=0x2; B=0 → wp+3/acc=0x80).
If the vendor's GW-start bitpos differs from the mirror's 3, the
(1,17) write cascades differently downstream.

The phase question reframes: caseG3z (UE(0)=1 bit, no (1,17)) matches
7/9 — its GW-start bitpos is correct. caseG3 (UE(1)=3 bits, with
(1,17)) matches 6/9. The 2-bit UE difference shifts the GW-start
bitpos; if the mirror's UE(1) write lands the GW-start bitpos 2 bits
off the vendor's, the (1,17) entry (and everything downstream) shifts.

**A tension to resolve**: the len(1,1) write (byte 4) MATCHES, and if
the GW-start bitpos were truly different, len's placement would differ
too — so the GW-start bitpos may be the SAME and the divergence is
elsewhere (the (0,1) suffix after (1,17), or the enc(0,0) writes that
caseG3z also changes). The mirror's (1,17) leaves acc=0x2 pending and
the next (0,1) drains it to a byte — the vendor's byte 6 (0x02) vs the
mirror's byte 7 (0x02) looks like a one-byte drain-count difference.
Next (16q): pin the vendor's GW-start bitpos AND the (1,17) entry
bitpos in caseG3 — a watchpoint on the handle bitpos word
(comp+0x228c) during the GW region, or a mirror-side sweep forcing the
(1,17) entry bitpos against the vendor's caseG3 bytes 6-8 (02 49 09).
The write MECHANICS are closed; only the phase/entry state remains.

**Round 16q — the seed sweep and the GW-start force BOTH refute the
phase hypotheses; the divergence survives every phase lever tried.**

1. **Seed bitpos sweep (negative)** — the true-seed caseG3 drive with
   seed bitpos 0-8 (acc=0x4 fixed), match counts vs the vendor:
   `(prefix0-5, match6-8)` = (6,0) at bp=2 and (≤2,0) everywhere else.
   bp=2 (the 16g transfer value) UNIQUELY preserves bytes 0-5; **no
   seed bitpos reproduces bytes 6-8**. The seed/phase hypothesis is
   dead. (`fold(16)=16` also confirmed — the sign-fold is the identity
   for positives; the encode value is right.)

2. **GW-start bitpos measured** (temporary report field): mirror
   caseG3 = **3**, caseG3z = **5**. Vendor caseG3 = 0 (16l: the 1-bit
   len write ⇒ byte[handle+0xc]=0 with r19=0).

3. **GW-start force (negative)** — forcing the mirror's GW-start
   bitpos to 0 BREAKS the match: byte 5 0x84→0x80 and the bit budget
   acc2a10 0x80→0x83 (the force adds an entry drain the real state
   doesn't have — bitpos=0 with only 5 meaningful acc bits is an
   inconsistent state). **GW-start=0 is refuted as a fix**; the
   original bitpos=3 gives the vendor's exact bit budget (0x80) and
   matches bytes 0-5.

4. **Post-drive state**: vendor caseG3 handle {acc=0x90, bitpos=2,
   write=BUFA+9}; the mirror's write also lands +9 (flushed=10 = 9+1
   flush drain) — but the PENDING acc differs (mirror flushes 0xa8,
   vendor holds 0x90). The trailing bits diverge, consistent with the
   byte 6-7 content diff.

**State of the residual**: bytes 6-7 (mirror `00 02` vs vendor `02
49`, byte 8 re-matches `09`). Refuted levers: seed bitpos (1), GW-start
bitpos (3), (1,17) write mechanics (16p), the doesn't-fit and width>8
reinterpretations (16n/16o), the workbuf residue (16i), the k/len rule
(16l — closed). Remaining candidates: (a) the r19/byte[0xd] semantics
(r19=3 would make len=1 at bitpos 3 — 3+1−3=1 — but contradicts
caseG3z's k=0 unless byte[0xd] is a field distinct from the bitpos
word's high byte); (b) the vendor's write-past-pointer artifact
(BUFA[9..12]=ec e0 3d — a possible 9th drive byte or a PointerUpdate
side effect); (c) an untraced difference inside the vendor's GW
cascade after the (1,17) write.

Next (16r): the vendor-side GW cascade trace — a gdbstub-enabled
caseG3 run (watchpoints on the handle's bitpos/write/acc words through
the GW region) to read the vendor's per-write entry/exit state directly.
The mirror side is fully instrumented and pinned; only the vendor's
in-context per-write state is missing.

**Round 16r — the chained-write seq probe built; PointerUpdate SOLVES
the write-past-pointer artifact; the mirror's BitBuffer is proven
consistent with the vendor's; the divergence narrows to GW positions
6-7.**

`bitwr_probe.py seq` chains the caseG3 cascade (32 raw writes: field,
UE(1), chunk, pred×12, GW×17) through the VENDOR's AxBitWr_Write from
the true seed (acc=0x4, bitpos=2, write=+1), stashing (acc, bitpos,
write) after each. Result:

```text
vendor-seq buf: cc 04 21 c2 10 84 00 02 aa a8   (positions 1-8 = GW)
mirror  buf:    00 04 21 c2 10 84 00 02 09 a8
vendor caseG3:  00 04 21 c2 10 84 02 49 09 ec e0 3d
```

1. **The mirror's BitBuffer is consistent with the vendor's
   BitWr_Write**: seq positions 1-7 = `04 21 c2 10 84 00 02` = the
   mirror's — same ops + seed → same bytes. The application layer is
   exonerated end-to-end.

2. **PointerUpdate SOLVES the artifact**: `pointer_update` writes
   `delta = write − *buf` into buf[8..12]. Mirror: delta=0x3DEF0C09 →
   buf[8]=0x09. Vendor: delta=0x3DE0EC09 → BUFA[8..12] = `09 ec e0
   3d`. **The "write-past-pointer artifact" (ec e0 3d) IS the
   PointerUpdate delta** — and buf[8]=0x09 in BOTH is delta[0], not a
   GW byte (the GW's 8th byte is hidden under it). The comparison
   redefines: visible GW bytes = positions 1-7 only.

3. **The divergence narrows to GW positions 6-7**: mirror/seq `00 02`
   vs vendor-actual `02 49` (positions 1-5 = `04 21 c2 10 84` match
   everywhere). The seq trace shows the vendor's BitWr_Write taking the
   (1,17) at bp=2 (w16: acc=0x02, bp=1, wp+7) — the mirror's entry.

**The remaining puzzle**: the vendor's actual caseG3 GW content at
positions 6-7 differs, so the vendor's GRice_C10 drive produced
different GW ops/state than the reconstruction — despite the seq probe
proving BitWr_Write + these ops = the mirror's bytes. The 16l inference
(vendor byte[handle+0xc]=0 at GW time, from len=1) conflicts with the
seq/mirror's bp=3: len=1 requires byte[0xc]+1−r19=1, i.e. (0,0) or
(3,3) — but r19=3 would make k=3, contradicting caseG3z's k=0. The
resolution needs the vendor's handle[0xc]/[0xd] AT GW time inside
caseG3 — not obtainable from the raw-write seq probe (it doesn't run
GRice_C10).

Next (16s): a gdbstub-enabled caseG3 run — watchpoints on the handle's
bitpos word (BUFA-handle+0xc) and acc (+0x8) through the drive — to read
the vendor's bitpos trajectory and the handle[0xd] value at GW time.
That settles whether the vendor enters GW at bp=0 (and how the acc is
full there) or bp=3 with r19=3.

**Round 17 — the session accumulator chain closes in the mirror; the
16s trace re-run corroborates 16w from the vendor side.**

`crates/aptx-r3/src/session.rs` (`LosslessSession`) chains the two
per-drive composer accumulators across frames: `[C+0x2a10] += u1−u4`
and `[C+0x2a18] += count&~1`. The 16f watchpoint ledger (f0: 1 drive →
0x40/0x8; f1: 2 drives → 0x80/0x10 → 0xc0/0x18) is replayed two ways
in the Rust tests: capture-level deltas (`apply_watchpoint`) and the
REAL caseG3 drive through `grice_c10_drive` (`sync_drive`) — the
drive's own in/out accumulation and the session ledger land on the
SAME values at every step, ending on the c8p16c f1-post capture
(`acc2a10=0xc0, smp2a18=0x18`). The round-16d "second sample-counter
adder" is formally retired (one adder, called twice — the Loop B
second drive).

The 16s gdbstub trace (`caseg3_trace.py`, re-run 2026-12-28 against
the stock 294-flip image) logs the vendor's handle bitpos word
through the caseG3 drive: 46 stops, `handle[0xd] = 0` at EVERY stop
(the GRiceWrite k source is the EntropySearch output buffer's
per-block k — the 16w rule — not the handle byte), and the final
state `acc=0x90, bitpos=2, write=+9` — exactly the mirror's post-drive
handle state that `threading_true_seed_payload` (16w) pins. The
bitpos trajectory (2→0 drains at 0x76ac, capacity rebuilds at 0x766c)
matches the cap/take drain model in `bitbuf.rs`.

The ENC_OUT roll (round 15z) remains the frontier: the payload's two
shifted copies in ENC_OUT (enc[4..12] = data[2..9]+data[0],
enc[12..20] = data[1..9]) need the per-front Wr2Pkt `buf_move`
sequence with the real descriptor offsets — the next probe target.

**Round 18 — the ENC_OUT roll DECODED and replayed byte-exact: the
"two shifted copies" are the frame's TWO Wr2Pkt moves + the interlude
park; the reference stream is refreshed for the 294-flip image.**

`wr2pkt_probe.py` (Z0 breakpoint at the `AxFramerWr2Pkt` entry 0x6cec,
or an alternate address via argv[2]) over the healthy 4-frame run
captured the mid-call state the post-run dumps could never show
(`.scratch/wr2pkt_roll.log` + `.scratch/drive_entry.log`). Findings:

1. **Two Wr2Pkt calls per frame** (f1-f3): return address 0x45bc (the
   main packet chain) and 0x479c (Loop B). Both take the bookkeeping
   path (gate=1, c29fc=1). Each performs the unconditional `buf_move`
   of the composer pending window `[ro..wo]` into the framer buffer at
   the framer write cursor — the round-15z "payload written twice with
   a 1-byte shift" is this, NOT a bufA/bufB roll.

2. **The interlude park DECOMPOSED** — between the two moves the
   composer handle undergoes a capture-identical transform (f1/f2/f3):
   `data[0] := acc; acc := 0; bitpos unchanged; write := base+1;
   desc wo := 0`. It is TWO vendor-verified primitives, not a mystery
   writer: (a) the Wr2Pkt#1 **bookkeeping zeroing** — the `buf_move`
   consumes the whole pending window (ro → wo), so the `ro == wo`
   branch zeroes both desc offsets and parks the handle at
   `read = write = base` (`framer_wr2pkt` already models this; the
   c2290/c2294 stores at 0x6d7c/0x6de4 verified against the mirror's
   old-value-rule reading); (b) **`AxFramerWrOLAHdr`** (0x7280) — the
   tail call `BitWr_Write(handleA, memub(handleA+3) & 0x7f, 8)`; in
   the target flow the mailbox high byte is 0, so the 8-bit write of
   value 0 from the parked handle (write = base+0) drains `acc` into
   `data[0]` — the parked byte becomes the FIRST byte of the Loop B
   move (the two ENC copies differ by it; f1: acc 0x48 → data[0]) —
   and advances `write` past it; `bitpos` survives the drain+rewrite
   cycle (capture: 1→1, 7→7, 7→7).

3. **The drive-entry trace (0xb390)**: 7 hits = f0:1 + f1:2 + f2:2 +
   f3:2 — f0 runs ONE drive through the Loop B site only (its
   state[8]!=1 gate route skips the main chain; its Begain leaves the
   cursor at wo=2, not 3). The Begain carry transfers captured per
   frame: f0/f1 {acc=0x10, bp=4}, f2/f3 {acc=0x4, bp=2}. Every drive
   writes 43 bits on the current image (f1: +0→+5/+1→+7 drains; f2/f3:
   +0→+6/+1→+6) — the old-image caseG3's 64-bit shape does NOT carry
   over. The drive-INPUT re-capture landed (`.scratch/drive_entry2.log`
   — the probe's argv[2] mode dumps the C+0x60 code matrix, the pred
   fields, the gw symbol window, the record block and the accumulators
   per hit): code matrix [0x10, 0×7] (the structural front is
   unchanged), m22d4/m22d8 = 0 (the old 5/5 came from the 0x9ad0
   quirk perturbing the RQS entry stores), strats = 6, the band record
   all-zero (the TRUK gain gate never arms at [C+0x21bc]=0), and
   cnt_21b4 counting down 9,9,8,7,6,5,4 per drive (f0d1, f1d1, f1d2,
   f2d1, f2d2, f3d1, f3d2).

4. **The finalize** (round 15x confirmed directly): the only hit-#7→
   FINAL delta is enc[1]: 0x12→0x81 (the WrPadding write); the 0x80
   marker lands at the payload end (enc[15] steady state, enc[8] for
   f0's 9-byte packet).

5. **The refreshed reference stream** (294-flip hardware-accurate
   image): FINAL `OUT: 04008100 24498020 10040092 80922409`; per-frame
   OUT0: f0 `0x85108100`, f1 `0x82108100`, f2/f3 `0x04008100`. The
   stale `c8f4_old_patched` stream (`04808100 8410c221 …`) was the
   295-flip image where the 0x9ad0 packet-start quirk still perturbed
   the RQS entry stores.

The roll is now replayed BYTE-EXACT in the mirror:
`replay::tests::roll_replay_enc_out_exact` (the 16-byte steady-state
packet: reserved + 0x81 + Begain + 6B drive#1 + parked acc + 5B
drive#2 + 0x80 marker) and `roll_replay_f0_single_move` (f0's 9-byte
packet) run the captured states through the mirrored `framer_wr2pkt`
+ the bookkeeping sync + the `ola_header`-shaped 8-bit write (the park
decomposition — no separate model function).

**The FULL FRAME now runs end-to-end through the mirror**:
`session::tests::session_current_image_f2d1` / `..._f2d2` verify the
re-captured 43-bit drive fixtures (the payload bytes + the exit handle
state exact on the first run — the old-image caseG3's 64-bit shape does
not carry over: m22d4/m22d8 5→0, the record block →zero, cnt_21b4
8→7), and `session_full_frame_payload_to_enc` chains the whole
steady-state frame — drive#1 → Wr2Pkt#1 → park → drive#2 → Wr2Pkt#2 →
finalize — through the mirrored primitives and lands the vendor FINAL
`04008100 24498020 10040092 80922409` byte-exact.

6. **The PointerUpdate decode (0x7be0) resolved the wo-sync invariant
   AND the buf[8..12 "discrepancy"]** — one unified formula:
   `delta = write − *handle[0x1c]; *(handle[0x1c]+8) = delta` (the
   `AxBitWr8BS1_Flush` tail 0x7c1c-0x7c2c carries the identical
   store). The target is whatever the desc pointer addresses: in the
   REAL runs `handle[0x1c]` = the composer desc struct (C+0x2264), so
   delta = write − desc.base lands at **desc+8 = wo — the wo sync**
   that makes wo = write−base at every Wr2Pkt entry (drive#1's exit
   write = base+6 → wo = 6), and buf[8..12] stays zero (not a
   disagreement). In the validator fixtures `handle[0x1c]` = BUFA, so
   the same formula reads buf[0..4] and writes buf[8..12] — the
   16w "delta word" was the aliasing-layout artifact. The mirror keeps
   both targets: `BitBuffer::pointer_update` (fixture) +
   `pointer_update_desc` (real run — the full-frame test's wo sync).

The transient-frame fixtures are verified too
(`session_current_image_f0d1` / `..._f1d1` / `..._f1d2`): f0's drive
carries the frame-0 init's w22dc=0xff → the pred value-1 writes →
**44 bits** (the steady frames' 43 + 1), exit {acc=0, bp=8, write=+6};
f1 drive#1 (carry {0x10,4}, w22dc=0 — the init flag consumed by f0)
exits {acc=0x48, bp=1, write=+5} — the 0x48 is the byte the park later
commits at data[0] (the f1 drive#2 seed); f1 drive#2 (post-park seed
{acc=0, bp=1, write=+1}, cnt_21b4=8) drains 6 bytes at buf[1..7]
exiting {acc=0, bp=6, write=+7}. One capture subtlety the f1d1 fixture
pinned: the drive's payload is the DRAINED window (5 bytes) — the
capture's data[5]=0x24 is f0's stale leftover (f0 drained 6), and the
Wr2Pkt#2 move consumes only comp[0..5], so the stale byte never
reaches ENC_OUT. Every drive on the current image (f0d1, f1d1, f1d2,
f2d1, f2d2) is now fixture-exact; f3's drives produce the f2 payloads
byte-identically (steady state; cnt_21b4 5/4 vs 7/6 is record-count
insensitive with the zero record).

7. **The Begain carry chain — HALF resolved (short path mirror-
   verified; long path identified)**. The carry = the composer handle
   seed at drive#1, and the path depends on `GetUnRead` AFTER the
   Begain-entry flush (0x6fa8 Flush + 0x6fb0 GetUnRead):
   - f0/f1: the composer handle parks fresh/parked ({acc=0, bp=8},
     read==write) → the flush is a no-op → GetUnRead=0 → the SHORT
     path. The mirror reproduces the captured carry {acc=0x10, bp=4}
     exactly: pre-occupy {0x20, bp5} + the 9-bit header V = h29c8>>3
     = 1 → the top 5 bits (00000) drain 0x20 into buf[1], the low 4
     bits (0001) stay in flight at <<4 = 0x10 (pinned by
     `replay::tests::begain_front_localization`).
   - f2/f3: f1's drive#2 exits {acc=0, bp=6} and the Wr2Pkt#2
     bookkeeping leaves the handle parked at read==write with acc/bp
     intact → the Begain flush DRAINS the partial acc (write→+1) →
     GetUnRead = 8 → the LONG overlap/continuation path (0x7148) →
     the captured carry {acc=0x4, bp=2} comes from the un-mirrored
     overlap machinery. Mirroring it needs the 0x7140-0x71f0
     disassembly + a Begain-time framer-state capture.

8. **The Begain-entry capture (`.scratch/begain_entry.log` — the
   probe at 0x6f30, r31=0x4540 = the feed path's Begain#2 call site)
   decoded the prologue, captured the arg3 descriptor, and MIRRORED
   the f2/f3 path (the `Rf2` fixtures + `FramerBegainOut::Overlap`).
   The prologue:
   `memcpy(framer+0xc, arg3, 28)` at 0x6f54 — the framer desc is
   copied from the CALLER's third argument inside Begain (the f0
   residual desc reads zero because the probe dumps pre-copy); then
   SetBuf(handle, framer+0xc, desc[3]−framer4), the byte reservation
   (wp+1), the snapshot memcpy, and `Flush(composer+0x2280)` +
   `GetUnRead` at 0x6fa8/0x6fb0. The arg3 capture (probe extension:
   `memread(r2, 28)` at the 0x6f30 hits — `.scratch/begain_desc.log`)
   is IDENTICAL for all four frames:
   `{0x5e000, 0, 0, 0x800, 0x1000, 0x40000, 1}` — **desc[2] = 0**
   (the framer+0xc residual's 0x800 write_off is an in-frame sync
   artifact, NOT the arg3 value). Per-frame entry state (capture):
   - f0: framer desc/handle all-zero (pre-copy), composer {acc=0,
     bitpos=8, read==write} → flush no-op → GetUnRead=0 → SHORT.
   - f1: framer handle write=+2 (f0's exit), composer {acc=0,
     bitpos=8} → GetUnRead=0 → SHORT (the captured carry {0x10,4} ✓).
   - f2: write=+2, composer {acc=0, bitpos=6} (2 used bits);
     f3: write=+3, composer {acc=0x40, bitpos=4} (4 used bits = 4).
     The Begain flush DRAINS the residue to a whole byte (write→+1)
     → GetUnRead = 8 (the flush byte-aligns — a nonzero unread is
     always a multiple of 8).
   - **The long path decoded + fixture-verified** (`Rf2c6a0d800e0` /
     `Rf2c4a40d800e0` — the real-mode harness with the composer
     handle seeded to the drive residue): r22 = desc[3] − **desc[2]**
     (the 0x6f6c load reads the OLD r18 = arg3 — the same-packet
     old-value rule; the fixture pair proves it: desc[2] ALONE flips
     the buffer-management branch — 0x800 → BufMoveWithLimit path,
     0 → skip) → r26 = 0x800, r2 = 0x600 ≥ r27 = 1 → NO buffer
     management → 0x70e4: r2' = 1, p0 = false; the 0x70fc bitpos=5
     store COMMITS via the stale-predicate quirk (the fused 0x6fc8
     branch leaves p0 = !cmp.gt(r27,r2) = true — the route condition
     itself), the 0x7108 acc store does NOT (new p0 = false) →
     0x7110: value = r2'+1 = 2, width = bit_length(2) = 2 (r7 = 1 ≤
     6 — the 0x7150 zero-fill theory is DEAD: it needs r2' ≥ 127) →
     the 0x7140 jump: slot store acc = (type<<6)&0xff = 0; the
     0x7134/0x7194/0x7198 chain sets framer[0x34] = 7 − width and is
     SAME-GROUP with the 0x718c call — it COMMITS BEFORE the callee
     reads (the reservation/snapshot rule), so the overlap
     BitWr_Write(framer, 2, 2) ENTERS at bp = 7−width = 5 →
     {acc=0x10, bp=3} (Rlong8d64 — width 4 → bp 3, drains 0x44 — is
     the mechanism proof) → 0x71a4 (unread≠0):
     **BitBufferMove stitch-merge**: framer acc byte | (composer
     flushed byte >> 5): f2 0x10|0x00 = 0x10, f3 0x10|0x02 = 0x12
     (0x40>>5) — the capture's enc[1] = 0x12 (f3) confirms; acc :=
     flush<<3 (byte-truncated → 0); composer read++ (consumed);
     framer wp++ (in-vivo 0x5e001) → 0x71bc gate (spare 0x5e800 >
     wp 0x5e002) → header BitWr_Write(framer, V=1, 9) from bp=3:
     the 3-bit head 000 drains byte 0x00 (in-vivo 0x5e002 → write
     +3 = the f3-entry capture ✓), the 000001 remainder places at
     <<2 = **0x4**, bp = 2 → carry **{0x4,2}** ✓ → composer[0x2288]/
     [0x228c]; {0,8} reset + the exit Flush no-op.
   - **The write-pointer ledger closes**: SetBuf re-inits write =
     base+desc[2] = base each frame; SHORT exits at +2 (reservation
     + header drain), OVERLAP exits at +3 (…+ the stitch byte) — the
     capture's f1/f2-entry +2 and f3-entry +3 match exactly.
   - **The composer-handle park** (`.scratch/postbegain.log` @0x4540,
     the instruction after the Begain call): at EVERY Begain exit the
     composer handle = {acc=carry, bp=carry, read=write=DATA_BASE} —
     the `0x723c`–`0x7250` bookkeeping zeroes the sdesc offsets
     (`[0x2268]/[0x226c]`) and stores `*composer[0x229c]` (= the data
     base) at `[0x2290]/[0x2294]` = the handle's read/write,
     OVERWRITING the flush's wp++ and the stitch's read++ (the
     `data[0]` flush byte survives in the data region; the pointers
     do not). The drive#1-entry capture {4, 2, +0, +0} follows
     directly — the mirror applies the park (`composer_sdesc_base`),
     and the full-frame test now chains the COMPUTED Begain front
     (no seeded carry anywhere). NOTE: the gdbstub Z0 fires on PACKET
     HEADS only — slot instructions (e.g. the call slots 0x4534 /
     0xc89c) never stop; probe at the packet head / return address
     (0x4540, 0xc890).

9. **The pump copy addressing — WITNESS-PINNED (round 18,
   `.scratch/pump_witness.log`)**. The probe at `0xc890` (the
   ComprRun Process-call site — POST-pump, PRE-quantize, so the
   round-15w in-place write-back has not run yet) dumps the CWBuf +
   the io struct (state+0xc) + the counter fields at every Process
   trigger. The loop body (0xc7a4–0xc7d0) resolves exactly:
   `dst_i = C+0x10 + comp8·4 + pend·byte0·4 + i·(byte0·4)` (bytes),
   `src_i = io[0] + io[4] + i·r18`, `r18 = (io_step & ~3) |
   (dst_off & 3)` — the insert's low bits are always 0 (both terms
   are ·4) → `r18 = io_step & ~3 = 8` for the oracle; `*dst_i =
   (*src_i) << 6`. The same-packet old-value rule resolves the
   loop-body ordering (the `r5 += r18` / `r3 += r4` writes are not
   `.new` when the read/store consume them → post-increment form:
   the first iteration reads `src_base`, stores `dst_base`).
   Witness (frame 0): io[0] = 0x52000, io[4] = 0 → 0x40 (post,
   `io_step·n`), io[8] = 0x60000, io[0x18] = 8; comp8 = [C+8] = 0x14,
   byte0 = [C+0] = 1, cap = 8, pend = 0 → cwbuf[20..28] (= C+0x60..
   C+0x7C, the code-matrix region) = the driver's planted PCM
   (`hw[k] = (k·0x61) & 0xFFFF`, restarting per 0x780-byte ring
   slot) at an **8-byte source stride (2 words — the consecutive-
   source reading is refuted)** and a 4-byte dest stride; all 8
   words hand-verified + pinned by
   `compr_run::tests::pump_plan_witness_frame0_frame1`. Frame 1
   (io[0] = 0x52780 → src_word 480) reproduces the same words (the
   pattern repeats per slot). The `n` avail term carries one open
   static ambiguity: the 0xc774 divsi3 (r0/r1 convention) reads
   `((io[8]−io[4])/io_step) & ~7` vs the round-16a `(io[8]−io[4]) &
   ~7` — cap-bound in the oracle, witness-indistinguishable;
   `pump_word_count` keeps the tested form.
10. **The executor + the carry chain (round 18)**: the Begain carry
    COMPUTES (`FramerBegainOut::Overlap`, the `Rf2` fixtures) and
    `encoder::SteadyFrameEncoder::run_frame` chains the whole
    steady-state frame seedless (the f2→f3 test runs the capture
    stream cross-frame). The wo-sync invariant is resolved (see
    point 6 — the PointerUpdate desc store).

11. **The Process-input state — captured (round 18,
    `.scratch/pump_inputs.log`)**. The `0xc890` dump extended with
    the ctl21/rsw22f4/huff/nmask/rec1b10 windows: the steady-state
    Process inputs are fully characterized — mask `[0x21e0] = 0x1c0`
    (the TRUK strategy bits, round 12's "mask armed" output),
    huff gate = 0 (the c520 dispatch route), N mask `[0x29f8] = 8`
    (N = 8), `reset_words[0] = 0x10` (the P0 gate), `d21cc = 0` /
    `d21dc = 0` / `d22d8 = 0` / `d22d4 = 0` / `d22dc = 0` (the
    current image), `d21b0 = 8`, `d21d0 = 0xa`, `d21e4 = 1`,
    consumed = 0 pre-Process, the band record = six (0xf4, 8, −1)
    triples at words 23..40 (f1+; f0 has the single init triple at
    20..22), and `[0x21b4]` counts DOWN per frame (f1: 9 → f2: 8 →
    f3: 7 — the per-frame evolution the steady test must carry).
    The frame→hit map: f0 = 1 Process trigger (Loop B only), f1-f3
    = 2 each (feed + Loop B) — 7 hits.
    **The CWBuf/pend/io dynamics beyond the f0/f1-feed shape have
    open unknowns** (the next watchpoint round): from f2 on, the pump
    dst shifts to cwbuf[12..20] (pend = −8 — the OnChunkComplete
    `remaining = pend − consumed` roll cannot produce it from the
    modelled sequence), the residue block shifts left 8 words
    ([13]→[5] — below the compaction base, unmodelled), and the
    Loop-B re-pump reads src from io[4] = 0 again (the cursor reset
    between pumps is unattributed — the witness proves the re-pumped
    words = the frame's first 8). A watchpoint round on io[4]
    (state+0x10) + pend ([C+0x29e4]) across the f1→f2 boundary pins
    them.

12. **The commit block decoded + the steady witness chained (round
    18)**. The vendor's second-loop commit (a2a0–a2f8) decodes as:
    the `[workbuf+0x4f30]` toggle flips, and the staging re-computes
    on the **0x2790-stride slot pair** — `workbuf[2] =
    workbuf+0x10+off_a`, `workbuf[3] = workbuf+0x10+off_b`
    (off_a/off_b = 0x2790/0, was_zero-dependent), `workbuf[0] =
    wsA+0x30+off_a`, `workbuf[1] = wsA+0x1030+off_a` (the code-row
    pointer) — and **the loop CONTINUES** (a2f4: s++ → a260). The
    mirror models the slot pair as `WsSlot::C` (the `ws_c` buffer at
    workbuf+0x10; the handlers' furthest write is the 0x2784 gain-gate
    word < 0x2790, so a WS_LEN buffer is a safe superset) +
    `resolve_slot` on `workbuf+0x10`. The steady witness
    (`process::tests::steady_quantize_witness_f2` — the f2 feed Process
    call's captured state) then chains: pump-shaped CWBuf →
    `compressor_process` (run_drive=false) → the write-back →
    `grice_c10_drive` → **43 bits, payload `04 20 80 49 24 92`, exit
    {0, 7, +6}** — the f2d1 capture, byte-exact. Two decode findings
    fell out: (a) the write-back SOURCE = `stage[1]` = **C+0x22f4 =
    the reset_words region** (round-15w's SRC[i] = [C+0x22f4+4i]) —
    the code matrix [0x10, 0×7] IS the captured field-region content,
    so (b) **the vendor's steady flow does NOT commit** (a committed
    stage[1] would source the ws code row instead) — the mirror's
    guessed steady ws seed commits at s=7 (the cost tie is
    ws-state-dependent; documented divergence, commit-independent
    write-back). The process→drive SPLIT (`ProcessInputs::run_drive`)
    exists because the drive's `src` aliases the write-back region —
    the vendor's tail-dispatch order (write-back → drive) reproduced
    across the two calls.

13. **The CWBuf FIFO brackets — the entry capture resolves the three
    open pump mysteries (round 19)**. The Z0 probe at **0xc734
    (the ComprRun ENTRY — pre-pump)** paired with the 0xc890
    (Process-call-site) dumps brackets every pump's bookkeeping with
    NO watchpoint rollback ambiguity. Seven hits = the seven Process
    rounds (f0×1, f1–f3×2; io[0] advances 0x52000→0x52780→0x52f00→
    0x53680, exactly one 0x780 ring frame per round). Findings, all
    invariant across the seven entries:

    - **pend = 0 at every entry** (cnt[7] = C+0x29e4). pend is a
      per-call pump OUTPUT: 0 entering → 8 at the Process call
      (0xc890) → reset by the tail. The "pend = −8 from f2+" reading
      was a watchpoint-dump rollback artifact — REFUTED.
    - **io[4] = 0 at every entry.** The "cursor reset between pumps"
      is structural: ComprRun is always entered with the byte cursor
      zeroed. io[3] = −io[0] exactly (the negative ring pointer — the
      relative limit), advancing −0x780 per round with io[0].
    - **comp8 = 0x14 = 20 at every entry** → the pump-dst formula
      C+0x10 + comp8·4 + i·(byte0·4) (byte0=1) lands the pump window
      at **C+0x60..C+0x7c** — the SAME words the Process write-back
      fills with the code matrix ([20..28] in the C+0x10-based dump
      window). The "f2+ pump-dst shift to [12..20]" and the
      "sample-row follows the pump dst" mysteries were the old dump
      base (0x448f0) mis-indexed against the C+0x10 base — the entry
      window shows [20]=0x10, [21..27]=0 at every entry because the
      previous call's write-back OVERWROTE the pump words. No shift
      exists; REFUTED.
    - The invariant residue below the pump window: word[13]=1,
      [17]=0x12, [18]=0x12, [19]=0x7fff7f00 (C+0x44/0x54/0x58/0x5c) —
      constants for the mirror. C+0x22f4[0]=0x10 is pre-seeded by f0's
      processing (the write-back SOURCE region, round-15w). The
      counters: C+0x21b0=8, C+0x21b4 = 9 at the f1 round (the
      countdown), C+0x21d0 steps 0xa→9 per pump call, mask
      C+0x21e0=0x1c0 ✓, C+0x21c4=1; the band-0 record grows from one
      (0xf4, 8, −1) triple (f0) to the six triples at words 23..40
      (f1+) — the a038 init loop's first-call effect, matching the
      point-11 capture.

    With the FIFO brackets closed, the steady route's front is fully
    computable: ring slot k → pump (src = io[0]+8·i, dst = C+0x60+4·i,
    word = src16 << 6) → Process (run_drive=false) → write-back →
    grice_c10_drive on the C+0x60 window → framing chain. The
    `SteadyFrameEncoder` front moves from caller-driven `FrameInputs`
    to the computed chain (encoder.rs).

Remaining for the full session: the product-side wiring — the
computed front in `SteadyFrameEncoder` (this round's unblock) and the
Linux PipeWire codec plugin consuming the Rust encode API. The
vendor-side decode is complete: pump, quantize, write-back, drive and
framing are all witness-exact.

## Corrections to the round-12/15 notes (hardware-semantics round)

- **RunQuantStrategy entry (0x9ad0-0x9adc)**: the packet computes
  `r2 = strategy−1` and then stores plain `r2` twice; hardware
  packet-start reads see the stale `r2 = 0` from 0x9acc, so the entry
  writes **0** into both `ws[0x2034]` and `ws[0x2038]`. The earlier
  "strategy−1" readback was caused by the 0x9ad0 bit15 flip splitting
  the vendor packet; 0x9ad0 is now in `QEMU_SAME_PACKET_UNFLIPS` and
  the unflipped QEMU run confirms 0/0.
- **Jump table base is 0xf1f0** (not 0xf1f8): 9b28 `r3 = add(pc,
  ##0x56c8)` with the packet PC 0x9b28 lands at 0xf1f0; the 9 entries
  map 1/2 → R3_FIX v1/v2, 3 → R3_LPC escape, 4/5 → LPC chain A, 6 →
  TRUK, 7 → TRUK_Fix, 8 → TRUK_LPC, 9 → LPC chain B (0/≥10 take the
  0x9cc4 escape via `cmp.gtu(strategy−1, 8)`).
- **Jump-packet stores execute**: 9d18 (strategy 6), 9d3c (strategy 7)
  and 9d6c (strategy 8, `ws[0x2034] = 1<<band`) are non-branch slots
  of their jump packets, so hardware and QEMU both execute them.
  Verified at the 0x9ea0 exit: strategies 6/7/8 all leave
  `ws[+4] = 1`; strategy 8 additionally leaves `ws[0x2034] = 1<<band`.
- **Strategies 3 and 8**: 0x9cc4/0x9d40 copy 0x50 bytes from the
  per-band record (`C+band·0xd4+0x1b10`) to `ws+0x26e4` and call
  `axBlock_R3_LPC` / `axBlock_TRUK_LPC`.

14. **The real-audio operating point — the E2 plan (round 20 start)**.
    The producer-pattern campaign (the real-audio oracle round) opened
    with three findings that reframe the "degenerate quantize" story:

    - **The planted PCM format is wrong.** The module's own strings:
      "aptX codec expects **24 or 32 bits per sample**" / "Incorrect
      Input sample bit depth" (CAPI V2 + SPF layers validate depth).
      The oracle plants 16-bit halfwords (`hw[k] = (k·0x61) & 0xFFFF`,
      `memh`) — the pump's <<6 witness was pinned AGAINST THAT WRONG
      FORMAT. E2 re-plants S24 (or S32) containers and re-witnesses
      the pump addressing (the 8-byte src stride may become a 12-byte
      S24 stride, or the ring may hold S24-in-32 with a different
      stride — the witness decides).
    - **cap=8 is the mode's design value, not the bottleneck — and
      the real operating point is reachable.** CTU re-clamps cap to
      mux(composer[4]==1, 8, 2) by design (mode 0x10/0x11 → 8), but
      cap = min(round_up(ceil([C+0x1298]/8), mask), 1<<[C+0x12a8]):
      the C4_COMP=1920 sweep reached **cap→480** (= the real
      per-channel 10 ms sample count) and profile-6 + SetCompression
      (1920,0) accounted 32b0=120 / 32c0=32c4=240. The sweep broke
      ("catastrophic": pending→480=cap permanent throttle,
      consumed=0, composer head zero, OUT header changed) because the
      compression value **couples into buffer/N/reset setup beyond
      CTU's cap formula** — the missing links: the module's input
      sample conversion runs through callback structs (20-byte stride
      entries — matching AxCWBuf_Reset's byte[C]*20 math) and the
      large-cap drain path (pump 8/call vs pend=480: the real flow
      must call feed/compr_run repeatedly per frame or the Process
      gate math differs). E2 decodes AxCWBuf_Reset + the 0xc864 gate
      at large cap before re-running the sweep.
    - **WPI (0xaad0) decoded byte-level — it CONSUMES the type/code
      words; the writers stay upstream.** Per band: code word
      `memw(C+0x22f4+4b)` (the reset_words region = the write-back
      SOURCE, round-18) and type byte `memub(C+0x231c+b)`; classifies
      type ∈ {4,5,9} → mask r23, {2,7} → r24, {3,8} → pass; loop 2
      jumps on (t−2) ≤ 7 (the round-12 "type 1 skipped" gate) with a
      per-type BitWr_Write dispatch. So the degenerate flow's chain
      is: zero-fill/quantize writes type+codes → C08Run tail copies
      BandW from ws_sel → WPI gates on it. The OPEN writer question:
      what writes `[C+0x22f4] = 0x10` between the f0 and f1 entries
      (the entry-bracket capture: zeros at f0, 0x10 at f1) — the Z2
      watchpoint at 0x46bdc is staged; if the writer is inside the
      C08Run/RQS range, [0x10, 0×7] IS the vendor's real output for
      the 8-word band-0 chunk (the operating-point story, not a stub
      story).

    E2 order: (1) watchpoint 0x46bdc (writer identity), (2) decode
    AxCWBuf_Reset + the 20-byte callback-struct conversion, (3) S24
    re-plant + pump re-witness, (4) COMP=1920-scale sweep with the
    drain path fixed — target: non-degenerate code rows + 360-672 B
    packets. The module's real SetCompression values ({0,2,3} per
    session 5c) vs the 1920-scale cap math stay reconciled in E2's
    parameter decode (which value the ADAPTIVE/lossless profile
    actually ships).

15. **E2-1 done: the 0x10 writer identified — the allocator is REAL,
    and the budget struct is the state self-pointer (round 20)**.
    The Z2 watchpoint at 0x46bdc (C+0x22f4) with WP_VALFILTER caught
    the transition: `[C+0x22f4] = 0x10` is written by
    **`AxBitAlloc_Run_MonoMusic` (0x52d0) at entry** — the FT-byte
    branch `memb(C+0x12a5)`: FT==0x10 → store 0x10 (the mode marker
    word; FT≠0x10 → 0x7d01 via the 0x5770 path) — called from
    **AxCompressorProcess (0xc53c, return address 0xc540)**. So the
    code matrix's `[0x10, 0×7]` is the genuine bit-allocator output
    for the 8-word band-0 chunk — the chain is NOT stubbed at the
    allocator; the degeneracy is the OPERATING POINT (cap=8, one
    band, 16-bit-planted format), exactly the E2 thesis.

    The allocator's inputs, decoded from its prologue:
    - `r2 = [C+0x2a00]` — the budget-struct pointer; **it IS the
      WS_STATE base** (self-pointer): written by
      **`AxEncCfgMgtSetCfg` (0x48c0) at 0x49b8** (`memw(r18+0x32e8)
      = r18`; note C+0x2a00 = state+0x32e8). The same setup pass
      maps the per-channel CLIENT struct into state: `state[0x34] =
      client byte0` (profile), `state[0x2c] = client byte2`,
      `state[0x30] = client word4` (the per-frame count/rate scale —
      the allocator's `memw(budget+0x30)`), `[C+0x2a08] =
      AxCompressorCreate` result;
    - the allocator compares `[budget+0x38]` (halfword) against
      **0x87** and `state[0x30]` against the threshold ladder
      **0x10 / 0xac45 / 0xbb81 (= 48001 = 48k+1!) / 0x18 / 0x20** —
      rate-driven selection (the 0xbb81 constant also appears in the
      setup's rate compare at 0x49a4);
    - the band loop reads `[C+0x21e8+4·band]` (the per-band
      allocation input) against a table byte.

    E2 refinement: `state[0x38]`'s writer is NOT a halfword store
    (9 word-store candidates at +0x38 across the lib — watchpoint
    next run), and the client-word4 semantics (rate vs buffer
    offset: session 5c saw -0x60/-0x40 there) must be pinned before
    the COMP-scale sweep. Then: S24 re-plant + pump re-witness +
    AxCWBuf_Reset's 20-byte conversion decode.

16. **E2-2: the state[0x38] writer = BPA itself; the client-word4
    contract fixed — the output is still the operating point (round
    20)**. The Z2 watchpoint at state+0x38 (0x44038) caught the
    writer: **`aptXEncode_BitPoolAdjust` (0x3ab8)** —
    `memh(state+0x2c+0xc)` at 0x3c8c, the BPA budget output
    (`mpyi>>10` scaled, the **0xbb81=48001 guard against state[0x30]**
    at 0x3c44-0x3c58, floor-clamped to 8). Observed tiers per frame:
    0x256 / 0x50 / 0x7a8 (598/80/1960) with the driver-default
    state[0x30]=0; the r26 clamp ladder shows 0x50/0x5c/0x5d (80/92/93)
    tiers.

    The **C4_CW4 knob** (client word4 = -0x60, the module's ch0
    value) then proved the contract divergence at runtime:
    `state[0x30] = 0xffffffa0` lands via aptX3Encode_Create (the
    0x49a8 mapping), the 48001 guard flips to its REAL branch, and
    `state[0x38]` becomes **0x5c (92)** — the real producer tier,
    below the allocator's 0x87 (135) gate (the driver-default budget
    was above it). The RQS type bytes at 0x207c read 6 (outA) / 8
    (outB) — WPI loop-2 dispatch accepts both.

    **The output is UNCHANGED**: FINAL `04008100 24498020 10040092
    80922409`, code matrix `[0x10, 0×7]` — the allocator gate flip
    does not move the degenerate 8-word band-0 chunk. The contract is
    now producer-exact on this axis; the remaining levers are the
    sample FORMAT (S24/S32 re-plant + pump re-witness — the module
    rejects 16-bit) and the operating point (COMP-scale cap sweep
    with the drain path). E2-2 = necessary, not sufficient.

17. **E2-3: the S24 re-plant breaks the degenerate wall (round 20)**.
    The `C4_S24` knob plants 32-bit sample containers (the cumulative
    ramp `word[j] = j·0x6100` = `(j·0x61)<<8` — `lsl` immediates do
    not exist on this target and `mpyi`'s are too small; `add #imm`
    carries the 32-bit constant), 480 words per 0x780 slot = the real
    per-channel 10 ms count. Results vs the 16-bit baseline:

    - **The pump witness HOLDS and the stride meaning resolves**: the
      cwbuf pump words land at `j·0x61<<8<<6` for the EVEN j
      (0x308000/0x610000/0x918000/0xc20000… = samples 2,4,6,8 <<6) —
      the 8-byte src stride over 32-bit containers reads the
      stereo-interleaved **L channel** (the per-channel instance
      split, session 5c). The pump is format-agnostic (`word << 6`);
      the container format is what the plant decides.
    - **The type wall breaks**: the band type bytes go from 1 (the
      round-12 "WPI skips, coding loop stays off" degenerate) to
      **7 and 2** (`type words: 0x7 0x0 0x2 …`, stratB[0]=7,
      stratB[8]=2, rqs outB+0x207c=7) — both ∈ WPI's {2,7} mask, the
      REAL-quantization classification. The payload path fires.
    - **The output packet changes**: FINAL `04408100 80aa6a49
      80aa9604 …` vs the baseline `04008100 24498020 10040092
      80922409` — real coded payload bytes (the 0x80aa Rice/Golomb
      pattern), still 16 B (the cap=8/N=8 operating point bounds it;
      the COMP-scale sweep is the next lever).
    - Supporting shifts: BPA budget 0x50 (80), the workbuf staging
      pointers rotate (0x3b820/0x3a7a0/0x38010), the +0x24/+0x28
      fields come alive (0xc/0xc), st38/3c = 0x50/0x6.

    The mirror consequence: the product chain's PCM→ring mapping must
    use S24-in-32 containers with the per-channel stride (the
    QuantFront/pump currently model the 16-bit plant); the Rust-side
    re-plant lands with the packetization round. E2-4 (the COMP-scale
    cap sweep with the drain path) is the remaining lever to real
    packet sizes.

18. **E2-4: the COMP=1920 sweep with S24 produces REAL multi-band
    audio output — but on the CMFB route (round 20)**. With the full
    contract stack (C4_S24 + C4_CW4=-0x60 + C4_COMP=1920 +
    C4_COMP2=51), the old "catastrophic" throttle story inverts:

    - **The output is real entropy-coded audio**: the OUT region
      carries 200+ nonzero bytes with the 0x55555/0xaaaaaa Rice /
      Golomb alternation of genuine coded samples — no 16-byte stub;
    - the operating point is full-scale: cap/N fields
      `st32b0/b4 = 0x3c0 (960)`, chunkthr `0x780 (1920)`; the payload
      counters come ALIVE (c2264=0x53e, c2268=0x8a2 — the data-region
      written/pending counts, zero in every degenerate run);
    - **multi-band quantization ran**: rqs outA/outB carry 11/32
      nonzero words (+0x2084..0x20a0 — the per-band strategy slots for
      ~8 bands);
    - **but the mode left the lossless route**: the FT byte
      [C+0x12a5] reads **2** — `mode & ~1 != 0x10` → the ComprRun
      0xc800 CMFB/8-band path (previously "not mirrored"), and the
      band types fall back to the 1/3 family (stratB=3 ∈ the WPI
      {3,8} pass mask). The CheckConfig mode cascade (r19 =
      [C+0x129c]−3 = 48, r17 = ((48·64)/1920)>>10 = 0, p1 on
      state[0x3c]) computed a mode arg of 2 for this parameter pair.

    Reading: the encoder DOES produce real frames at the real
    operating point — the open question is now which (COMP, COMP2)
    pair (a) keeps FT=0x10 (the verified GRice/Lossless route) while
    growing the cap, or (b) whether the CMFB route IS the shipped
    "aptX Adaptive" form and belongs in the mirror as its own target.
    Next: the COMP sweep (8…1920 at COMP2=51, watching the FT byte +
    cap together), and the mode-cascade decode (CheckConfig 0x38d8's
    branches under the real parameter pair).

19. **E2-5: the parameter space splits in two routes — and the
    on-device self-test passes (round 20)**. The COMP sweep
    (240/480/960, with S24+CW4+COMP2=51) maps the split:

    | COMP | FT [C+0x12a5] | band types | OUT payload |
    |---|---|---|---|
    | 8 (baseline) | 0x10 (GRice/Lossless) | band 0 only | 16-byte stub |
    | 240 | 2 (CMFB) | 5 bands (2/1/1/1) | 200+ B real |
    | 480 | 2 (CMFB) | 8 bands (2/1/2/2/2/1/1/1) | 200+ B real |
    | 960 | 2 (CMFB) | 8 bands | 200+ B real |

    The BPA budget falls with the cap (0xc/0x6/0x3 vs 0x50 at
    COMP=8). Reading: **the large-CMP regime IS the "aptX
    Adaptive" product route** — multi-band CMFB analysis + real
    entropy-coded payloads at the real operating point — and it is
    the 0xc800 path the mirror does NOT cover. The FT 0x10
    GRice/Lossless route exists only at the small-CMP (cap=8)
    regime; its large-cap operating point is not reachable through
    these knobs (the mode cascade picks FT=2 whenever
    [C+0x1298] ≥ ~240 at COMP2=51). The product decision this
    forces: mirror the CMFB route (the Adaptive target real
    headsets negotiate) or keep driving the lossless route's
    unknown large-cap contract. The mode-cascade decode
    (CheckConfig 0x38d8's branches + the state[0x70] pool math
    that feeds the SetCfg mode arg) is the next static target
    either way.

    **On-device (Android)**: the Pixel 7 Pro self-test PASSES —
    `android/scripts/selftest-device.sh` builds the pure-Java
    EncoderBridge harness (the JNI symbol match), dexes it, pushes
    the staged `.so`, and runs it through app_process: probe
    identity + caps=0x3, sessionNew, sessionPush of the planted
    ramp → **the vendor capture packet byte-exact**
    (`00810004208049249200041009249280`), partial-push staging
    (0 then 1) — the real JNI surface on the real device.

20. **The CMFB route's mirror scope — small (round 20)**. The
    0xc800 branch's call graph inside ComprRun is exactly three
    calls: **`CmfbPRPDAnalysisFilter8Bands`** (the 8-band analysis
    filter — the only genuinely new stage), **`AxCompressorProcess`**
    (the ALREADY-mirrored quantize back half) and divsi3. And the
    analysis filter lives in enc3 itself (exported, 0x5f60 — the
    @plt rendering is just the cross-section call), with its
    prototype tables in enc3's rodata
    (`CMFB_PRPD_Proto_Sym_128Tap_50PcOL` @0xd910 / `256Tap` @0xd510);
    the SDK-level `libaptXAdaptiveEnc.so` carries the cosine
    modulation matrices (`CMFB_PRPD_CosineModulationMatrix_Sym_
    96/144/256Tap`) + `CMFBProto_24bit`/`CMFBCoefs_24bit`. PRPD
    cosine-modulated filterbanks are textbook math (prototype
    lowpass × cosine modulation × 2× oversampled decimation), so
    the mirror plan: extract the tables → derive the modulation
    math (or extract the matrices) → verify against the oracle's
    CMFB-mode subband outputs → wire the multi-band Process (the
    mirror's band loop + gates already exist for the lossless
    route). This is what turns the point-19 route split into a
    shippable Adaptive product: the CMFB route is what real
    Adaptive headsets negotiate.

21. **The CMFB analysis stage — extraction done, static decode at
    its limit; the empirical capture is next (round 20)**.

    - **The LUT resolves**: `cmfbAnlysFilterCoeffsLUT` @0x10000
      (.data.rel.ro, 8 bytes) = the TWO TABLE POINTERS
      {`CMFB_PRPD_Proto_Sym_256Tap_50PcOL` @0xd510 (1024 B),
      `..._128Tap_...` @0xd910 (512 B)} — a table-of-tables, not
      coefficients.
    - The prototype tables' raw data is NOT a plain palindromic
      array: 256Tap opens with small integers (9, 6, 39, 4, 2,
      -88, -3, -13, …), 128Tap with (25743, 16212, 58634, …) —
      no i32/i16 palindromic reading of the full spans. The storage
      layout is interleaved/polyphase or transform-domain (the
      "50PcOL" = 50%-overlap layout hint).
    - **The runners decode structurally** (both tiny):
      `CmfbAnalysis_RunPrototypeFilter_256tap/128tap` (0x62cc/
      0x6340) produce 16 outputs each; per output 17/9 MACs
      (`r1:0 -= mpy(r4,r5)`, 32×32→64) over TWO pointer streams
      advancing in PARALLEL at stride 0x40 words with a constant
      offset (count·4) between them, rewind biases -0x3bc/-0x1bc,
      then `AxConvergentRoundS32` + `<<6` scale per output. The
      stride-64 parallel-stream addressing is the polyphase/
      subband-interleave layout — opaque statically.
    - **Single entry**: ComprRun's CMFB branch calls
      `CmfbPRPDAnalysisFilter8Bands` at **0xc838** (the only call
      site; the runners + `CmfbPRPD_RunDCT2_N8` are reached
      indirectly inside).
    - **Next (empirical)**: the Z0 probe at 0x5f60 (or the 0xc838
      call site) in CMFB mode (C4_COMP=480 + the S24/CW4 contract)
      captures the analysis arguments + the subband state writes —
      the runtime data resolves the addressing semantics the static
      pass cannot. Then the mirror: the analysis stage (caller-
      injected tables per the repo rule — extraction documented for
      the tooling, the tables themselves never committed) + the
      multi-band Process wiring.

22. **The route-split reading was WRONG — the runs never left the
    mirrored GRice route (round 20, the in_asm correction)**. The
    CMFB probes (Z0 at 0x5f60 and at the 0xc838 call packet, both
    EMPTY) plus the new `QEMU_INASM` TB-translation log resolve it:

    - the TB right after the 0xc768 mode check is **0xc76c — the
      fall-through (the GRice pump count)**: the `!= 0x10` branch
      was NEVER taken at runtime, i.e. `FT & ~1 == 0x10` holds
      during every ComprRun of the COMP=480 runs;
    - **no TB at 0x5f60 was ever translated** — the analysis filter
      never executed (only `CmfbPRPDAnalysis_Create` @0x6264 — which
      sets the ring fields 0x848/0x84c/0x854 — and `GetCoefs`
      @0x5f40 ran at init; a second Create TB at 0x6298 with R1=1
      suggests a two-instance/two-table init);
    - therefore the dump's `FT=2` is NOT the encode mode: the
      encode TAIL's SetCfg chain (0x45b0-0x45ec, session 5f)
      overwrites [C+0x12a5] AFTER the encode — the post-run dumps
      read the tail artifact. The E2-4/E2-5 "CMFB route" reading is
      retracted.

    **The corrected reading — and it is the good news**: the
    COMP≥240 runs (200+ B real multi-band payloads, cap/N=960, 8-9
    band types live, mask cascade 0xe instead of 0x1c0) all ran on
    the **GRice/Lossless route — the one the mirror already
    covers**. The real-audio operating point of the MIRRORED route
    is reachable through the existing knobs; the CMFB analysis
    filter stays unmirrored and unreached (its init state is now
    captured for completeness). Next: capture the full operating-
    point state (the COMP=480 dumps — band geometry, the mask
    cascade, cwbuf/N=960 accounting with the io[4] overshoot the
    fake io[8] hides), upgrade the mirror witness to it, then the
    packetization mapping.

23. **The operating-point Process-input capture — the witness
    ground truth (round 20)**. The `C4_DUMP_CWBUF` knob (the 0xc890
    dump window widens to 512 words) + the COMP=480/S24/CW4 stack
    captured all seven Process calls:

    - per frame: ONE pump (n=480 words — io[4] += 8·480 = 0xF00) +
      TWO Process calls; cap = N = pend = 0x1e0 (480), d29dc=0x1e0,
      d29e0=0, cons=0, budget=0xbe20, nmask ([C+0x29f8]) = 8;
      bands=1, comp8=0x14;
    - **the pump reads TWO slots**: the driver plants only the
      current frame's slot, so cwbuf words 20..259 hold the S24 ramp
      `j·0x6100<<6` (stride-2 src = even words) and words 260..499
      read the UNPLANTED next slot (zeros) — an oracle io-model
      artifact, not vendor behaviour (the real producer advances
      io consistently);
    - **FT flips between the frame's two Process calls** (f0:
      0x11 then 0x10) — the mode byte is live state, not fixed;
      rsw22f4[0] evolves 0 → 2 → 0x10 → 2 … (the quantize/write-back
      output landing per call);
    - io[0] advances 0x780/frame as before; io[3] = −io[0]; the
      io struct carries the extended fields (io[0x24] = −0x60 = the
      client word4 mapped by aptX3Encode_Create).

    The mirror witness upgrade this enables: the operating-point
    steady test must model n=480 pump words, the two-call frame
    structure with the FT flip, budget 0xbe20, and the write-back
    evolution — the sizes in QuantBufs (cwbuf/ops/wb windows) need a
    review against 480-word frames before the test lands.

24. **The operating-point per-call output structure (round 20, the
    diff method)**. The Z0 probe at 0xc894 is impossible (0xc894
    sits mid-packet with the 0xc890 call — the round-19 packet-head
    quirk), so the per-call output comes from DIFFING consecutive
    0xc890 captures (intra-frame the two calls have no pump between
    them — io[4] constant — so each diff = one Process call's output
    + the tail):

    - **the pump words are INVARIANT across the calls** — no
      write-back into cwbuf[20..] intra-frame at the operating point
      (the baseline's write-back shape does not apply here);
    - the per-call output = **rsw22f4[0] code words** (0 → 2 → 0x10
      → 2 …) + **the record region growing/rotating triples** (one
      (0xf4,8,−1) triple at f0 call 1, two at call 2, three at f1
      call 1, shifted from f1 call 2 on) + **cwbuf-head bookkeeping
      pairs at words [0..7]** — the (0x18,−0x17) / (0x24,−0xb) /
      (0xc,−0x23) patterns, zeroed at frame boundaries;
    - hits 5→6→7 diff ZERO — the slot pattern repeats, the pump
      rewrites identical words (consistent with the point-23
      two-slot read).

    The witness implication: the operating-point steady test asserts
    the rsw/records/cwbuf-head evolution, not the cwbuf write-back —
    a different output contract from the baseline witness, and the
    mirror's Process must be run against the hit-1 input map (the
    ctl21/ctrs/cap/rsw captures) with the hit-2 diff as the expected
    output. The rsw dump window (4 words) may need widening if the
    code region grows past it — the records region dump (rec1b10 nz)
    already shows the growth.

25. **The strategy-mask cascade at the operating point — single
    writer, mirror table validated (round 20)**. The Z2 watchpoint
    on C+0x21e0 (0x46AC8) during the COMP=480 run caught every
    writer: **one pc, 0xc5d0** (the tail region c540-c6a8 the mirror
    already models), seven writes for the seven Process calls:

    | call | written value | FT at entry |
    |---|---|---|
    | f0 call 1 | 0xe | 0x11 |
    | f0 call 2 | **0x1c0** | **0x10** (the only 0x10) |
    | f1-f3 calls | 0xe ×5 | 0x11 |

    — exactly matching the mirror's mode-switch table
    (`0x10 => 0x1c0`, `0x11 => 0xe`) and the post-frame dumps (f0
    flag=0x1c0, f1-f3 flag=0xe). The FT byte's 0x10 visit is a
    frame-0 transition (whatever sets the mode for f0's second call
    does not persist). **The cascade model is validated at the
    operating point** — the witness test needs only the per-call
    input maps (`.scratch/op480_witness_ref.txt`: hit-1 full state +
    cwbuf 512 words) and the hit-2 diff expectations (point 24).

26. **The strategy dispatch table decoded — the R3_FIX worklist
    (round 20)**. The mirror's `run_quant_strategy` covers the TRUK
    family (6/7/8) with real c_mem handlers; the operating point
    fires strategies 1/2/3 (mask 0xe first-match), which are
    ledger-only in the mirror. The vendor dispatch (table @0xf1f0,
    i32 entries relative to the base, cross-checked against the
    mirror's 3/6/7/8 comments) maps:

    | strategy | dispatch stub | handler |
    |---|---|---|
    | 1 | 0x9c74 | `axBlock_R3_FIX` (0x8694) |
    | 2 | 0x9c9c | `axBlock_R3_FIX` (0x8694) |
    | 3 | 0x9cc4 | `axBlock_R3_LPC` (0x8250) |
    | 4/5 | 0x9b20 | LPC chain A |
    | 6/7/8 | 0x9d08/0x9d1c/0x9d40 | TRUK / TRUK_Fix / TRUK_LPC (mirrored) |
    | 9 | 0x9d70 | — |

    The s1/s2 stubs are tail-jumps with the arg map
    `r0=r1=r19, r2=r16, r3=r18, r4=r17, r5=variant` — **the V1/V2
    distinction is the sixth argument (1 vs 2)**, everything else
    shared. Handler addresses: `axBlock_R3_FIX`=0x8694 (~0x48C
    bytes — the decode target), `axBlock_R3_LPC`=0x8250,
    `AxBlockR3Q`=0x7ee8, `axBlockCostQ`=0x8b20, TRUK family
    0x90cc/0x92a0/0x8c24.

    The mirror worklist for the operating point: (a) the r16-r19
    register map at the dispatch (RunQuantStrategy's prologue —
    the TRUK path already maps the same registers for TrukArgs);
    (b) the `axBlock_R3_FIX` decode; (c) wire R3FixV1/V2 with the
    c_mem semantics; then the witness.

    **The ws-staging capture missed its target**: the probe's
    `ENC_DESC[8]/[0xc]` read (0x5e000/0x5e800) are the OUTPUT
    buffers (hit 2's window shows the 0x5555/0xaaaa entropy-coded
    payload — useful confirmation in itself), not the ws staging.
    The real staging pointers are the flow-dump `desc8/descC`
    (0x3a7a0/0x38010 — the workbuf region) from a DIFFERENT
    descriptor; the next capture iteration reads that source.

27. **axBlock_R3_FIX decoded structurally — every primitive is
    ALREADY mirrored (round 20)**. The function (0x8694, 291
    packets) is ORCHESTRATION, not a new kernel. Its call graph:

    ```text
    axBlock_R3_FIX(C, C, ws_staging, wb_mem, band, variant):
      record[variant] fields (C+0x1b60/64/68 + variant·0xd4 — the
        (0xf4, 8, −1) triples) → writes at r16+0x26c8/cc/d0
      20-word copy: sample row → ws+0x4f38 (the WsSlot::C commit
        region — workbuf+0x4f38, the [C+0x2a20] pointer + 0x4f38)
      axFixPredictor_findBestPredictor
      AxR3Quantizer_Setup
      memcpy
      AxBlockR3Q            ← run_block_r3q (blockr3q.rs) — MIRRORED
      divsi3 ×4 (the scaling chain)
      AxR3Quantizer_DeltaWarmup / DeltaUpdate
        ← R3Quantizer::{delta_warmup, delta_update} — MIRRORED
      AxBlockR3Q (second)   ← MIRRORED
    ```

    And `find_best_predictor` / `find_best_predictor_costs`
    (trukfix.rs) already mirror the predictor search. **The missing
    piece is purely the wiring** — an `ax_block_r3_fix` in the
    mirror composing the existing primitives in this order, with
    the variant-indexed record read and the 20-word row→ws+0x4f38
    copy. The witness path is now fully defined: wire R3FixV1/V2
    (the r5=variant sixth argument), re-capture the ws staging
    (desc8/descC source), then `steady_op480_witness`.

    The argument map, pinned from the dispatch stubs + the RQS
    prologue + the C08Run call sites: RQS(r0=wb_mem-side, r1=C,
    r2=desc[8]/[0xc] ws staging, r3=strategy, r4=band) with
    r16=r2, r17=r4, r18=r0, r19=r1 inside; the s1/s2 stubs tail-jump
    `axBlock_R3_FIX(r0=r19=C, r1=r19, r2=r16=ws, r3=r18, r4=r17=band,
    r5=variant)`.

28. **The R3_FIX wiring recipe — TRUK_Fix is the 1:1 skeleton
    (round 20)**. The full phase decode of `axBlock_R3_FIX`
    (0x8694) plus the mirror-signature survey land the wiring as an
    ADAPTATION of the already-wired `ax_block_truk_fix`
    (trukfix.rs, 1643 lines), whose structure matches phase for
    phase:

    | axBlock_R3_FIX phase | TRUK_Fix counterpart | mirror primitive |
    |---|---|---|
    | record[variant] fields (C+0x1b60/64/68 + variant·0xd4) → ws+0x26c8/cc/d0; 20-word row copy → wb+0x4f38 | "92d0-9308: copy 20 descriptor words to wb+0x4f38" | the same copy loop |
    | best = findBestPredictor, clamp ≥1 → ws[0x10] | "931c-933c: select predictor" (WS_MODE_OFF) | `find_best_predictor` |
    | Quantizer_Setup (stack ctx); predictor table lookup (pred−1 ≤ 3) | (TRUK_Fix's quantizer ctx) | `R3Quantizer::new` |
    | C+0x21b8 bit(variant) CLEAR → 60B memcpy → ws+0x26c8; ws[0x2038] \|= 1<<variant; clamp/shift table → ws[0x26cc]; 4×divsi3 → ws+0x26d4..e0; mpyi accumulator cascade | "9348-945c: gain-scaling gate" (mask&bit → ws[0x2038] \|= bit → max_abs/gain_shift) | the same scaling shape |
    | C+0x21b8 bit SET → DeltaWarmup (C+0x21c8) / DeltaUpdate (C+0x21c4) | (TRUK_Fix's delta path) | `delta_warmup` / `delta_update` |
    | cost/valid zeroing (ws+0x14..0x24) → second AxBlockR3Q | (the second R3Q call) | `run_block_r3q` |
    | tail: code row (ws+0x1030) chunked ≤64-word OR/XOR reduce → bit-length → small code vs ws[0x2684] max → flags | — (R3_FIX-specific) | new: the reduction loop |

    The R3_FIX deltas over TRUK_Fix: the variant-indexed record read
    (TRUK_Fix indexes by band), the delta-branch precedence
    (21b8 bit first), the divsi3×4 scaling chain into ws+0x26d4..e0
    with the mpyi accumulator cascade, and the code-row tail
    reduction. Mirror signatures confirmed:
    `run_block_r3q(quant, state, stats, hist, coef, samples, codes,
    recons, order, scratch)`, `find_best_predictor(c, sample_row,
    stride_bytes, n, wb)`, `R3Quantizer::new(tables, bits)` /
    `delta_warmup(&self, delta, sample)` / `delta_update(&mut self,
    ctx8)`.

    The wiring module (`r3fix.rs`, ~500 lines adapted from
    trukfix.rs) is the next build; the witness then needs the ws
    staging capture from the flow desc8/descC source.

29. **The witness dataset is COMPLETE — the ws staging captured
    from the right source (round 20)**. The point-26 miss resolves:
    the flow dump's `desc8/descC` are **[0x38008]/[0x3800C]** — the
    workbuf-head desc words the C08Run a144/a14c rewrite (NOT
    ENC_DESC[8]/[0xc], which are the output buffers). The probe's ws
    windows now read that source; the COMP=480 capture
    (`.scratch/op480_ws2.log`) lands the operating-point ws state:

    - **hit1 (f0 call1 INPUT)**: ws+0x0 carries the quantiser state
      (L/scale/history: `1, 0x075ba7c8, 0x1fffffff, 0x3fff8000 (≈Q0.5),
      0x013d952f, 0x17b (379), 0x254 (596)`); the code row (ws+0x1030)
      reads `[0, 1×7]`; the template region (ws+0x2030) carries the
      `0xff`/`2` markers; ws+0x27e0 holds the recon row (the ascending
      ramp values).
    - **hit2 (f0 call2 = call1's OUTPUT)**: the state words transition
      to the small values (`1, 0x2c, 0x19, 0x3fff8000`), the code row
      becomes `[0, 0xc2×7]` (0xc2 = ramp sample 2 — the quantised
      codes), the recon rows shift to the pump-word scale
      (`0x5af000…` / `0x1840000…` = the S24 ramp <<6), and wsB+0x27e0
      carries the pumped row copy.

    With point 28's recipe, the mirror inputs (`.scratch/
    op480_witness_ref.txt`), the expected outputs (the hit-2 diff +
    this capture) and the cascade validation (point 25), the
    `steady_op480_witness` build has every ground truth it needs —
    the remaining work is the `r3fix.rs` wiring module and the test
    itself.

30. **The packetization stage lands — and the FT=0x11 drive gap is
    named (round 21)**. `packetize.rs` (`Op480Packetizer`) chains the
    vendor-verified framing primitives at the operating-point geometry
    (data 0x780 / enc 0x800, the two-drive per-frame structure with
    the Begain carry, wo syncs, Wr2Pkt drains and the park): the
    structural tests run n=480 end-to-end (non-degenerate packet,
    0x81/0x80 markers, determinism) — the degenerate
    `SteadyFrameEncoder`'s 32/64-byte windows are left behind.

    The test initially failed with `Drive(WriterBitAllocationUnsupported)`
    at ft=0x11 — the decode lands the missing piece: the drive's b408
    branch (`FT = memb(comp+0x12a5)`) routes **FT=0x11 to
    `AxPackerCfg04_WriterBitAllocation` (0x73d4)** — the unmirrored
    packer. This does NOT contradict point 22: that correction was
    about the ComprRun 0xc768 mode check (`FT & ~1 == 0x10` holds for
    0x11 → the GRice pump route), while b40c is a SUB-branch inside
    the drive. The operating-point frame therefore splits:

    - **call 2 (FT=0x10)**: the mirrored GRice FieldWrite path — the
      packetizer runs it today;
    - **call 1 (FT=0x11)**: WriterBitAllocation — whose live chain the
      session-7 captures already located (0x73d4 → GolombRiceEncode
      0x7400 on the composer[4]==1 path → BitWr_Write; the ring-writer
      watchpoint caught its tail call at 0x74b0). Mirroring it is the
      next decode target for the byte-exact packet.

    Remaining byte-exactness gaps (all flagged in the module): the
    real nu_dq tables (the codes), the commit-block staging (the
    wb_src flow) and the op-route Begain/Wr2Pkt parameter capture.

31. **WriterBitAllocation mirrored — the FT=0x11 drive gap closes
    (round 22, the static decode completed)**. `wbitalloc.rs` mirrors
    `AxPackerCfg04_WriterBitAllocation` (0x73d4) from the full
    disassembly; the decode resolves every open question point 30
    left:

    - **the branch source is `C[4]`** (the ledger's "composer[4]" —
      SetCfg collapses modes 0x10/0x11 to bands=1): `bands == 1` →
      path A; odd > 1 → path B (the multi-band packer loop
      0x7420-0x74cc — unmirrored, never reached at the operating
      point); 0 or even → **inactive, no writes** (the 0x7428 tstbit
      / 0x7434 cmp.gt exits);
    - **path A is two emits**: `GolombRiceEncode(out=stack, in=
      [C+0x22f4], k=2, r3=1)` — the k=2/r3=1 are the `combine(#0x1,
      #0x2)` register setup at 0x73e8 (r3 survives to the call; both
      vendor call sites pass r3=1) — then the four output words go
      out as two `BitWr_Write(handleA, value, width)` pairs. The
      encode is ALREADY mirrored: `rice::encode_words` is the full
      `AxHist_GolombRiceEncode` (0xcdc0) mirror, escapes included —
      the disassembly re-confirms it word for word (out = [1, q+1,
      (r<<1)|sign, k+1]);
    - **the emit chain**: the vendor reaches BitWr_Write through the
      r1 function-pointer chain (ComprRun → Huff/WBA → `callr r16`
      with r0 = handleA = C+0x2280 — the GRice_C10 b3e8/b448
      argument); the mirror replaces the indirection with the direct
      apply. The ledger's ring-writer capture (WBA's tail call,
      `A.wp=+1`) pins the semantics, not the pointer;
    - **the operating-point arithmetic checks out**: FT[0] = 0x11 →
      q = 17>>2 = 4, r = 1 → (1,5)+(2,3) = **8 bits = one byte** —
      the session-7 "a couple of bytes" capture, exactly.

    Integration: `GriceC10DriveInputs.bands` (the path selector) and
    the drive's FT=0x11 branch now run the mirror + the two applys
    (the odd multi-band path keeps the classified error); the
    packetizer's drives take per-call `fts`/`fields` — the
    structural test runs the real operating-point shape (call 1 =
    0x11 → WBA, call 2 = 0x10 → field write). 179 tests green.

32. **The op-route Begain capture — the cross-frame carry is real and
    small (round 23)**. The `wr2pkt_probe` run at the Begain ENTRY
    (0x6f30 — the function head is a packet head, so Z0 fires; the
    call sites 0x407c/0x4530 are mid-packet and would not) under the
    COMP=480/S24/CW4 stack lands four real hits (r31=0x4540 — ALL
    from the 0x4530 site; the 0x407c site never fires: its
    `memb(r24) != 0` gate skips it) — ONE Begain per frame, matching
    the packetizer's structure. The captured parameters:

    - **gate=1** (framer[2]) and **c29fc: f0=0 → f1+=1** — the
      bookkeeping path both ways (the packet path needs gate != 1;
      the earlier "bookkeeping drops the payload" reading was WRONG —
      the `buf_move_with_limit` move is UNCONDITIONAL, the branch
      only affects the flush + bookkeeping; the round-22 BegainLong
      was the missing Wr2Pkt#2 handle sync, already fixed);
    - **h29c8=0x1e0, type=0, ft=0x11** at the Begain — the
      packetizer's provisional values confirm;
    - **the cross-frame residue is real and SMALL**: f1/f2 carry the
      steady {acc=0x54, bitpos=1} — a 7-bit tail, so the next
      Begain takes the OVERLAP route (unread ≠ 0), NOT the
      buffer-management path (unread >> 3 = 0 ≱ the gate); f3 resets
      fresh (acc=0/bitpos=8) — a periodic re-sync;
    - the composer offsets/read/write sit at the clean entry at every
      Begain (the bookkeeping's ro==wo zeroing) — the park's offset
      reset was right; the acc/bitpos zeroing was WRONG.

    The mirror correction: `park_between_frames` now CARRIES the
    acc/bitpos residue (the stitch byte the next Begain's overlap
    route consumes); `park_resync` forces the f3-style fresh reset.
    The gate/c29fc values land in the packetizer inputs + the
    session (c29fc per the frame ledger). The exact residue VALUE
    ({0x54, 1}) is the vendor payload's tail — the mirror's own
    residue follows from its own drives until the real tables land.

    **The Wr2Pkt entry capture (0x6cec, same run stack)** completes
    the pair — seven real hits across TWO call sites: 0x45b0
    (r31=0x45bc, the Begain-pair block) and 0x4798 (r31=0x479c, the
    per-half block). f0 fires BOTH (0x45b0 at ft=0x11, then 0x4798
    at ft=0x10 — the flip lands before the second half's Wr2Pkt),
    matching the packetizer's two-drive/two-Wr2Pkt structure. The
    payload is real: the data region carries the Rice-pattern words
    (0x55aa5455/0x92244992 family), the composer write_off runs
    0x86→0x181 (134→385 B pending) and the framer write_off grows
    2→0x88/0x89 per frame. **c29fc = 1 ALWAYS at the Wr2Pkt points**
    (Process sets flag29fc before them; the Begain-time f0=0 is the
    pre-Process initial state, not a Wr2Pkt input) — the session's
    per-frame rule reverts to the constant. The {acc=0x54, bitpos=1}
    residue re-appears at the f0 second-half Wr2Pkt — the same
    steady tail the Begain entries carry.

33. **The quantiser tables are extracted — the symbol table was the
    whole key (round 23)**. The v3 `.so` carries FULL SYMBOL NAMES for
    every quantiser array (`llvm-readelf -s`): `nu_logTable` (32 u32
    Q22), `nu_q{2..9}incr16` (the delta-log increments,
    `2^(B-1)+1` signed i16, leading 0) and `nu_dq{2..9}bit16` (the
    decision levels). The QEMU slot-dump run (the Setup jump-table's
    pointer table at 0x101b4-c — file-relocated-zero, runtime-resolved)
    cross-confirms: the slots land on `nu_q2incr16`/`nu_dq9bit16`/
    `nu_q9incr16`/`nu_dq3bit16`, and the rodata layout is contiguous
    (the log table at 0xdb10 ends exactly where the incr tables begin
    at 0xdb90).

    **The format discovery**: `nu_dq{B}bit16` is stored as i16 PAIRS
    that reinterpreted as i32-LE are the quantiser's decision levels —
    the i32 view is monotone with `dq[0] == -dq[1]` and exactly
    `2^(B-1)+1` entries, for every B=2..9 (verified: B=9 → 257 i32,
    first4 = -311808, 311808, 935424, 1559040). That IS the mirror's
    `QuantTables.dq` contract. `nu_logTable`'s geometric ratio
    (~1.022 ≈ 2^(1/32), Q22 seed 2^22) matches the
    `nu_logTable[(L>>3)&0x1f]` scale ladder exactly.

    The tooling: `tools/extract_tables/extract_tables.py` (symbol
    cross-check against the live ELF + the format assertions + the
    gitignored `.scratch/tables/` output) and the gated
    `aptx-pwcodec/tests/extracted_tables.rs` (a fresh clone skips it;
    with the extraction present it re-asserts the contract for
    B=2..9, builds the B=9 quantiser and smoke-runs it). The tables
    themselves stay caller-injected per the repo rule — the byte-exact
    witness alignment (the codes feeding the packetize chain) is the
    next item, now unblocked.

    **The first real-table witness run — and the gap it names (the
    state seed)**. `steady_op480_witness_real_tables` (gated on the
    extraction) drives the hit-1 input stack through the full Process
    with the extracted B=9 tables. The structural invariants hold
    (the run completes, the code-row head zero, non-zero codes), and
    the codes print for the comparison — but they do NOT match the
    vendor's hit-2 wsB+0x1030 row yet: the mirror produces small
    oscillating values (`[0, 85, 140, -147, -96, -24, 61, 128]`)
    where the vendor shows the 0xc2-saturated pattern with the
    0xc20 = 0xc2<<4 stride (`[0, 194, 3104, 0, 3104, 0, 3104, 0]`).
    The divergence traces to the **quantiser state seed**: the witness
    seeds the state from the record triple (l=244, scale=8 via Phase
    0a), while the vendor's call-1 R3Q runs on the CARRIED state (the
    hit-1 ws+0x0 words: `0x075ba7c8 / 0x1fffffff / 0x3fff8000 /
    0x013d952f / 0x17b / 0x254`). The reconciliation — tracing the
    vendor's quantiser ctx at the call-1 R3Q entry (a QEMU capture at
    the R3Q call, or the deeper static decode of the ctx hand-off) —
    is the next item; the vendor-equality assertion returns with it.

    **The Run-entry capture — bits=2, per-sample, and the
    strategy-split hypothesis (round 23)**. The 0x63d0
    (`AxR3Quantizer_Run` entry, called from AxBlockR3Q's 0x804c —
    r31=0x805c confirms the R3Q path) capture under the COMP=480
    stack lands 16 entries, ALL with **r2 = 2** — the vendor's f0
    strategy-1 quantiser runs at bit width 2, not the 9 the mirror
    witness assumed. The full context decodes self-consistently at
    B=2:

    - the ctx struct (r1 = 0x2fdd8): `[0xdfc8, 0xdb90, -25, 0x16ff,
      0, 0, 3, 2]` — the **nu_dq2bit16 / nu_q2incr16 pointers**,
      **ctx8 = -25 = 2-27** and **max_l = 0x16ff = (23<<8)-1 =
      ((25-2)<<8)-1** — every field lands on the B=2 derivation;
    - **Run is per-SAMPLE**: the working struct (r3 = 0x2fd84) carries
      the current residual at [0] — the 16 hits walk the ramp
      (0, 0x308000, 0x610000, ... = ramp[0..15]) — and [6] = 0x1e0
      (N);
    - the state struct (r0 = 0x3a708) seeds `[0xf4, 8, -25]` — the
      record triple's f0/f1 PLUS ctx8 — and the L integrator evolves
      per sample (244 → 210 → 345 → 479 → 613 → ...). The mirror's
      record-triple seed is RIGHT; the bit width is WRONG.

    **The strategy-split hypothesis — REFUTED by the R3Q-entry
    capture**: the 0x7ee8 (`AxBlockR3Q` entry) capture lands 16
    blocks (4 frames) with **`[r1+0x20] = 2` on EVERY one** — the
    operating-point quantiser is uniformly **B=2**, all frames, both
    call sites (the r31 alternation 0x89e8×2 + 0x854c×1 per frame:
    two R3_FIX blocks + one LPC block). The r1 struct head
    `[0, 0xdfc8, 0xdb90, -25]` = the nu_dq2bit16/nu_q2incr16
    pointers + ctx8, with the bits at +0x20 (the Run's r2 source,
    set at 0x8044). The 0xc2 = 194 in the vendor's wsB+0x1030 is
    therefore NOT a B=9 dq index from a strategy-2 pass — the
    ws+0x1030 row does not hold raw R3Q codes in the mirror's
    semantic space (a transform/scaling, or a different region's
    semantics, sits between the quantiser output and the code row).

    **The B=2 witness run**: `steady_op480_witness_real_tables`
    switched to the B=2 tables (nu_dq2bit16 / nu_q2incr16 + the
    shared log table) — the codes come out B=2-consistent
    (`[0, 1, 1, -2, -1, -1, 0, 1]`, small signed values where the
    B=9 run gave `[0, 85, 140, -147, ...]`). The remaining gap is
    precisely the **code-row semantics**: what the vendor writes into
    ws+0x1030 (the 194/3104 pattern) versus the raw quantiser codes —
    the transform (scaling, re-encoding, or the write-back staging)
    is the next decode, and the vendor-equality assertion returns
    with it.

    **The code-row decode narrows (round 23, in progress)**:

    - `AxBlockR3Q` stores the Run result RAW into the code row:
      `r27 = r16 + 0x1030` (0x7f54, +4/sample at 0x7f64) and
      `memw(r27) = r0` at 0x806c — no transform at the store. Run's
      return is `r19 = xor(r2, r3)` (0x64ec/0x6558) — the small
      signed index the mirror's `run()` reproduces. So the vendor's
      Run returns SMALL codes, and the ws+0x1030 capture's 194/3104
      is NOT the raw Run result — something between the R3Q block
      and the call-2 entry rewrites the row (the write-back staging,
      or a later pass).
    - **194 = 0x308000 >> 14** — the ws+0x1030 values are the RAMP
      shifted, i.e. recon/scaled-residual-shaped, not quantiser
      indices. The mirror's `recons` (334M-scale) and `codes`
      (small) both diverge from 194 — the comparison target itself
      needs the block-boundary capture (the R3Q-entry ws+0x1030 dump
      in flight: block 1's codes are visible at block 2's entry).
    - **The validation gap**: `vendor_r3_b2_matches` /
      `vendor_r3_sweep_matches` validate `run()` on SYNTHETIC tables
      (dq = ±2^24-scale, residual 5000, scale 2^20) — the operating
      point's regime (the real nu_dq2bit16 at dq = ±24.5M/114M, the
      huge ramp residual, the state-derived scale) is UNVALIDATED.
      The run() mirror may diverge there even though the unit tests
      pass.
    - **The block-count finding**: the R3Q-entry capture's clean
      period-3 (0x89e8×2 + 0x854c×1 per frame) says strategy 2
      (R3FixV2) does NOT call R3Q at the operating point — the
      mirror's strategy-2 R3Q runs are extra and pollute the shared
      codes staging (the mirror's final codes = strategy 2's, which
      the vendor never produces via R3Q). The mirror's R3FixV2 needs
      the vendor's actual strategy-2 path (delta, or no-R3Q) before
      the codes comparison is even well-posed.

    **The block-boundary capture settles the code row (round 23)**:
    dumping wsA/wsB+0x1030 at EVERY R3Q entry (16 blocks) shows

    - **the R3Q blocks write SMALL codes**: at the LPC block's entry
      (after the two R3_FIX blocks) wsA+0x1030 = `[0, 1×7]` — the
      mirror's code SCALE is right (small B=2 indices), and the
      194/3104 of the call-2-entry capture is a POST-R3Q
      transform (the write-back staging maps code 1 → 194 =
      0x308000>>14 — a code-to-symbol mapping, not the quantiser
      output);
    - **wsB+0x1030 stays ZERO at every R3Q entry** — strategy 2
      never writes the code row via R3Q (the block-count finding,
      confirmed from the other side);
    - **the residual divergence is the run() scale/sign in the op
      regime**: the vendor saturates to `[0, 1×7]` (all-positive,
      code 1) where the mirror oscillates `[0, 1, 1, -2, -1, -1,
      0, 1]` (negative codes on a positive ramp — the sign handling
      or the state-derived scale diverges). The unit validations
      (synthetic tables, residual 5000, fixed scale 2^20) never
      covered this regime.

    The reconciliation path is now concrete: (1) the mirror's
    R3FixV2 skips the R3Q runs (match the vendor's strategy-2
    path); (2) the codes comparison targets the R3Q row `[0, 1×7]`
    (not the post-writeback 194); (3) the run() scale/sign in the
    real-table + large-residual regime is the last divergence to
    close (a vendor Run-output capture at the op regime, or the
    state-evolution decode).

    **The isolated run() validation CLOSES the quantiser question
    (round 23)**: `vendor_r3_op_regime_b2_matches` runs the mirror's
    `run()` on the B=2 REAL tables + the ramp residual + the (244, 8)
    seed — the exact operating-point regime — and reproduces the
    vendor's `[0, 1×7]` codes AND the l-integrator evolution
    (210/345/479/613/746/879/1011/1142) word for word against the Run
    entry capture. **The run() mirror is CORRECT in the op regime** —
    the synthetic-table unit validations simply never covered it.

    The witness's remaining divergence is therefore NOT the
    quantiser but the **phase-4 state source**: the witness's
    wsA+0x1030 (`[0, 1, 1, -2, -1, -1, 0, 1]`) is the PHASE-4 second
    R3Q's output. The decisive experiment (the same test) pins the
    two pure scenarios: the FRESH state (244, 8) yields `[0, 1×7]`
    (the vendor's row), and the FULLY-evolved state (480 ramp samples)
    saturates to `[0×8]`. The witness's output matches NEITHER — its
    phase-4 second R3Q state is PARTIALLY evolved / re-seeded, a
    `run_block_r3q` state-handling question distinct from the
    (verified correct) `run()` mirror. Decoding the phase-4 state
    source (the 0x89e8 call site's state argument) is the last piece.

    **PHASE-4 RESOLVED — the delta path + two witness bugs (round
    23, the byte-exact code row)**. The resolution was twofold:

    - **The op point takes the DELTA path**: the four `AxBlockR3Q`
      call sites are 0x8404/0x8544 (LPC), 0x8864 (the phase-3 FIRST
      R3Q) and 0x89e0 (the phase-4 second R3Q). The block-count
      capture shows r31=0x89e8 ×2 + 0x854c ×1 per frame and **never
      r31=0x8868** — the phase-3 first R3Q NEVER fires. The op point's
      C+0x21b8 bits 1,2 are SET → strategies 1/2 take the delta path
      (skip the first R3Q), and the phase-4 second R3Q runs on the
      FRESH phase-0a state (244, 8) → `[0, 1×7]`.
    - **Two witness bugs**: (1) the ramp constant `0x3080_0000 >> 6
      << 6` evaluated to **0x30800000 — 256× too large** (a nibble
      transposition of the vendor's 0x308000 stride); (2) the witness
      set C+0x21b8=0 (the clear path), exercising the wrong branch.

    With the corrected ramp (0x308000) + the delta path (0x21b8=0x6),
    `steady_op480_witness_real_tables` reproduces the vendor's
    `[0, 1×7]` code row **byte-exact** — the vendor-equality assertion
    is RESTORED. The earlier "matches neither pure scenario" reading
    was an artifact of the 256× ramp + the clear path.

    **The device self-test passes (the Android milestone)**: on the
    real Pixel 7 Pro (cheetah), `selftest-device.sh` → `SELFTEST_PASS`
    — the degenerate 16-byte vendor packet (`00810004…9280`,
    byte-exact) AND the op480 real-frame path (`caps=0x7`, the
    session480 surface, an 848-byte multi-band packet). The script
    fixes along the way: the `op480ok` boolean/int type error, and
    the javac selection (the PATH javac was JDK 27 → class major
    version 71, rejected by the build-tools d8; the script now uses
    `$JAVA_HOME/bin/javac --release 11`).

    **The product front aligns to the verified op point (round 24)**:
    `Op480Front::new` still carried the FIRST witness run's stale
    assumptions — `R3Quantizer::new(tables, 9)` (B=9) and `C+0x21b8 = 0`
    (the clear path) — while the witness (point 33) had settled on the
    uniform **B=2** width (the Run-entry capture: `[r1+0x20] = 2` on
    every R3Q block) and the **delta path** (`0x21b8 = 0x6`, the
    phase-3 first R3Q never fires). The front now matches the witness
    (B=2 + `0x21b8 = 0x6`); the structural chain tests stay green.

    **The cross-validation harness localises the payload gap (round
    24)**: `aptx-pwcodec/tests/op480_crossval.rs` drives the full
    product chain (front → packetizer) over the QEMU oracle's exact
    input shape — the ring `word[j] = j·0x6100` whose stride-2 `<<6`
    pump lands the witness's `i·0x308000` sample row — with the
    extracted real B=2 tables. It proves the tables flow end to end
    (the front builds the B=2 quantiser; the chain emits a
    non-degenerate, marker-terminated, deterministic packet) AND pins
    the remaining divergence: the code-matrix head is `[0x11 × 8]` —
    the front's PROVISIONAL `wb_src` pattern — not the quantiser's
    codes. The write-back (`wb_dst[dst] = wb_src[i]`, process.rs
    a40c-a440) copies the **workbuf source**, and the vendor stages
    that source through the commit-block flow (the cwbuf-head pairs)
    — the mirror's `wb_src` is still the caller-provided stand-in. So
    the packet PAYLOAD byte-exactness is gated on the commit-block
    `wb_src` staging (the cwbuf-head-pair capture), distinct from the
    (now-aligned) quantiser width/path.

    **The payload divergence localises to the code matrix (round 24
    cont.)**: the packetiser encodes the code matrix at `C+0x60` (the
    pump dst, OVERWRITTEN in place by the write-back). The `wr2pkt`
    capture reads that row (`cm = memread(C+0x60)`,
    `.scratch/op480_wr2pkt.log`): the operating point's code matrix is
    **`[0x1 × 8]` for most drives** (the ramp input saturates the B=2
    quantiser to a uniform code) and **`[0xc2 × 8]` for the
    `c21b4 = 9` drive** (the code-to-symbol step, `0xc2 = 0x308000 >>
    14`). The mirror's write-back copies the provisional `wb_src`
    stand-in, so its code-matrix head is `[0x11 × 8]`. TWO distinct
    gaps block the payload: **(A)** the commit-block staging — the
    vendor stages the write-back source through the `0x2790`-stride
    slot pair (workbuf+0x10 / workbuf+0x27a0, the cwbuf-head pairs);
    the mirror's `resolve_slot` does NOT model those regions ("no
    fixture exercises them"), so `wb_src` stays the stand-in;
    **(B)** the quantiser state seed — the vendor's code matrix
    (`[1 × 8]`) is the quantiser on the CARRIED state, while the R3Q
    witness's `[0, 1×7]` is on the fresh `(244, 8)` record seed. Both
    are QEMU-capture RE items (the oracle runs on itx).

    **Round 24 cont. — the two-pass quantize structure + the pred
    array (the payload mechanism, mostly decoded)**. The capture round
    (local QEMU, the `wr2pkt_probe` multi-breakpoint form — note the
    loop-tail skip-dance must run on EVERY hit or the guest re-stops
    at the same entry):

    - **The C08Run commit block (a2a0) AND the code write-back
      (a40c-a440) are BOTH DEAD at the op point** — a single-Z0 run
      at 0xa410 completes with no stop (the multi-Z0 form is
      unreliable: the prologue landmarks never fired in a 5-Z0 run
      whose flow provably passed them). The mirror's a40c-style
      `wb_src → wb_dst` write-back never executes vendor-side; the
      `[0x11 × 8]` code-matrix head was the mirror's own
      mis-attribution.
    - **The code-matrix law**: the drives consume `C+0x60` =
      `wsA+0x1030` row **[12..491]** — 480/480 words, zero
      mismatches, every capture (`.scratch/op480_wide.log`). The row
      = [12-word prefix][480 code words][20 zero padding]; the row
      tail alternates `[0, -1]` (signed codes — `run()` returns
      `(idx+adj) ^ sign_mask`, so -1 is a legal code).
    - **The quantiser runs TWO passes per frame**: pass 1 (state
      struct 0x3a708, input = the EXACT ramp `i·0x308000`) and
      pass 2 (state struct `wsA+0x26c8` — the record region, seed
      again (244, 8), input = **ramp − pred**), separated by 10 dummy
      runs (state (0,1), sample 0). The `pred` array lives at
      `wsA+0x30` (0x17b, 0x254, 0x407, 0x693, 0xad2, 0x10c4, 0x1942,
      0x25ff, … — present at the frame-0 Process entry, matching the
      pass-2 input deltas exactly).
    - **The row at the C08Run return = pass 2's codes**: they agree
      with pass 1's (l-trajectory-derived) codes through word 34 —
      the saturation region (the tiny early scales make every
      decision code 1) — and diverge at word 35, where the grown
      scale makes the decision residual-sensitive and the pred
      subtraction flips it (`row[35..37] = [0, 0, -1]` vs pass 1's
      `[1, 1, 1]`). The mirror witness's row matches the vendor's
      through word 34 for the same reason.
    - **The state math is fully aligned**: the mirror's scale formula
      (`log_table[(l>>3)&31] >> (24-B-(l>>8))`) reproduces the
      vendor's captured scale for 39/39 trajectory points, and the l
      evolution matches the witness's verified
      210/345/479/.../1142 word for word.

    **The pred array DECODED — `pred[k] = Σ_{i<k} recon1[i]`** (the
    cumulative sum of pass 1's reconstructions): the mirror's witness
    `recons[0..8]` = [0x17b, 0xd9, 0x1b3, 0x28c, 0x43f, 0x5f2, 0x87e,
    0xcbd, …]; the cumsum = [0x17b, 0x254, 0x407, 0x693, 0xad2,
    0x10c4, 0x1942, 0x25ff, …] = the `wsA+0x30` array = the exact
    pass-2 input deltas vs the ramp (8/8 word-for-word). So the full
    per-frame mechanism:

    ```text
    pass 1: quantise the ramp (state 0x3a708, seed (244,8))
            → codes1 + recon1
    staging: pred[k] = cumsum(recon1)[k]  →  wsA+0x30
    pass 2: quantise (ramp − pred) (state wsA+0x26c8 — the record
            region)  →  codes2  →  wsA+0x1030 row[12..491]
    drives:  cm = C+0x60 = row[12..491] = codes2
    ```

    The codes2 tail ends in 12 zeros (cm[468..479] = 0 — the grown
    pred drives the late-pass-2 input below every threshold), and the
    row carries a 12-word prefix (row[0..11] = [0, codes2[0..10]] —
    the sentinel + a leading echo) + 20 zero pad words.

    **The remaining payload frontier** (now fully characterised):
    model the two-pass structure in `Op480Front` (pass 1 → recon →
    cumsum → pred; pass 2 on ramp−pred → codes2) with the record-
    region state for pass 2, and point `code_matrices` at codes2.
    The 10 dummy runs between the passes (state (0,1), sample 0) and
    the exact staging writer's timing (the array pre-exists the
    frame-0 Process entry — the setup phase or an earlier pass writes
    it) are the residual unknowns; neither changes the dataflow law.

## Round 25 — the pred law is an INTEGRATOR FEEDBACK loop (not a
## cumsum), the zero-input artifact, and codes2 closed 480/480

**The cumsum model was a coincidence window.** Round 24's
`pred[k] = Σ_{i<k} recon1[i]` matched the block-1 recons only while
the two quantisations agreed on the dq bracket. The full law
(`.scratch/op480_pass2_deep.log`, hits 513–545 = block-2 samples
32–64) is one feedback loop — block 2's Run calls, its own state and
its own codes:

    pred[0] = 0;  state = the record seed (0xf4, 8);
    x[k]    = input[k] − pred[k];
    (code2[k], recon[k]) = Run(state, x[k]);   // state evolves
    pred[k+1] = pred[k] + recon[k];

`codes2` = this loop's codes (one Run call yields both the code and
the pred increment). Verification under the decoded law: the state
trajectory (l, scale), the residuals AND the codes all match the
capture — 12/12 samples, 10/10 codes including the −1 at word 37
(negative residual → negative recon, *impossible* under any
cumsum-of-positive-recons model) and the 0s at 35/36. The state
seeds identically to block 1 ((0xf4, 8) — the record region, never
clobbered in C memory by the dispatch epilogue) and its l-trajectory
tracks block 1's through the shared code history, diverging exactly
where the codes first differ (k=35: residual 6.47M → idx=0 → code 0
vs ramp → idx=1 → code 1 → l 4421 vs 4590 at k=36).

**The zero-input artifact.** The full-row comparison first diverged
at word 240 — and `x_vendor[240] = −761,268,584 = −pred[240]`
*exactly* (`.scratch/op480_240.log`, hits 716–780): the vendor's
input from 240 on is **zero**. Mechanism (c4_probe's `pcm_q`
generation): each ring slot is 480 ramp words (`word[j] = j·0x6100`,
`r6` reset per slot; the cursor advances `ENC_FRAME_BYTES//4` = 480
words per frame), while the pump reads 960 words (the stride-2 S24
L-channel read). At frame-0 encode time the next slot is not yet
written → samples 240..479 read zeros. The captured row is therefore

    codes2 = fb( ramp[0..240) ++ 0×240 )   — 480/480, zero mismatches

(the −2 run at 240–250 + the alternating −1/0 tail fall straight out
of the negative-residual feedback). A continuous-ramp ring fixture
diverges at 240 — the crossval fixture now mirrors the probe's ring.

**The cm 12-shift, verified:** `cm[j] = row[j+12]` for j+12 < 480,
else 0 — 480/480 against the capture's own drive line.

**Mirror implementation** (commit after 0523fc7): the dispatch
staging in `quantize_band` IS the feedback loop — a fresh
`QuantState` seeded from the same record words (phase-0a's source),
`pred` accumulated per sample, the residual written back into
`samples` (the second C08Run call re-quantises it with its own
record-seeded, identically evolving state — its codes are the
vendor's codes2). The `pred_staged` once-per-Process flag stays.

**State of the payload:** codes2 480/480 + cm 480/480 vs the
capture. The remaining frontier is the packet side: the drive/WBA
consumption of the shifted cm, the 0xc2 TRUK fill on the second
Wr2Pkt, the Rice encoding and the cross-frame carry.

### Round 25b — the packet-side ground truth (captured, not decoded)

The `C4_ENC_LEN` knob (wr2pkt_probe) widens the ENC_OUT head capture
to the full payload; the Run entry (0xc734) fires BEFORE the frame's
Process, so each hit's head is the PREVIOUS frame's post-finalize
ENC_OUT. Frame 0 (hit #2, `.scratch/f0_encout_wide.log`): **136
nonzero bytes** — `00 23 c8 91` header, the Rice body (`92 49 24`
family = the codes2 stream), then a `b6 db 6d b7 dd dd dd dd / ef ba
fa ef … / 77 77 … / bb bb …` transition region. The e2_5 frame-3 OUT
(160 bytes) shows the same structure with TWO Rice bodies — the
round-15z "payload appears twice with a 1-byte shift" roll (the
second copy = the current frame's payload; frame 0 has no previous
frame → single copy). The mirror's frame-0 packet is 274 bytes —
~2× the vendor's 136 — the drive sources diverge structurally: the
mirror feeds the UNSHIFTED codes2 to both drives, while the vendor's
drive#1 consumes the shifted cm (`codes2[12..]++0`, 480/480 verified)
and drive#2 consumes the TRUK fill.

The TRUK fill is now pinned (wide-log hit #2 = the frame-0 C08Run
call#2 return): after call#2, `cm = 0xc2 × 480` and the row becomes
`[0, 0xc2 × 479]` — the process_tail call is the TRUK strategy's
fill, NOT an R3 re-run. Frame 1's call#1 row starts `row[0] = 1`
(vs frame 0's 0) — the cross-frame carry / per-frame seed difference
shows up there.

Round 26's packet-side decode list: (1) the drive#1 source = the
shifted cm (law verified — wire it through `code_matrices`), (2) the
drive#2 source = the 0xc2 TRUK fill (pinned above), (3) the Rice
encoder + Begain/OLA header + Wr2Pkt padding/roll (the 136-vs-274
length gap), (4) the cross-frame carry (frame 1's `row[0] = 1`).

### Round 26a — the 12-shift wires up: the packet body locks 122/136

`code_matrices.call1` is now the shifted matrix (commit c9ad101).
Against the vendor's frame-0 ENC_OUT (hit #2, 136 nonzero bytes) the
mirror's packet differs in **seven bytes**:

* header bytes 2-3 — mirror `c0 a8` vs vendor `c8 91`. (Byte 1 =
  0x81 matches the post-encode target: e2_5's f0 OUT0 =
  0x91c88100; hit #2's 0x23 is the post-roll value — the roll
  rewrites byte 1 only, bytes 2-3 are stable across it.) The field
  tracks the composer acc/bitpos state (f0/f3 share `c8 91`/`c8 90`,
  f1/f2 share `a0 f2`) — the drive's end-state echo.
* the Rice window [10-13] — mirror `86 cb b1 b6` vs vendor `92 49
  25 5d`. The body's first 6 bytes (the 23 leading ones of
  `cm = codes2[12..35]`) match; the window covers the first 0/-1
  symbols' region; bytes [14-135] realign and match — including the
  b6/db/6d transition, the dd run, the ef/f7 region, the 77/bb
  region and the tail.

**The two-cycle structure is confirmed.** The 0xc734 Run-entry trace
(2 hits/frame, r31 = 0x4280/0x46a0) shows the ENC_OUT evolution:
hit #1 = 2B (initial), hit #2 = 136B (frame-0 post-Wr2Pkt#1), and
the FINAL state (hit #8, r31 = 0) = `00 81 c8 90` + **272 bytes** —
byte 1 = 0x81 (the finalized WrPadding marker) and the length matches
the mirror's two-cycle packet (273B: cycle1 [4-135] + cycle2
[136-272], each cycle = Rice body + transition + 77/bb + dd + marker).
So hit #2 is the INTERMEDIATE state (post-Wr2Pkt#1); the vendor's
complete frame packet carries the mirror's "extra" cycle2 — the
drive#2/Wr2Pkt#2 zone. The mirror's cycle2 is currently fed the RAW
codes2 (drive#2 source) — the TRUK fill
(`[0xc2×228, 0xffff4ae2, 0×251]`, wide-log hit #2 — NOT a pure
0xc2×480) is the follow-up, and cycle2's bytes need a vendor capture
past Wr2Pkt#2 (the hit-#8 final state, or a new probe point).

Remaining round-26 items: (a) header bytes 2-3 (the acc/bitpos echo),
(b) the Rice window [10-13] (the 0/-1 transition state — the
GRiceWrite k/length rule is Z1-verified, so the delta is the stream
pre-state or a length field), (c) cycle2's source (the TRUK fill) +
a past-Wr2Pkt#2 vendor capture, (d) the cross-frame carry.

## Usage

    oracle_probe.py smoke <libaptXAdaptiveEnc3.so>
    oracle_probe.py create <so> [tag=<v>]
    oracle_probe.py encode <so>            # 4-frame regression

Experimental harnesses (same directory):

    EXP_WHICH=committed|exp|both python3 tools/qemu-oracle/exp_snap.py
    EXP_NO_SETBUF=1 ...                    # drop driver SetBuf(handleA)
    EXP_PROFM=1 ...                        # arm SetProfileMode (framer[2]=1)
    C4_SETBUF=1 C4_RESTORE=1 C4_PROFILE=0 C4_NFRAMES=4 \
        python3 tools/qemu-oracle/c4_probe.py   # multi-frame probe; profile
    #   0/2 (modes 0x7/0x6) = sane family; 6/7 (0x11/0x10) = frame-1 death
    WP_VALFILTER=1 python3 tools/qemu-oracle/watchpoint_catcher.py ADDR STOPS
    python3 tools/qemu-oracle/trace_run.py # -d nochain,cpu TB trace

Requires: `qemu-system-hexagon` (QEMU 11.2.0 homebrew), `llvm-nm` /
`llvm-objdump` / `llvm-readelf` / `llvm-mc` / `llvm-objcopy` (via
`LLVM_BIN`).
