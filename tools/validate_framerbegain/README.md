# validate_framerbegain — vendor `AxFramerBegain` qemu probe

Stands up a flat Hexagon image around the **user-supplied**
`libaptXAdaptiveEnc3.so` and runs the vendor `AxFramerBegain` (the frame
opener) under `qemu-system-hexagon`.

Two modes:

* **recorder mode** (variants `short` / `long*` / `nonlossless` /
  `nogate`) — the first cut: all eight PLT calls stubbed (real byte
  copies for the memcpys, recorded no-ops / controlled returns for the
  bit-buffer calls). Its header-write pins are still valid; its
  long-path observations are **not** (the stubs leave the bit-buffer
  state inconsistent — see "Root cause" below).
* **real mode** (variants `Rshort` / `Rnonlossless` / `RlongN` /
  `RlongNdM`) — the seven vendor bit-buffer functions
  (`SetBuf 0x760c`, `BitWr_Write 0x7658`, `BitBufferMove 0x7760`,
  `GetUnRead 0x7a00`, `PointerUpdate 0x7be0`, `Flush 0x7bf4`,
  `BufMoveWithLimit 0xd144`) are extracted at run time and placed at
  their original addresses; AxFramerBegain's PLT slots redirect through
  **logging trampolines** that record
  `{op, r0, r1, r2, ret, entry acc/bitpos/wp}` per call and then
  `call` the real function (saving/restoring `r31` around the inner
  call — the trampoline's own `call` clobbers it). The frame buffer is
  driven by the 28-byte source descriptor (`counter` = composer-handle
  write−read; `dM` sets `src_desc[3]`, the buffer-mgmt branch input).

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic. See `tools/validate_blockr3q/README.md` for the shared probe
technique.

## Status — short + overlap-continuation mirrored; buffer-mgmt/zero-fill documented

The short form AND the overlap-continuation route (the in-vivo f2/f3
path) are mirrored as `aptx_r3::framing::framer_begain` and
vendor-verified by the emitted `vendor_framerbegain` test (`emit`
below): 3 short + 3 overlap fixtures byte-exact (the `Rf2` pair
reproduces the captured f2/f3 carry {0x4,2} + stitch bytes) + 2
buffer-management fixtures classified. The bit-buffer primitives are
verified separately by `tools/validate_bitwrwrite` (19-variant
matrix) + `tools/validate_bitbuffermove` (10 variants). The mirror
takes the composer handle as an argument and flushes it internally
(the vendor's `0x6fa8` Flush + `0x6fb0` GetUnRead happen inside
`AxFramerBegain`).

**Pinned by real-mode runs (all byte-exact):**

* **Reservation/snapshot packet quirk**: `framer[0xa0]` = the
  *pre*-increment write pointer (the store shares its packet with
  `r3 = wp+1` and reads the old `r3`), while the `framer+0x78` handle
  snapshot captures the *post*-increment wp (the `handle[0x14]` store
  is same-group with the snapshot call and commits before the callee
  reads). The live handle continues at wp+1 — the frame buffer's first
  byte is reserved; the header starts at `buf[1]`.
* **Short-form preamble**: `bitpos = 5` (`0x70fc`) and
  `acc = 0x20 | ((type_byte << 6) & 0xff)` (`0x7108` — the store
  commits *with* the taken `0x7104` jump; group semantics).
* **Header writes** (gated on `framer[0x2] == 1`): Lossless
  (`clrbit(composer[0x12a5], 0) == 0x10`) → one 9-bit write of
  `composer[0x29c8] >> 3`; otherwise a 1-bit write of 1 + a 9-bit write
  of `composer[0x29c8]` **unshifted** (the `composer[0x29e4]` load at
  `0x71f0` is dead — same-group `r2 = #1` wins).
* **Carry-out + exit**: `framer[0x30]/[0x34]` (acc/bitpos after the
  header write) copy to `composer[0x2288]/[0x228c]`; the `{0, 8}`
  reset stores are same-group with the exit `Flush` and commit first →
  **the exit Flush never drains** (the carry is handed to the next
  phase, not flushed); it only syncs `desc.write_off`. Exit
  bookkeeping: `composer[0x2268/0x226c] = 0`,
  `composer[0x2290/0x2294] = *composer[0x229c]`.
* **Branch semantics re-confirmed**: `if (cond) jump:t` and
  `if (cond) jump:nt` both branch when cond is true — the call log
  falsifies the standard-inversion reading (it would produce a second
  `BitWr_Write` at `0x718c` on `Rshort`).
* **Predicate propagation is normal across packets**: `0x7134`'s
  `if (!p1.new)` sees the `0x710c` cmp's result (`r2' ≤ −1` →
  `p1 = false` → the `r3 = r2 + 1` store executes) — the round-17
  "`.new` is packet-scoped" reading was a misdiagnosis of the same
  call log. The `0x70fc` `bitpos = 5` commit on the overlap route
  comes from the FUSED `0x6fc8` cmp+branch's predicate (displayed
  condition = the no-buffer-management route test itself), read by
  the same-packet store's pre-cmp slot; `0x7104`/`0x7108` (later
  packets) see `0x70f4`'s fresh `p0 = (r2' == 0)`.

**Overlap-continuation route (MIRRORED — the in-vivo f2/f3 path):**

* No buffer management, `unread != 0` (the internal `0x6fa8` flush
  byte-aligns it — always ≥ 8): `0x70e4` `r2' = unread>>3 ≥ 1` →
  `p0 = false` (no preamble jump; the `0x7108` acc store does NOT
  commit — the `0x70fc` `bitpos = 5` store is moot here, `0x7198`
  overwrites it before the callee reads). `0x7110`: overlap value
  `= r2'+1`, width `= bit_length(r2'+1)`; the `0x7140` jump's slot
  store commits `framer[0x30] = (type<<6) & 0xff` (no setbit); the
  `0x7134`/`0x7194`/`0x7198` chain sets `framer[0x34] = 7 − width` —
  SAME-GROUP with the `0x718c` call, so it COMMITS BEFORE the callee
  reads the handle (the reservation/snapshot rule): `BitWr_Write(
  value, width)` ENTERS at `bitpos = 7 − width` (the trampoline logs
  the entry state: Rf2 width 2 → 5; Rlong8d64 width 4 → 3, drains
  `0x44`). `0x71a4` falls through → `BitBufferMove(frame, composer,
  bp)` stitch-merge (the third argument is dead — `r2 = -1`
  internally); the `0x71bc` `spare >u wp` epilogue gate admits the
  header. (`Rlong8d64`, `Rf2c6a0d800e0`, `Rf2c4a40d800e0` — the Rf2
  pair seeds the composer handle to the in-vivo drive residue
  {acc=0,bitpos=6} / {acc=0x40,bitpos=4}, desc {0,0,0x800} and
  reproduces the captured f2/f3 carry {0x4,2} + the stitch bytes
  0x10/0x12 byte-exact.)
* **Aliasing caveat**: the real-mode fixture drives ONE buffer
  (R_HDRBUF) for both handles, so the stitch reads its own writes
  (iteration 2 consumes iteration 1's overlap-drained byte). The
  in-vivo route has separate buffers (DATA vs ENC_OUT) and the mirror
  takes them separately — `Rlong8d64` is emitted with a
  pre-divergence-prefix assertion only; the stitch itself is
  verified by `tools/validate_bitbuffermove`.
* The `0x7150` sub-path (zero-fill loop) needs `r2' ≥ 127` — not
  fixtured.

**Buffer management (call-log-documented, not yet mirrored):**

* `r27 = unread>>3 > r2 = r26 − (r26>>2)` AND `r26 − 3 ≤ r27`, with
  `r26 = desc[3] − desc[2] − framer[4]` — the `0x6f6c` load reads
  the OLD `r18` = the arg3 descriptor (`desc[2]`, NOT
  `framer[0x30]`: the Rf2 fixture pair pins it — `desc[2]` ALONE
  flips the branch: 0x800 → the move runs, 0 → skip). Then
  `BufMoveWithLimit(desc, composer+0x2264, -1)`, `r20` mutates to
  `(unread mod 8) − 24` → always `−24`-class → `r2' = −3` → the
  `0x7148` sub-path: in-group `r3:r2 = (1,0)` + `framer[0x30] = r4`
  (type<<6, no setbit), a `BitWr_Write` width-0 **no-op**,
  `framer[0x34] = 8 − r3 = 7`, then `BitBufferMove(frame, composer,
  7)` and the `framer[0x40]`-vs-wp epilogue gate (gate-off → exit at
  `0x7254`, NO carry-out — `Rf2c6a0d800` documents it). (`Rlong8`,
  `Rlong1`.)
* `framer_begain` returns `FramerBegainOut::Long` (pre-branch state
  only) for these routes instead of guessing.

## Root cause of the recorder-stub distortions (history)

The real `GetUnRead(handle)` returns
`handle[0x4] + ((handle[0x14] - handle[0x10]) << 3) + (8 - handle[0xc])`
— computed from the bit-buffer structure, not a fixed value.
`AxBitBuffer_SetBuf(handle, src_desc)` initialises that structure
(`handle[0x10/0x14/0x18] = src_desc[0] + src_desc[1/2/3]`,
`handle[0xc] = 8`, `handle[0x8] = 0`), and the handle (`framer+0x28`)
overlaps the framer's overlap-prefix fields (`handle[0x8]` =
`framer[0x30]`, `handle[0xc]` = `framer[0x34]`). The stub's fixed
"unread" value distorted the `0x6fc8` branch, the r3 flow and the
overlap write — real mode is the only faithful setup.

## Usage

    frmbeg_probe.py probe <libaptXAdaptiveEnc3.so> [variant]
    frmbeg_probe.py emit  <libaptXAdaptiveEnc3.so>   # paste-ready vendor_cmp test

Recorder variants: `short`, `long` / `longN`, `nonlossless`, `nogate`.
Real variants: `Rshort`, `Rnonlossless`, `RlongN` (counter = N bytes),
`RlongNdM` (also sets `src_desc[3] = M`), `Rf4dM` (framer4 = 4,
`src_desc[3] = M` — pins the same-group-commit rule: the `0x6f84`
framer[0x18] store commits before `SetBuf` reads, so the handle's
spare = base + desc[3] − framer4), `Rf2c<bitpos>a<acc>d<desc3>[e<
desc2>]` (the in-vivo "Begain-after-drives" state: the composer
handle seeded to the drive residue `{acc, bitpos}` with
`desc[2] = e` (default `d`), type=0, h29c8=8 — the round-18 f2/f3
overlap-route reproduction). `emit` runs
`Rshort Rnonlossless Rlong8 Rlong1 Rlong8d64 Rf4d32 Rf2c6a0d800e0
Rf2c4a40d800e0` and prints the `vendor_framerbegain` test pasted
into `crates/aptx-r3/src/framing.rs`.

Requires: `qemu-system-hexagon`, and `llvm-nm` / `llvm-objdump` /
`llvm-mc` / `llvm-objcopy` (via `LLVM_BIN`).