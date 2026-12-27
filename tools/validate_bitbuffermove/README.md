# validate_bitbuffermove — vendor `AxBitBufferMove` isolation probe

Runs the **user-supplied** library's real `AxBitBufferMove` (`0x7760`,
656 B — fully self-contained, no PLT calls) under
`qemu-system-hexagon` with controlled handle pairs, pinning the
inter-buffer hand-off the `AxFramerBegain` long paths rely on.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic. See `tools/validate_blockr3q/README.md` for the shared probe
technique.

## Status — verified, mirrored

Mirrored as `aptx_r3::framing::bit_buffer_move`; the emitted
`vendor_bitbuffermove` test (10 variants, `emit` below) is green.

**Pinned model** (10/10 variants; the three phases compose — `combined`
proves it):

1. **Mailbox** (`src[0x0]` = value, `src[0x4]` = width): width ≠ 0 →
   `value = word0 & ((1 << width) - 1)`, stored back, written into dst
   with the verified `BitWr_Write` model (the vendor inlines the exact
   idiom — `mailbox_w9` shows a 9-bit mailbox draining a byte + carry),
   then the mailbox is cleared. Width 0 skips the phase **and the
   clear** (the `0x7878` clear is only reached via the mailbox path).
   **The third call argument is dead** (`0x7764` sets `r2 = -1`
   unconditionally — the `7` `AxFramerBegain` passes is a vestige;
   `mailbox_arg3` proves it identical).
2. **Stitch copy**: while `src.write >u src.read` (unsigned —
   `read_gt_wp` proves the guard): `merged = dst.acc | (src_byte >>
   dst_used)` with `dst_used = 8 - dst.bitpos` (constant across the
   loop); `*dst.write = merged`; `dst.acc = src_byte << dst.bitpos`;
   both pointers advance; `dst.bitpos` never changes. `dst_bitpos0`
   pins the byte-full edge (the old acc drains first).
3. **Partial merge**: `src.bitpos != 8` → `BitWr_Write(dst, src.acc >>
   src.bitpos, 8 - src.bitpos)`, then `src.acc = 0` / `src.bitpos = 8`
   (same-group with the return). `src.bitpos == 8` returns untouched.

The vendor returns the dst handle (`r0`, never written) — an identity,
not modelled.

**Cross-check**: the `stitch1` variant reproduces the `Rlong8d64`
full-run bytes (E6 22 73 11 …) exactly, including the in-place overlap
artifact of the fixture (both handles aliased to one buffer — the
self-overlapping copy is a fixture artifact, not vendor behaviour; the
real encoder uses separate buffers).

## Usage

    bbm_probe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    bbm_probe.py emit  <libaptXAdaptiveEnc3.so>   # paste-ready vendor_cmp test

Variants (`bytes_only` / `stitch1` / `mailbox_only` / `mailbox_mask` /
`mailbox_arg3` / `mailbox_w9` / `src_partial` / `combined` /
`read_gt_wp` / `dst_bitpos0`): the phase matrix. `emit` prints the
`vendor_bitbuffermove` test pasted into
`crates/aptx-r3/src/framing.rs`.

Requires: `qemu-system-hexagon`, and `llvm-nm` / `llvm-objdump` /
`llvm-mc` / `llvm-objcopy` (via `LLVM_BIN`).