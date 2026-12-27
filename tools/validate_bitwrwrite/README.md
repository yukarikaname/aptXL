# validate_bitwrwrite — vendor `AxBitWr_Write` isolation probe

Runs the **user-supplied** library's real `AxBitWr_Write` (`0x7658`) and
`AxBitWr8BS1_Flush` (`0x7bf4`) under `qemu-system-hexagon` with a
controlled handle state, pinning the bit-packing model the framing
layer and the orchestration drive on.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic. See `tools/validate_blockr3q/README.md` for the shared probe
technique.

## Status — verified, mirrored

Mirrored as `aptx_r3::bitbuf::BitBuffer` (`set_buf` / `bitwr_write` /
`flush` / `pointer_update` / `get_unread`); the emitted
`vendor_bitbuf` test (19 variants, `emit` below) is green.

**Pinned model** (19/19 variants byte-exact):

* `handle[0xc]` (`bitpos`) = the *free capacity* of the accumulator
  byte `handle[0x8]` (`acc`); 8 = fresh, used = 8 − bitpos.
* The value's low `width` bits are appended **MSB-first**: the first
  bit occupies `acc` bit `bitpos−1`, descending. When `acc` fills it
  drains to `*write` (pointer advances); a final partial byte stays
  top-aligned in `acc`.
* The merge is an **OR** into `acc` — stale low bits survive dirty
  accumulators (`w5_ab_1`: `0xAB | 0x10 = 0xBB`; `w5_01_9`:
  `0x01 | 0x02 = 0x03`; `w4_ab_9` / `w7_ab_9`: capacity-region bits
  kept).
* `bitpos == 0` → the `acc` byte is full: it drains first (`w0_20_9`).
* `width == 0` → no-op in the mirror. The vendor internally writes
  `handle[0xc] = 2·bitpos` and `acc |= value << (2·bitpos)` — garbage
  that every observed caller masks with a follow-up store (the
  `AxFramerBegain` `0x7198` store); documented, not mirrored.
* `Flush`: drains a partial `acc` only when `bitpos != 8`, resets,
  advances the pointer, syncs `desc[2] = write − base` and returns it.

## Usage

    bitwr_probe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    bitwr_probe.py emit  <libaptXAdaptiveEnc3.so>   # paste-ready vendor_cmp test

Variants (`w<bitpos>_<value>_<width>`): the entry-state matrix —
`w5_20_9` is the exact `AxFramerBegain` Rshort header state; the
`w?_ab_*` family pins the dirty-acc OR-merge. `emit` prints the
`vendor_bitbuf` test pasted into `crates/aptx-r3/src/bitbuf.rs`.

Requires: `qemu-system-hexagon`, and `llvm-nm` / `llvm-objdump` /
`llvm-mc` / `llvm-objcopy` (via `LLVM_BIN`).