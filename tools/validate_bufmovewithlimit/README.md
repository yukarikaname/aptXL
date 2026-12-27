# validate_bufmovewithlimit — vendor `AxBufMoveWithLimit` isolation probe

Runs the **user-supplied** library's real `AxBufMoveWithLimit`
(`0xd144`, 116 B) under `qemu-system-hexagon` with controlled
descriptors, pinning the framing layer's buffer-mover semantics.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic. See `tools/validate_blockr3q/README.md` for the shared probe
technique.

## Status — verified, mirrored

Mirrored as `aptx_r3::framing::buf_move_with_limit`; the emitted
`vendor_bmwvl` test (9 variants, `emit` below) is green.

**Pinned model** (9/9 variants):

* guard: `(limit + 1)` as **unsigned** `> 0x801` → return `0x800a`,
  nothing moves — `limit == -1` is the no-limit sentinel, `0..=0x800`
  are caps, `-2` errors (wraps to `0xffffffff`);
* `n = minu(desc2[2] − desc2[1], desc1[3] − desc1[2])` — the
  **UNSIGNED** minimum (source pending, dest free; a negative avail
  wraps huge and loses — the `negavail1`/`negavail2` variants pin this,
  and the BEP `nopad` fixture is where it surfaced: a signed min would
  proceed with n0 = −1); `n == 0` (checked before the cap) → no-op,
  return 0;
* `limit > 0` caps `n` (`lim5`: moves 5 of 16); `limit <= 0` is
  **no-limit** (`lim0` moves exactly like `-1`);
* copy `desc1.base + desc1.write_off ← desc2.base + desc2.read_off`
  (`srcshort` proves the src offset: first moved byte = `0xA8` =
  pattern[8]); then `desc2[1] += n`, `desc1[2] += n`;
* the cap reads the `0xd16c` `cmp.gt(limit, #0)` predicate at `0xd194`
  — the `0xd188` compound cmp-jump in between does **not** write
  predicates (the recorded ISA rule; `lim5` settles it empirically).

Also explains the `AxFramerBegain` Rlong observations: with all-zero
descriptor offsets, `min(0, 0) == 0` → the `0x6ff8` call is a no-op
returning 0.

## Usage

    bmwvl_probe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    bmwvl_probe.py emit  <libaptXAdaptiveEnc3.so>   # paste-ready vendor_cmp test

Variants (`full` / `lim0` / `lim5` / `dstdoor` / `srcshort` / `empty` /
`lim800` / `err801` / `errneg2` / `negavail1` / `negavail2`): the
limit-guard + clamp matrix, including negative-avail (unsigned-min)
cases.
`emit` prints the `vendor_bmwvl` test pasted into
`crates/aptx-r3/src/framing.rs`.

Requires: `qemu-system-hexagon`, and `llvm-nm` / `llvm-objdump` /
`llvm-mc` / `llvm-objcopy` (via `LLVM_BIN`).