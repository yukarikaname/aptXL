# validate_framerwrpadding — vendor `AxFramerWrPadding` qemu probe

Stands up a flat Hexagon image around the **user-supplied**
`libaptXAdaptiveEnc3.so`, runs the vendor `AxFramerWrPadding` (the live
run-length padding writer shared by the packet framers) under
`qemu-system-hexagon` with a byte-fill `memset` stub at its `memset@plt`
slot, and reads back the padded bit-buffer region plus every struct side
effect. This pins the run-length padding layout against synthetic framer
fixtures.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic. See `tools/validate_blockr3q/README.md` for the shared probe
technique.

## What the probe pins

`L = (framer[0x18] + framer[0x4]) − framer[0x14]`; the region
`[consumed, new_total)` is zeroed, `buffer[consumed] = 0x80` (both
paths — the store shares the short/long branch's execution group), then:

* **short** (`L ≤ 0xff`): tail `L − 1` at the region's last byte
  (overwriting the `0x80` when `L == 1`);
* **long** (`L > 0xff`): `R + 1` `0xff` bytes at the region's end with
  `R = (L − 256) / 255` (magic division `×0x80808080 >> 39`, `R = 0`
  for `L ≤ 510`), tail `(L − 256) − 255·R` just before the run.

Plus the early-exit paths (`L ≤ 0`, `flag == 0`), the marker byte
(`*framer[0xa0] = r4`, then `|= 0x80` on the padding path — before the
zeroing), the consumed/accumulated struct updates and the optional-out.

## Usage

    frwpad_probe.py probe <libaptXAdaptiveEnc3.so> [variant]
    frwpad_probe.py emit  <libaptXAdaptiveEnc3.so>

`emit` runs the battery and prints the paste-ready
`vendor_framer_wr_padding_matches` test for `crates/aptx-r3`.

Variants: `short`, `short1`, `long255`, `long256`, `long300`, `long511`,
`long766`, `long767`, `off5`, `zero`, `neg`, `noflag`, `alias`, `nor2`.
(`alias` — marker pointing into the padded region, cleared by the
zeroing — is a documented edge case the separate-byte mirror does not
model; excluded from `emit`.)

Status (2026-12-22): all questions pinned; the emitted test is
committed in `framing.rs` (13/13 variants).

Requires: `qemu-system-hexagon`, and `llvm-nm` / `llvm-objdump` /
`llvm-mc` / `llvm-objcopy` (via `LLVM_BIN`).