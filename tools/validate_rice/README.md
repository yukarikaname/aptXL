# validate_rice — vendor Golomb-Rice encoder probe

Runs the vendor `AxHist_GolombRiceEncode` from a **user-supplied**
`libaptXAdaptiveEnc3.so` under `qemu-system-hexagon` and prints its
six-word output struct, so it can be diffed against the reference
mirror (`encode_words` / `write_rice` in `crates/aptx-r3`). Nothing
proprietary is stored in this repo: the vendor code bytes are extracted
from the library at run time, and the test vectors are synthetic.

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 rice_probe.py /path/to/libaptXAdaptiveEnc3.so
```

Runs the fixed 25-case matrix (main path, both `q > 18` escapes, p1=0/1
pairs, `r3_in` in {0, 1, 7, 31}), prints every vendor output, and emits
a paste-ready `vendor_rice_encode_matches` Rust test (committed in
`crates/aptx-r3/src/rice.rs`). Regenerate after any `CASES`/`model`
change and re-run `cargo test`.

## How it works

1. `llvm-nm` locates `AxHist_GolombRiceEncode` (`0xcdc0`, a leaf: no
   PLT, no pc-relative references) and the image places its bytes at the
   original vaddr.
2. One `_start` loops the case matrix; each case sets `p1` (via
   `cmp.gt`), `r0` (output buffer), `r1` (value), `r2` (k), `r3`
   (r3_in), calls the function, and the QEMU monitor reads back all
   output buffers in one `xp` dump.
3. The probe's `model()` is the disassembly-faithful decode; the
   printed comparison flags any disagreement. The committed Rust test
   uses the *observed* words.

## The p1 question (resolved)

The vendor escape block reads an incoming predicate `p1` at `0xcdf0`
with no same-packet producer — llvm-mc refuses to assemble that, and
this QEMU's translator asserts on such patterns outside vendor packets.
The vendor packet itself is fine because it contains the producer:
`p1 = cmp.eq(r3,#1)` at `0xcdf8` in the same packet. Under Hexagon
packet-level `.new` semantics that write shadows the incoming `p1` for
both the predicated writes and the branch, and the compare reads the
*old* `r3` (same-packet write-then-read rule), so the escape path is
selected by `r3_in` alone: `r3_in == 1` → path A (combined
variable-width payload), else path B (31-bit `0x800|(q-19)` field).
The matrix's paired `p1=0/1` cases confirm the incoming `p1` never
affects the output — all 25 cases match the p1-independent model.

The mirror (`encode_words`) therefore takes `(value, k, r3_in)` and no
`p1`. What remains open is which `r3_in` the real composer passes (the
`desc[0xd]` byte `AxEntropySearch` fills — see
`docs/ARCHITECTURE.md` §5.3) and the decoder side of the escapes.