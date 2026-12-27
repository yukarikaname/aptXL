# validate_gricewrite — vendor GRice payload-writer probe

Runs the vendor `AxEntropyComposerGRiceWrite` from a **user-supplied**
`libaptXAdaptiveEnc3.so` under `qemu-system-hexagon` for a matrix of
synthetic composer states, intercepting every `AxBitWr_Write` call with
a recorder stub, and compares the emitted `(value, width)` sequence
against the reference mirror (`grice_write` in `crates/aptx-r3`).
Nothing proprietary is stored here: the vendor code bytes are extracted
from the library at run time, and the composer states are synthetic.

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 gricewrite_probe.py /path/to/libaptXAdaptiveEnc3.so
```

Runs 12 cases (basic, gate-skip, reverse symbol order, multi-iteration,
group boundaries, escapes, `comp0=2`, large code values). The probe
emits the paste-ready `vendor_grice_write_matches` Rust test (committed
in `crates/aptx-r3/src/gricewrite.rs`); regenerate after any `CASES` /
`model` change and re-run `cargo test`.

## How it works

1. `llvm-nm` locates `AxEntropyComposerGRiceWrite` (`0xb210`) and
   `AxHist_GolombRiceEncode` (`0xcdc0`, a leaf); both are placed at
   their original vaddrs. The two PLT slots they call are replaced:
   `AxBitWr_Write@plt` (`0x3280`) by a one-instruction trampoline to a
   recorder stub, `AxHist_GolombRiceEncode@plt` (`0x32a0`) by a trampoline
   to the extracted encoder — so the mirror's `encode_words` is checked
   end-to-end through the real vendor call.
2. Each case builds a synthetic composer (base `0x20000`) with the fields
   the routine reads: `comp[0]`, `comp[4]` (symbol count), `comp[8]`,
   the code array at `+0x10`, the handle at `+0x2280` (`[0xc]` length
   width, `[0xd..]` per-group bytes), symbol bytes at `+0x22c8`, the gate
   table at `+0x22f4`, and the count at `+0x29cc`. It calls the routine
   and reads back the recorded `(value, width)` pairs.

## What the decode pinned (and two corrections)

- The outer loop runs `iter = 0,1,2,…` while `2*iter < count & ~1`; at
  every group boundary (`iter % 32 == 0`) it refreshes `r19 =
  handle[0xd + iter/32]` and emits a length field, then loops `comp[4]`
  symbols reading the symbol-index bytes at `composer+0x22c8` **in
  reverse**; a zero gate `table[r4]` skips the symbol.
- **`combine(A, B)` puts `A` in the high half and `B` in the low half**
  (verified by a micro-test). Two readings hinge on this:
  - the length field is `BitWr_Write(handle, value = 1, width =
    handle[0xc] + 1 - r19)` — the value is the constant `1` (the high
    half of `combine(#0x1, handle)`), not `r19`;
  - the per-symbol encodes are `AxHist_GolombRiceEncode(value, k = r19,
    r3_in = 1)` — the Rice order `k` is the per-group byte `r19`, and
    `r3_in` is the constant `1`, so escapes in the GRice payload always
    take path A.
- The code-array base advances by `2*comp0` words per outer iteration:
  `value1 = code[iter*2*comp0 + r4]`, `value2 = code[iter*2*comp0 +
  comp0 + r4]`, each contributing two writes (`word0/width0`,
  `word1/width1`) — four writes per active symbol.