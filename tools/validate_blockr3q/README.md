# validate_blockr3q — vendor `AxBlockR3Q` qemu probe

Stands up a flat Hexagon image around the **user-supplied**
`libaptXAdaptiveEnc3.so`, runs the vendor `AxBlockR3Q` (the per-band
DPCM quantisation loop shared by the LPC and FIX front-end strategies)
under `qemu-system-hexagon`, and reads back every observable output so
the reference mirror in `crates/aptx-r3` can be pinned bit-exactly.

Nothing proprietary is stored here: the vendor code bytes
(`AxBlockR3Q`, `AxConvergentRoundS32`, `AxR3Quantizer_Run`) are
extracted at run time from the library the user points at; the test
fixtures are synthetic. See `tools/validate_r3/README.md` for the
shared probe technique.

## What the probe pins

Per sample the vendor loop runs: predictor MAC (64-bit accumulate over
the tap window) → `AxConvergentRoundS32` → residual = sample − rounded
→ `AxR3Quantizer_Run` → reconstruct + queue → scale stats. Open
questions this probe answers:

* the exact MAC pairing (which history word multiplies which
  coefficient word, and the `loop0` trip count / preamble behaviour),
* the 64-bit round argument packing (`r0 = acc_lo << 5`,
  `r1 = (acc_lo >> 5) & 0x7fffffff | (acc_hi << 5)` — hypothesis H1),
* whether the entry `jump 0x7f80` really skips the descriptor save at
  `0x7f60` (stack-prefill variants `base` vs `stacksent`),
* whether the overflow accumulator `r20` starts from the incoming
  value (variant `r20set`),
* the scratch pair at `elem + 8k + 0xa4` (written from Run's *exit*
  `p0`/`r5` — likely write-only state),
* queue fill count vs `DESC[1]`, and every out-struct stat.

## Usage

    blockr3q_probe.py probe <libaptXAdaptiveEnc3.so> [variant]
    blockr3q_probe.py emit  <libaptXAdaptiveEnc3.so>

`probe` runs one variant and prints every observable; `emit` runs the
full battery and prints the paste-ready `vendor_blockr3q_matches` test
for `crates/aptx-r3/src/blockr3q.rs`.

Variants: `base` (default), `r20set`, `stacksent`, `order0`, `order1`,
`order2`, `order4`, `bpat`, `n0`, `n1`, `q3`, `l100`.

Status (2026-12-22): all questions pinned — MAC pairing (descending
fixed coefficient window, Q27 round argument), the stats formulas
(including the same-group old-value read at `0x80a4`), the scratch
max-trackers, the skip path, and the three ISA findings
(`extractu` operand order, `addasl`, execution-group jump semantics).
The emitted test is committed in `blockr3q.rs` (10/10 variants).

Requires: `qemu-system-hexagon`, and `llvm-nm` / `llvm-objdump` /
`llvm-readelf` / `llvm-mc` / `llvm-objcopy` (via `LLVM_BIN`).