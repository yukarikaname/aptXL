# validate_gricec10 — vendor GRice_C10 orchestration probe

Runs the vendor `AxEntropyComposerGRice_C10` (`0xb390`, the Lossless
chunk-header glue) from a **user-supplied** `libaptXAdaptiveEnc3.so`
under `qemu-system-hexagon` for synthetic composer fixtures, stubbing
every sub-function it calls through its PLT slot with an op-tagged
recorder, and records the emitted operation sequence. Nothing
proprietary is stored here: the vendor code bytes are extracted at run
time; the composer fixtures are synthetic.

GRice_C10 calls 11 distinct PLT slots (14 calls): `memset`,
`GRiceSetup`, `EntropySearch`, `GetUnWrote` (×4), `BitWr_Write`,
`WriteUExGR`, `WriteChunkSize`, `WriterBitAllocation`, `PredictorInfo`,
`GRiceWrite`, `PointerUpdate`. Each PLT slot gets a 2-instruction stub
(`r12 = #op; jump REC_COMMON`); the common recorder logs `(op, r1, r2)`
and returns 0. GRice_C10 uses only `r0-r3` and `r16-r19` (verified: no
`r4-r15`), so the recorder may clobber `r4-r9` (scratch) and `r12` (the
op carrier).

## What it pins

The verified op sequence (4/4 cases):

```text
memset -> GRiceSetup -> EntropySearch -> GetUnWrote
  -> [FT branch]
  -> GetUnWrote -> WriteUExGR -> GetUnWrote -> WriteChunkSize
  -> PredictorInfo -> GRiceWrite -> GetUnWrote -> PointerUpdate
```

The FT branch (on `composer[0x12a5]`):

* FT `0x11` → `WriterBitAllocation`;
* FT `0x10` → one `BitWr_Write` field, **width 3**,
  `value = (field > 0x16 ? -1 : 0) + field - 0x10`, `field =
  composer[0x22f4]`;
* other → no write.

The width-3 (not `0x10`) result confirmed the same-packet `.new`
reading: at `0xb414` the `if (p1.new) r2 = #3` reads the `p1` written
by the same packet's `0xb418 p1 = cmp.eq(r2, #0x10)`, so the branch
fires exactly for FT 0x10 regardless of the incoming predicate.

The recorder also captures the sub-functions' `r1`/`r2`, but those are
residual register values (GRice_C10 does not reset them per call), so
the model compares the op sequence and the BitWr `(value, width)` only.

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 gricec10_probe.py /path/to/libaptXAdaptiveEnc3.so
```

Runs 4 cases (FT 0x10 / 0x11 / 0x12 / 0x10-with-small-field). On a full
match it prints a paste-ready `vendor_grice_c10_branch_matches` test
for `crates/aptx-r3/src/gricec10.rs` (`mod vendor_cmp`).
