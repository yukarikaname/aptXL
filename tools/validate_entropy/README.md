# validate_entropy — vendor EntropySearch probe

Runs the vendor `AxEntropySearch` from a **user-supplied**
`libaptXAdaptiveEnc3.so` under `qemu-system-hexagon` for a matrix of
(count, folded-pattern) cases, reads back the output struct the routine
writes through its second argument, and checks it against the
reference mirror (`entropy_search` in `crates/aptx-r3`). Nothing
proprietary is stored here: the vendor code bytes are extracted from
the library at run time, and the test vectors are synthetic.

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 entropy_probe.py /path/to/libaptXAdaptiveEnc3.so
```

50 cases: counts {0, 1, 2, 16, 17, 33, 64, 65, 100, 257} × folded
patterns {zeros, ramp 0..18, escape 19..28, large `(i%7)<<20`, mixed
`i%23`}. The routine is a position-independent leaf, so the image
places it at `0x1000` (its original vaddr `0xc9cc` would collide with
the case data at `0x2000+`); the descriptor mirrors the GRiceSetup
output (`desc[0] = count`, `desc+0x44 = folded codes`).

## Output struct (observed)

| offset | width | meaning |
|--------|-------|---------|
| `+0x04` | byte | constant `2` (all 50 cases) |
| `+0x08` | word | budget-derived; for `maxk == 0`: `sum(block budgets) + nblocks*(maxk+1) + 2*bitlen(maxk+1) - 1` (verified on all 10 zero-pattern counts) |
| `+0x0c` | byte | max of the per-block k values (verified) |
| `+0x0d` | byte[] | per-block chosen k; one byte per **64-code** block, up to 16 blocks; `0` when the block's OR-fold is 0 or no k fit |

## Structural facts verified

- The search processes codes in blocks of up to **64** (not 16 — the
  16-row blocking is GRiceSetup's sum layout), at most 16 blocks
  (loop bound `r7 = 15`); `count = 257` → 5 blocks, all k bytes
  present.
- `r2` (the out+8 accumulator) is zeroed once, not per block (later
  blocks jump to `0xc9f4`, past the zeroing), so it accumulates the
  per-block budgets.
- An all-zero block (OR-fold 0) skips the k-search entirely and
  contributes k = 0.

## The k-search model (pinned by a `-d cpu` trace)

A static reading left the per-block k ambiguous (the observed k lagged
the naive prediction by 0–2 for larger n). A register-level qemu trace
(`-d cpu`) of the count=16 ramp case pinned the exact arithmetic:

* `cost(k) = (k+2)*n - k + Σ est(v >> k)`, `est(v) = v` (`v ≤ 18`),
  `20` (`v = 19`), `18 + 2*bitlen(v-18)` (else);
* **the budget ratchets**: whenever `cost(k) ≤ r12`, `r12 ← cost(k)`
  (`0xcba0`), so later k values are compared against the last fitting
  cost, not the initial budget;
* the block's k is the *last* fitting `k`, and `out+0xd+i` stores that
  `k` itself — the write stores the pre-increment `r28` (the increment
  and the store share a packet; same-packet write-then-read sees the
  old value), not `k+1`.

With those, the model verifies 50/50 cases. The probe emits the
`vendor_entropy_search_matches` Rust test (committed in
`crates/aptx-r3/src/entropy.rs`); regenerate it after any `CASES` /
`model` change and re-run `cargo test`.