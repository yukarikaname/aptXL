# validate_grice — vendor GRice-setup probe

Runs the vendor `AxGRiceSetup` from a **user-supplied**
`libaptXAdaptiveEnc3.so` under `qemu-system-hexagon` and compares the
resulting descriptor against the reference mirror (`grice_setup` in
`crates/aptx-r3`). Nothing proprietary is stored in this repo: the
vendor code bytes are extracted from the library at run time, and the
test vectors are synthetic.

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 grice_probe.py /path/to/libaptXAdaptiveEnc3.so
```

Runs the fixed 14-case matrix (counts 0, -1, 1, 2, 16, 17, 32, 33, 64,
100, 257 × strides 0, 1, 2), prints every vendor output, and emits a
paste-ready `vendor_grice_setup_matches` Rust test (committed in
`crates/aptx-r3/src/grice.rs`). Regenerate after any `CASES`/`model`
change and re-run `cargo test`.

## How it works

1. `llvm-nm` locates `AxGRiceSetup` (`0x8b50`) and the image places its
   bytes at the original vaddr (the routine's only external call is the
   imported `memset`, whose PLT slot at `0x3240` is replaced by a jump
   to a word-wise memset stub in the image — the sole call is
   `memset(desc+0x1048, 0, 0x200)`, which the stub serves exactly).
2. Each case pre-fills a descriptor region with a per-word ramp
   (`0xC0DE0000 + i`), lays out `params = [src_ptr, count, stride]` and
   the source matrix (`src_word(i) = ((i*7)%23)-11`, exercising the
   sign-fold on negatives), calls the routine, and the QEMU monitor
   reads back `desc[0]`, the folded array and the 64 `u64` sum slots.
3. The probe's `model()` mirrors `grice_setup`; the printed comparison
   flags any disagreement. The committed Rust test uses the *observed*
   words.

## What it proved

- Every row of every block is stored and summed — including one-row
  blocks (`count % 16 == 1`). The `if (!p0) jump` at `0x8bd4` looks
  like it skips the store for `rows == 1`, but the observed descriptor
  shows the folded value present and the block sum equal to it alone;
  the mirror stores unconditionally.
- The sum slots are `u64` (`{low = sum, high = 0}`), the region is
  zeroed by the `memset` even for `count <= 0`, and `desc[0] = count`
  is written before the `count > 0` gate.