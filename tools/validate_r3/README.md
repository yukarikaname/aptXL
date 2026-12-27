# validate_r3 — vendor quantizer probe

Runs the vendor `AxR3Quantizer_Run` from a **user-supplied**
`libaptXAdaptiveEnc3.so` under `qemu-system-hexagon` and prints its
outputs, so they can be diffed against the reference mirror in
`crates/aptx-r3`. Nothing proprietary is stored in this repo: the vendor
code bytes are extracted from the library at run time, and the test vectors
are synthetic.

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 r3_probe.py probe /path/to/libaptXAdaptiveEnc3.so [inc1 L_old scale0 residual B]
```

The default vector (`B=2, inc=5, L_old=0, scale=2^20, residual=5000`)
reproduces the committed regression: `code 0, recon 33554432, L 5,
scale 1`.

```sh
python3 r3_probe.py sweep /path/to/libaptXAdaptiveEnc3.so
```

Runs the fixed battery — 13 residuals (zero, ±1, ±5000, ±mid/±top
decision levels, `dq[1]`, `2^30`, `i32::MIN/MAX`) × `B ∈ {2, 3, 5, 9,
10}` — prints every vendor output, then emits a paste-ready
`vendor_r3_sweep_matches` Rust test (committed in
`crates/aptx-r3/src/quant.rs`). Regenerate it after any `gen_vectors`
change and re-run `cargo test`.

## How it works

1. `llvm-nm` locates `AxR3Quantizer_Run` / `AxConvergentRoundS32`; their
   bytes are read from the library at run time.
2. `llvm-objdump` finds Run's call into the ConvergentRound PLT. The image
   drops a one-instruction `jump` stub at that target, so no vendor
   PLT/GOT plumbing is needed for the call.
3. `llvm-readelf -r` locates the `nu_logTable` GOT slot, which the image
   fills with the synthetic log table's address.
4. Synthetic `B=2` vectors (`dq` / `incr` / `nu_logTable`, all generated
   here — `dq[0] == -dq[1]`) are laid out in RAM, Run is called, and the
   QEMU monitor reads back `code` / `recon` / `L` / `scale`.

The harness sets `r29/r30` itself: `-device loader` (used because `-bios`
rejects the ~70 KB image) does not seed a stack.

## Caveats

- Assumes a loaded segment where file offset == vaddr (true for this
  library's `.text`/`.plt`). A layout with differing segment offsets would
  need program-header parsing.
- The test vectors are synthetic, chosen to exercise the quantizer; they
  are not vendor tables.
- These probes are the source of the regression tests
  `vendor_r3_b2_matches` and `vendor_r3_l_update_formula` in
  `crates/aptx-r3/src/quant.rs`.