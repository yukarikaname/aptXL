# validate_chunksize — vendor chunk-size field probe

Runs the vendor `AxComposerWriteChunkSize` from a **user-supplied**
`libaptXAdaptiveEnc3.so` under `qemu-system-hexagon` for a matrix of
(frame-type, flag, count) cases, intercepting every `AxBitWr_Write`
call with a recorder stub, and prints the observed `(handle, value,
width)` write sequence. This pins the chunk-size field encoding used by
the Lossless (GRice) and Huffman (TID0) packet paths. Nothing
proprietary is stored here: the vendor code bytes and the jump table
are extracted from the library at run time.

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 chunksize_probe.py /path/to/libaptXAdaptiveEnc3.so
```

## How it works

1. `llvm-nm` locates `AxComposerWriteChunkSize` (`0xae30`); the image
   places its bytes (plus the following `AxComposerWriteChunkSize2`
   block) at the original vaddrs.
2. The 49-entry jump table is extracted from the library's rodata at
   its runtime base — `0xf268` for the v3 layout, verified by tracing
   the `add(pc,##0x43f0)` at `0xae7c` under qemu (an earlier guess of
   `0xf270` made the vendor read a zero gap and self-loop).
3. The `AxBitWr_Write` PLT slot (`0x3280`) is replaced by a recorder
   stub; the `AxComposerWriteChunkSize@plt` slot (`0x3680`, used by the
   `WriteChunkSize2` delegation) jumps back to the extracted code.
4. Each case builds a synthetic composer base at `0x10000` with the
   frame-type byte at `+0x12a5`, the extended flag at `+0x2968` and the
   sample count at `+0x29cc` (the `+0x29fc` read is dead), calls the
   function, and reads back the recorded writes.

## What it pins

- The field is one `AxBitWr_Write(handle = base+0x2280, value, width)`:
  a 1-bit zero default, or a 4-bit code `0x8..0xf` selected by
  `r2 = count` (frame types 0/1) or `r2 = count >> 3` (frame types
  0x10/0x11), through the 49-entry table over `adj = r2 - 36`, plus the
  `r2 == 96/108/120` specials.
- `AxComposerWriteChunkSize2` is dead code in this library (no
  callers; its 8-bit `count >> 1` write is inlined in
  `AxEntropyComposerHuff_TID0` behind the `comp[0x2968] != 0` flag).
- The flag field does not affect `AxComposerWriteChunkSize` itself.

## Caveats

- The write-site map (`SITE_MAP`) is analysis for the v3 library
  layout; adjust it for differently-laid-out builds.
- Which base the Lossless path actually passes (composer vs.
  `composer+0x2280` — see `docs/ARCHITECTURE.md` §5.3) is a separate
  composer-archaeology question; this probe pins the function's own
  contract (`handle = r0 + 0x2280`).