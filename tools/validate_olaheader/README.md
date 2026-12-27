# validate_olaheader — vendor framer-kind header probe (framing harness seed)

Runs the vendor `AxFramerWrOLAHdr` from a **user-supplied**
`libaptXAdaptiveEnc3.so` under `qemu-system-hexagon` for a matrix of
framer-kind bytes, intercepts the single `AxBitWr_Write` call with a
recorder stub on PLT slot `0x3280`, and compares the emitted
`(value, width)` against the reference mirror (`ola_header` in
`crates/aptx-r3`). Nothing proprietary is stored here: the vendor code
bytes are extracted at run time from the library the user points at.

This is the smallest framing routine (20 bytes) and the seed of the
framing probe harness that the larger framers reuse.

## The routine

```text
; packet 1: { r0 = r1 + 0x2280 ; r2 = memub(r0 + 3) }
; packet 2: { immext ; r2 = #8 ; jump AxBitWr_Write ; r1 = and(r2, #0x7f) }
kind = memub(r0_entry + 3)                 ; handle[0x3], the framer kind
BitWr_Write(handle = r1 + 0x2280, value = kind & 0x7f, width = 8)
```

## The trap this probe hit (and why it matters)

The `memub(r0 + 3)` shares its packet with `r0 = r1 + 0x2280`, so per
the **same-packet old-value rule** it reads the *entry* `r0` (the
caller's handle), not the recomputed `r1 + 0x2280`. The caller
(`aptX3Encode`) sets `r0 = handle = framer + 0x2280`. A harness that
sets only `r1` reads `memub(3) = 0` and silently records `value = 0`
for every input — the probe did exactly that on its first run before
capturing `r0` to diagnose it. **Set both `r0` (handle) and `r1`
(framer base).**

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 olaheader_probe.py /path/to/libaptXAdaptiveEnc3.so
```

Runs 7 cases (kind bytes 0x00/0x01/0x42/0x7f/0x80/0xfe/0xff, covering
the 0x7f mask boundary). On a full match it prints a paste-ready
`vendor_ola_header_matches` test for `crates/aptx-r3/src/framing.rs`
(`mod vendor_cmp`).
