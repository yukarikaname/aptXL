# PipeWire plugin — the boundary plan

The encoder side is DONE and productized: `crates/aptx-pwcodec` is the
codec session (PCM s16 in → 16-byte A2DP media packets out) over the
witness-exact `aptx-r3` chain (ring slot → pump → quantize Process →
code write-back → Begain/drive/Wr2Pkt → packet; rounds 18/19). What
remains is the plugin shim that hands that session to PipeWire.

## The one C boundary (by PipeWire's design, not encoder FFI)

PipeWire loads codecs as **spa plugin modules** — a C ABI vtable
(`spa_module` / plugin factory / codec info + process callbacks). That
ABI is PipeWire's loading contract; it is NOT FFI into the encoder —
the encoder stays pure Rust (`aptx-r3` is `no_std`, allocation-free)
and the shim only moves buffers across the boundary.

Two shapes, decided in the Linux verification round:

1. **Rust cdylib implementing the spa module ABI directly** — zero C,
   but the vtable layouts must be pinned against the exact PipeWire
   headers (they version per release);
2. **Thin C shim (~200 lines) linking a Rust `staticlib`** — the shim
   implements the spa ABI in C and calls a small exported Rust surface
   (`aptx_pwcodec` session new/push); the encoder itself never sees C.

Either way the Rust API is the contract; the choice is packaging.

## Wiring sketch

```text
BlueZ endpoint (codec negotiation: aptX / aptX Adaptive / Lossless)
  → PipeWire media endpoint → SPA codec plugin (the shim)
    → CodecSession::new()            (steady-window attach — f2 entry
                                      capture: composer residue {0,6},
                                      countdown 7; see the crate docs)
    process callback (chunk of s16 stereo)
      → CodecSession::push(pcm, out) (slot staging; one packet per
                                       completed 0x780-byte slot)
      → out fragments → the A2DP media stream
```

- Slot = 480 stereo frames = 10 ms @ 48 kHz = one 16-byte media packet.
- The f0/f1 transients (Loop B, 9-byte packets) are not mirrored —
  the replay fixtures pin them; a production attach should either skip
  them (start mid-stream, as the session does) or grow the Loop B
  mirror as the next RE item.
- The consumed-words-per-slot accounting (the oracle's 16 pumped vs
  480 advanced per frame) is the next oracle round's item — the
  session emits one packet per completed slot regardless
  (`crates/aptx-pwcodec` module docs).

## Verify (owner's Fedora box)

```sh
./linux/verify-native.sh              # the Rust gates (proven recipe)
# then, with the PipeWire headers installed:
#   build the shim per the chosen shape above,
#   load:  pw-metadata / wireplumber codec preference aptX
#   check: the encoded stream matches the capture
#          (04008100 24498020 10040092 80922409 for the planted ramp).
```