# validate_framerwr2pkt — vendor `AxFramerWr2Pkt` isolation probe

Runs the **user-supplied** library's real `AxFramerWr2Pkt` (`0x6cec`,
264 B) under `qemu-system-hexagon` with the real `AxBufMoveWithLimit`
(`0xd144`) and `AxBitWr8BS1_Flush` (`0x7bf4`) at their original
addresses (PLT slots 0x3450/0x3460 redirect; `BufMoveWithLimit`'s
`memcpy@plt` hits a real-copy stub). Confirms the decoded model of the
framing layer's packet-flush phase.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic. See `tools/validate_blockr3q/README.md` for the shared probe
technique.

## Status — verified, mirrored

Mirrored as `aptx_r3::framing::framer_wr2pkt`; the emitted
`vendor_wr2pkt` test (6 variants, `emit` below) is green.

**Field mapping** (the vendor structs): `composer+0x2264..0x2270` is
the composer's `SrcDesc` (base/off1/off2/x); `composer+0x2280` is the
composer bit-buffer handle whose read/wp/spare words are
`composer[0x2290]/[0x2294]/[0x2298]`; the framer's `0x14`/`0x18` alias
its descriptor copy's write_off/x (free space = `framer18 - framer14`).

**Pinned model** (6/6 variants: both paths × flush/no-flush × gated /
ungated × move sizes):

1. `BufMoveWithLimit(framer_desc, composer_desc, -1)` — unconditional
   (the `-1` is same-group with the call; the probe would show a no-op
   move if the limit were the GOT value instead).
2. **Packet path** ⟺ `composer[0x29fc] != 0 && framer[0x2] != 1`:
   when `framer18 > framer14` → `Flush(composer handle)` (drains the
   partial acc, advances wp, syncs the sdesc — `packet_flush_move`
   shows all three) + a second move; then `c2290 = base + off1`,
   `c2294 = base + off2`, `c2298 = base + x`.
3. **Bookkeeping path** otherwise: `off1 == off2` → both zeroed;
   `c2290 = base + (off2 != off1 ? off1 : 0)`,
   `c2294 = base + (off2 != off1 ? off2 : 0)` — the handle's read/wp
   sync to the descriptor offsets; `c2298` untouched.

**Two dead computations** (same-packet old-value rule, again):

* the packet path's `c2294 = &c2298` pointer computation (`0x6dd4`) —
  the `0x6de0` store shares its packet and reads the old `r2`
  (`base + off2`);
* the bookkeeping path's `r3 = base + off2` (`0x6d74`) — the `0x6d7c`
  store shares the `0x6d60` packet and reads `base + off1` instead.

The GOT store (`composer[0x22a0]` ← a GOT-loaded pointer, `0x6d10`) is
a caller-injected side effect — left to the caller, like the vendor's
other injected globals. (The probe's dummy GOT cell lands elsewhere;
the store's value is unmodelled and unread.)

## Usage

    wr2pkt_probe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    wr2pkt_probe.py emit  <libaptXAdaptiveEnc3.so>   # paste-ready vendor_cmp test

Variants (`book_eq` / `book_full_move` / `book_partial_move` /
`packet_skip` / `packet_flush_move` / `packet_gate1`). `emit` prints
the `vendor_wr2pkt` test pasted into `crates/aptx-r3/src/framing.rs`.

Requires: `qemu-system-hexagon`, and `llvm-nm` / `llvm-objdump` /
`llvm-mc` / `llvm-objcopy` (via `LLVM_BIN`).