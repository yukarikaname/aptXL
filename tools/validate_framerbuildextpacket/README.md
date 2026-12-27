# validate_framerbuildextpacket — vendor `AxFramerBuildExtendedPacket` probe

Runs the **user-supplied** library's real `AxFramerBuildExtendedPacket`
(`0x6aa0`, 588 B) under `qemu-system-hexagon` with the real `SetBuf`
(`0x760c`), `AxBufMoveWithLimit` (`0xd144`) and `AxBitWr8BS1_Flush`
(`0x7bf4`) at their original addresses (the `memcpy`/`amemcpy`/`memset`
PLT slots hit real stubs). Confirms the composed model: an
`AxFramerBegain` prologue + the `AxFramerWr2Pkt` body + the
`AxFramerWrPadding`-identical inline padding.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic. See `tools/validate_blockr3q/README.md` for the shared probe
technique.

## Status — verified, mirrored

Mirrored as `aptx_r3::framing::framer_build_ext_packet`; the emitted
`vendor_bep` test (7 variants, `emit` below) is green.

**Pinned model** (7/7: both padding gates, short/mid/long padding, the
packet path, the `framer[4]` cancellation):

1. desc copy (`framer+0xc`) + `SetBuf`;
2. `framer[0x18] = desc[3] − framer[4]` — **the same-group store
   commits before `SetBuf` reads** (the `f4_nz` fixture pinned this:
   the handle's spare = `base + x0 − framer4`; every `framer4 == 0`
   fixture is indistinguishable);
3. byte reservation (`framer[0xa0]` = the PRE-increment wp, the
   old-value quirk) + handle snapshot (post-increment wp) + `wp += 1`;
4. `consumed += 1`;
5. the `AxFramerWr2Pkt` body (unconditional `BufMoveWithLimit` + the
   gate/bookkeeping block);
6. `*framer[0xa0] = 0x02` (the reserved byte — never inside the zeroed
   region: the region starts at consumed+1+n, above the reservation);
7. `new_total = framer[0x18] + framer[4]` (== `desc_arg[3]`, the
   `framer4` cancels), stored back;
8. padding when `L > 0 && framer[0x8] != 0` — the
   `framer_wr_padding` formulas verbatim (zero region, `0x80` head
   marker, short `L−1` tail / long `0xff` run + tail via the
   `0x80808080 >> 39` magic division), then `*framer[0xa0] |= 0x80`
   (→ `0x82`) and `consumed = new_total`;
9. `desc_arg.write_off = consumed` (the caller's descriptor sync);
   return 0.

Field mapping: `framer[0x14]`/`framer[0x18]` ALIAS the descriptor
copy's `write_off`/`x` (consumed/new_total are buffer OFFSETS; the
handle wp and `framer[0xa0]` are absolute addresses).

**Cross-finding**: the `nopad` fixture (`avail1 = −1`, `avail2 = 0`)
proved `AxBufMoveWithLimit`'s clamp is `minu` (UNSIGNED minimum) — a
negative avail wraps huge and loses, giving a clean no-op exit. The
`buf_move_with_limit` mirror was fixed accordingly and gained the
`negavail1`/`negavail2` variants in `tools/validate_bufmovewithlimit`
(a signed min would proceed with n0 = −1 and overflow).

## Usage

    beprobe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    beprobe.py emit  <libaptXAdaptiveEnc3.so>   # paste-ready vendor_cmp test

Variants (`nopad` / `flag0` / `short_pad` / `mid_pad` / `long_pad` /
`packet_path` / `f4_nz`). `emit` prints the `vendor_bep` test pasted
into `crates/aptx-r3/src/framing.rs`.

Requires: `qemu-system-hexagon`, and `llvm-nm` / `llvm-objdump` /
`llvm-mc` / `llvm-objcopy` (via `LLVM_BIN`).