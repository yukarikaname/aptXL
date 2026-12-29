//! Mirror of the framing-layer bit writers.
//!
//! This module is the seed of the framing layer (see
//! `docs/ARCHITECTURE.md` §5.3 "Framing / padding / chunk sizing"); the
//! larger stateful routines (`AxWritePadding`, …) will join it as they
//! are mirrored. The first piece is the trivial, clean `AxFramerWrOLAHdr`.

use crate::bitbuf::{BitBuffer, SrcDesc};

/// One `AxBitWr_Write(handle, value, width)` emitted by a framing writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramingWrite {
    /// The written value.
    pub value: i32,
    /// The written bit width.
    pub width: i32,
}

/// Mirror of `AxFramerWrOLAHdr` (`0x7280`, 20 bytes).
///
/// The routine emits a single write: the 8-bit framer-kind field — the
/// byte at `handle[0x3]`, masked to 7 bits — at width 8:
///
/// ```text
/// kind  = memub(handle + 3)                 // handle[0x3]
/// BitWr_Write(handle, value = kind & 0x7f, width = 8)
/// ```
///
/// Vendor subtlety (pinned by `tools/validate_olaheader`): the kind byte
/// is read by `memub(r0 + 3)` where `r0` is the *entry* handle — the
/// memub shares its packet with `r0 = r1 + 0x2280`, so the same-packet
/// old-value rule makes it read the caller's `r0`, not the recomputed
/// handle. The caller (`aptX3Encode`) sets `r0 = handle = framer +
/// 0x2280`, and the write handle is `r1 + 0x2280` (the same value). The
/// mirror therefore takes the kind byte directly; the handle/offset
/// mechanics are vendor detail.
pub fn ola_header(kind_byte: u8) -> FramingWrite {
    FramingWrite {
        value: (kind_byte as i32) & 0x7F,
        width: 8,
    }
}

/// The struct side effects of one `AxFramerWrPadding` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramerPadOut {
    /// `r2[0x14]` — `max(L, 0)`, the (clamped) padding length. The vendor
    /// stores it only when the optional-out pointer is non-null; the
    /// caller decides. Always computed, on every path that reaches the
    /// length check (the store shares the branch's execution group).
    pub opt_len: i32,
    /// `r3[0x8]` — the consumed offset after the call: `new_total` on the
    /// padding path, `consumed` (unchanged) on the early-exit paths. The
    /// caller stores it to both `r3[0x8]` and `framer[0x14]`.
    pub consumed_out: i32,
}

/// Mirror of `AxFramerWrPadding` (`0x6df4`, 316 bytes) — the live
/// run-length padding writer shared by the packet framers.
///
/// It pads `buffer[consumed .. new_total]` (`L = new_total - consumed`
/// bytes), where `new_total = framer[0x18] + framer[0x4]` and `consumed =
/// framer[0x14]`. Every rule below is vendor-verified under qemu by
/// `tools/validate_framerwrpadding` (see `docs/ARCHITECTURE.md` §5.3):
///
/// * `L <= 0` or `flag == 0` (`framer[0x8]`): no padding; the region is
///   untouched and `consumed_out = consumed`.
/// * Otherwise the region is zeroed, `buffer[consumed] = 0x80` (the
///   marker — written on *both* the short and long paths: the store
///   shares the branch's execution group), and then:
///   * **short** (`L <= 0xff`): the tail byte `L - 1` at the region's
///     last byte (which overwrites the `0x80` marker when `L == 1`).
///   * **long** (`L > 0xff`): `R = (L - 256) / 255` run bytes (magic
///     division `×0x80808080 >> 39`, so `R = 0` for `L <= 510`) of
///     `0xff` at the region's end, then the tail `(L - 256) - 255·R`
///     just before the run.
/// * `marker` (`framer[0xa0]`'s pointee) is set to `r4`, then `|= 0x80`
///   on the padding path — *before* the zeroing, so a marker that
///   aliases into the region is cleared by it (the alias edge case is
///   the caller's concern; the mirror takes a separate byte).
///
/// The vendor also stores a GOT-loaded global pointer to `r1[0x22a0]`;
/// that caller-injected side effect is left to the caller, like the
/// vendor's other injected globals.
#[allow(clippy::too_many_arguments)]
pub fn framer_wr_padding(
    buffer: &mut [u8],
    consumed: i32,
    new_total: i32,
    flag: u8,
    marker: &mut u8,
    r4: u8,
) -> FramerPadOut {
    let l = new_total.wrapping_sub(consumed);
    let opt_len = if l > 0 { l } else { 0 };

    // 0x6e1c: *marker = r4 (unconditional, before every branch).
    *marker = r4;

    // 0x6e4c / 0x6e58: early exits leave the region and consumed alone.
    if l <= 0 || flag == 0 {
        return FramerPadOut {
            opt_len,
            consumed_out: consumed,
        };
    }

    // Full path.
    // 0x6e7c: *marker |= 0x80 (read-modify-write; runs before the zeroing
    // that shares its execution group with the memset call).
    *marker |= 0x80;

    let lo = consumed as usize;
    let hi = new_total as usize;
    // 0x6e70: memset(buffer + consumed, 0, L) — zero the region.
    for b in buffer[lo..hi].iter_mut() {
        *b = 0;
    }
    // 0x6e8c: the 0x80 marker at the region head (both paths — it shares
    // the short/long branch's execution group).
    buffer[lo] = 0x80;

    if l <= 0xff {
        // Short: the tail byte at the region's last position. For L == 1
        // this overwrites the 0x80 marker (0x6f10 runs after 0x6e8c).
        buffer[lo + (l as usize) - 1] = (l - 1) as u8;
    } else {
        // Long: R = (L - 256) / 255 via the vendor's magic division
        // ((L + 254 - min(L, 510)) * 0x80808080) >> 39; R = 0 for
        // 256 <= L <= 510.
        let x = l + 254 - core::cmp::min(l, 510);
        let r = (((x as u64) * 0x8080_8080) >> 39) as i32;
        let r_us = r as usize;
        // 0x6ec4: memset(buffer + new_total - R - 1, 0xff, R + 1).
        for b in buffer[hi - r_us - 1..hi].iter_mut() {
            *b = 0xff;
        }
        // 0x6efc/0x6f10: tail (L - 256) - 255·R just before the run.
        let t = (l - 256).wrapping_sub(255 * r) as u8;
        buffer[hi - r_us - 2] = t;
    }

    FramerPadOut {
        opt_len,
        consumed_out: new_total,
    }
}

/// Mirror of `AxBufMoveWithLimit` (`0xd144`, 116 bytes) — the framing
/// layer's buffer mover: copies the pending bytes of the source
/// descriptor into the destination descriptor's free space, advancing
/// both descriptors. Every rule below is vendor-verified under qemu by
/// `tools/validate_bufmovewithlimit` (see `docs/ARCHITECTURE.md` §5.3).
///
/// Vendor descriptor-field mapping (the 28-byte `SrcDesc` layout):
///
/// * source pending = `desc2.write_off - desc2.read_off`
///   (`desc2[2] - desc2[1]`);
/// * dest free = `desc1.x - desc1.write_off` (`desc1[3] - desc1[2]`);
/// * the copy runs `desc1.base + desc1.write_off ← desc2.base +
///   desc2.read_off` for `n` bytes (the bases cancel into the
///   caller-provided `dst`/`src` regions);
/// * on success `desc2.read_off += n` and `desc1.write_off += n`.
///
/// The limit semantics (all pinned empirically):
///
/// * guard: `(limit + 1)` as **unsigned** `> 0x801` → return `0x800a`
///   and touch nothing — so `limit == -1` is the no-limit sentinel
///   (`-1 + 1 == 0`), `0..=0x800` are caps, and `-2` errors (the wrap
///   to `0xffffffff` fails the guard);
/// * `limit <= 0` means **no limit** (`lim0` moves exactly like
///   `-1`); `limit > 0` caps the move at `limit` (`lim5`);
/// * `n = min(source_pending, dest_free, cap)`; `n == 0` (checked
///   *before* the cap) → no-op, return 0.
///
/// The cap reads the `0xd16c` `cmp.gt(limit, #0)` predicate at `0xd194`
/// — the `0xd188` compound cmp-jump in between does **not** write
/// predicates (the recorded ISA rule; `lim5` settles it empirically).
///
/// Caller contract (house style): the `dst`/`src` regions cover
/// `desc.write_off`/`desc.read_off` + `n` — the vendor writes through
/// raw pointers with no bounds checks.
pub fn buf_move_with_limit(
    desc1: &mut SrcDesc,
    desc2: &mut SrcDesc,
    dst: &mut [u8],
    src: &[u8],
    limit: i32,
) -> i32 {
    // 0xd154: (limit + 1) unsigned > 0x801 → 0x800a.
    let lp = (limit as u32).wrapping_add(1);
    if lp > 0x801 {
        return 0x800a;
    }
    // 0xd17c–0xd188: n0 = minu(source pending, dest free) — the
    // UNSIGNED minimum (the vendor's `minu`: a negative avail wraps to
    // huge and loses to any non-negative avail; n0 == 0 → no-op). The
    // BEP `nopad` fixture pinned this: avail1 = -1, avail2 = 0 → the
    // vendor exits without moving (a signed min would proceed with
    // n0 = -1).
    let avail2 = desc2.write_off.wrapping_sub(desc2.read_off);
    let avail1 = desc1.x.wrapping_sub(desc1.write_off);
    let n0 = if (avail2 as u32) < (avail1 as u32) {
        avail2
    } else {
        avail1
    };
    if n0 == 0 {
        return 0;
    }
    // 0xd18c/0xd194: limit > 0 caps via minu(n0, limit); limit <= 0 is
    // no-limit. (n0 > 0 and limit > 0 here, so the unsigned min equals
    // the signed one.)
    let n = if limit > 0 {
        if (n0 as u32) < (limit as u32) {
            n0
        } else {
            limit
        }
    } else {
        n0
    };
    // 0xd19c: memcpy(desc1.base + desc1.write_off,
    //               desc2.base + desc2.read_off, n).
    let d = desc1.write_off as usize;
    let s = desc2.read_off as usize;
    dst[d..d + n as usize].copy_from_slice(&src[s..s + n as usize]);
    // 0xd1a4/0xd1a8: advance both descriptors.
    desc2.read_off = desc2.read_off.wrapping_add(n);
    desc1.write_off = desc1.write_off.wrapping_add(n);
    0
}

/// Mirror of `AxBitBufferMove` (`0x7760`, 656 B — fully self-contained,
/// no calls) — moves the source handle's pending bit state into the
/// destination handle: the framing layer's inter-buffer hand-off used
/// by the `AxFramerBegain` long paths. Every rule below is
/// vendor-verified under qemu by `tools/validate_bitbuffermove` (10
/// variants, incl. a byte-exact replay of the `Rlong8d64` stitch) — see
/// `docs/ARCHITECTURE.md` §5.3.
///
/// The three phases compose (the `combined` variant proves it):
///
/// 1. **Mailbox** (`src.word0` = value, `src.bitoff` = width): when the
///    width ≠ 0, `value = word0 & ((1 << width) - 1)` is stored back,
///    written into `dst` with the verified [`BitBuffer::bitwr_write`]
///    (the vendor inlines the exact `AxBitWr_Write` idiom), then the
///    mailbox is cleared. Width 0 skips the phase **and the clear**
///    (the clear at `0x7878` is only reached via the mailbox path). The
///    vendor's third call argument is dead (`0x7764` sets `r2 = -1`
///    unconditionally — the `7` `AxFramerBegain` passes is a vestige;
///    the `mailbox_arg3` variant proves it).
/// 2. **Stitch copy**: while `src.write >u src.read` (unsigned):
///    `merged = dst.acc | (src_byte >> dst_used)` with
///    `dst_used = 8 - dst.bitpos` (constant across the loop);
///    `*dst.write = merged`; `dst.acc = src_byte << dst.bitpos`; both
///    pointers advance. `dst.bitpos` never changes — the move appends
///    the source bitstream at the destination's current bit offset.
/// 3. **Partial merge**: when `src.bitpos != 8`: an inlined
///    `bitwr_write` of `dst` with `src.acc >> src.bitpos` at width
///    `8 - src.bitpos`, then `src.acc = 0` / `src.bitpos = 8`
///    (same-group with the return). `src.bitpos == 8` returns
///    untouched.
///
/// The vendor returns the dst handle (`r0`, never written) — an identity
/// with no information in the typed mirror, so this returns `()`.
///
/// Caller contract (house style): `dst_buf`/`src_buf` cover the handles'
/// `desc.base`-relative `write`/`read` pointers for the whole move;
/// `desc.base` is the region origin for the offset computation.
pub fn bit_buffer_move(
    dst: &mut BitBuffer,
    src: &mut BitBuffer,
    dst_buf: &mut [u8],
    src_buf: &[u8],
) {
    // Phase 1: mailbox → dst (inlined BitWr_Write), then clear.
    if src.bitoff != 0 {
        let width = src.bitoff as u32;
        // 0x7770: mask = (1 << width) - 1 (32-bit wrapping shift, as the
        // vendor's `asl`).
        let mask = 1i32.wrapping_shl(width).wrapping_sub(1);
        let value = src.word0 & mask;
        src.word0 = value;
        dst.bitwr_write(dst_buf, value as u32, width);
        // 0x7878: clear the mailbox (only on this path).
        src.word0 = 0;
        src.bitoff = 0;
    }

    // Phase 2: stitch-copy the pending bytes (unsigned guard, 0x7884).
    let dst_used = 8 - dst.bitpos as i32;
    let mut s = src.read.wrapping_sub(src.desc.base) as usize;
    let mut d = dst.write.wrapping_sub(dst.desc.base) as usize;
    while (src.write as u32) > (src.read as u32) {
        let b = src_buf[s];
        // 0x7894/0x7898: merged = dst.acc | (src_byte >> dst_used).
        let merged = dst.acc | ((b as i32) >> dst_used) as u8;
        dst_buf[d] = merged;
        // 0x78a0/0x78a4: dst.acc = src_byte << dst.bitpos (byte store).
        dst.acc = ((b as i32) << dst.bitpos as i32) as u8;
        s += 1;
        src.read = src.read.wrapping_add(1);
        d += 1;
        dst.write = dst.write.wrapping_add(1);
    }

    // Phase 3: partial-acc merge + src reset (same-group, 0x79d8).
    if src.bitpos != 8 {
        let value = (src.acc as i32) >> (src.bitpos as i32);
        let width = 8 - src.bitpos as i32;
        dst.bitwr_write(dst_buf, value as u32, width as u32);
        src.acc = 0;
        src.bitpos = 8;
    }
}

/// Output of the `AxFramerBuildExtendedPacket` mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildExtPacketOut {
    /// `framer[0x14]` final (consumed) — == `desc_arg.write_off` after
    /// the call.
    pub consumed: i32,
    /// `framer[0x18]` final (new_total == `desc_arg[3]`, the `framer4`
    /// cancels).
    pub new_total: i32,
    /// `framer[0xa0]` — the reserved write pointer (the PRE-increment
    /// wp, the same-packet old-value quirk as `AxFramerBegain`).
    pub reserved_wp: i32,
    /// `*framer[0xa0]` — the reserved byte: `0x02` without padding,
    /// `0x82` with (the `0x02` never aliases the zeroed region: the
    /// region starts at consumed+1+n, above the reservation).
    pub marker: u8,
    /// `framer[0x3c]` — the frame handle's write pointer (post
    /// reservation).
    pub handle_wp: i32,
    /// The `framer[0x78..0xa0]` snapshot: the handle with the
    /// post-increment wp (the Begain-verified same-group mechanism).
    pub snapshot: BitBuffer,
    /// The `AxFramerWr2Pkt` gate/bookkeeping block result.
    pub wr2pkt: Wr2PktOut,
}

/// Mirror of `AxFramerBuildExtendedPacket` (`0x6aa0`, 588 B; 1 caller) —
/// the extended-packet builder: an `AxFramerBegain` prologue, the
/// `AxFramerWr2Pkt` body, and the `AxFramerWrPadding`-identical inline
/// padding, composed. Every rule is vendor-verified under qemu by
/// `tools/validate_framerbuildextpacket` (7 variants: both padding
/// gates, short/mid/long padding, the packet path, the `framer[4]`
/// cancellation — see `docs/ARCHITECTURE.md` §5.3).
///
/// Field mapping: the 28-byte `desc_arg` is copied to `framer+0xc`, so
/// `framer[0x14]`/`framer[0x18]` ALIAS the descriptor copy's
/// `write_off`/`x` (consumed/new_total are buffer OFFSETS; the handle's
/// wp and `framer[0xa0]` are absolute addresses). `flag` is
/// `framer[0x8]`; `gate` is `framer[0x2]`.
///
/// Sequence:
///
/// 1. desc copy + [`BitBuffer::set_buf`];
/// 2. `framer[0x18] = desc[3] - framer[4]` (the descriptor copy's `x`);
/// 3. byte reservation (`framer[0xa0]` = the pre-increment wp) + handle
///    snapshot (post-increment wp) + `wp += 1`;
/// 4. `consumed += 1`;
/// 5. the [`framer_wr2pkt`] body (unconditional
///    [`buf_move_with_limit`] + the gate/bookkeeping block);
/// 6. `*framer[0xa0] = 0x02` (the reserved byte);
/// 7. `new_total = framer[0x18] + framer[4]` (== `desc_arg[3]`), stored
///    back; `L = new_total - consumed`;
/// 8. padding when `L > 0 && flag != 0` — the [`framer_wr_padding`]
///    formulas verbatim (zero region, `0x80` head marker, short/long
///    `0xff` run + tail), then `*framer[0xa0] |= 0x80` and
///    `consumed = new_total`;
/// 9. `desc_arg.write_off = consumed` (the caller's descriptor sync);
///    the vendor returns 0 — modelled by the struct itself.
///
/// Caller contract (house style): `framer_buf` covers the descriptor's
/// `base`-relative offsets for the whole move/padding; the reserved
/// byte lies inside `framer_buf`.
#[allow(clippy::too_many_arguments)]
pub fn framer_build_ext_packet(
    gate: u8,
    framer4: i32,
    flag: u8,
    c29fc: u8,
    desc_arg: &mut SrcDesc,
    composer_desc: &mut SrcDesc,
    composer: &mut BitBuffer,
    framer_buf: &mut [u8],
    composer_buf: &mut [u8],
) -> BuildExtPacketOut {
    // 1-3: the desc copy (framer+0xc), then framer[0x18] = desc[3] -
    // framer[4] (aliases fdesc.x) — and the `0x6ae4` store is
    // same-group with the SetBuf call, so it COMMITS BEFORE the callee
    // reads the descriptor: SetBuf's spare sees the adjusted `x` (the
    // BEP `f4_nz` fixture pinned this: spare = base + x0 - framer4,
    // while every framer4==0 fixture is indistinguishable).
    let mut fdesc = *desc_arg;
    fdesc.x = fdesc.x.wrapping_sub(framer4);
    let mut handle = BitBuffer::set_buf(&fdesc);
    // 3: reservation (pre-increment wp, as AxFramerBegain) + snapshot
    //    (post-increment wp, the same-group commit).
    let reserved_wp = handle.write;
    let snapshot = BitBuffer {
        write: handle.write.wrapping_add(1),
        ..handle
    };
    handle.write = reserved_wp.wrapping_add(1);
    // 4: consumed += 1.
    fdesc.write_off = fdesc.write_off.wrapping_add(1);
    // 5: the Wr2Pkt body (move + gate/bookkeeping).
    let wr = framer_wr2pkt(
        gate,
        c29fc,
        &mut fdesc,
        composer_desc,
        composer,
        framer_buf,
        composer_buf,
    );
    // 6: the reserved-byte marker.
    let reserved_off = (reserved_wp.wrapping_sub(fdesc.base)) as usize;
    framer_buf[reserved_off] = 0x02;
    let mut marker = 0x02u8;
    // 7: new_total (framer4 cancels: new_total == desc_arg[3]).
    let new_total = fdesc.x.wrapping_add(framer4);
    fdesc.x = new_total;
    // 8: the inline padding — the framer_wr_padding formulas verbatim.
    let pad = framer_wr_padding(
        framer_buf,
        fdesc.write_off,
        new_total,
        flag,
        &mut marker,
        0x02,
    );
    framer_buf[reserved_off] = marker;
    fdesc.write_off = pad.consumed_out;
    // 9: the caller's descriptor sync.
    desc_arg.write_off = fdesc.write_off;
    BuildExtPacketOut {
        consumed: fdesc.write_off,
        new_total,
        reserved_wp,
        marker,
        handle_wp: handle.write,
        snapshot,
        wr2pkt: wr,
    }
}

/// Output of the `AxFramerWr2Pkt` mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wr2PktOut {
    /// `composer[0x2290]` — the composer handle's read pointer after the
    /// call.
    pub c2290: i32,
    /// `composer[0x2294]` — the composer handle's write pointer after the
    /// call.
    pub c2294: i32,
    /// `composer[0x2298]` — the handle's spare cell; written (to
    /// `composer_desc.base + x`) on the packet path only.
    pub c2298: Option<i32>,
}

/// Mirror of `AxFramerWr2Pkt` (`0x6cec`, 264 B) — the framing layer's
/// packet-flush phase: it moves the composer descriptor's pending bytes
/// into the framer descriptor, conditionally flushes the composer bit
/// buffer, and updates the composer handle's read/wp pointers. Every
/// rule below is vendor-verified under qemu by
/// `tools/validate_framerwr2pkt` (6 variants, both paths, flush/no-flush,
/// gated/ungated — see `docs/ARCHITECTURE.md` §5.3).
///
/// Field mapping (the vendor structs): `composer_desc` is the
/// `SrcDesc` at `composer+0x2264` (base/off1/off2/x = 0x2264..0x2270);
/// `composer` is the bit-buffer handle at `composer+0x2280` whose
/// read/wp/spare words are `composer[0x2290]/[0x2294]/[0x2298]`; the
/// framer's `0x14`/`0x18` alias its descriptor copy's write_off/x
/// (free space = `framer18 - framer14`).
///
/// Semantics:
///
/// 1. `buf_move_with_limit(framer_desc, composer_desc, -1)` —
///    unconditional (the `-1` no-limit is same-group with the call).
/// 2. **Packet path** ⟺ `c29fc != 0 && gate != 1`: when
///    `framer[0x18] > framer[0x14]` — read POST-move (the descriptor
///    copy's words alias `framer[0x14]`/`[0x18]`, and the move advances
///    the former; the vendor's `0x6d84` read sits after the `0x6d24`
///    call) — `BitBuffer::flush` on the composer handle + a second
///    move; then `c2290 = base + off1`,
///    `c2294 = base + off2`, `c2298 = base + x`. (The vendor's
///    `c2294 = &c2298` pointer computation at `0x6dd4` is *dead* — the
///    `0x6de0` store shares its packet and reads the old `r2`
///    (`base + off2`); the same-packet old-value rule, again.)
/// 3. **Bookkeeping path** otherwise: `off1 == off2` → both zeroed;
///    `c2290 = base + (off2 != off1 ? off1 : 0)`,
///    `c2294 = base + (off2 != off1 ? off2 : 0)` — the handle's
///    read/wp sync to the descriptor offsets; `c2298` untouched.
///
/// Caller contract: `framer_buf`/`composer_buf` cover the descriptors'
/// `base`-relative offsets; the composer handle's `desc.base` equals
/// `composer_desc.base` (the vendor's sdesc points at the same buffer).
pub fn framer_wr2pkt(
    gate: u8,
    c29fc: u8,
    framer_desc: &mut SrcDesc,
    composer_desc: &mut SrcDesc,
    composer: &mut BitBuffer,
    framer_buf: &mut [u8],
    composer_buf: &mut [u8],
) -> Wr2PktOut {
    // 0x6d24: the unconditional move (limit -1 same-group with the call).
    // The move advances `framer_desc.write_off`, which ALIASES the
    // vendor's `framer[0x14]` (the descriptor copy at framer+0xc shares
    // its words 2/3 with framer[0x14]/[0x18]) — so the flush condition
    // below reads the POST-move values, exactly where the vendor's
    // `0x6d84` read sits after the `0x6d24` call (`framer[0x18]` =
    // `framer_desc.x`, which the move never touches).
    buf_move_with_limit(framer_desc, composer_desc, framer_buf, composer_buf, -1);

    let base = composer_desc.base;
    if c29fc != 0 && gate != 1 {
        // Packet path (0x6d84).
        if framer_desc.x > framer_desc.write_off {
            // 0x6d90: Flush(the composer handle) — the r0 setup is
            // same-group with the call; 0x6da0: the second move.
            composer.flush(composer_buf);
            buf_move_with_limit(framer_desc, composer_desc, framer_buf, composer_buf, -1);
        }
        // 0x6dac bookkeeping — see the dead-pointer note above.
        Wr2PktOut {
            c2290: base.wrapping_add(composer_desc.read_off),
            c2294: base.wrapping_add(composer_desc.write_off),
            c2298: Some(base.wrapping_add(composer_desc.x)),
        }
    } else {
        // Bookkeeping path (0x6d44): equal offsets reset to zero.
        let (off1, off2) = if composer_desc.read_off == composer_desc.write_off {
            composer_desc.read_off = 0;
            composer_desc.write_off = 0;
            (0, 0)
        } else {
            (composer_desc.read_off, composer_desc.write_off)
        };
        Wr2PktOut {
            c2290: base.wrapping_add(off1),
            c2294: base.wrapping_add(off2),
            c2298: None,
        }
    }
}

/// The path `AxFramerBegain` took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramerBegainPath {
    /// Short form: `unread == 0` and no buffer management — the header is
    /// written and the in-flight carry is reported.
    Short,
    /// Overlap continuation (`unread != 0`, no buffer management): the
    /// composer's flushed byte is stitch-copied into the frame stream and
    /// the variable-width overlap prefix precedes the header — the
    /// in-vivo f2/f3 route, mirrored (the `Rf2` fixtures).
    Overlap,
    /// Buffer management or the `0x7150` zero-fill sub-path — not
    /// mirrored; the vendor call sequences are recorded in
    /// `tools/validate_framerbegain/README.md`.
    Long,
}

/// The in-flight partial-byte carry `AxFramerBegain` hands to the next
/// phase: copied to `composer[0x2288]` / `composer[0x228c]` right before
/// the exit reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramerBegainCarry {
    /// `composer[0x2288]` — the accumulator byte after the header write.
    pub acc: u8,
    /// `composer[0x228c]` — the free capacity after the header write.
    pub bitpos: i32,
}

/// Inputs of the `AxFramerBegain` mirror (the vendor-relevant fields).
#[derive(Debug, Clone, Copy)]
pub struct FramerBegainIn {
    /// `framer[0x2]` — the header gate (header written iff `== 1`).
    pub gate: u8,
    /// `framer[0x4]`.
    pub framer4: i32,
    /// The 28-byte source descriptor (`r2`). `desc.write_off` feeds the
    /// buffer-management gate (`r22 = desc.x − desc.write_off` — the
    /// `0x6f6c` load reads the OLD `r18` = the arg3 descriptor, pinned
    /// by the `Rf2` fixture pair). The composer handle itself is the
    /// [`framer_begain`] `composer` argument (the vendor flushes +
    /// reads it inside the call).
    pub desc: SrcDesc,
    /// `composer[0x12a5]` — the FT byte.
    pub ft: u8,
    /// `composer[0x12b4]` — the type byte.
    pub type_byte: u8,
    /// `composer[0x29c8]` — the header value field.
    pub h29c8: i32,
    /// `*composer[0x229c]` — the composer scratch descriptor's base:
    /// the exit bookkeeping (`0x7248`/`0x7250`) stores it at
    /// `composer[0x2290]`/`[0x2294]` = the composer handle's
    /// read/write — applied to the `composer` argument by the mirror
    /// (the in-vivo capture: every Begain exit parks the composer at
    /// the data base).
    pub composer_sdesc_base: i32,
}

/// Output of the `AxFramerBegain` mirror. The `Long` variant carries only
/// the pre-branch state (the unmirrored buffer-management / zero-fill
/// routes bail out before any frame-buffer write).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramerBegainOut {
    /// Short form: header written (when gated), carry + exit state.
    Short {
        /// `framer[0x18] = desc.x − framer4` (`0x6f84`, pre-branch).
        framer18: i32,
        /// `framer[0xa0]` — the *pre*-increment write pointer (points at
        /// the reserved first buffer byte; the old-value rule, see the
        /// function docs).
        reserved_wp: i32,
        /// The `framer[0x78..0xa0]` snapshot: the handle with the
        /// *post*-increment wp (the `0x6f9c` `amemcpy`, same-group
        /// commit — see the function docs).
        snapshot: BitBuffer,
        /// The final frame handle after the exit `Flush` + reset.
        handle: BitBuffer,
        /// The carry copied to `composer[0x2288]`/`[0x228c]`.
        carry: FramerBegainCarry,
        /// `composer[0x2290]`/`[0x2294]` = `*composer[0x229c]`
        /// (`0x7244`–`0x7250`); `composer[0x2268]`/`[0x226c]` are zeroed.
        composer_base: i32,
    },
    /// Overlap-continuation route (the in-vivo f2/f3 path, the `Rf2`
    /// fixtures): the composer's flushed byte(s) are stitch-copied into
    /// the frame stream, the variable-width overlap prefix precedes the
    /// header — the same exit shape as [`FramerBegainOut::Short`].
    Overlap {
        /// `framer[0x18] = desc.x − framer4`.
        framer18: i32,
        /// `framer[0xa0]` — the *pre*-increment write pointer.
        reserved_wp: i32,
        /// The `framer[0x78..0xa0]` snapshot.
        snapshot: BitBuffer,
        /// The final frame handle after the exit `Flush` + reset.
        handle: BitBuffer,
        /// The carry copied to `composer[0x2288]`/`[0x228c]` — the f2/f3
        /// capture pins `{acc=0x4, bitpos=2}`.
        carry: FramerBegainCarry,
        /// `composer[0x2290]`/`[0x2294]` = `*composer[0x229c]`.
        composer_base: i32,
    },
    /// Buffer-management / zero-fill path: pre-branch state only.
    Long {
        /// `framer[0x18] = desc.x − framer4`.
        framer18: i32,
        /// `framer[0xa0]` — the reserved write pointer.
        reserved_wp: i32,
        /// The `framer[0x78..0xa0]` snapshot.
        snapshot: BitBuffer,
    },
}

/// Mirror of `AxFramerBegain` (`0x6f30`, 836 bytes) — the frame opener.
///
/// It opens one frame's bit buffer: `SetBuf` from the 28-byte descriptor,
/// reserves the buffer's first byte, snapshots the handle, flushes the
/// composer bit buffer (the previous frame's drive residue), writes the
/// overlap prefix + 9-bit header (gated on `framer[0x2] == 1`), and hands
/// the in-flight partial byte to the next phase via
/// `composer[0x2288]`/`[0x228c]`. Every rule below is
/// vendor-verified under qemu by `tools/validate_framerbegain` (real
/// bit-buffer functions + PLT logging trampolines; see
/// `docs/ARCHITECTURE.md` §5.3):
///
/// * **Byte reservation** (`0x6f90`–`0x6fa0`): after `SetBuf`, the write
///   pointer advances by 1 — the frame buffer's first byte is reserved
///   (the header starts at `buf[1]`). `framer[0xa0]` gets the
///   *pre*-increment wp (the store reads the old `r3` of its packet),
///   while the handle snapshot captures the *post*-increment wp (the
///   `handle[0x14]` store is same-group with the snapshot call and
///   commits before the callee reads) — both vendor-verified.
/// * **Path selection**: `r22 = desc.x − desc.write_off` (the `0x6f6c`
///   load reads the OLD `r18` = the arg3 descriptor — the same-packet
///   old-value rule; the `Rf2` fixture pair pins it: `desc[2]` ALONE
///   flips the buffer-management branch); `r26 = r22 − framer4`;
///   `r2 = r26 − (r26 >> 2)` (arithmetic); `r27 = unread >> 3` with
///   `unread` = the POST-FLUSH `GetUnRead(composer)` — the vendor
///   flushes inside the call at `0x6fa8`, so a nonzero `unread` is
///   always ≥ 8. Buffer management runs iff `r27 > r2` AND `r26 − 3 ≤
///   r27` (not mirrored — the in-vivo route has `desc[2] = 0` →
///   `r26 = desc.x ≫ r27`). `unread == 0` → short form; else → the
///   overlap-continuation route (`r2' = r27 ∈ 1..=126`; `r2' ≥ 127` →
///   the `0x7150` zero-fill sub-path, not mirrored).
/// * **Short form** (`unread == 0`): `0x70fc` commits `bitpos = 5`
///   (the same-packet store reads the PRE-cmp predicate — the fused
///   `0x6fc8` branch leaves `p0 = !cmp.gt(r27, r2)` = true exactly on
///   the no-buffer-management routes); `0x7104` jumps to `0x71a0`;
///   `0x71a4` jumps to `0x71c0` — no stitch. `0x7108` commits
///   `acc = 0x20 | ((type_byte << 6) & 0xff)` (fresh `p0 = (r2' ==
///   0)`, the group store with the taken jump). The header writes
///   from `bitpos = 5` → the captured f0/f1 carry `{0x10, 4}`.
/// * **Overlap form** (the in-vivo f2/f3 route — `Rf2c6a0d800e0` /
///   `Rf2c4a40d800e0`, the `.scratch/begain_desc.log` arg3 capture
///   `desc[2] = 0`): no preamble jump; the `0x7140` jump's slot store
///   commits `acc = (type_byte << 6) & 0xff` (NO setbit), and the
///   `0x7134`/`0x7194`/`0x7198` chain sets `framer[0x34] = 7 − width`
///   — a same-group store that COMMITS BEFORE the `0x718c` callee
///   reads the handle (the reservation/snapshot rule), so the overlap
///   prefix `BitWr_Write(r2' + 1, bit_length(r2' + 1))` ENTERS at
///   `bitpos = 7 − width` (the trampoline logs it: Rf2 width 2 → 5,
///   Rlong8d64 width 4 → 3). `0x71a4` falls through → [`bit_buffer_move`]
///   stitch-copies the composer's flushed byte(s) into the frame stream
///   (the merge ORs the source byte's top `8 − bitpos` bits into `acc`,
///   writes the merged byte at the write pointer, `acc = byte <<
///   bitpos`); the `0x71bc` epilogue gate (`spare >u wp`) admits the
///   header. The header write from `bitpos = 5 − width` produces the
///   captured f2/f3 carry `{0x4, 2}` (9-bit `V = h29c8 >> 3 = 1`: the
///   3-bit head `000` drains a whole byte, the `000001` remainder
///   places at `<< 2`).
/// * **Header writes** (`0x71c0` gate): Lossless (`clrbit(ft,0) == 0x10`)
///   → one 9-bit write of `h29c8 >> 3` (logical). Otherwise → a 1-bit
///   write of 1, then a 9-bit write of `h29c8` unshifted (the `0x71f0`
///   `h29e4` load is dead — overwritten same-group by `r2 = #1`).
/// * **Exit** (`0x7210`–`0x7250`): the carry (`acc`/`bitpos` after the
///   header write) is copied to `composer[0x2288]`/`[0x228c]`; then the
///   `{0, 8}` reset stores share the exit `Flush` call's group and commit
///   *before* the callee sees the handle — so the exit `Flush` never
///   drains on this path (the in-flight bits are carried, not flushed);
///   it only syncs `desc.write_off`. Finally `composer[0x2268]`/`[0x226c]`
///   are zeroed and `composer[0x2290]`/`[0x2294]` get `*composer[0x229c]`.
///
pub fn framer_begain(
    inp: &FramerBegainIn,
    buf: &mut [u8],
    composer: &mut BitBuffer,
    composer_buf: &mut [u8],
) -> FramerBegainOut {
    // 0x6f64–0x6f78: r22 = desc.x − desc.write_off (the 0x6f6c load
    // reads the OLD r18 = the arg3 descriptor — the same-packet
    // old-value rule; pinned by the Rf2 fixture pair, where desc[2]
    // ALONE flips the buffer-management branch); r26 = r22 − framer4.
    let r22 = inp.desc.x.wrapping_sub(inp.desc.write_off);
    let r26 = r22.wrapping_sub(inp.framer4);
    // 0x6f7c: SetBuf(handle = framer+0x28, desc = the framer+0xc copy).
    // The 0x6f84 framer[0x18] store is same-group with the SetBuf call
    // and COMMITS BEFORE the callee reads the descriptor: SetBuf's
    // spare sees the adjusted x (= desc.x − framer4; r26 + acc_in
    // cancels to the same value) — the same-group-commit rule proven
    // by the BEP `f4_nz` fixture, pinned here by `Rf4d32`.
    let mut fdesc = inp.desc;
    fdesc.x = fdesc.x.wrapping_sub(inp.framer4);
    let mut handle = BitBuffer::set_buf(&fdesc);
    // 0x6f84: framer[0x18] = r26 + desc.write_off (= desc.x − framer4 —
    // the SetBuf spare; the Rf4d32 fixture pins the same-group commit).
    let framer18 = r26.wrapping_add(inp.desc.write_off);
    // 0x6f90–0x6fa0: reserve the first buffer byte + snapshot. Two
    // packet subtleties, both vendor-verified (Rshort: framer[0xa0] =
    // 0x2200 while snapshot.write = 0x2201):
    //  * the `framer[0xa0]` store shares its packet with `r3 = wp + 1`
    //    and reads the *old* `r3` → framer[0xa0] = the pre-increment wp
    //    (the pointer to the reserved first byte);
    //  * the `handle[0x14]` store is same-group with the amemcpy call and
    //    commits before the callee reads → the snapshot captures the
    //    post-increment wp. The live handle continues from wp + 1.
    let setbuf_wp = handle.write;
    let snapshot = BitBuffer {
        write: setbuf_wp.wrapping_add(1),
        ..handle
    };
    let reserved_wp = setbuf_wp;
    handle.write = setbuf_wp.wrapping_add(1);

    // 0x6fa8: the vendor's Flush of the composer handle — the previous
    // frame's drive residue drains to composer_buf as a whole byte (the
    // post-flush unread is then a multiple of 8).
    let _ = composer.flush(composer_buf);
    // 0x6fb0: GetUnRead(composer handle).
    let unread = composer.get_unread();
    // 0x6fc0–0x6fc8 + 0x6fcc/0x6fd0: the buffer-management gate —
    // r27 = unread >> 3 (arithmetic), r2 = r26 − (r26 >> 2); the move
    // runs iff r27 > r2 AND r26 − 3 ≤ r27 (the Rlong fixtures; not
    // mirrored — the in-vivo route has desc[2] = 0 → r26 = desc.x).
    let r27 = unread >> 3;
    let r2 = r26.wrapping_sub(r26 >> 2);
    if r27 > r2 && r26.wrapping_sub(3) <= r27 {
        return FramerBegainOut::Long {
            framer18,
            reserved_wp,
            snapshot,
        };
    }

    let overlap = unread != 0;
    if overlap {
        // The overlap-continuation route (the in-vivo f2/f3 path; the
        // Rf2 fixtures + the begain_desc.log arg3 capture). The flush
        // byte-aligned the composer → r2' = unread >> 3 ≥ 1.
        let r2p = unread >> 3;
        if r2p >= 127 {
            // 0x7138 → 0x7150: the zero-fill sub-path — not mirrored.
            return FramerBegainOut::Long {
                framer18,
                reserved_wp,
                snapshot,
            };
        }
        // 0x7110: the shift loop computes width = bit_length(r2' + 1)
        // (r7 = width − 1 ≤ 6 → no zero-fill).
        let value = r2p.wrapping_add(1);
        let width = 32 - value.leading_zeros();
        // 0x7140: the jump's slot store commits acc = (type << 6) &
        // 0xff (r4 from 0x70f8 — NO setbit on this route).
        handle.acc = ((inp.type_byte as i32) << 6 & 0xff) as u8;
        // 0x7134/0x7194/0x7198: r3 = width + 1, then framer[0x34] =
        // 8 − r3 = 7 − width — and the 0x7198 store is same-group with
        // the 0x718c call, COMMITTING BEFORE the callee reads the
        // handle (the reservation/snapshot rule): the overlap write
        // ENTERS at bitpos = 7 − width, NOT the short route's 5.
        // Pinned by the trampoline entry states: Rf2 (width 2 → 5) +
        // Rlong8d64 (width 4 → 3). width = 7 → bitpos 0 → the write's
        // drain-first quirk applies.
        handle.bitpos = (7 - width) as u8;
        handle.bitwr_write(buf, value as u32, width);
        // 0x71a4: unread != 0 → no jump → the stitch copy. The 0x71bc
        // epilogue gate (spare >u the post-stitch wp) — pre-computed;
        // gate-off exits at 0x7254 without carry-out (not fixtured in
        // vivo: spare = base + desc.x is far ahead of the frame head).
        if (handle.spare as u32) <= (handle.write.wrapping_add(r2p) as u32) {
            return FramerBegainOut::Long {
                framer18,
                reserved_wp,
                snapshot,
            };
        }
        bit_buffer_move(&mut handle, composer, buf, composer_buf);
    } else {
        // Short form: 0x70fc commits bitpos = 5 (the same-packet store
        // reads the PRE-cmp predicate; the fused 0x6fc8 branch left p0
        // = !cmp.gt(r27, r2) = true on these routes); 0x7104 jumps to
        // 0x71a0; 0x71a4 (unread == 0) jumps to 0x71c0 — no stitch.
        // 0x7100/0x7108: acc = setbit((type_byte << 6) & 0xff, 5) —
        // the group store commits with the taken 0x7104 jump.
        handle.bitpos = 5;
        let r4 = ((inp.type_byte as i32) << 6) & 0xff;
        handle.acc = (r4 | 0x20) as u8;
    }

    // 0x71c0: the header gate.
    if inp.gate == 1 {
        // 0x71d8: Lossless ⟺ clrbit(ft, 0) == 0x10.
        if (inp.ft as i32) & !1 == 0x10 {
            // 0x71e4/0x7200: one 9-bit write of h29c8 >> 3 (logical).
            let value = (inp.h29c8 as u32) >> 3;
            handle.bitwr_write(buf, value, 9);
        } else {
            // 0x71f4/0x71fc/0x7200: a 1-bit write of 1 (the h29e4 load
            // at 0x71f0 is dead — same-group r2 = #1 wins), then the
            // 9-bit write of h29c8 unshifted.
            handle.bitwr_write(buf, 1, 1);
            handle.bitwr_write(buf, inp.h29c8 as u32, 9);
        }
    }

    // 0x7210–0x7220: carry the in-flight partial byte out.
    let carry = FramerBegainCarry {
        acc: handle.acc,
        bitpos: handle.bitpos as i32,
    };
    // 0x7224–0x722c: the {0, 8} reset stores share the exit Flush's
    // group and commit first → Flush never drains here; it only syncs
    // desc.write_off.
    handle.acc = 0;
    handle.bitpos = 8;
    handle.flush(buf);

    // 0x723c–0x7250: the exit bookkeeping — composer[0x2268]/[0x226c]
    // = 0 (the composer sdesc's read/write offsets) and
    // composer[0x2290]/[0x2294] = *composer[0x229c]: the composer
    // handle's read/write RESET to the scratch descriptor's base. The
    // in-vivo capture pins it (postbegain.log @0x4540): every Begain
    // exit parks the composer at {read = write = DATA_BASE} — the
    // 0x6fa8 flush's wp++ and the stitch's read++ are BOTH overwritten
    // here, so the drive#1-entry capture {acc=carry, bp, +0, +0}
    // follows directly.
    composer.desc.read_off = 0;
    composer.desc.write_off = 0;
    composer.read = inp.composer_sdesc_base;
    composer.write = inp.composer_sdesc_base;

    if overlap {
        FramerBegainOut::Overlap {
            framer18,
            reserved_wp,
            snapshot,
            handle,
            carry,
            composer_base: inp.composer_sdesc_base,
        }
    } else {
        FramerBegainOut::Short {
            framer18,
            reserved_wp,
            snapshot,
            handle,
            carry,
            composer_base: inp.composer_sdesc_base,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_to_seven_bits_at_width_eight() {
        assert_eq!(ola_header(0x00), FramingWrite { value: 0, width: 8 });
        assert_eq!(ola_header(0x01), FramingWrite { value: 1, width: 8 });
        assert_eq!(
            ola_header(0x42),
            FramingWrite {
                value: 0x42,
                width: 8
            }
        );
        assert_eq!(
            ola_header(0x7F),
            FramingWrite {
                value: 0x7F,
                width: 8
            }
        );
        // The high bit is masked off.
        assert_eq!(ola_header(0x80), FramingWrite { value: 0, width: 8 });
        assert_eq!(
            ola_header(0xFE),
            FramingWrite {
                value: 0x7E,
                width: 8
            }
        );
        assert_eq!(
            ola_header(0xFF),
            FramingWrite {
                value: 0x7F,
                width: 8
            }
        );
    }
}

#[cfg(test)]
mod vendor_cmp {
    use super::*;

    #[test]
    fn vendor_ola_header_matches() {
        // Generated by `tools/validate_olaheader/olaheader_probe.py`:
        // the (value, width) write the vendor emits, per framer-kind byte.
        // kind 0x00
        {
            let w = ola_header(0u8);
            assert_eq!(
                w,
                FramingWrite {
                    value: 0i32,
                    width: 8i32
                }
            );
        }
        // kind 0x01
        {
            let w = ola_header(1u8);
            assert_eq!(
                w,
                FramingWrite {
                    value: 1i32,
                    width: 8i32
                }
            );
        }
        // kind 0x42
        {
            let w = ola_header(66u8);
            assert_eq!(
                w,
                FramingWrite {
                    value: 66i32,
                    width: 8i32
                }
            );
        }
        // kind 0x7f
        {
            let w = ola_header(127u8);
            assert_eq!(
                w,
                FramingWrite {
                    value: 127i32,
                    width: 8i32
                }
            );
        }
        // kind 0x80
        {
            let w = ola_header(128u8);
            assert_eq!(
                w,
                FramingWrite {
                    value: 0i32,
                    width: 8i32
                }
            );
        }
        // kind 0xfe
        {
            let w = ola_header(254u8);
            assert_eq!(
                w,
                FramingWrite {
                    value: 126i32,
                    width: 8i32
                }
            );
        }
        // kind 0xff
        {
            let w = ola_header(255u8);
            assert_eq!(
                w,
                FramingWrite {
                    value: 127i32,
                    width: 8i32
                }
            );
        }
    }
    #[test]
    fn vendor_framer_wr_padding_matches() {
        // Generated by `frwpad_probe.py emit <so>`: vendor outputs
        // observed under qemu. buf is pre-filled with the 0xCC
        // sentinel; the mirror writes only the padded region.
        // == short: L=10 consumed=0 new_total=10 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 10, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 10);
            assert_eq!(out.consumed_out, 10);
            assert_eq!(marker, 0xbc);
            assert_eq!(
                &buf[0..10],
                &[0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x9]
            );
            assert_eq!(&buf[10..14], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == short1: L=1 consumed=0 new_total=1 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 1, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 1);
            assert_eq!(out.consumed_out, 1);
            assert_eq!(marker, 0xbc);
            assert_eq!(&buf[0..1], &[0x0]);
            assert_eq!(&buf[1..5], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == long255: L=255 consumed=0 new_total=255 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 255, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 255);
            assert_eq!(out.consumed_out, 255);
            assert_eq!(marker, 0xbc);
            assert_eq!(
                &buf[0..255],
                &[
                    0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0xfe
                ]
            );
            assert_eq!(&buf[255..259], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == long256: L=256 consumed=0 new_total=256 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 256, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 256);
            assert_eq!(out.consumed_out, 256);
            assert_eq!(marker, 0xbc);
            assert_eq!(
                &buf[0..256],
                &[
                    0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0xff
                ]
            );
            assert_eq!(&buf[256..260], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == long300: L=300 consumed=0 new_total=300 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 300, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 300);
            assert_eq!(out.consumed_out, 300);
            assert_eq!(marker, 0xbc);
            assert_eq!(
                &buf[0..300],
                &[
                    0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2c, 0xff
                ]
            );
            assert_eq!(&buf[300..304], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == long511: L=511 consumed=0 new_total=511 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 511, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 511);
            assert_eq!(out.consumed_out, 511);
            assert_eq!(marker, 0xbc);
            assert_eq!(
                &buf[0..511],
                &[
                    0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0xff,
                    0xff
                ]
            );
            assert_eq!(&buf[511..515], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == long766: L=766 consumed=0 new_total=766 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 766, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 766);
            assert_eq!(out.consumed_out, 766);
            assert_eq!(marker, 0xbc);
            assert_eq!(
                &buf[0..766],
                &[
                    0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0xff, 0xff, 0xff
                ]
            );
            assert_eq!(&buf[766..770], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == long767: L=767 consumed=0 new_total=767 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 767, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 767);
            assert_eq!(out.consumed_out, 767);
            assert_eq!(marker, 0xbc);
            assert_eq!(
                &buf[0..767],
                &[
                    0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
                    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x1, 0xff, 0xff,
                    0xff
                ]
            );
            assert_eq!(&buf[767..771], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == off5: L=5 consumed=5 new_total=10 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 5, 10, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 5);
            assert_eq!(out.consumed_out, 10);
            assert_eq!(marker, 0xbc);
            assert_eq!(&buf[5..10], &[0x80, 0x0, 0x0, 0x0, 0x4]);
            assert_eq!(&buf[10..14], &[0xCC, 0xCC, 0xCC, 0xCC]);
            assert_eq!(&buf[1..5], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
        // == zero: L=0 consumed=5 new_total=5 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 5, 5, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 0);
            assert_eq!(out.consumed_out, 5);
            assert_eq!(marker, 0x3c);
            assert_eq!(
                &buf[0..16],
                &[
                    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
                    0xCC, 0xCC, 0xCC
                ]
            );
        }
        // == neg: L=-10 consumed=10 new_total=0 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 10, 0, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 0);
            assert_eq!(out.consumed_out, 10);
            assert_eq!(marker, 0x3c);
            assert_eq!(
                &buf[0..16],
                &[
                    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
                    0xCC, 0xCC, 0xCC
                ]
            );
        }
        // == noflag: L=10 consumed=0 new_total=10 flag=0 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 10, 0, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 10);
            assert_eq!(out.consumed_out, 0);
            assert_eq!(marker, 0x3c);
            assert_eq!(
                &buf[0..16],
                &[
                    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
                    0xCC, 0xCC, 0xCC
                ]
            );
        }
        // == nor2: L=10 consumed=0 new_total=10 flag=1 r4=0x3c ==
        {
            let mut buf = [0xCCu8; 800];
            let mut marker = 0xAAu8;
            let out = framer_wr_padding(&mut buf, 0, 10, 1, &mut marker, 0x3c);
            assert_eq!(out.opt_len, 10);
            assert_eq!(out.consumed_out, 10);
            assert_eq!(marker, 0xbc);
            assert_eq!(
                &buf[0..10],
                &[0x80, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x9]
            );
            assert_eq!(&buf[10..14], &[0xCC, 0xCC, 0xCC, 0xCC]);
        }
    }
}

#[cfg(test)]
mod vendor_framerbegain {
    use super::*;

    /// The vendor fixture's buffer base (R_HDRBUF).
    const BASE: i32 = 0x2200;

    #[test]
    fn vendor_framer_begain_matches() {
        // Generated by `tools/validate_framerbegain/frmbeg_probe.py emit <so>`:
        // vendor AxFramerBegain outputs (real bit-buffer functions +
        // PLT logging trampolines) for the R-variant fixtures.
        // Rshort: counter=0 desc2=0x0 desc3=0x0 cbitpos=8 cacc=0x0 ft=0x10 -> Short
        {
            let inp = FramerBegainIn {
                gate: 1,
                framer4: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
                ft: 0x10,
                type_byte: 1,
                h29c8: 0x100,
                composer_sdesc_base: BASE,
            };
            // The composer handle seed (the R_HDRBUF-based
            // scratch sdesc); the mirror flushes it
            // internally (the vendor's 0x6fa8 Flush).
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BASE,
                write: BASE,
                spare: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut composer_buf = [0xCC_u8; 32];
            let mut buf = [0xCC_u8; 32];
            let out = framer_begain(&inp, &mut buf, &mut composer, &mut composer_buf);
            assert_eq!(
                buf,
                [
                    0xcc, 0x62, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
            match out {
                FramerBegainOut::Short {
                    framer18,
                    reserved_wp,
                    snapshot,
                    handle,
                    carry,
                    composer_base,
                } => {
                    assert_eq!(framer18, 0);
                    assert_eq!(reserved_wp, 8704);
                    assert_eq!(
                        (
                            snapshot.acc,
                            snapshot.bitpos,
                            snapshot.read,
                            snapshot.write,
                            snapshot.spare
                        ),
                        (0, 8, 8704, 8705, 8704),
                    );
                    assert_eq!(
                        (
                            handle.acc,
                            handle.bitpos,
                            handle.write,
                            handle.desc.write_off
                        ),
                        (0, 8, 8706, 2),
                    );
                    assert_eq!((carry.acc, carry.bitpos), (0, 4),);
                    assert_eq!(composer_base, BASE);
                }
                other => panic!("expected Short, got {other:?}"),
            };
        }
        // Rnonlossless: counter=0 desc2=0x0 desc3=0x0 cbitpos=8 cacc=0x0 ft=0x6 -> Short
        {
            let inp = FramerBegainIn {
                gate: 1,
                framer4: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
                ft: 0x6,
                type_byte: 1,
                h29c8: 0x100,
                composer_sdesc_base: BASE,
            };
            // The composer handle seed (the R_HDRBUF-based
            // scratch sdesc); the mirror flushes it
            // internally (the vendor's 0x6fa8 Flush).
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BASE,
                write: BASE,
                spare: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut composer_buf = [0xCC_u8; 32];
            let mut buf = [0xCC_u8; 32];
            let out = framer_begain(&inp, &mut buf, &mut composer, &mut composer_buf);
            assert_eq!(
                buf,
                [
                    0xcc, 0x78, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
            match out {
                FramerBegainOut::Short {
                    framer18,
                    reserved_wp,
                    snapshot,
                    handle,
                    carry,
                    composer_base,
                } => {
                    assert_eq!(framer18, 0);
                    assert_eq!(reserved_wp, 8704);
                    assert_eq!(
                        (
                            snapshot.acc,
                            snapshot.bitpos,
                            snapshot.read,
                            snapshot.write,
                            snapshot.spare
                        ),
                        (0, 8, 8704, 8705, 8704),
                    );
                    assert_eq!(
                        (
                            handle.acc,
                            handle.bitpos,
                            handle.write,
                            handle.desc.write_off
                        ),
                        (0, 8, 8706, 2),
                    );
                    assert_eq!((carry.acc, carry.bitpos), (0, 3),);
                    assert_eq!(composer_base, BASE);
                }
                other => panic!("expected Short, got {other:?}"),
            };
        }
        // Rlong8: counter=8 desc2=0x0 desc3=0x0 cbitpos=8 cacc=0x0 ft=0x10 -> Long
        {
            let inp = FramerBegainIn {
                gate: 1,
                framer4: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
                ft: 0x10,
                type_byte: 1,
                h29c8: 0x100,
                composer_sdesc_base: BASE,
            };
            // The composer handle seed (the R_HDRBUF-based
            // scratch sdesc); the mirror flushes it
            // internally (the vendor's 0x6fa8 Flush).
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BASE,
                write: BASE + 8,
                spare: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut composer_buf = [0xCC_u8; 32];
            let mut buf = [0xCC_u8; 32];
            let out = framer_begain(&inp, &mut buf, &mut composer, &mut composer_buf);
            match out {
                FramerBegainOut::Long {
                    framer18,
                    reserved_wp,
                    snapshot,
                } => {
                    assert_eq!(framer18, 0);
                    assert_eq!(reserved_wp, 8704);
                    assert_eq!(
                        (
                            snapshot.acc,
                            snapshot.bitpos,
                            snapshot.read,
                            snapshot.write,
                            snapshot.spare
                        ),
                        (0, 8, 8704, 8705, 8704),
                    );
                }
                other => panic!("expected Long, got {other:?}"),
            };
        }
        // Rlong1: counter=1 desc2=0x0 desc3=0x0 cbitpos=8 cacc=0x0 ft=0x10 -> Long
        {
            let inp = FramerBegainIn {
                gate: 1,
                framer4: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
                ft: 0x10,
                type_byte: 1,
                h29c8: 0x100,
                composer_sdesc_base: BASE,
            };
            // The composer handle seed (the R_HDRBUF-based
            // scratch sdesc); the mirror flushes it
            // internally (the vendor's 0x6fa8 Flush).
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BASE,
                write: BASE + 1,
                spare: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut composer_buf = [0xCC_u8; 32];
            let mut buf = [0xCC_u8; 32];
            let out = framer_begain(&inp, &mut buf, &mut composer, &mut composer_buf);
            match out {
                FramerBegainOut::Long {
                    framer18,
                    reserved_wp,
                    snapshot,
                } => {
                    assert_eq!(framer18, 0);
                    assert_eq!(reserved_wp, 8704);
                    assert_eq!(
                        (
                            snapshot.acc,
                            snapshot.bitpos,
                            snapshot.read,
                            snapshot.write,
                            snapshot.spare
                        ),
                        (0, 8, 8704, 8705, 8704),
                    );
                }
                other => panic!("expected Long, got {other:?}"),
            };
        }
        // Rlong8d64: counter=8 desc2=0x0 desc3=0x40 cbitpos=8 cacc=0x0 ft=0x10 -> Overlap
        {
            let inp = FramerBegainIn {
                gate: 1,
                framer4: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 64,
                },
                ft: 0x10,
                type_byte: 1,
                h29c8: 0x100,
                composer_sdesc_base: BASE,
            };
            // The composer handle seed (the R_HDRBUF-based
            // scratch sdesc); the mirror flushes it
            // internally (the vendor's 0x6fa8 Flush).
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BASE,
                write: BASE + 8,
                spare: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut composer_buf = [0xCC_u8; 32];
            let mut buf = [0xCC_u8; 32];
            let out = framer_begain(&inp, &mut buf, &mut composer, &mut composer_buf);
            // The alias fixture: the vendor's stitch
            // reads its own writes (one R_HDRBUF); the
            // mirror's separate buffers match only the
            // pre-divergence prefix.
            assert_eq!(&buf[..3], [0xcc, 0x44, 0xe6]);
            match out {
                FramerBegainOut::Overlap {
                    framer18,
                    reserved_wp,
                    snapshot,
                    handle,
                    carry,
                    composer_base,
                } => {
                    assert_eq!(framer18, 64);
                    assert_eq!(reserved_wp, 8704);
                    assert_eq!(
                        (
                            snapshot.acc,
                            snapshot.bitpos,
                            snapshot.read,
                            snapshot.write,
                            snapshot.spare
                        ),
                        (0, 8, 8704, 8705, 8768),
                    );
                    assert_eq!(
                        (
                            handle.acc,
                            handle.bitpos,
                            handle.write,
                            handle.desc.write_off
                        ),
                        (0, 8, 8715, 11),
                    );
                    assert_eq!((carry.acc, carry.bitpos), (0, 6),);
                    assert_eq!(composer_base, BASE);
                }
                other => panic!("expected Overlap, got {other:?}"),
            };
        }
        // Rf4d32: counter=0 desc2=0x0 desc3=0x20 cbitpos=8 cacc=0x0 ft=0x10 -> Short
        {
            let inp = FramerBegainIn {
                gate: 1,
                framer4: 4,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 32,
                },
                ft: 0x10,
                type_byte: 1,
                h29c8: 0x100,
                composer_sdesc_base: BASE,
            };
            // The composer handle seed (the R_HDRBUF-based
            // scratch sdesc); the mirror flushes it
            // internally (the vendor's 0x6fa8 Flush).
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BASE,
                write: BASE,
                spare: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut composer_buf = [0xCC_u8; 32];
            let mut buf = [0xCC_u8; 32];
            let out = framer_begain(&inp, &mut buf, &mut composer, &mut composer_buf);
            assert_eq!(
                buf,
                [
                    0xcc, 0x62, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
            match out {
                FramerBegainOut::Short {
                    framer18,
                    reserved_wp,
                    snapshot,
                    handle,
                    carry,
                    composer_base,
                } => {
                    assert_eq!(framer18, 28);
                    assert_eq!(reserved_wp, 8704);
                    assert_eq!(
                        (
                            snapshot.acc,
                            snapshot.bitpos,
                            snapshot.read,
                            snapshot.write,
                            snapshot.spare
                        ),
                        (0, 8, 8704, 8705, 8732),
                    );
                    assert_eq!(
                        (
                            handle.acc,
                            handle.bitpos,
                            handle.write,
                            handle.desc.write_off
                        ),
                        (0, 8, 8706, 2),
                    );
                    assert_eq!((carry.acc, carry.bitpos), (0, 4),);
                    assert_eq!(composer_base, BASE);
                }
                other => panic!("expected Short, got {other:?}"),
            };
        }
        // Rf2c6a0d800e0: counter=0 desc2=0x0 desc3=0x800 cbitpos=6 cacc=0x0 ft=0x10 -> Overlap
        {
            let inp = FramerBegainIn {
                gate: 1,
                framer4: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 2048,
                },
                ft: 0x10,
                type_byte: 0,
                h29c8: 0x8,
                composer_sdesc_base: BASE,
            };
            // The composer handle seed (the R_HDRBUF-based
            // scratch sdesc); the mirror flushes it
            // internally (the vendor's 0x6fa8 Flush).
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 6,
                read: BASE,
                write: BASE,
                spare: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut composer_buf = [0xCC_u8; 32];
            let mut buf = [0xCC_u8; 32];
            let out = framer_begain(&inp, &mut buf, &mut composer, &mut composer_buf);
            assert_eq!(composer_buf[0], 0x0, "the flushed residue byte");
            assert_eq!(
                buf,
                [
                    0xcc, 0x10, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
            match out {
                FramerBegainOut::Overlap {
                    framer18,
                    reserved_wp,
                    snapshot,
                    handle,
                    carry,
                    composer_base,
                } => {
                    assert_eq!(framer18, 2048);
                    assert_eq!(reserved_wp, 8704);
                    assert_eq!(
                        (
                            snapshot.acc,
                            snapshot.bitpos,
                            snapshot.read,
                            snapshot.write,
                            snapshot.spare
                        ),
                        (0, 8, 8704, 8705, 10752),
                    );
                    assert_eq!(
                        (
                            handle.acc,
                            handle.bitpos,
                            handle.write,
                            handle.desc.write_off
                        ),
                        (0, 8, 8707, 3),
                    );
                    assert_eq!((carry.acc, carry.bitpos), (4, 2),);
                    assert_eq!(composer_base, BASE);
                }
                other => panic!("expected Overlap, got {other:?}"),
            };
        }
        // Rf2c4a40d800e0: counter=0 desc2=0x0 desc3=0x800 cbitpos=4 cacc=0x40 ft=0x10 -> Overlap
        {
            let inp = FramerBegainIn {
                gate: 1,
                framer4: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 2048,
                },
                ft: 0x10,
                type_byte: 0,
                h29c8: 0x8,
                composer_sdesc_base: BASE,
            };
            // The composer handle seed (the R_HDRBUF-based
            // scratch sdesc); the mirror flushes it
            // internally (the vendor's 0x6fa8 Flush).
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x40,
                bitpos: 4,
                read: BASE,
                write: BASE,
                spare: 0,
                desc: SrcDesc {
                    base: BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut composer_buf = [0xCC_u8; 32];
            let mut buf = [0xCC_u8; 32];
            let out = framer_begain(&inp, &mut buf, &mut composer, &mut composer_buf);
            assert_eq!(composer_buf[0], 0x40, "the flushed residue byte");
            assert_eq!(
                buf,
                [
                    0xcc, 0x12, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
            match out {
                FramerBegainOut::Overlap {
                    framer18,
                    reserved_wp,
                    snapshot,
                    handle,
                    carry,
                    composer_base,
                } => {
                    assert_eq!(framer18, 2048);
                    assert_eq!(reserved_wp, 8704);
                    assert_eq!(
                        (
                            snapshot.acc,
                            snapshot.bitpos,
                            snapshot.read,
                            snapshot.write,
                            snapshot.spare
                        ),
                        (0, 8, 8704, 8705, 10752),
                    );
                    assert_eq!(
                        (
                            handle.acc,
                            handle.bitpos,
                            handle.write,
                            handle.desc.write_off
                        ),
                        (0, 8, 8707, 3),
                    );
                    assert_eq!((carry.acc, carry.bitpos), (4, 2),);
                    assert_eq!(composer_base, BASE);
                }
                other => panic!("expected Overlap, got {other:?}"),
            };
        }
    }
}

#[cfg(test)]
mod vendor_bmwvl {
    use super::*;

    /// The vendor fixture's region bases (the mirror works
    /// on descriptor offsets only — the bases are inert).
    const DST: i32 = 0x3000;
    const SRC: i32 = 0x3100;

    #[test]
    fn vendor_buf_move_with_limit_matches() {
        // Generated by `tools/validate_bufmovewithlimit/bmwvl_probe.py emit <so>`:
        // vendor AxBufMoveWithLimit outputs (return, desc
        // updates, moved bytes) for the limit/clamp matrix.
        // full: w1=0x0 x1=0x20 r2=0x0 w2=0x10 limit=-1
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 0,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, -1);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (16, 16),);
            assert_eq!(&dst[0..16], &src[0..16],);
        }
        // lim0: w1=0x0 x1=0x20 r2=0x0 w2=0x10 limit=0
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 0,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, 0);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (16, 16),);
            assert_eq!(&dst[0..16], &src[0..16],);
        }
        // lim5: w1=0x0 x1=0x20 r2=0x0 w2=0x10 limit=5
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 0,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, 5);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (5, 5),);
            assert_eq!(&dst[0..5], &src[0..5],);
        }
        // dstdoor: w1=0x18 x1=0x20 r2=0x0 w2=0x10 limit=-1
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 24,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 0,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, -1);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (32, 8),);
            assert_eq!(&dst[24..32], &src[0..8],);
        }
        // srcshort: w1=0x0 x1=0x20 r2=0x8 w2=0x10 limit=-1
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 8,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, -1);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (8, 16),);
            assert_eq!(&dst[0..8], &src[8..16],);
        }
        // empty: w1=0x0 x1=0x20 r2=0x10 w2=0x10 limit=-1
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 16,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, -1);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (0, 16),);
            assert_eq!(dst, [0xCC_u8; 0x40]);
        }
        // lim800: w1=0x0 x1=0x20 r2=0x0 w2=0x10 limit=2048
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 0,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, 2048);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (16, 16),);
            assert_eq!(&dst[0..16], &src[0..16],);
        }
        // err801: w1=0x0 x1=0x20 r2=0x0 w2=0x10 limit=2049
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 0,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, 2049);
            assert_eq!(ret, 32778);
            assert_eq!((desc1.write_off, desc2.read_off), (0, 0),);
            assert_eq!(dst, [0xCC_u8; 0x40]);
        }
        // errneg2: w1=0x0 x1=0x20 r2=0x0 w2=0x10 limit=-2
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 0,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, -2);
            assert_eq!(ret, 32778);
            assert_eq!((desc1.write_off, desc2.read_off), (0, 0),);
            assert_eq!(dst, [0xCC_u8; 0x40]);
        }
        // negavail1: w1=0x10 x1=0x8 r2=0x0 w2=0x10 limit=-1
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 16,
                x: 8,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 0,
                write_off: 16,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, -1);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (32, 16),);
            assert_eq!(&dst[16..32], &src[0..16],);
        }
        // negavail2: w1=0x0 x1=0x20 r2=0x10 w2=0x8 limit=-1
        {
            let mut desc1 = SrcDesc {
                base: DST,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut desc2 = SrcDesc {
                base: SRC,
                read_off: 16,
                write_off: 8,
                x: 0,
            };
            let mut dst = [0xCC_u8; 0x40];
            let src = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            let ret = buf_move_with_limit(&mut desc1, &mut desc2, &mut dst, &src, -1);
            assert_eq!(ret, 0);
            assert_eq!((desc1.write_off, desc2.read_off), (32, 48),);
            assert_eq!(&dst[0..32], &src[16..48],);
        }
    }
}

#[cfg(test)]
mod vendor_bitbuffermove {
    use super::*;

    /// The vendor fixture's region bases.
    const DSTBUF: i32 = 0x3000;
    const SRCBUF: i32 = 0x3100;

    #[test]
    fn vendor_bit_buffer_move_matches() {
        // Generated by `tools/validate_bitbuffermove/bbm_probe.py emit <so>`:
        // vendor AxBitBufferMove outputs (dst/src post-state +
        // dst buffer) for the phase matrix. The src pattern
        // is 0xA0+i per byte, as in the probe fixture.
        // bytes_only: dst(bp=8 acc=0x0 wp=+0) src(mb=0x0/0 bp=8 acc=0x0 r=+0 w=+4)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: DSTBUF,
                write: DSTBUF,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0x0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: SRCBUF,
                write: SRCBUF + 4,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (0, 8, 4),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 4, 4),
            );
            assert_eq!(
                dst_buf,
                [
                    0xa0, 0xa1, 0xa2, 0xa3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // stitch1: dst(bp=7 acc=0x80 wp=+2) src(mb=0x0/0 bp=8 acc=0x0 r=+0 w=+3)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x80,
                bitpos: 7,
                read: DSTBUF,
                write: DSTBUF + 2,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0x0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: SRCBUF,
                write: SRCBUF + 3,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (0, 7, 5),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 3, 3),
            );
            assert_eq!(
                dst_buf,
                [
                    0xcc, 0xcc, 0xd0, 0x50, 0xd1, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // mailbox_only: dst(bp=8 acc=0x0 wp=+0) src(mb=0xff/3 bp=8 acc=0x0 r=+0 w=+0)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: DSTBUF,
                write: DSTBUF,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0xff,
                bitoff: 3,
                acc: 0x0,
                bitpos: 8,
                read: SRCBUF,
                write: SRCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (224, 5, 0),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 0, 0),
            );
            assert_eq!(
                dst_buf,
                [
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // mailbox_mask: dst(bp=8 acc=0x0 wp=+0) src(mb=0xff/5 bp=8 acc=0x0 r=+0 w=+0)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: DSTBUF,
                write: DSTBUF,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0xff,
                bitoff: 5,
                acc: 0x0,
                bitpos: 8,
                read: SRCBUF,
                write: SRCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (248, 3, 0),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 0, 0),
            );
            assert_eq!(
                dst_buf,
                [
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // mailbox_arg3: dst(bp=8 acc=0x0 wp=+0) src(mb=0xff/3 bp=8 acc=0x0 r=+0 w=+0)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: DSTBUF,
                write: DSTBUF,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0xff,
                bitoff: 3,
                acc: 0x0,
                bitpos: 8,
                read: SRCBUF,
                write: SRCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (224, 5, 0),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 0, 0),
            );
            assert_eq!(
                dst_buf,
                [
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // mailbox_w9: dst(bp=8 acc=0x0 wp=+0) src(mb=0x1ff/9 bp=8 acc=0x0 r=+0 w=+0)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: DSTBUF,
                write: DSTBUF,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0x1ff,
                bitoff: 9,
                acc: 0x0,
                bitpos: 8,
                read: SRCBUF,
                write: SRCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (128, 7, 1),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 0, 0),
            );
            assert_eq!(
                dst_buf,
                [
                    0xff, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // src_partial: dst(bp=8 acc=0x0 wp=+0) src(mb=0x0/0 bp=5 acc=0x60 r=+0 w=+0)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: DSTBUF,
                write: DSTBUF,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0x0,
                bitoff: 0,
                acc: 0x60,
                bitpos: 5,
                read: SRCBUF,
                write: SRCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (96, 5, 0),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 0, 0),
            );
            assert_eq!(
                dst_buf,
                [
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // combined: dst(bp=7 acc=0x80 wp=+1) src(mb=0xff/3 bp=5 acc=0x60 r=+0 w=+2)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x80,
                bitpos: 7,
                read: DSTBUF,
                write: DSTBUF + 1,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0xff,
                bitoff: 3,
                acc: 0x60,
                bitpos: 5,
                read: SRCBUF,
                write: SRCBUF + 2,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (22, 1, 3),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 2, 2),
            );
            assert_eq!(
                dst_buf,
                [
                    0xcc, 0xfa, 0x0a, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // read_gt_wp: dst(bp=8 acc=0x0 wp=+0) src(mb=0x0/0 bp=8 acc=0x0 r=+4 w=+2)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: DSTBUF,
                write: DSTBUF,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0x0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: SRCBUF + 4,
                write: SRCBUF + 2,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (0, 8, 0),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 4, 2),
            );
            assert_eq!(
                dst_buf,
                [
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // dst_bitpos0: dst(bp=0 acc=0x55 wp=+0) src(mb=0x0/0 bp=8 acc=0x0 r=+0 w=+2)
        {
            let mut dst = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x55,
                bitpos: 0,
                read: DSTBUF,
                write: DSTBUF,
                spare: 0,
                desc: SrcDesc {
                    base: DSTBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut src = BitBuffer {
                word0: 0x0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: SRCBUF,
                write: SRCBUF + 2,
                spare: 0,
                desc: SrcDesc {
                    base: SRCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut dst_buf = [0xCC_u8; 0x40];
            let src_buf = [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
                0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb,
                0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            ];
            bit_buffer_move(&mut dst, &mut src, &mut dst_buf, &src_buf);
            assert_eq!((dst.acc, dst.bitpos, dst.write - DSTBUF), (161, 0, 2),);
            assert_eq!(
                (
                    src.word0,
                    src.bitoff,
                    src.acc,
                    src.bitpos,
                    src.read - SRCBUF,
                    src.write - SRCBUF
                ),
                (0, 0, 0, 8, 2, 2),
            );
            assert_eq!(
                dst_buf,
                [
                    0x55, 0xa0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
    }
}

#[cfg(test)]
mod vendor_wr2pkt {
    use super::*;

    /// The vendor fixture's region bases.
    const FRMBUF: i32 = 0x6000;
    const CMPCBUF: i32 = 0x6200;

    /// The fixture buffer patterns: byte i = base + i.
    const fn pat(base: u8) -> [u8; 0x100] {
        let mut a = [0u8; 0x100];
        let mut i = 0;
        while i < 0x100 {
            a[i] = base.wrapping_add(i as u8);
            i += 1;
        }
        a
    }

    #[test]
    fn vendor_framer_wr2pkt_matches() {
        // Generated by `tools/validate_framerwr2pkt/wr2pkt_probe.py emit <so>`:
        // vendor AxFramerWr2Pkt outputs (desc updates,
        // handle pointers, buffer bytes) for the 6-variant
        // path matrix.
        // book_eq: gate=1 f14=0x0 f18=0x40 c29fc=0 cdesc=(4,4,0x20) h=(acc=0x0,bp=8,r=4,w=4)
        {
            let mut fdesc = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 64,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 4,
                write_off: 4,
                x: 32,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF + 4,
                write: CMPCBUF + 4,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf = pat(0xC0);
            let out = framer_wr2pkt(
                1,
                0,
                &mut fdesc,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                Wr2PktOut {
                    c2290: 25088,
                    c2294: 25088,
                    c2298: None,
                }
            );
            assert_eq!(
                (fdesc.write_off, cdesc.read_off, cdesc.write_off),
                (0, 0, 0),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..16],
                &[
                    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf
                ],
            );
            assert_eq!(
                &cmpbuf[..16],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf
                ],
            );
        }
        // book_full_move: gate=1 f14=0x0 f18=0x40 c29fc=0 cdesc=(2,6,0x20) h=(acc=0x0,bp=8,r=2,w=6)
        {
            let mut fdesc = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 64,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 2,
                write_off: 6,
                x: 32,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF + 2,
                write: CMPCBUF + 6,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf = pat(0xC0);
            let out = framer_wr2pkt(
                1,
                0,
                &mut fdesc,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                Wr2PktOut {
                    c2290: 25088,
                    c2294: 25088,
                    c2298: None,
                }
            );
            assert_eq!(
                (fdesc.write_off, cdesc.read_off, cdesc.write_off),
                (4, 0, 0),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..16],
                &[
                    0xc2, 0xc3, 0xc4, 0xc5, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf
                ],
            );
            assert_eq!(
                &cmpbuf[..16],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf
                ],
            );
        }
        // book_partial_move: gate=1 f14=0x0 f18=0x2 c29fc=0 cdesc=(2,6,0x20) h=(acc=0x0,bp=8,r=2,w=6)
        {
            let mut fdesc = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 2,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 2,
                write_off: 6,
                x: 32,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF + 2,
                write: CMPCBUF + 6,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf = pat(0xC0);
            let out = framer_wr2pkt(
                1,
                0,
                &mut fdesc,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                Wr2PktOut {
                    c2290: 25092,
                    c2294: 25094,
                    c2298: None,
                }
            );
            assert_eq!(
                (fdesc.write_off, cdesc.read_off, cdesc.write_off),
                (2, 4, 6),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..16],
                &[
                    0xc2, 0xc3, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf
                ],
            );
            assert_eq!(
                &cmpbuf[..16],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf
                ],
            );
        }
        // packet_skip: gate=0 f14=0x5 f18=0x5 c29fc=1 cdesc=(2,6,0x20) h=(acc=0x0,bp=8,r=2,w=6)
        {
            let mut fdesc = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 5,
                x: 5,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 2,
                write_off: 6,
                x: 32,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF + 2,
                write: CMPCBUF + 6,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf = pat(0xC0);
            let out = framer_wr2pkt(
                0,
                1,
                &mut fdesc,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                Wr2PktOut {
                    c2290: 25090,
                    c2294: 25094,
                    c2298: Some(25120),
                }
            );
            assert_eq!(
                (fdesc.write_off, cdesc.read_off, cdesc.write_off),
                (5, 2, 6),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..16],
                &[
                    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf
                ],
            );
            assert_eq!(
                &cmpbuf[..16],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf
                ],
            );
        }
        // packet_flush_move: gate=0 f14=0x2 f18=0x8 c29fc=1 cdesc=(2,6,0x20) h=(acc=0x30,bp=5,r=2,w=6)
        {
            let mut fdesc = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 2,
                x: 8,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 2,
                write_off: 6,
                x: 32,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x30,
                bitpos: 5,
                read: CMPCBUF + 2,
                write: CMPCBUF + 6,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf = pat(0xC0);
            let out = framer_wr2pkt(
                0,
                1,
                &mut fdesc,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                Wr2PktOut {
                    c2290: 25094,
                    c2294: 25094,
                    c2298: Some(25120),
                }
            );
            assert_eq!(
                (fdesc.write_off, cdesc.read_off, cdesc.write_off),
                (6, 6, 6),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 7),
            );
            assert_eq!(
                &frmbuf[..16],
                &[
                    0xb0, 0xb1, 0xc2, 0xc3, 0xc4, 0xc5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf
                ],
            );
            assert_eq!(
                &cmpbuf[..16],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0x30, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf
                ],
            );
        }
        // packet_gate1: gate=1 f14=0x2 f18=0x8 c29fc=1 cdesc=(2,6,0x20) h=(acc=0x0,bp=8,r=2,w=6)
        {
            let mut fdesc = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 2,
                x: 8,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 2,
                write_off: 6,
                x: 32,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF + 2,
                write: CMPCBUF + 6,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf = pat(0xC0);
            let out = framer_wr2pkt(
                1,
                1,
                &mut fdesc,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                Wr2PktOut {
                    c2290: 25088,
                    c2294: 25088,
                    c2298: None,
                }
            );
            assert_eq!(
                (fdesc.write_off, cdesc.read_off, cdesc.write_off),
                (6, 0, 0),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..16],
                &[
                    0xb0, 0xb1, 0xc2, 0xc3, 0xc4, 0xc5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf
                ],
            );
            assert_eq!(
                &cmpbuf[..16],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf
                ],
            );
        }
    }
}

#[cfg(test)]
mod vendor_bep {
    use super::*;

    /// The vendor fixture's region bases.
    const FRMBUF: i32 = 0x6000;
    const CMPCBUF: i32 = 0x6500;

    /// The fixture buffer patterns: byte i = base + i.
    const fn pat(base: u8) -> [u8; 0x400] {
        let mut a = [0u8; 0x400];
        let mut i = 0;
        while i < 0x400 {
            a[i] = base.wrapping_add(i as u8);
            i += 1;
        }
        a
    }

    #[test]
    fn vendor_framer_build_ext_packet_matches() {
        // Generated by `tools/validate_framerbuildextpacket/beprobe.py emit <so>`:
        // vendor AxFramerBuildExtendedPacket outputs for the
        // 7-variant matrix (padding gates, short/mid/long,
        // packet path, framer4 cancellation).
        // nopad: gate=1 flag=1 f4=0 c29fc=0 consumed0=0x10 x0=0x10 cdesc=(0,0,0x0)
        {
            let mut desc_arg = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 16,
                x: 16,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 0,
                write_off: 0,
                x: 0,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF,
                write: CMPCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf: [u8; 0x100] = core::array::from_fn(|i| 0xC0u8.wrapping_add(i as u8));
            let out = framer_build_ext_packet(
                1,
                0,
                1,
                0,
                &mut desc_arg,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                BuildExtPacketOut {
                    consumed: 17,
                    new_total: 16,
                    reserved_wp: 24592,
                    marker: 0x2,
                    handle_wp: 24593,
                    snapshot: BitBuffer {
                        word0: 0,
                        bitoff: 0,
                        acc: 0,
                        bitpos: 8,
                        read: 24576,
                        write: 24593,
                        spare: 24592,
                        desc: SrcDesc {
                            base: FRMBUF,
                            read_off: 0,
                            write_off: 16,
                            x: 16,
                        },
                    },
                    wr2pkt: Wr2PktOut {
                        c2290: 25856,
                        c2294: 25856,
                        c2298: None,
                    },
                }
            );
            assert_eq!(
                (cdesc.read_off, cdesc.write_off, desc_arg.write_off),
                (0, 0, 17),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..64],
                &[
                    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf, 0x02, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                    0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6,
                    0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3,
                    0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef
                ],
            );
            assert_eq!(
                &frmbuf[0..24],
                &[
                    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf, 0x02, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7
                ],
            );
            assert_eq!(
                &cmpbuf[..32],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
                    0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf
                ],
            );
        }
        // flag0: gate=1 flag=0 f4=0 c29fc=0 consumed0=0x0 x0=0x20 cdesc=(0,0,0x0)
        {
            let mut desc_arg = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 0,
                write_off: 0,
                x: 0,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF,
                write: CMPCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf: [u8; 0x100] = core::array::from_fn(|i| 0xC0u8.wrapping_add(i as u8));
            let out = framer_build_ext_packet(
                1,
                0,
                0,
                0,
                &mut desc_arg,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                BuildExtPacketOut {
                    consumed: 1,
                    new_total: 32,
                    reserved_wp: 24576,
                    marker: 0x2,
                    handle_wp: 24577,
                    snapshot: BitBuffer {
                        word0: 0,
                        bitoff: 0,
                        acc: 0,
                        bitpos: 8,
                        read: 24576,
                        write: 24577,
                        spare: 24608,
                        desc: SrcDesc {
                            base: FRMBUF,
                            read_off: 0,
                            write_off: 0,
                            x: 32,
                        },
                    },
                    wr2pkt: Wr2PktOut {
                        c2290: 25856,
                        c2294: 25856,
                        c2298: None,
                    },
                }
            );
            assert_eq!(
                (cdesc.read_off, cdesc.write_off, desc_arg.write_off),
                (0, 0, 1),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..64],
                &[
                    0x02, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc,
                    0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9,
                    0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6,
                    0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3,
                    0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef
                ],
            );
            assert_eq!(
                &frmbuf[16..40],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7
                ],
            );
            assert_eq!(
                &cmpbuf[..32],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
                    0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf
                ],
            );
        }
        // short_pad: gate=1 flag=1 f4=0 c29fc=0 consumed0=0x0 x0=0x20 cdesc=(0,0,0x0)
        {
            let mut desc_arg = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 0,
                write_off: 0,
                x: 0,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF,
                write: CMPCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf: [u8; 0x100] = core::array::from_fn(|i| 0xC0u8.wrapping_add(i as u8));
            let out = framer_build_ext_packet(
                1,
                0,
                1,
                0,
                &mut desc_arg,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                BuildExtPacketOut {
                    consumed: 32,
                    new_total: 32,
                    reserved_wp: 24576,
                    marker: 0x82,
                    handle_wp: 24577,
                    snapshot: BitBuffer {
                        word0: 0,
                        bitoff: 0,
                        acc: 0,
                        bitpos: 8,
                        read: 24576,
                        write: 24577,
                        spare: 24608,
                        desc: SrcDesc {
                            base: FRMBUF,
                            read_off: 0,
                            write_off: 0,
                            x: 32,
                        },
                    },
                    wr2pkt: Wr2PktOut {
                        c2290: 25856,
                        c2294: 25856,
                        c2298: None,
                    },
                }
            );
            assert_eq!(
                (cdesc.read_off, cdesc.write_off, desc_arg.write_off),
                (0, 0, 32),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..64],
                &[
                    0x82, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x1e, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6,
                    0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3,
                    0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef
                ],
            );
            assert_eq!(
                &frmbuf[16..40],
                &[
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x1e, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7
                ],
            );
            assert_eq!(
                &cmpbuf[..32],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
                    0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf
                ],
            );
        }
        // mid_pad: gate=1 flag=1 f4=0 c29fc=0 consumed0=0x0 x0=0x180 cdesc=(0,0,0x0)
        {
            let mut desc_arg = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 384,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 0,
                write_off: 0,
                x: 0,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF,
                write: CMPCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf: [u8; 0x100] = core::array::from_fn(|i| 0xC0u8.wrapping_add(i as u8));
            let out = framer_build_ext_packet(
                1,
                0,
                1,
                0,
                &mut desc_arg,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                BuildExtPacketOut {
                    consumed: 384,
                    new_total: 384,
                    reserved_wp: 24576,
                    marker: 0x82,
                    handle_wp: 24577,
                    snapshot: BitBuffer {
                        word0: 0,
                        bitoff: 0,
                        acc: 0,
                        bitpos: 8,
                        read: 24576,
                        write: 24577,
                        spare: 24960,
                        desc: SrcDesc {
                            base: FRMBUF,
                            read_off: 0,
                            write_off: 0,
                            x: 384,
                        },
                    },
                    wr2pkt: Wr2PktOut {
                        c2290: 25856,
                        c2294: 25856,
                        c2298: None,
                    },
                }
            );
            assert_eq!(
                (cdesc.read_off, cdesc.write_off, desc_arg.write_off),
                (0, 0, 384),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..64],
                &[
                    0x82, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
                ],
            );
            assert_eq!(
                &frmbuf[368..392],
                &[
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x7f, 0xff, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
                ],
            );
            assert_eq!(
                &cmpbuf[..32],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
                    0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf
                ],
            );
        }
        // long_pad: gate=1 flag=1 f4=0 c29fc=0 consumed0=0x0 x0=0x300 cdesc=(0,0,0x0)
        {
            let mut desc_arg = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 768,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 0,
                write_off: 0,
                x: 0,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF,
                write: CMPCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf: [u8; 0x100] = core::array::from_fn(|i| 0xC0u8.wrapping_add(i as u8));
            let out = framer_build_ext_packet(
                1,
                0,
                1,
                0,
                &mut desc_arg,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                BuildExtPacketOut {
                    consumed: 768,
                    new_total: 768,
                    reserved_wp: 24576,
                    marker: 0x82,
                    handle_wp: 24577,
                    snapshot: BitBuffer {
                        word0: 0,
                        bitoff: 0,
                        acc: 0,
                        bitpos: 8,
                        read: 24576,
                        write: 24577,
                        spare: 25344,
                        desc: SrcDesc {
                            base: FRMBUF,
                            read_off: 0,
                            write_off: 0,
                            x: 768,
                        },
                    },
                    wr2pkt: Wr2PktOut {
                        c2290: 25856,
                        c2294: 25856,
                        c2298: None,
                    },
                }
            );
            assert_eq!(
                (cdesc.read_off, cdesc.write_off, desc_arg.write_off),
                (0, 0, 768),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..64],
                &[
                    0x82, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
                ],
            );
            assert_eq!(
                &frmbuf[752..776],
                &[
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                    0xff, 0xff, 0xff, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7
                ],
            );
            assert_eq!(
                &cmpbuf[..32],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
                    0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf
                ],
            );
        }
        // packet_path: gate=0 flag=1 f4=0 c29fc=1 consumed0=0x0 x0=0x20 cdesc=(2,6,0x20)
        {
            let mut desc_arg = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 2,
                write_off: 6,
                x: 32,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x30,
                bitpos: 5,
                read: CMPCBUF + 2,
                write: CMPCBUF + 6,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf: [u8; 0x100] = core::array::from_fn(|i| 0xC0u8.wrapping_add(i as u8));
            let out = framer_build_ext_packet(
                0,
                0,
                1,
                1,
                &mut desc_arg,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                BuildExtPacketOut {
                    consumed: 32,
                    new_total: 32,
                    reserved_wp: 24576,
                    marker: 0x82,
                    handle_wp: 24577,
                    snapshot: BitBuffer {
                        word0: 0,
                        bitoff: 0,
                        acc: 0,
                        bitpos: 8,
                        read: 24576,
                        write: 24577,
                        spare: 24608,
                        desc: SrcDesc {
                            base: FRMBUF,
                            read_off: 0,
                            write_off: 0,
                            x: 32,
                        },
                    },
                    wr2pkt: Wr2PktOut {
                        c2290: 25862,
                        c2294: 25862,
                        c2298: Some(25888),
                    },
                }
            );
            assert_eq!(
                (cdesc.read_off, cdesc.write_off, desc_arg.write_off),
                (6, 6, 32),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 7),
            );
            assert_eq!(
                &frmbuf[..64],
                &[
                    0x82, 0xc2, 0xc3, 0xc4, 0xc5, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6,
                    0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3,
                    0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef
                ],
            );
            assert_eq!(
                &frmbuf[16..40],
                &[
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x1a, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7
                ],
            );
            assert_eq!(
                &cmpbuf[..32],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0x30, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
                    0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf
                ],
            );
        }
        // f4_nz: gate=1 flag=1 f4=4 c29fc=0 consumed0=0x0 x0=0x20 cdesc=(0,0,0x0)
        {
            let mut desc_arg = SrcDesc {
                base: FRMBUF,
                read_off: 0,
                write_off: 0,
                x: 32,
            };
            let mut cdesc = SrcDesc {
                base: CMPCBUF,
                read_off: 0,
                write_off: 0,
                x: 0,
            };
            let mut composer = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: CMPCBUF,
                write: CMPCBUF,
                spare: 0,
                desc: SrcDesc {
                    base: CMPCBUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut frmbuf = pat(0xB0);
            let mut cmpbuf: [u8; 0x100] = core::array::from_fn(|i| 0xC0u8.wrapping_add(i as u8));
            let out = framer_build_ext_packet(
                1,
                4,
                1,
                0,
                &mut desc_arg,
                &mut cdesc,
                &mut composer,
                &mut frmbuf,
                &mut cmpbuf,
            );
            assert_eq!(
                out,
                BuildExtPacketOut {
                    consumed: 32,
                    new_total: 32,
                    reserved_wp: 24576,
                    marker: 0x82,
                    handle_wp: 24577,
                    snapshot: BitBuffer {
                        word0: 0,
                        bitoff: 0,
                        acc: 0,
                        bitpos: 8,
                        read: 24576,
                        write: 24577,
                        spare: 24604,
                        desc: SrcDesc {
                            base: FRMBUF,
                            read_off: 0,
                            write_off: 0,
                            x: 28,
                        },
                    },
                    wr2pkt: Wr2PktOut {
                        c2290: 25856,
                        c2294: 25856,
                        c2298: None,
                    },
                }
            );
            assert_eq!(
                (cdesc.read_off, cdesc.write_off, desc_arg.write_off),
                (0, 0, 32),
            );
            assert_eq!(
                (composer.acc, composer.bitpos, composer.desc.write_off),
                (0, 8, 0),
            );
            assert_eq!(
                &frmbuf[..64],
                &[
                    0x82, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x1e, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6,
                    0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3,
                    0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef
                ],
            );
            assert_eq!(
                &frmbuf[16..40],
                &[
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x1e, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7
                ],
            );
            assert_eq!(
                &cmpbuf[..32],
                &[
                    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc,
                    0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9,
                    0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf
                ],
            );
        }
    }
}
