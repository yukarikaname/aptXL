//! Mirror of the chunk-size field (`AxComposerWriteChunkSize`, `0xae30`).
//!
//! The vendor routine reads the frame-type byte at `base+0x12a5` and the
//! sample count at `base+0x29cc` (the `base+0x29fc` read is dead), derives
//!
//! ```text
//! r2 = count        for frame types 0x00/0x01  (no shift)
//! r2 = count >> 3   for frame types 0x10/0x11  (logical shift)
//! r2 = 0            for every other frame type
//! ```
//!
//! and performs exactly one `AxBitWr_Write(handle = base + 0x2280, value,
//! width)`:
//!
//! * `r2 > 95`: the specials `r2 == 96/108/120` write the 4-bit codes
//!   `0xd/0xe/0xf`; everything else writes a 1-bit zero.
//! * `r2 <= 95`: `adj = r2 - 36`; for `0 <= adj <= 48` the caller-
//!   injected 49-entry table resolves `(value, width)` (the vendor's jump
//!   table over write sites); otherwise a 1-bit zero.
//!
//! Vendor-verified 18/18 by `tools/validate_chunksize` (see
//! `docs/ARCHITECTURE.md` §5.3). The jump table itself is vendor rodata
//! and is never committed — the caller injects the resolved table.
//!
//! `AxComposerWriteChunkSize2` is dead code in the v3 library (no
//! callers); its 8-bit `count >> 1` write is inlined in
//! `AxEntropyComposerHuff_TID0` behind the `comp[0x2968] != 0` flag —
//! mirrored by [`chunk_size_huff`].

/// Mirror of `AxComposerWriteChunkSize`'s single write.
///
/// * `ft` is the frame-type byte (`comp[0x12a5]`).
/// * `count` is the sample count (`comp[0x29cc]`).
/// * `table` resolves `adj = r2 - 36 ∈ [0, 48]` to `(value, width)`;
///   entries outside the slice fall back to `(0, 1)`.
pub fn chunk_size_field(ft: u8, count: i32, table: &[(i32, i32)]) -> (i32, i32) {
    let masked = ft & !1u8;
    // The vendor shifts logically (lsr); negative counts wrap large.
    let r2: i32 = if masked == 0x00 {
        count
    } else if masked == 0x10 {
        ((count as u32) >> 3) as i32
    } else {
        0
    };
    if r2 > 95 {
        match r2 {
            96 => (0xd, 4),
            108 => (0xe, 4),
            120 => (0xf, 4),
            _ => (0, 1),
        }
    } else {
        let adj = r2 - 36;
        if adj >= 0 && (adj as usize) < table.len() {
            table[adj as usize]
        } else {
            (0, 1)
        }
    }
}

/// Mirror of `AxEntropyComposerHuff_TID0`'s chunk-size dispatch: the
/// 8-bit `count >> 1` field when the extended flag (`comp[0x2968]`) is
/// set, else the 4-bit field from [`chunk_size_field`].
pub fn chunk_size_huff(flag: i32, count: i32, ft: u8, table: &[(i32, i32)]) -> (i32, i32) {
    if flag != 0 {
        // The inline path shifts logically (lsr) and writes 8 bits.
        (((count as u32) >> 1) as i32, 8)
    } else {
        chunk_size_field(ft, count, table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic resolved table: invented codes at adjs 0/12/24/36/48,
    /// default `(0, 1)` elsewhere — exercises the lookup logic without
    /// vendor data.
    fn synth_table() -> [(i32, i32); 49] {
        let mut t = [(0, 1); 49];
        t[0] = (0xA0, 4);
        t[12] = (0xA1, 4);
        t[24] = (0xA2, 4);
        t[36] = (0xA3, 4);
        t[48] = (0xA4, 4);
        t
    }

    #[test]
    fn lossless_widths_use_count_shift_3() {
        let t = synth_table();
        // count = 288 -> r2 = 36 -> adj 0 -> table code.
        assert_eq!(chunk_size_field(0x10, 288, &t), (0xA0, 4));
        assert_eq!(chunk_size_field(0x11, 288, &t), (0xA0, 4));
        // count = 368 -> r2 = 46 -> adj 10 -> default.
        assert_eq!(chunk_size_field(0x10, 368, &t), (0, 1));
    }

    #[test]
    fn ft_0_1_use_count_unshifted() {
        let t = synth_table();
        // count = 36 -> r2 = 36 -> adj 0.
        assert_eq!(chunk_size_field(0x00, 36, &t), (0xA0, 4));
        assert_eq!(chunk_size_field(0x01, 36, &t), (0xA0, 4));
        // count = 40 -> adj 4 -> default.
        assert_eq!(chunk_size_field(0x00, 40, &t), (0, 1));
    }

    #[test]
    fn other_frame_types_write_one_bit_zero() {
        let t = synth_table();
        for &ft in &[0x02u8, 0x06, 0x07, 0x12, 0x20, 0xFF] {
            assert_eq!(chunk_size_field(ft, 288, &t), (0, 1), "ft={ft:#x}");
        }
    }

    #[test]
    fn specials_and_escapes() {
        let t = synth_table();
        // r2 = 96/108/120 -> 4-bit specials regardless of table.
        assert_eq!(chunk_size_field(0x10, 96 * 8, &t), (0xd, 4));
        assert_eq!(chunk_size_field(0x10, 108 * 8, &t), (0xe, 4));
        assert_eq!(chunk_size_field(0x10, 120 * 8, &t), (0xf, 4));
        // r2 = 85..95 and >= 121 -> 1-bit zero.
        assert_eq!(chunk_size_field(0x10, 85 * 8, &t), (0, 1));
        assert_eq!(chunk_size_field(0x10, 128 * 8, &t), (0, 1));
        // Negative count -> logical shift makes r2 huge -> 1-bit zero.
        assert_eq!(chunk_size_field(0x10, -8, &t), (0, 1));
    }

    #[test]
    fn short_table_falls_back_to_default() {
        let t = [(0xA0, 4); 3];
        assert_eq!(chunk_size_field(0x10, 288, &t), (0xA0, 4)); // adj 0 in range
        assert_eq!(chunk_size_field(0x10, 672, &t), (0, 1)); // adj 48 out of range
    }

    #[test]
    fn huff_dispatch_flag_selects_8bit_field() {
        let t = synth_table();
        // flag != 0 -> 8-bit count>>1 (logical).
        assert_eq!(chunk_size_huff(0x100, 288, 0x10, &t), (144, 8));
        assert_eq!(chunk_size_huff(1, -2, 0x10, &t), (0x7FFF_FFFF, 8));
        // flag == 0 -> the 4-bit field.
        assert_eq!(chunk_size_huff(0, 288, 0x10, &t), (0xA0, 4));
    }
}
