//! Mirror of the GRice setup stage (`AxGRiceSetup`, `0x8b50`).
//!
//! The vendor routine takes a descriptor and a params struct
//! (`params = [code_ptr, count, row_stride_words]`) and produces:
//!
//! * `desc[0] = count` (the caller already knows `count`; not modelled),
//! * the **sign-folded** code per row at `desc+0x44` — the Rice fold
//!   `v ^ (v >> 31)`, *not* the absolute value (negative codes map to
//!   `~v = -v-1`), laid out contiguously across blocks,
//! * a `u64` sum of the folded codes per 16-row block at
//!   `desc+0x1048 + block*8` (64 slots; the region is `memset` to zero
//!   first — unconditionally, even for `count <= 0`).
//!
//! Row `i` of block `b` is the word `src[b*16 + i*stride]`. Every row of
//! every block is stored and summed — including one-row blocks (the
//! vendor's `if (!p0) jump` at `0x8bd4` never actually skips the store:
//! the qemu probe confirms folded values for `count % 16 == 1` counts,
//! and the block sum then equals the single folded code).
//!
//! Validated against the vendor under qemu by `tools/validate_grice`
//! (see `docs/ARCHITECTURE.md` §5).

/// Errors returned when mirroring [`grice_setup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GriceError {
    /// The source code matrix is too small (or a negative stride would
    /// read behind it); the vendor reads without bounds checks.
    SrcTooSmall,
    /// The folded-output buffer is too small for the row count.
    FoldedTooSmall,
    /// More than 64 blocks: the vendor's `memset` only clears 64 `u64`
    /// sum slots, so it would write past the descriptor region.
    TooManyBlocks,
}

impl core::fmt::Display for GriceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SrcTooSmall => f.write_str("GRice setup: source code matrix too small"),
            Self::FoldedTooSmall => f.write_str("GRice setup: folded buffer too small"),
            Self::TooManyBlocks => f.write_str("GRice setup: more than 64 blocks"),
        }
    }
}

impl core::error::Error for GriceError {}

/// Outcome of [`grice_setup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GriceSetupReport {
    /// Number of 16-row blocks processed (`0` when `count <= 0`).
    pub blocks: usize,
}

/// Rice sign-fold as the vendor computes it (`0x8bd0`/`0x8bf0`):
/// `v ^ (v >> 31)`. Maps `v >= 0` to `v` and `v < 0` to `~v = -v-1`.
fn fold(v: i32) -> i32 {
    v ^ (v >> 31)
}

/// Mirror of `AxGRiceSetup` (`0x8b50`).
///
/// * `folded` receives the sign-folded code per row (the `desc+0x44`
///   array), contiguously across blocks.
/// * `sums` is zeroed first (the vendor's `memset` of `0x200` bytes =
///   64 `u64` slots) and receives the per-block folded sums.
/// * `src` is the code matrix; row `i` of block `b` is
///   `src[b*16 + i*stride_words]`.
/// * `count` is `params[1]` (rows); values `<= 0` only zero `sums`.
/// * `stride_words` is `params[2]` (row stride in words; `0` repeats the
///   block's first row, as the vendor does).
pub fn grice_setup(
    folded: &mut [i32],
    sums: &mut [u64; 64],
    src: &[i32],
    count: i32,
    stride_words: i32,
) -> Result<GriceSetupReport, GriceError> {
    // 0x8b68: memset(desc+0x1048, 0, 0x200) — unconditional.
    for slot in sums.iter_mut() {
        *slot = 0;
    }
    if count <= 0 {
        return Ok(GriceSetupReport { blocks: 0 });
    }
    let count = count as usize;
    let blocks = count.div_ceil(16);
    if blocks > sums.len() {
        return Err(GriceError::TooManyBlocks);
    }
    let stride = i64::from(stride_words);
    let mut pos = 0usize;
    for (b, sum_slot) in sums.iter_mut().enumerate().take(blocks) {
        let rows = (count - 16 * b).min(16);
        let base = 16 * b as i64;
        if pos + rows > folded.len() {
            // Error path: keep the original row-by-row ordering so the
            // source read and folded-capacity errors fire on the same row
            // and earlier rows stay folded/written.
            for i in 0..rows {
                let v = read_src(src, base + i as i64 * stride, stride)?;
                let f = fold(v);
                if pos >= folded.len() {
                    return Err(GriceError::FoldedTooSmall);
                }
                folded[pos] = f;
                pos += 1;
            }
            continue;
        }
        // Hot path: gather the block's rows, then fold and sum with the
        // portable-SIMD kernels (bit-exact with `fold` / the scalar sum).
        let mut row_buf = [0i32; 16];
        for (i, slot) in row_buf.iter_mut().enumerate().take(rows) {
            *slot = read_src(src, base + i as i64 * stride, stride)?;
        }
        let block = &mut row_buf[..rows];
        aptx_simd::fold_i32(block);
        folded[pos..pos + rows].copy_from_slice(block);
        pos += rows;
        *sum_slot = aptx_simd::sum_folded_u64(block);
    }
    Ok(GriceSetupReport { blocks })
}

/// Bounds-checked source read at a word index (the vendor reads raw).
fn read_src(src: &[i32], idx: i64, _stride: i64) -> Result<i32, GriceError> {
    if idx < 0 || idx as usize >= src.len() {
        return Err(GriceError::SrcTooSmall);
    }
    Ok(src[idx as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe's descriptor pre-fill pattern for folded slot `j`
    /// (desc word index `0x44/4 + j` = `17 + j`).
    const FOLD_PATTERN: u32 = 0xC0DE_0000;

    fn pattern_folded(j: usize) -> i32 {
        (FOLD_PATTERN + 17 + j as u32) as i32
    }

    /// The probe's source-matrix formula (mirrored by grice_probe.py).
    fn src_word(i: usize) -> i32 {
        ((i * 7) % 23) as i32 - 11
    }

    /// Fill a fixed source buffer with the probe's formula.
    fn fill_src(src: &mut [i32]) {
        for (i, slot) in src.iter_mut().enumerate() {
            *slot = src_word(i);
        }
    }

    #[test]
    fn nonpositive_count_only_zeroes_sums() {
        let mut sums = [0xBEEF; 64];
        let p0 = pattern_folded(0);
        let mut folded = [p0; 4];
        let r = grice_setup(&mut folded, &mut sums, &[], 0, 1).unwrap();
        assert_eq!(r.blocks, 0);
        assert!(sums.iter().all(|&s| s == 0));
        // The folded buffer is untouched.
        assert!(folded.iter().all(|&f| f == p0));

        let r = grice_setup(&mut folded, &mut sums, &[], -1, 1).unwrap();
        assert_eq!(r.blocks, 0);
        assert!(sums.iter().all(|&s| s == 0));
    }

    #[test]
    fn folds_negatives_rice_style() {
        // fold(-1) = 0, fold(-5) = 4, fold(3) = 3.
        assert_eq!(fold(-1), 0);
        assert_eq!(fold(-5), 4);
        assert_eq!(fold(3), 3);
        assert_eq!(fold(i32::MIN), 0x7FFF_FFFF);
    }

    #[test]
    fn one_row_block_stores_and_sums() {
        // count = 17: block 0 stores 16 rows, block 1 has rows == 1.
        // The vendor stores the single folded code and sums it (the
        // qemu probe confirmed folded[16] = fold(src[16]), no hole).
        let mut src = [0i32; 20];
        fill_src(&mut src);
        let mut folded = [0i32; 20];
        for (j, slot) in folded.iter_mut().enumerate() {
            *slot = pattern_folded(j);
        }
        let mut sums = [0u64; 64];
        let r = grice_setup(&mut folded, &mut sums, &src, 17, 1).unwrap();
        assert_eq!(r.blocks, 2);
        assert_eq!(folded[16], fold(src[16]), "one-row block stored");
        assert_eq!(sums[1], u64::from(fold(src[16]) as u32));
        // Block 0 sum = sum of folds over the first 16 rows.
        let want0: u64 = src[..16].iter().map(|&v| u64::from(fold(v) as u32)).sum();
        assert_eq!(sums[0], want0);
        assert!(sums[2..].iter().all(|&s| s == 0));
    }

    #[test]
    fn stride_walks_rows() {
        // stride = 2: block rows are src[0], src[2], src[4], ...
        let mut src = [0i32; 20];
        fill_src(&mut src);
        let p0 = pattern_folded(0);
        let mut folded = [p0; 20];
        let mut sums = [0u64; 64];
        let r = grice_setup(&mut folded, &mut sums, &src, 3, 2).unwrap();
        assert_eq!(r.blocks, 1);
        assert_eq!(folded[0], fold(src[0]));
        assert_eq!(folded[1], fold(src[2]));
        assert_eq!(folded[2], fold(src[4]));
        let want: u64 = [src[0], src[2], src[4]]
            .iter()
            .map(|&v| u64::from(fold(v) as u32))
            .sum();
        assert_eq!(sums[0], want);
    }

    #[test]
    fn rejects_oversized_sources_and_block_counts() {
        let mut folded = [0i32; 8];
        let mut sums = [0u64; 64];
        let mut src = [0i32; 4];
        fill_src(&mut src);
        assert_eq!(
            grice_setup(&mut folded, &mut sums, &src, 8, 1),
            Err(GriceError::SrcTooSmall)
        );
        // count = 64*16 + 1 needs 65 sum slots; the block limit fires
        // before any source read.
        assert_eq!(
            grice_setup(&mut folded, &mut sums, &src, 64 * 16 + 1, 1),
            Err(GriceError::TooManyBlocks)
        );
        // With a big-enough src the folded buffer is checked during the
        // first block.
        let mut big = [0i32; 64 * 16 + 1];
        fill_src(&mut big);
        assert_eq!(
            grice_setup(&mut folded, &mut sums, &big, 64 * 16, 1),
            Err(GriceError::FoldedTooSmall)
        );
    }

    #[test]
    fn model_cross_check_33() {
        // count = 33: blocks 16+16+1; the last one-row block stores too.
        let mut src = [0i32; 40];
        fill_src(&mut src);
        let mut folded = [0i32; 35];
        for (j, slot) in folded.iter_mut().enumerate() {
            *slot = pattern_folded(j);
        }
        let mut sums = [0u64; 64];
        let r = grice_setup(&mut folded, &mut sums, &src, 33, 1).unwrap();
        assert_eq!(r.blocks, 3);
        assert_eq!(folded[32], fold(src[32]));
        let want1: u64 = src[16..32].iter().map(|&v| u64::from(fold(v) as u32)).sum();
        assert_eq!(sums[1], want1);
        assert_eq!(sums[2], u64::from(fold(src[32]) as u32));
    }
}

#[cfg(test)]
mod vendor_cmp {
    use super::*;

    #[test]
    fn vendor_grice_setup_matches() {
        // Generated by `tools/validate_grice/grice_probe.py`: vendor
        // AxGRiceSetup outputs observed under qemu. The source matrix
        // is src_word(i) = ((i*7)%23)-11; every row of every block is
        // stored and summed, including one-row blocks.
        // count=0
        {
            let count = 0i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 0, "blocks");
            assert!(
                folded_buf
                    .iter()
                    .enumerate()
                    .all(|(j, &f)| f == (0xC0DE_0000 + 17 + j as u32) as i32),
                "folded untouched"
            );
            assert!(sums_buf.iter().all(|&s| s == 0), "sums zeroed");
        }
        // count=-1
        {
            let count = -1i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 0, "blocks");
            assert!(
                folded_buf
                    .iter()
                    .enumerate()
                    .all(|(j, &f)| f == (0xC0DE_0000 + 17 + j as u32) as i32),
                "folded untouched"
            );
            assert!(sums_buf.iter().all(|&s| s == 0), "sums zeroed");
        }
        // count=1
        {
            let count = 1i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 1, "blocks");
            let want_folded: [i32; 1] = [10];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 1] = [10u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=2
        {
            let count = 2i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 1, "blocks");
            let want_folded: [i32; 2] = [10, 3];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 1] = [13u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=16
        {
            let count = 16i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 1, "blocks");
            let want_folded: [i32; 16] = [10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 1] = [85u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=17
        {
            let count = 17i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 2, "blocks");
            let want_folded: [i32; 17] = [10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 2] = [85u64, 9u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=32
        {
            let count = 32i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 2, "blocks");
            let want_folded: [i32; 32] = [
                10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3,
                10, 5, 1, 8, 7, 0,
            ];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 2] = [85u64, 83u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=33
        {
            let count = 33i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 3, "blocks");
            let want_folded: [i32; 33] = [
                10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3,
                10, 5, 1, 8, 7, 0, 6,
            ];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 3] = [85u64, 83u64, 6u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=64
        {
            let count = 64i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 4, "blocks");
            let want_folded: [i32; 64] = [
                10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3,
                10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1,
                8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6,
            ];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 4] = [85u64, 83u64, 87u64, 87u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=100
        {
            let count = 100i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 7, "blocks");
            let want_folded: [i32; 100] = [
                10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3,
                10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1,
                8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1, 8, 7, 0, 6,
                9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1, 8, 7,
            ];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 7] = [85u64, 83u64, 87u64, 87u64, 83u64, 85u64, 21u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=33 s2
        {
            let count = 33i32;
            let stride = 2i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 3, "blocks");
            let want_folded: [i32; 33] = [
                10, 3, 5, 8, 0, 9, 4, 4, 9, 0, 8, 5, 3, 10, 1, 7, 9, 0, 8, 5, 3, 10, 1, 7, 6, 2,
                11, 2, 6, 7, 1, 10, 6,
            ];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 3] = [86u64, 88u64, 6u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=17 s0
        {
            let count = 17i32;
            let stride = 0i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 2, "blocks");
            let want_folded: [i32; 17] = [
                10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9,
            ];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 2] = [160u64, 9u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=16 s2
        {
            let count = 16i32;
            let stride = 2i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 1, "blocks");
            let want_folded: [i32; 16] = [10, 3, 5, 8, 0, 9, 4, 4, 9, 0, 8, 5, 3, 10, 1, 7];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 1] = [86u64];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
        // count=257
        {
            let count = 257i32;
            let stride = 1i32;
            let mut src = [0i32; 600];
            for (i, slot) in src.iter_mut().enumerate() {
                *slot = ((i * 7) % 23) as i32 - 11;
            }
            let mut folded_buf = [0i32; 600];
            for (j, slot) in folded_buf.iter_mut().enumerate() {
                *slot = (0xC0DE_0000 + 17 + j as u32) as i32;
            }
            let mut sums_buf = [0xBEEF; 64];
            let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();
            assert_eq!(r.blocks, 17, "blocks");
            let want_folded: [i32; 257] = [
                10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3,
                10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1,
                8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1, 8, 7, 0, 6,
                9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4,
                11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2,
                9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7,
                8, 1, 5, 10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5,
                10, 3, 3, 10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3,
                10, 5, 1, 8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10, 5, 1,
                8, 7, 0, 6, 9, 2, 4, 11, 4, 2, 9, 6, 0, 7, 8, 1, 5, 10, 3, 3, 10,
            ];
            assert_eq!(&folded_buf[..want_folded.len()], &want_folded, "folded");
            let want_sums: [u64; 17] = [
                85u64, 83u64, 87u64, 87u64, 83u64, 85u64, 81u64, 82u64, 85u64, 84u64, 88u64, 85u64,
                84u64, 84u64, 80u64, 84u64, 10u64,
            ];
            assert_eq!(&sums_buf[..want_sums.len()], &want_sums, "sums");
            assert!(
                sums_buf[want_sums.len()..].iter().all(|&s| s == 0),
                "sums tail zeroed"
            );
        }
    }
}
