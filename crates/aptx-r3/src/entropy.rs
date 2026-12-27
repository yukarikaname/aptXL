//! Mirror of the Lossless entropy search (`AxEntropySearch`, `0xc9cc`).
//!
//! The vendor routine consumes the GRiceSetup descriptor (`desc[0] =
//! count`, `desc+0x44` = the sign-folded code array) and writes an
//! output struct:
//!
//! ```text
//! out+0x04  byte   constant 2
//! out+0x08  word   sum(block final budgets) + nblocks*(maxk+1)
//!                  + 2*bitlen(maxk+1) - 1
//! out+0x0c  byte   max of the per-block k values
//! out+0x0d  byte[] one k per 64-code block (up to 16 blocks)
//! ```
//!
//! Per block (up to 64 codes, at most 16 blocks — the loop is bounded
//! by `r7 = 15`; codes past 1024 are ignored):
//!
//! * budget `r12 = 2n + Σ est(v)` with `est(v) = v` for `v ≤ 18`,
//!   `20` for `v = 19`, `18 + 2·bitlen(v-18)` otherwise;
//! * `maxbit` = the OR-fold's bit length, capped at 30; an all-zero
//!   block (OR-fold 0) skips the search and contributes `k = 0`;
//! * the k-search tries `k = 1..=maxbit`: `cost(k) = (k+2)·n - k +
//!   Σ est(v >> k)`; whenever `cost(k) ≤ r12` the block's k becomes
//!   `k` **and the budget ratchets to `cost(k)`** — so later k values
//!   are compared against the last fitting cost, not the initial
//!   budget. The block's k is the last fitting `k` (0 when none fit).
//!
//! The model was pinned by a register-level qemu trace (`-d cpu`) of
//! the count=16 ramp case and verifies 50/50 probe cases
//! (`tools/validate_entropy`). The per-block k write stores the
//! pre-increment `r28` (the increment and the store share a packet —
//! same-packet write-then-read sees the old value), which is why the
//! byte is `k`, not `k+1`.

/// Errors returned when mirroring [`entropy_search`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyError {
    /// The folded-code array is shorter than the codes the search reads.
    FoldedTooSmall,
    /// The per-block k buffer is shorter than the block count.
    KBufferTooSmall,
}

impl core::fmt::Display for EntropyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::FoldedTooSmall => f.write_str("entropy search: folded array too small"),
            Self::KBufferTooSmall => f.write_str("entropy search: k buffer too small"),
        }
    }
}

impl core::error::Error for EntropyError {}

/// Outcome of [`entropy_search`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropySearchReport {
    /// `out+4`: the constant `2` the vendor writes.
    pub out4: i32,
    /// `out+8`: the budget-derived word (see the module docs).
    pub out8: i32,
    /// `out+0xc`: max of the per-block k values.
    pub max_k: i32,
    /// Number of 64-code blocks processed (`0` when `count <= 0`).
    pub blocks: usize,
}

/// Bit length of a positive value (`32 - leading_zeros`).
fn bitlen(x: u32) -> u32 {
    32 - x.leading_zeros()
}

/// Rice cost estimator `est(v)` (the budget and k-search rate model).
fn est(v: i32) -> i32 {
    if v <= 18 {
        v
    } else if v == 19 {
        20
    } else {
        18 + 2 * bitlen((v - 18) as u32) as i32
    }
}

/// The `0xcae8` bit-length loop: `r15 = (r15<<1)|1`, `r0` counts up;
/// exits when `or_val <= r15` or `r0 > 29`. Returns the final `r0`.
fn maxbit_of(or_val: u32) -> i32 {
    let mut r15: u32 = 0;
    let mut r0: i32 = 1;
    loop {
        let r14 = r0;
        if r14 > 29 {
            return r14;
        }
        r15 = (r15 << 1) | 1;
        r0 = r14 + 1;
        if !(or_val > r15) {
            return r14;
        }
    }
}

/// Mirror of `AxEntropySearch` (`0xc9cc`).
///
/// * `k_bytes` receives one k per 64-code block (`out+0xd..`); the
///   caller sizes it for up to 16 blocks.
/// * `folded` is the sign-folded code array (`desc+0x44`); codes past
///   the first 1024 are ignored, as the vendor's 16-block bound does.
/// * `count` is `desc[0]`; values `<= 0` yield the empty-search report
///   (`out4 = 2`, `out8 = 1`, `max_k = 0`, no blocks).
pub fn entropy_search(
    k_bytes: &mut [u8],
    folded: &[i32],
    count: i32,
) -> Result<EntropySearchReport, EntropyError> {
    if count <= 0 {
        return Ok(EntropySearchReport {
            out4: 2,
            out8: 1,
            max_k: 0,
            blocks: 0,
        });
    }
    let count = count as usize;
    let nblocks = count.div_ceil(64).min(16);
    // The vendor reads at most 16 blocks * 64 codes.
    let readable = count.min(16 * 64);
    if folded.len() < readable {
        return Err(EntropyError::FoldedTooSmall);
    }
    if k_bytes.len() < nblocks {
        return Err(EntropyError::KBufferTooSmall);
    }

    let mut max_k: i32 = 0;
    let mut sum_r12: i32 = 0;
    let mut pos = 0usize;
    for k_slot in k_bytes.iter_mut().take(nblocks) {
        let n = (count - pos).min(64);
        let blk = &folded[pos..pos + n];
        pos += n;

        // Budget: 2n + sum(est(v)).
        let mut budget: i32 = 2 * n as i32;
        for &v in blk {
            budget += est(v);
        }

        // OR-fold of the block (unsigned, as the vendor compares).
        let mut or_val: u32 = 0;
        for &v in blk {
            or_val |= v as u32;
        }

        let mut k_last: i32 = 0;
        let mut r12 = budget;
        if or_val != 0 {
            let mb = maxbit_of(or_val);
            for k in 1..=mb {
                let mut cost = (k + 2) * n as i32 - k;
                for &v in blk {
                    cost += est(v >> k);
                }
                if cost <= r12 {
                    k_last = k;
                    r12 = cost; // the budget ratchet (0xcba0)
                }
            }
        }

        *k_slot = k_last as u8;
        if k_last > max_k {
            max_k = k_last;
        }
        sum_r12 += r12;
    }

    let out8 = sum_r12 + nblocks as i32 * (max_k + 1) + 2 * bitlen((max_k + 1) as u32) as i32 - 1;
    Ok(EntropySearchReport {
        out4: 2,
        out8,
        max_k,
        blocks: nblocks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn est_ref(v: i32) -> i32 {
        if v <= 18 {
            v
        } else if v == 19 {
            20
        } else {
            18 + 2 * (32 - (v - 18).leading_zeros()) as i32
        }
    }

    #[test]
    fn est_matches_reference() {
        for v in -5..60 {
            assert_eq!(est(v), est_ref(v), "v={v}");
        }
        assert_eq!(
            est(1i32 << 20),
            18 + 2 * (32 - ((1i32 << 20) - 18).leading_zeros()) as i32
        );
    }

    #[test]
    fn maxbit_caps_at_30() {
        assert_eq!(maxbit_of(0), 1); // loop exits immediately for the first r0
        assert_eq!(maxbit_of(1), 1);
        assert_eq!(maxbit_of(15), 4);
        assert_eq!(maxbit_of(1u32 << 30), 30);
        assert_eq!(maxbit_of(u32::MAX), 30);
    }

    #[test]
    fn nonpositive_count_empty_report() {
        let mut kbuf = [0u8; 16];
        let r = entropy_search(&mut kbuf, &[], 0).unwrap();
        assert_eq!(
            r,
            EntropySearchReport {
                out4: 2,
                out8: 1,
                max_k: 0,
                blocks: 0,
            }
        );
        let r = entropy_search(&mut kbuf, &[], -3).unwrap();
        assert_eq!(r.blocks, 0);
    }

    #[test]
    fn all_zero_block_contributes_k_zero() {
        // One block of zeros: OR-fold 0 -> k = 0, budget = 2n.
        let folded = [0i32; 16];
        let mut kbuf = [0xFF; 16];
        let r = entropy_search(&mut kbuf, &folded, 16).unwrap();
        assert_eq!(r.blocks, 1);
        assert_eq!(r.max_k, 0);
        assert_eq!(kbuf[0], 0);
        // out8 = 32 + 1*1 + 2*bitlen(1) - 1 = 32 + 1 + 2 - 1 = 34.
        assert_eq!(r.out8, 34);
    }

    #[test]
    fn ramp16_matches_pinned_trace() {
        // The exact case the register-level trace pinned: folded 0..15,
        // count 16 -> k = 3, out8 = 94, out4 = 2.
        let mut folded = [0i32; 16];
        for (i, slot) in folded.iter_mut().enumerate() {
            *slot = i as i32;
        }
        let mut kbuf = [0xFF; 16];
        let r = entropy_search(&mut kbuf, &folded, 16).unwrap();
        assert_eq!(r.blocks, 1);
        assert_eq!(r.max_k, 3);
        assert_eq!(kbuf[0], 3);
        assert_eq!(r.out4, 2);
        assert_eq!(r.out8, 94);
    }

    #[test]
    fn rejects_short_buffers() {
        let folded = [1i32; 8];
        let mut kbuf = [0u8; 16];
        assert_eq!(
            entropy_search(&mut kbuf, &folded, 16),
            Err(EntropyError::FoldedTooSmall)
        );
        // count 65 needs 2 blocks; a 1-byte k buffer is too small.
        let mut kbuf1 = [0u8; 1];
        assert_eq!(
            entropy_search(&mut kbuf1, &[1i32; 65], 65),
            Err(EntropyError::KBufferTooSmall)
        );
        // count 64 fits one block in the 1-byte buffer.
        assert_eq!(
            entropy_search(&mut kbuf1, &[1i32; 64], 64).unwrap().blocks,
            1
        );
    }
}

#[cfg(test)]
mod vendor_cmp {
    use super::*;

    #[test]
    fn vendor_entropy_search_matches() {
        // Generated by `tools/validate_entropy/entropy_probe.py`: vendor
        // AxEntropySearch outputs observed under qemu. Folded patterns:
        // z=0, r=i%19, e=19+(i%10), b=(i%7)<<20, m=i%23.
        fn pat(p: u8, i: usize) -> i32 {
            match p {
                0 => 0,
                1 => (i % 19) as i32,
                2 => (19 + (i % 10)) as i32,
                3 => ((i % 7) << 20) as i32,
                _ => (i % 23) as i32,
            }
        }
        let mut folded = [0i32; 257];
        // (count, pat, out4, out8, max_k, k_per_block[16])
        for &(count, p, o4, o8, oc, kexp) in &[
            // count=0 pat=z
            (
                0i32,
                0u8,
                2i32,
                1i32,
                0i32,
                [
                    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=0 pat=r
            (
                0i32,
                1u8,
                2i32,
                1i32,
                0i32,
                [
                    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=0 pat=e
            (
                0i32,
                2u8,
                2i32,
                1i32,
                0i32,
                [
                    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=0 pat=b
            (
                0i32,
                3u8,
                2i32,
                1i32,
                0i32,
                [
                    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=0 pat=m
            (
                0i32,
                4u8,
                2i32,
                1i32,
                0i32,
                [
                    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=1 pat=z
            (
                1i32,
                0u8,
                2i32,
                4i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=1 pat=r
            (
                1i32,
                1u8,
                2i32,
                4i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=1 pat=e
            (
                1i32,
                2u8,
                2i32,
                13i32,
                5i32,
                [
                    5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=1 pat=b
            (
                1i32,
                3u8,
                2i32,
                4i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=1 pat=m
            (
                1i32,
                4u8,
                2i32,
                4i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=2 pat=z
            (
                2i32,
                0u8,
                2i32,
                6i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=2 pat=r
            (
                2i32,
                1u8,
                2i32,
                10i32,
                1i32,
                [
                    1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=2 pat=e
            (
                2i32,
                2u8,
                2i32,
                20i32,
                5i32,
                [
                    5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=2 pat=b
            (
                2i32,
                3u8,
                2i32,
                56i32,
                21i32,
                [
                    21, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=2 pat=m
            (
                2i32,
                4u8,
                2i32,
                10i32,
                1i32,
                [
                    1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=16 pat=z
            (
                16i32,
                0u8,
                2i32,
                34i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=16 pat=r
            (
                16i32,
                1u8,
                2i32,
                94i32,
                3i32,
                [
                    3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=16 pat=e
            (
                16i32,
                2u8,
                2i32,
                118i32,
                5i32,
                [
                    5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=16 pat=b
            (
                16i32,
                3u8,
                2i32,
                396i32,
                21i32,
                [
                    21, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=16 pat=m
            (
                16i32,
                4u8,
                2i32,
                94i32,
                3i32,
                [
                    3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=17 pat=z
            (
                17i32,
                0u8,
                2i32,
                36i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=17 pat=r
            (
                17i32,
                1u8,
                2i32,
                101i32,
                3i32,
                [
                    3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=17 pat=e
            (
                17i32,
                2u8,
                2i32,
                125i32,
                5i32,
                [
                    5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=17 pat=b
            (
                17i32,
                3u8,
                2i32,
                420i32,
                21i32,
                [
                    21, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=17 pat=m
            (
                17i32,
                4u8,
                2i32,
                101i32,
                3i32,
                [
                    3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=33 pat=z
            (
                33i32,
                0u8,
                2i32,
                68i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=33 pat=r
            (
                33i32,
                1u8,
                2i32,
                191i32,
                3i32,
                [
                    3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=33 pat=e
            (
                33i32,
                2u8,
                2i32,
                237i32,
                5i32,
                [
                    5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=33 pat=b
            (
                33i32,
                3u8,
                2i32,
                809i32,
                21i32,
                [
                    21, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=33 pat=m
            (
                33i32,
                4u8,
                2i32,
                195i32,
                3i32,
                [
                    3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=64 pat=z
            (
                64i32,
                0u8,
                2i32,
                130i32,
                0i32,
                [
                    0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=64 pat=r
            (
                64i32,
                1u8,
                2i32,
                368i32,
                3i32,
                [
                    3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=64 pat=e
            (
                64i32,
                2u8,
                2i32,
                454i32,
                5i32,
                [
                    5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=64 pat=b
            (
                64i32,
                3u8,
                2i32,
                1563i32,
                21i32,
                [
                    21, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=64 pat=m
            (
                64i32,
                4u8,
                2i32,
                382i32,
                3i32,
                [
                    3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=65 pat=z
            (
                65i32,
                0u8,
                2i32,
                133i32,
                0i32,
                [0, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=65 pat=r
            (
                65i32,
                1u8,
                2i32,
                374i32,
                3i32,
                [3, 3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=65 pat=e
            (
                65i32,
                2u8,
                2i32,
                462i32,
                5i32,
                [5, 5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=65 pat=b
            (
                65i32,
                3u8,
                2i32,
                1587i32,
                21i32,
                [
                    21, 21, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=65 pat=m
            (
                65i32,
                4u8,
                2i32,
                392i32,
                5i32,
                [3, 5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=100 pat=z
            (
                100i32,
                0u8,
                2i32,
                203i32,
                0i32,
                [0, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=100 pat=r
            (
                100i32,
                1u8,
                2i32,
                577i32,
                3i32,
                [3, 3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=100 pat=e
            (
                100i32,
                2u8,
                2i32,
                707i32,
                5i32,
                [5, 5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=100 pat=b
            (
                100i32,
                3u8,
                2i32,
                2437i32,
                21i32,
                [
                    21, 21, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=100 pat=m
            (
                100i32,
                4u8,
                2i32,
                595i32,
                3i32,
                [3, 3, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=257 pat=z
            (
                257i32,
                0u8,
                2i32,
                520i32,
                0i32,
                [0, 0, 0, 0, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=257 pat=r
            (
                257i32,
                1u8,
                2i32,
                1483i32,
                4i32,
                [3, 3, 3, 3, 4, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=257 pat=e
            (
                257i32,
                2u8,
                2i32,
                1809i32,
                5i32,
                [5, 5, 5, 5, 5, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
            // count=257 pat=b
            (
                257i32,
                3u8,
                2i32,
                6261i32,
                23i32,
                [
                    21, 21, 21, 21, 23, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                ],
            ),
            // count=257 pat=m
            (
                257i32,
                4u8,
                2i32,
                1537i32,
                3i32,
                [3, 3, 3, 3, 2, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
            ),
        ] {
            for (i, slot) in folded.iter_mut().enumerate() {
                *slot = pat(p, i);
            }
            let mut kbuf = [0xFFu8; 16];
            let n = count.max(0) as usize;
            let r = entropy_search(&mut kbuf, &folded[..n], count).unwrap();
            assert_eq!(r.out4, o4, "count={count}");
            assert_eq!(r.out8, o8, "count={count}");
            assert_eq!(r.max_k, oc, "count={count}");
            for (i, &expected) in kexp.iter().enumerate().take(r.blocks) {
                assert_eq!(kbuf[i] as i32, expected, "count={count} kb[{i}]");
            }
        }
    }
}
