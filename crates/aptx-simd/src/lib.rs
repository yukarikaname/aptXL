#![no_std]
#![feature(portable_simd)]
#![forbid(unsafe_code)]
//! aptx-simd — portable SIMD helpers for the aptXL encoder.
//!
//! Integer-only `std::simd` (`portable_simd`) kernels. Every helper is
//! bit-exact with its `*_scalar` reference **by construction**: no
//! floating point, and the integer reductions cannot reassociate
//! (addition modulo 2^64 is associative, and the documented inputs make
//! overflow impossible).
//!
//! # Why nightly
//!
//! `portable_simd` is nightly-only on the current stable line, so the
//! workspace pins a dated nightly via `rust-toolchain.toml` (kept in sync
//! with the CI workflow toolchain inputs). The feature gate is confined
//! to this crate — `aptx-r3` stays `#![forbid(unsafe_code)]` *and*
//! feature-free, and calls the safe API here.
//!
//! # Safety
//!
//! No `unsafe` anywhere — `#![forbid(unsafe_code)]`. (The earlier plan for
//! a scoped-`unsafe` handwritten-intrinsics crate is obsolete: the
//! compiler emits NEON/SSE2 from the same generic source.)
//!
//! # Targets
//!
//! The kernels mirror the encoder's vendor-verified front-end loops so
//! they can be dropped into `aptx-r3` behind the existing test vectors:
//!
//! * [`fold_i32`] — the Rice sign-fold `v ^ (v >> 31)` of `AxGRiceSetup`
//!   (`0x8bd0`/`0x8bf0`), vectorized over 8-lane `i32` vectors.
//! * [`block_sums_u64`] — the per-16-row `u64` folded-code sums of
//!   `AxGRiceSetup` (the `desc+0x1048` block-sum array), vectorized with
//!   a zero-extending `u32 -> u64` lane cast.

use core::simd::prelude::*;

/// Lanes per vector for the 32-bit helpers. 8 × 32-bit = 128-bit vectors:
/// the common denominator of every target (NEON, SSE2); the compiler is
/// free to unroll/widen around it.
const LANES32: usize = 8;

/// Rice sign-fold, vectorized: `v ^ (v >> 31)` per lane. `>>` on a signed
/// `Simd` is the arithmetic shift (0 for `v >= 0`, -1 for `v < 0`), so
/// this maps `v >= 0` to `v` and `v < 0` to `~v = -v-1` — the exact
/// vendor fold. Bit-exact with [`fold_i32_scalar`].
pub fn fold_i32(buf: &mut [i32]) {
    let (chunks, rem) = buf.as_chunks_mut::<LANES32>();
    let shift = Simd::<i32, LANES32>::splat(31);
    for c in chunks {
        let v = Simd::<i32, LANES32>::from_slice(c);
        let f = v ^ (v >> shift);
        c.copy_from_slice(&f.to_array());
    }
    for x in rem {
        *x = fold_scalar(*x);
    }
}

/// The scalar reference fold (mirrors `aptx-r3`'s `grice::fold`).
pub fn fold_scalar(v: i32) -> i32 {
    v ^ (v >> 31)
}

/// Scalar reference: fold a buffer in place (same semantics as
/// [`fold_i32`]).
pub fn fold_i32_scalar(buf: &mut [i32]) {
    for x in buf.iter_mut() {
        *x = fold_scalar(*x);
    }
}

/// Per-16-row block sums, the `AxGRiceSetup` accumulator:
/// `out[b] = sum(u64::from(src[16b .. min(16b+16, len)]))`. The final
/// partial block sums its remaining rows, exactly like the scalar mirror.
///
/// Returns the number of blocks written (`min(ceil(len/16), out.len())`);
/// a caller that expected more blocks (the vendor bound is 64) must check
/// the return — never a panic, never a silent partial in release.
///
/// The `u32 -> u64` lane cast is a zero-extension (same lane count), and
/// with per-element values < 2^32 over <= 16 rows the sums are < 2^36 —
/// `u64` overflow is impossible, so the vectorized lane-tree reduction is
/// bit-identical to the scalar left-to-right sum. Bit-exact with
/// [`block_sums_u64_scalar`].
pub fn block_sums_u64(src: &[u32], out: &mut [u64]) -> usize {
    let blocks = src.len().div_ceil(16).min(out.len());
    for (b, slot) in out.iter_mut().enumerate().take(blocks) {
        let chunk = &src[b * 16..(b * 16 + 16).min(src.len())];
        let mut acc = Simd::<u64, LANES32>::splat(0);
        let (chunks, rem) = chunk.as_chunks::<LANES32>();
        for c in chunks {
            let v = Simd::<u32, LANES32>::from_slice(c).cast::<u64>();
            acc += v;
        }
        let mut sum = acc.reduce_sum();
        for &x in rem {
            sum += u64::from(x);
        }
        *slot = sum;
    }
    blocks
}

/// Scalar reference: per-16-row block sums (same semantics as
/// [`block_sums_u64`]).
pub fn block_sums_u64_scalar(src: &[u32], out: &mut [u64]) -> usize {
    let blocks = src.len().div_ceil(16).min(out.len());
    for b in 0..blocks {
        let chunk = &src[b * 16..(b * 16 + 16).min(src.len())];
        let mut sum = 0u64;
        for &x in chunk {
            sum += u64::from(x);
        }
        out[b] = sum;
    }
    blocks
}

/// Sum of sign-folded (`>= 0`) codes as `u64`:
/// `sum(u64::from(x as u32))` — the `AxGRiceSetup` per-block accumulator.
/// Bit-exact with [`sum_folded_u64_scalar`].
pub fn sum_folded_u64(src: &[i32]) -> u64 {
    let mut acc = Simd::<u64, LANES32>::splat(0);
    let (chunks, rem) = src.as_chunks::<LANES32>();
    for c in chunks {
        let v = Simd::<i32, LANES32>::from_slice(c).cast::<u32>();
        acc += v.cast::<u64>();
    }
    let mut sum = acc.reduce_sum();
    for &x in rem {
        sum += u64::from(x as u32);
    }
    sum
}

/// Scalar reference: sum folded codes (same semantics as
/// [`sum_folded_u64`]).
pub fn sum_folded_u64_scalar(src: &[i32]) -> u64 {
    let mut sum = 0u64;
    for &x in src {
        sum += u64::from(x as u32);
    }
    sum
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// Deterministic mixed-sign pattern (no external deps).
    fn pattern(len: usize) -> Vec<i32> {
        (0..len)
            .map(|i| {
                ((i as i32).wrapping_mul(1103515245) ^ ((i * 2654435761) as i32)) % 4096 - 2048
            })
            .collect()
    }

    /// Deterministic u32 pattern (includes large values).
    fn upattern(len: usize) -> Vec<u32> {
        (0..len)
            .map(|i| (i as u32).wrapping_mul(2654435761) ^ ((i as u32) << 3))
            .collect()
    }

    #[test]
    fn fold_matches_scalar_all_lengths() {
        for len in 0..=200 {
            let mut a = pattern(len);
            let mut b = a.clone();
            fold_i32(&mut a);
            fold_i32_scalar(&mut b);
            assert_eq!(a, b, "len {len}");
        }
    }

    #[test]
    fn fold_edge_values() {
        let mut v = vec![i32::MIN, i32::MIN + 1, -1, 0, 1, i32::MAX, i32::MIN, -1];
        let mut w = v.clone();
        fold_i32(&mut v);
        fold_i32_scalar(&mut w);
        assert_eq!(v, w);
        assert_eq!(v[0], i32::MAX); // ~MIN
        assert_eq!(v[1], i32::MAX - 1);
        assert_eq!(v[2], 0); // ~(-1)
        assert_eq!(v[3], 0);
        assert_eq!(v[4], 1);
        assert_eq!(v[5], i32::MAX); // MAX ^ 0
        // The folded codes are all non-negative (the grice invariant).
        assert!(v.iter().all(|&x| x >= 0));
    }

    #[test]
    fn block_sums_matches_scalar_all_lengths() {
        for len in 0..=200 {
            let src = upattern(len);
            let mut a = [0u64; 16];
            let mut b = [0u64; 16];
            let na = block_sums_u64(&src, &mut a);
            let nb = block_sums_u64_scalar(&src, &mut b);
            assert_eq!(na, nb, "len {len}");
            assert_eq!(&a[..na], &b[..nb], "len {len}");
        }
    }

    #[test]
    fn sum_folded_matches_scalar_all_lengths() {
        for len in 0..=200 {
            let mut v = pattern(len);
            fold_i32(&mut v);
            assert_eq!(sum_folded_u64(&v), sum_folded_u64_scalar(&v), "len {len}");
        }
    }

    #[test]
    fn block_sums_partial_last_block() {
        // 17 values: block 0 full, block 1 a single row.
        let src: Vec<u32> = (1..=17).collect();
        let mut out = [0u64; 4];
        let n = block_sums_u64(&src, &mut out);
        assert_eq!(n, 2);
        assert_eq!(out[0], (1..=16u32).map(u64::from).sum::<u64>());
        assert_eq!(out[1], 17);
        assert_eq!(out[2], 0); // untouched past the block count
    }

    #[test]
    fn block_sums_out_clamped() {
        let src = upattern(64);
        let mut out = [0u64; 2];
        assert_eq!(block_sums_u64(&src, &mut out), 2);
        assert_eq!(block_sums_u64_scalar(&src, &mut [0u64; 2]), 2);
    }

    #[test]
    fn fold_then_sum_like_grice_setup() {
        // The exact grice_setup composition: fold the codes, widen, sum.
        let src = pattern(1024); // the vendor's 64-block maximum
        let mut simd_folded = src.clone();
        let mut scalar_folded = src.clone();
        fold_i32(&mut simd_folded);
        fold_i32_scalar(&mut scalar_folded);
        assert_eq!(simd_folded, scalar_folded);
        assert!(simd_folded.iter().all(|&v| v >= 0));
        let wide: Vec<u32> = simd_folded.iter().map(|&v| v as u32).collect();
        let mut simd_out = [0u64; 64];
        let mut scalar_out = [0u64; 64];
        assert_eq!(block_sums_u64(&wide, &mut simd_out), 64);
        assert_eq!(block_sums_u64_scalar(&wide, &mut scalar_out), 64);
        assert_eq!(simd_out, scalar_out);
    }
}
