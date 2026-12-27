//! Exp-Golomb writers matching the vendor encoder's helpers.
//!
//! - [`write_ue`] mirrors `AxWriteUExGR` (unsigned order 0).
//! - [`write_ue_k`] mirrors `AxWriteUExGRK` (unsigned with `k` raw low
//!   bits).
//! - [`write_se_k`] mirrors `AxWriteExGRK` (signed with a sign-folded
//!   magnitude and a `k + 1` bit suffix).
//!
//! In every case the bit string produced is the standard order-0/order-k
//! Exp-Golomb code; the vendor's split write for leading-zero runs longer
//! than 15 bits produces the same bits as a single write.

use crate::{BitError, BitWriter};

fn low_mask(k: u32) -> u32 {
    if k == 0 { 0 } else { (1u32 << k) - 1 }
}

/// Unsigned order-0 Exp-Golomb writer (`AxWriteUExGR`).
///
/// Writes `L` leading zero bits followed by `value + 1` in `L + 1` bits,
/// where `L = floor(log2(value + 1))`.
pub fn write_ue(bw: &mut BitWriter<'_>, value: u32) -> Result<(), BitError> {
    // `value + 1` needs 33 bits at u32::MAX; use u64 so that case is exact.
    let q = u64::from(value) + 1;
    let l = 63 - q.leading_zeros();
    if l > 15 {
        bw.write_zeros(l)?;
        bw.write_bits_u64(q, l + 1)
    } else {
        bw.write_bits_u64(q, 2 * l + 1)
    }
}

/// Unsigned order-k Exp-Golomb writer (`AxWriteUExGRK`).
///
/// Writes `write_ue(value >> k)` followed by the raw low `k` bits.
pub fn write_ue_k(bw: &mut BitWriter<'_>, value: u32, k: u32) -> Result<(), BitError> {
    if k > 31 {
        return Err(BitError::InvalidWidth);
    }
    write_ue(bw, value >> k)?;
    if k > 0 {
        bw.write_bits(value & low_mask(k), k)?;
    }
    Ok(())
}

/// Signed order-k Exp-Golomb writer (`AxWriteExGRK`).
///
/// The sign is folded with `value ^ (value >> 31)` (`value` when
/// non-negative, `~value` when negative). The folded magnitude is split at
/// bit `k`: the high part is written with unsigned order-0 Exp-Golomb (a
/// zero high part is the single bit `1`), and the low `k` bits are written
/// in a `k + 1` bit suffix with the sign flag in the least significant bit.
pub fn write_se_k(bw: &mut BitWriter<'_>, value: i32, k: u32) -> Result<(), BitError> {
    if k > 31 {
        return Err(BitError::InvalidWidth);
    }
    let sign = (value >> 31) & 1;
    let folded = (value ^ (value >> 31)) as u32;
    write_ue(bw, folded >> k)?;
    let suffix = ((folded & low_mask(k)) << 1) | (sign as u32);
    bw.write_bits(suffix, k + 1)
}

/// Number of bits [`write_ue`] writes for `value`.
pub fn ue_len(value: u32) -> u32 {
    let q = u64::from(value) + 1;
    let l = 63 - q.leading_zeros();
    2 * l + 1
}

/// Number of bits [`write_se_k`] writes for `value` and `k`.
pub fn se_k_len(value: i32, k: u32) -> u32 {
    let folded = (value ^ (value >> 31)) as u32;
    ue_len(folded >> k) + k + 1
}

/// Mirror of `AxEstUExGR` (`0xc8c0`): the order-0 Exp-Golomb code length
/// in bits for `value`, computed the way the vendor does it in 32 bits.
///
/// The vendor seeds `r0 = -1`, then adds `2` per bit of `value + 1`, giving
/// `2*floor(log2(value+1)) + 1` — identical to [`ue_len`]. The one
/// difference: its `value + 1` is 32-bit, so at `value == u32::MAX` it wraps
/// to zero and the function returns the `-1` sentinel instead. The entropy
/// search / cost routines use that sentinel to flag an out-of-range rate.
pub fn est_ue_bits(value: u32) -> i32 {
    if value == u32::MAX {
        return -1;
    }
    let q = u64::from(value) + 1;
    let l = 63 - q.leading_zeros();
    (2 * l + 1) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BitWriter;

    /// Run `f` over a scratch writer and copy the emitted bits (MSB-first)
    /// into `out`; returns the number of bits written.
    fn capture(out: &mut [u8], f: impl FnOnce(&mut BitWriter<'_>)) -> usize {
        let mut buf = [0u8; 32];
        let mut bw = BitWriter::new(&mut buf);
        f(&mut bw);
        let n = bw.bits_written();
        for (i, slot) in out.iter_mut().enumerate().take(n) {
            *slot = (buf[i / 8] >> (7 - (i % 8))) & 1;
        }
        n
    }

    #[test]
    fn ue_matches_standard_order0_codes() {
        // value -> expected Exp-Golomb order-0 bit pattern.
        let cases: [(u32, &[u8]); 7] = [
            (0, &[1]),
            (1, &[0, 1, 0]),
            (2, &[0, 1, 1]),
            (3, &[0, 0, 1, 0, 0]),
            (4, &[0, 0, 1, 0, 1]),
            (5, &[0, 0, 1, 1, 0]),
            (6, &[0, 0, 1, 1, 1]),
        ];
        for (v, expected) in cases {
            let mut got = [0u8; 8];
            let n = capture(&mut got, |bw| write_ue(bw, v).unwrap());
            assert_eq!(&got[..n], expected, "ue({v})");
            assert_eq!(ue_len(v) as usize, n);
        }
    }

    #[test]
    fn ue_handles_large_values_and_long_zero_runs() {
        // value at the 15-leading-zero boundary (single-write path).
        let v = (1u32 << 15) - 1; // q = 1<<15, L = 15
        assert_eq!(ue_len(v), 31);
        let mut got = [0u8; 32];
        let n = capture(&mut got, |bw| write_ue(bw, v).unwrap());
        assert_eq!(n, 31);
        assert_eq!(&got[..15], &[0u8; 15]); // 15 leading zeros
        assert_eq!(got[15], 1); // stop bit

        // A value that needs L > 15 exercises the split-write path.
        let v2 = 1u32 << 20; // q = 2^20 + 1, L = 20
        assert_eq!(ue_len(v2), 41);
        let mut got2 = [0u8; 48];
        let n2 = capture(&mut got2, |bw| write_ue(bw, v2).unwrap());
        assert_eq!(n2, 41);
        assert_eq!(&got2[..20], &[0u8; 20]);
        assert_eq!(got2[20], 1);
    }

    #[test]
    fn ue_k_writes_high_then_raw_low_bits() {
        // write_ue_k(v, k) = ue(v >> k) followed by the low k bits.
        let v = 0b1_0110u32; // 22
        let k = 3u32;
        let high = v >> k; // 2
        let low = v & 0b111; // 6 = 0b110
        let mut high_bits = [0u8; 8];
        let hn = capture(&mut high_bits, |bw| write_ue(bw, high).unwrap());
        let mut got = [0u8; 16];
        let n = capture(&mut got, |bw| write_ue_k(bw, v, k).unwrap());
        assert_eq!(n, hn + k as usize);
        assert_eq!(&got[..hn], &high_bits[..hn]);
        // Trailing k bits are the raw low bits, MSB-first.
        for i in 0..k {
            let bit = (low >> (k - 1 - i)) & 1;
            assert_eq!(u32::from(got[hn + i as usize]), bit);
        }
    }

    #[test]
    fn se_k_sign_lands_in_suffix_lsb() {
        let mut got = [0u8; 8];
        // write_se_k(-1, 0): folded = 0, ue(0) = "1", suffix = sign = 1.
        let n = capture(&mut got, |bw| write_se_k(bw, -1, 0).unwrap());
        assert_eq!(&got[..n], &[1u8, 1]);
        // write_se_k(1, 0): folded = 1, ue(1) = "010", suffix = 0.
        let n = capture(&mut got, |bw| write_se_k(bw, 1, 0).unwrap());
        assert_eq!(&got[..n], &[0u8, 1, 0, 0]);
        // The sign bit is the LSB of the k+1-bit suffix for a negative value.
        let v = -5i32;
        let k = 2u32;
        let n = capture(&mut got, |bw| write_se_k(bw, v, k).unwrap());
        assert_eq!(n, se_k_len(v, k) as usize);
        assert_eq!(got[n - 1], 1); // sign flag = 1
    }

    #[test]
    fn est_ue_bits_matches_ue_len_and_sentinel() {
        for value in [
            0u32,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            255,
            256,
            65_535,
            65_536,
            1 << 20,
            u32::MAX - 1,
        ] {
            assert_eq!(est_ue_bits(value), ue_len(value) as i32, "value={value}");
        }
        // u32::MAX overflows the vendor's 32-bit value+1 -> -1 sentinel.
        assert_eq!(est_ue_bits(u32::MAX), -1);
        // Known order-0 Exp-Golomb lengths.
        assert_eq!(est_ue_bits(0), 1);
        assert_eq!(est_ue_bits(1), 3);
        assert_eq!(est_ue_bits(3), 5);
    }
}
