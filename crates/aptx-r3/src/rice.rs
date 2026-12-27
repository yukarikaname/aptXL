//! Golomb-Rice primitives for the Lossless (R3) entropy path.
//!
//! Mirror of `AxHist_GolombRiceEncode` (`0xcdc0`) for the fully-evidenced
//! quotient range `q <= 18`. The vendor signs the value first
//! (`folded = value ^ (value >> 31)`), splits it into a quotient
//! `q = folded >> k` and the low `k` bits, then emits:
//!
//! ```text
//! unary(q)                      // a 1 written in q+1 bits: q zeros then 1
//! (low_k << 1) | sign           // k+1-bit suffix, sign flag in the LSB
//! ```
//!
//! The quotient is plain **unary** code (not Exp-Golomb as in
//! [`crate::write_se_k`]); the suffix is byte-for-byte the same
//! `(low_k << 1) | sign` construction `write_se_k` uses.
//!
//! # Large quotients (`q > 18`) — decoded and vendor-verified
//!
//! For `q > 18` the vendor leaves the simple unary path (`0xcde4` branches
//! to `0xcdf0`) and emits one of two escapes, both starting with the
//! `unary(19)` marker (`1` written in 20 bits = 19 zeros then `1`):
//!
//! * **Path A** (`r3_in == 1`): `[1, 20]` marker, then one combined
//!   variable-width payload `(q-18) << (k+1) | (low_k << 1) | sign` in
//!   `k + 2·bitlen(q-18)` bits.
//! * **Path B** (`r3_in != 1`): a single 31-bit write `0x800 | (q-19)`
//!   (19 zeros, `1`, then 11 raw bits of `q-19`), then the usual separate
//!   `k+1`-bit suffix write.
//!
//! The path is selected by the incoming `r3` **alone**. The vendor packet
//! also reads an incoming predicate `p1` at `0xcdf0`, but the same-packet
//! `p1 = cmp.eq(r3,#1)` at `0xcdf8` shadows it under Hexagon packet-level
//! `.new` semantics (the compare reads the *old* `r3`, i.e. `r3_in`), and
//! the qemu probe's paired `p1=0/1` cases produce identical words — so the
//! mirror omits `p1`. [`encode_words`] is the full vendor struct mirror;
//! [`write_signed_rice`]/[`read_signed_rice`] remain the `q <= 18` pair
//! (the decoder side of the escapes is not yet decoded — see
//! `docs/ARCHITECTURE.md` §5.3).

use crate::{BitError, BitReader, BitWriter};

/// The vendor's output struct from `AxHist_GolombRiceEncode` (`0xcdc0`).
///
/// The vendor writes six words `[w0, w1, w2, w3, 0, 0]`; the caller emits
/// them as two `AxBitWr_Write(value, width)` pairs — `(w0, w1)` then
/// `(w2, w3)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiceWords {
    /// First written value (`unary` quotient or escape marker).
    pub word0: i32,
    /// Its bit width.
    pub width0: i32,
    /// Second written value (suffix, or escape payload).
    pub word1: i32,
    /// Its bit width.
    pub width1: i32,
}

/// Full mirror of `AxHist_GolombRiceEncode`'s output struct, including the
/// `q > 18` escapes. `r3_in` is the vendor's incoming `r3` register (the
/// escape path selector); `k` is assumed to be a valid Rice order (`0..=31`
/// — larger orders saturate like [`signed_rice_split`]).
pub fn encode_words(value: i32, k: u32, r3_in: i32) -> RiceWords {
    let (q, low_k, sign) = signed_rice_split(value, k);
    let suffix = (low_k << 1) | sign;
    if q <= 18 {
        // Main path: unary(q) + k+1-bit suffix.
        RiceWords {
            word0: 1,
            width0: q as i32 + 1,
            word1: suffix as i32,
            width1: k as i32 + 1,
        }
    } else if r3_in == 1 {
        // Path A: unary(19) marker + combined variable-width payload.
        let t = q - 18;
        let bl = 32 - t.leading_zeros();
        // The vendor's `asl` wraps; mirror that for extreme orders.
        let payload = t.wrapping_shl(k + 1) | (low_k << 1) | sign;
        RiceWords {
            word0: 1,
            width0: 20,
            word1: payload as i32,
            width1: k as i32 + 2 * bl as i32,
        }
    } else {
        // Path B: 31-bit field = 19 zeros + 1 + 11 raw bits of q-19, then
        // the usual suffix. The vendor's `setbit(r4, #11)` is a plain OR
        // (no masking); q-19 stays inside 11 bits for every quotient the
        // encoder produces in practice.
        RiceWords {
            word0: ((q - 19) | 0x800) as i32,
            width0: 31,
            word1: suffix as i32,
            width1: k as i32 + 1,
        }
    }
}

/// Write the full order-`k` signed Golomb-Rice code for `value` (including
/// the `q > 18` escapes) as the vendor's two `(value, width)` pairs.
pub fn write_rice(bw: &mut BitWriter<'_>, value: i32, k: u32, r3_in: i32) -> Result<(), RiceError> {
    if k > 31 {
        return Err(RiceError::Bit(BitError::InvalidWidth));
    }
    let w = encode_words(value, k, r3_in);
    if w.width0 < 0 || w.width1 < 0 {
        return Err(RiceError::Bit(BitError::InvalidWidth));
    }
    bw.write_bits(w.word0 as u32, w.width0 as u32)?;
    bw.write_bits(w.word1 as u32, w.width1 as u32)?;
    Ok(())
}

/// Errors from the Golomb-Rice writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiceError {
    /// The underlying bit writer had no space or an invalid width.
    Bit(BitError),
    /// The quotient exceeds 18; [`write_signed_rice`] covers the `q <= 18`
    /// subset only — use [`encode_words`] / [`write_rice`] for the escapes.
    QuotientTooLarge,
}

impl From<BitError> for RiceError {
    fn from(e: BitError) -> Self {
        RiceError::Bit(e)
    }
}

impl core::fmt::Display for RiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Bit(e) => e.fmt(f),
            Self::QuotientTooLarge => {
                f.write_str("Golomb-Rice quotient > 18 (use write_rice for the escapes)")
            }
        }
    }
}

impl core::error::Error for RiceError {}

/// Split a signed value into its order-`k` Golomb-Rice parts: the
/// quotient, the low `k` bits, and the sign flag (`0`/`1`).
///
/// This is the sign-fold the vendor performs at `0xcdcc .. 0xcdd4`:
/// `folded = value ^ (value >> 31)`, `q = folded >> k`,
/// `low_k = folded & ((1 << k) - 1)`, `sign = (value >> 31) & 1`.
/// Returns `(quotient, low_k, sign)`.
pub fn signed_rice_split(value: i32, k: u32) -> (u32, u32, u32) {
    let sign = ((value >> 31) & 1) as u32;
    let folded = (value ^ (value >> 31)) as u32;
    // `k` is a Rice order and stays small in practice; `write_signed_rice`
    // rejects `k > 31`. Saturate here so the helper never panics on a shift
    // overflow if called directly with an out-of-range `k`.
    let (mask, q) = if k >= 32 {
        (u32::MAX, 0)
    } else {
        let mask = if k == 0 { 0 } else { (1u32 << k) - 1 };
        (mask, folded >> k)
    };
    let low_k = folded & mask;
    (q, low_k, sign)
}

/// Number of bits [`write_signed_rice`] emits for `value` and `k`.
///
/// Only meaningful when the quotient is `<= 18`; otherwise the vendor uses
/// an escape of a different length.
pub fn signed_rice_len(value: i32, k: u32) -> u32 {
    let (q, _, _) = signed_rice_split(value, k);
    // unary(q) is q + 1 bits; the suffix is k + 1 bits.
    (q + 1) + (k + 1)
}

/// Write the order-`k` signed Golomb-Rice code for `value`, mirroring
/// `AxHist_GolombRiceEncode` for quotients `q <= 18`.
///
/// Emits `unary(q)` (a `1` in `q + 1` bits, i.e. `q` zeros then a `1`)
/// followed by the `k + 1`-bit suffix `(low_k << 1) | sign`. Returns
/// [`RiceError::QuotientTooLarge`] when `q > 18`; use [`write_rice`]
/// for the full range including the escapes.
pub fn write_signed_rice(bw: &mut BitWriter<'_>, value: i32, k: u32) -> Result<(), RiceError> {
    if k > 31 {
        return Err(RiceError::Bit(BitError::InvalidWidth));
    }
    let (q, low_k, sign) = signed_rice_split(value, k);
    if q > 18 {
        return Err(RiceError::QuotientTooLarge);
    }
    // unary(q): write the value 1 in q + 1 bits -> q zeros then a 1.
    bw.write_bits(1, q + 1)?;
    // (k + 1)-bit suffix: the low k bits above the sign flag in the LSB.
    let suffix = (low_k << 1) | sign;
    bw.write_bits(suffix, k + 1)?;
    Ok(())
}

/// Decode the order-`k` signed Golomb-Rice code written by
/// [`write_signed_rice`].
///
/// Reads the unary quotient (zeros until a `1`), then the `k + 1`-bit
/// suffix, and reconstructs the signed value. Returns
/// [`RiceError::QuotientTooLarge`] when the unary run exceeds 18 — beyond
/// the range the encoder emits, so it is either the vendor's undecoded
/// large-quotient escape or a corrupt stream.
pub fn read_signed_rice(br: &mut BitReader<'_>, k: u32) -> Result<i32, RiceError> {
    if k > 31 {
        return Err(RiceError::Bit(BitError::InvalidWidth));
    }
    let mut q = 0u32;
    loop {
        if br.read_bit()? {
            break;
        }
        q += 1;
        if q > 18 {
            return Err(RiceError::QuotientTooLarge);
        }
    }
    let suffix = br.read_bits(k + 1)?;
    let low_k = suffix >> 1;
    let sign = suffix & 1;
    // Recompose in 64 bits so a corrupt wide quotient cannot panic; for any
    // stream the encoder produced this is exact (`folded < 2^31`).
    let folded = (((q as u64) << k) | u64::from(low_k)) as u32;
    Ok(if sign == 1 {
        !(folded as i32)
    } else {
        folded as i32
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read one bit MSB-first from `buf` at bit index `bit`, advancing it.
    fn read_bit(buf: &[u8], bit: &mut usize) -> u32 {
        let b = u32::from((buf[*bit / 8] >> (7 - (*bit % 8))) & 1);
        *bit += 1;
        b
    }

    /// Decode a `write_signed_rice` code back into `(q, low_k, sign)`.
    fn decode(buf: &[u8], k: u32) -> (u32, u32, u32) {
        let mut bit = 0usize;
        let mut q = 0u32;
        while read_bit(buf, &mut bit) == 0 {
            q += 1;
        }
        let mut suffix = 0u32;
        for _ in 0..(k + 1) {
            suffix = (suffix << 1) | read_bit(buf, &mut bit);
        }
        (q, suffix >> 1, suffix & 1)
    }

    /// Reconstruct the signed value from decoded `(q, low_k, sign)`.
    fn reconstruct(q: u32, low_k: u32, sign: u32, k: u32) -> i32 {
        let folded = (q << k) | low_k;
        if sign == 1 {
            !(folded as i32)
        } else {
            folded as i32
        }
    }

    #[test]
    fn split_folds_the_sign() {
        // value = 5, k = 2: folded = 5, q = 1, low_k = 1, sign = 0.
        assert_eq!(signed_rice_split(5, 2), (1, 1, 0));
        // value = -5, k = 2: folded = ~(-5) = 4, q = 1, low_k = 0, sign = 1.
        assert_eq!(signed_rice_split(-5, 2), (1, 0, 1));
        // value = 0, k = 3: folded = 0, q = 0, low_k = 0, sign = 0.
        assert_eq!(signed_rice_split(0, 3), (0, 0, 0));
        // k = 0 puts everything in the quotient, sign still tracked.
        assert_eq!(signed_rice_split(7, 0), (7, 0, 0));
        assert_eq!(signed_rice_split(-7, 0), (6, 0, 1)); // ~(-7) = 6
    }

    #[test]
    fn write_is_unary_plus_suffix() {
        // (value, k) -> expected bits: unary(q) ++ ((low_k << 1) | sign).
        let cases: [(i32, u32, &[u8]); 5] = [
            // 5, k=2: q=1 -> "01", suffix=(1<<1)|0=0b10 in 3 bits -> "010"
            (5, 2, &[0, 1, 0, 1, 0]),
            // -5, k=2: q=1 -> "01", suffix=(0<<1)|1=1 in 3 bits -> "001"
            (-5, 2, &[0, 1, 0, 0, 1]),
            // 0, k=3: q=0 -> "1", suffix=0 in 4 bits -> "0000"
            (0, 3, &[1, 0, 0, 0, 0]),
            // 7, k=0: q=7 -> "00000001", suffix=sign=0 in 1 bit -> "0"
            (7, 0, &[0, 0, 0, 0, 0, 0, 0, 1, 0]),
            // -7, k=0: q=6 -> "0000001", suffix=1 in 1 bit -> "1"
            (-7, 0, &[0, 0, 0, 0, 0, 0, 1, 1]),
        ];
        for &(value, k, expected) in &cases {
            let mut buf = [0u8; 8];
            let mut bw = BitWriter::new(&mut buf);
            write_signed_rice(&mut bw, value, k).unwrap();
            let n = bw.bits_written();
            assert_eq!(n, expected.len(), "value={value} k={k} bit count");
            assert_eq!(
                signed_rice_len(value, k) as usize,
                expected.len(),
                "value={value} k={k} len helper"
            );
            for i in 0..n {
                let got = u32::from((buf[i / 8] >> (7 - (i % 8))) & 1);
                assert_eq!(got, u32::from(expected[i]), "value={value} k={k} bit {i}");
            }
        }
    }

    #[test]
    fn round_trips_for_in_range_quotients() {
        let mut buf = [0u8; 64];
        for k in 0..=8u32 {
            for &value in &[
                0i32, 1, -1, 2, -2, 5, -5, 13, -13, 100, -100, 1000, -1000, 65_535, -65_535,
            ] {
                let (q, _, _) = signed_rice_split(value, k);
                if q > 18 {
                    continue;
                }
                let mut bw = BitWriter::new(&mut buf);
                write_signed_rice(&mut bw, value, k).unwrap();
                let (dq, low_k, sign) = decode(&buf, k);
                assert_eq!(
                    reconstruct(dq, low_k, sign, k),
                    value,
                    "k={k} value={value}"
                );
            }
        }
    }

    #[test]
    fn large_quotients_are_rejected_not_guessed() {
        let mut buf = [0u8; 64];
        let mut bw = BitWriter::new(&mut buf);
        // k = 0, value = 19 -> q = 19 > 18.
        assert_eq!(
            write_signed_rice(&mut bw, 19, 0),
            Err(RiceError::QuotientTooLarge)
        );
        // A large negative value with a small k also overflows the range.
        let mut bw2 = BitWriter::new(&mut buf);
        assert_eq!(
            write_signed_rice(&mut bw2, -1_000_000, 2),
            Err(RiceError::QuotientTooLarge)
        );
        // Exactly q == 18 is still in range.
        let mut bw3 = BitWriter::new(&mut buf);
        // folded = 18 << 3 = 144 -> value 144, k = 3 -> q = 18.
        assert!(write_signed_rice(&mut bw3, 144, 3).is_ok());
    }

    #[test]
    fn decoder_round_trips_with_the_writer() {
        let mut buf = [0u8; 256];
        for k in 0..=8u32 {
            for &value in &[
                0i32, 1, -1, 2, -2, 5, -5, 13, -13, 100, -100, 1_000, -1_000, 65_535, -65_535,
                1_000_000, -1_000_000,
            ] {
                let (q, _, _) = signed_rice_split(value, k);
                if q > 18 {
                    continue;
                }
                let mut bw = BitWriter::new(&mut buf);
                write_signed_rice(&mut bw, value, k).unwrap();
                let n = bw.bits_written();
                let mut br = BitReader::new(&buf[..n.div_ceil(8)]);
                assert_eq!(
                    read_signed_rice(&mut br, k).unwrap(),
                    value,
                    "k={k} value={value}"
                );
                assert_eq!(br.bits_read(), n, "k={k} value={value} consumed bits");
            }
        }
    }

    #[test]
    fn decoder_rejects_out_of_range_quotient() {
        // 19 zeros then a 1 -> q = 19, beyond the encoded range.
        let mut buf = [0u8; 8];
        {
            let mut bw = BitWriter::new(&mut buf);
            bw.write_bits(1, 20).unwrap();
        }
        let mut br = BitReader::new(&buf);
        assert_eq!(
            read_signed_rice(&mut br, 0),
            Err(RiceError::QuotientTooLarge)
        );
    }

    #[test]
    fn encode_words_agrees_with_write_signed_rice_for_small_q() {
        // Cross-check the two writer APIs on the q <= 18 subset: the bits
        // from write_rice(r3_in = 1) must equal write_signed_rice's output.
        let mut buf1 = [0u8; 64];
        let mut buf2 = [0u8; 64];
        for k in 0..=8u32 {
            for &value in &[0i32, 1, -1, 2, -2, 5, -5, 13, -13, 100, -100, 1000, -1000] {
                let (q, _, _) = signed_rice_split(value, k);
                if q > 18 {
                    continue;
                }
                let mut bw1 = BitWriter::new(&mut buf1);
                write_signed_rice(&mut bw1, value, k).unwrap();
                let mut bw2 = BitWriter::new(&mut buf2);
                write_rice(&mut bw2, value, k, 1).unwrap();
                let n1 = bw1.bits_written();
                assert_eq!(n1, bw2.bits_written(), "k={k} value={value} len");
                assert_eq!(
                    buf1[..n1.div_ceil(8)],
                    buf2[..n1.div_ceil(8)],
                    "k={k} value={value}"
                );
            }
        }
    }

    #[test]
    fn vendor_rice_encode_matches() {
        // Generated by `tools/validate_rice/rice_probe.py`: vendor
        // AxHist_GolombRiceEncode outputs observed under qemu for the
        // (value, k, r3_in) inputs below. The escape is p1-independent
        // (the same-packet cmp at 0xcdf8 shadows the incoming p1);
        // p1=0/1 pairs in the probe verify that.
        // (value, k, r3_in, w0, width0, w1, width1)
        for &(value, k, r3_in, w0, width0, w1, width1) in &[
            // q=0 k=1
            (0i32, 1u32, 1i32, 1i32, 1i32, 0i32, 2i32),
            // q=0 k=1 neg
            (-1i32, 1u32, 1i32, 1i32, 1i32, 1i32, 2i32),
            // q=18 k=1
            (36i32, 1u32, 1i32, 1i32, 19i32, 0i32, 2i32),
            // q=18 k=3
            (144i32, 3u32, 1i32, 1i32, 19i32, 0i32, 4i32),
            // q=18 k=5
            (579i32, 5u32, 1i32, 1i32, 19i32, 6i32, 6i32),
            // q=18 k=1 neg
            (-37i32, 1u32, 1i32, 1i32, 19i32, 1i32, 2i32),
            // q=19 k=0 A p0
            (19i32, 0u32, 1i32, 1i32, 20i32, 2i32, 2i32),
            // q=19 k=0 A p1
            (19i32, 0u32, 1i32, 1i32, 20i32, 2i32, 2i32),
            // q=19 k=1 A sfx1 p0
            (39i32, 1u32, 1i32, 1i32, 20i32, 6i32, 3i32),
            // q=19 k=1 A sfx1 p1
            (39i32, 1u32, 1i32, 1i32, 20i32, 6i32, 3i32),
            // q=19 k=1 A neg p0
            (-39i32, 1u32, 1i32, 1i32, 20i32, 5i32, 3i32),
            // q=19 k=1 A neg p1
            (-39i32, 1u32, 1i32, 1i32, 20i32, 5i32, 3i32),
            // q=25 k=5 A p0
            (807i32, 5u32, 1i32, 1i32, 20i32, 462i32, 11i32),
            // q=25 k=5 A p1
            (807i32, 5u32, 1i32, 1i32, 20i32, 462i32, 11i32),
            // q=25 k=0 A p1
            (25i32, 0u32, 1i32, 1i32, 20i32, 14i32, 6i32),
            // q=2066 k=1 A p0
            (4132i32, 1u32, 1i32, 1i32, 20i32, 8192i32, 25i32),
            // q=2066 k=1 A p1
            (4132i32, 1u32, 1i32, 1i32, 20i32, 8192i32, 25i32),
            // q=19 k=1 B r3=7 p0
            (39i32, 1u32, 7i32, 2048i32, 31i32, 2i32, 2i32),
            // q=19 k=1 B r3=7 p1
            (39i32, 1u32, 7i32, 2048i32, 31i32, 2i32, 2i32),
            // q=25 k=5 B r3=7 p0
            (807i32, 5u32, 7i32, 2054i32, 31i32, 14i32, 6i32),
            // q=25 k=5 B r3=7 p1
            (807i32, 5u32, 7i32, 2054i32, 31i32, 14i32, 6i32),
            // q=2066 k=1 B r3=7 p1
            (4132i32, 1u32, 7i32, 4095i32, 31i32, 0i32, 2i32),
            // q=19 k=1 B r3=0 p1
            (39i32, 1u32, 0i32, 2048i32, 31i32, 2i32, 2i32),
            // q=19 k=1 B r3=31 p0
            (39i32, 1u32, 31i32, 2048i32, 31i32, 2i32, 2i32),
            // q=25 k=5 B r3=31 p1
            (807i32, 5u32, 31i32, 2054i32, 31i32, 14i32, 6i32),
        ] {
            let w = encode_words(value, k, r3_in);
            assert_eq!(w.word0, w0, "value={value} k={k}");
            assert_eq!(w.width0, width0, "value={value} k={k}");
            assert_eq!(w.word1, w1, "value={value} k={k}");
            assert_eq!(w.width1, width1, "value={value} k={k}");
        }
    }
}
