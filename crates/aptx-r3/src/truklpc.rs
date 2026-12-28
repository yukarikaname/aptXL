//! Mirror of `axBlock_TRUK_LPC` (`0x8c24`).
//!
//! The Lossless strategy-6/7 block handler: copies a 20-word descriptor
//! record into the work buffer, optionally applies the four-word gain
//! scaling gate, runs the per-sample LPC predictor/reconstruction loop
//! and finishes with the 16-block residual-cost tail.
//!
//! The routine works on vendor memory layouts directly:
//!
//! * `c` is the composer/descriptor structure (`r0 = C`, `r1 = C`,
//!   `r2 = C+0x22d0` in the strategy-6/7 call sites).
//! * `ws` is the strategy work buffer (`r4`).
//! * `wb` is the shared work buffer (`C[0x2a20]`); only the region
//!   from `0x4f38` onward is touched.
//! * `r5` (the reconstruction-write base) is always `ws+0x30` in the
//!   vendor call sites, so the mirror writes there.
//!
//! Hexagon semantics reproduced here:
//!
//! * The call packet at `0x8ef0` contains both the
//!   `call AxConvergentRoundS32` and `r1:0 = asr(r1:0, r2)`: the shift
//!   commits before the callee sees the pair. The prediction is
//!   `convergent_round(asr64(acc, 25 - FT0))` (round-half-to-even,
//!   saturating to `i32`).
//! * Negative-index history reads use the work-buffer reconstruction
//!   output region (`wb+0x4f88 + 4*m`), which wraps into the last
//!   `L` words of the 20-word descriptor copy (`wb+0x4f68..0x4f84`
//!   for `L = 8`); non-negative history reads use `ws+0x30 + 4*m`.
//! * The gain-scaling gate writes back `asl(asr(word, shift), shift)`
//!   (the restore is lossy for low bits, as in the vendor code).
//! * `ws[0x2038] |= 1<<band` is the packet-start compound-store hazard
//!   at `0x8cbc`.
//! * The tail computes one cost per 64-sample residual block with the
//!   vendor's raw/sign-normalised OR heuristics and stores the 16-word
//!   cost table at `ws+0x2688`, the max at `ws+0x2684`, the sum at
//!   `ws+0x14`, the OR at `ws+0x18` and clears `ws+0x20`.

use crate::quant::convergent_round;

/// Work-buffer offset of the 20-word descriptor copy.
pub const WB_COPY_OFF: usize = 0x4F38;
/// Work-buffer offset of the reconstructed-sample output stream.
pub const WB_RECON_OFF: usize = 0x4F88;
/// Work-buffer offsets of the four gain-scaled words (descending order
/// the vendor uses when exporting).
pub const WB_SCALE_OFFS: [usize; 4] = [0x4F84, 0x4F80, 0x4F7C, 0x4F78];
/// Work-buffer words consumed by the copy/scale area.
pub const WB_MIN_LEN: usize = 0x4F88;

/// `ws` offsets touched by the handler.
pub const WS_HIST_OFF: usize = 0x30;
pub const WS_CODE_OFF: usize = 0x1030;
pub const WS_MASK_OFF: usize = 0x2038;
pub const WS_COEF_OFF: usize = 0x26E4;
pub const WS_EXPORT_OFF: usize = 0x26D4;
pub const WS_SHIFT_OFF: usize = 0x2784;
pub const WS_MAX_COST_OFF: usize = 0x2684;
pub const WS_BLOCK_COST_OFF: usize = 0x2688;
/// Composer offsets read by the handler.
pub const C_COMP0: usize = 0x0;
pub const C_COMP8: usize = 0x8;
pub const C_COMP0XC: usize = 0xC;
pub const C_L: usize = 0x21B0;
pub const C_MASK: usize = 0x21BC;
pub const C_FT0: usize = 0x22F4;
pub const C_N: usize = 0x29CC;

/// Errors returned by [`ax_block_truk_lpc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrukLpcError {
    /// One of the caller-supplied regions is too small for the access
    /// the vendor routine performs for this `N`/`L`.
    RegionTooSmall,
}

/// Arguments for [`ax_block_truk_lpc`].
pub struct TrukLpcArgs<'a> {
    /// Composer/descriptor memory (`C`). The handler reads words up to
    /// `C_N` (`0x29cc`) plus the descriptor copy/sample row at
    /// `C+0x10+comp8*4+band*4+comp0*4*i`.
    pub c: &'a [u8],
    /// Strategy work buffer (`ws`), at least `0x4f38` bytes.
    pub ws: &'a mut [u8],
    /// Shared work buffer (`wb`), at least `0x4f88 + 4*max(N,0)`
    /// bytes (plus the negative-index history region before `0x4f88`).
    pub wb: &'a mut [u8],
    /// Band index (`r3` at entry).
    pub band: i32,
}

/// Summary written to the work buffer / work-sheet by the handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrukLpcReport {
    /// Number of samples processed (`C[0x29cc]`).
    pub n: i32,
    /// `ws[0x2684]`: maximum block cost.
    pub max_cost: i32,
    /// `ws[0x14]`: sum of the 16 block costs.
    pub cost_sum: i32,
    /// `ws[0x18]`: OR of the 16 block costs.
    pub cost_or: i32,
    /// `ws[0x2784]` when the gain gate ran (0 otherwise).
    pub gain_shift: i32,
}

fn rd32(buf: &[u8], off: usize) -> Result<i32, TrukLpcError> {
    let end = off.checked_add(4).ok_or(TrukLpcError::RegionTooSmall)?;
    if end > buf.len() {
        return Err(TrukLpcError::RegionTooSmall);
    }
    Ok(i32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn wr32(buf: &mut [u8], off: usize, v: i32) -> Result<(), TrukLpcError> {
    let end = off.checked_add(4).ok_or(TrukLpcError::RegionTooSmall)?;
    if end > buf.len() {
        return Err(TrukLpcError::RegionTooSmall);
    }
    buf[off..end].copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Read/write a word at a possibly negative word index relative to a
/// base byte offset (the vendor's pointer arithmetic on `int32_t*`).
fn rd32_rel(buf: &[u8], base: usize, word_index: i32) -> Result<i32, TrukLpcError> {
    let off = base as isize + (word_index as isize) * 4;
    if off < 0 {
        return Err(TrukLpcError::RegionTooSmall);
    }
    rd32(buf, off as usize)
}

fn hex_abs(v: i32) -> i32 {
    if v == i32::MIN { i32::MAX } else { v.abs() }
}

/// Arithmetic shift-right of a signed 64-bit value by a Hexagon
/// register shift count.
fn asr64(v: i64, shift: i32) -> i64 {
    if shift < 0 {
        // The vendor never executes this for FT0=0x10; keep the
        // operation well-defined.
        return v;
    }
    if shift >= 64 {
        return if v < 0 { -1 } else { 0 };
    }
    v >> (shift as u32)
}

/// Arithmetic 32-bit right shift with the low 5-bit count semantics of
/// the Hexagon register-shift forms (the expected FT0=0x10 path uses
/// count 14).
fn asr32(v: i32, shift: i32) -> i32 {
    let s = (shift as u32) & 31;
    v >> s
}

fn shl32(v: i32, shift: i32) -> i32 {
    let s = (shift as u32) & 31;
    v.wrapping_shl(s)
}

/// The 904c-9064 bit-cost loop: grow `r9 = 2^j - 1` until
/// `sign_or <= r9`, returning `r12 + 1` with the `r12 > 29` cap
/// (maximum cost 31).
pub(crate) fn tail_cost(sign_or: u32) -> i32 {
    let mut r14: i32 = 1;
    let mut r9: i32 = 0;
    loop {
        let r12 = r14;
        if r12 > 0x1d {
            return r12.wrapping_add(1);
        }
        r9 = 1 | r9.wrapping_shl(1);
        r14 = r14.wrapping_add(1);
        if sign_or <= r9 as u32 {
            return r12.wrapping_add(1);
        }
    }
}

/// Mirror of `axBlock_TRUK_LPC` (`0x8c24`).
pub fn ax_block_truk_lpc(args: TrukLpcArgs<'_>) -> Result<TrukLpcReport, TrukLpcError> {
    let TrukLpcArgs { c, ws, wb, band } = args;
    if ws.len() < crate::process::WS_LEN {
        return Err(TrukLpcError::RegionTooSmall);
    }

    // ---- descriptor fields (r1 = C in the strategy-6/7 call sites) ----
    let comp0 = *c.get(C_COMP0).ok_or(TrukLpcError::RegionTooSmall)?;
    let comp8 = rd32(c, C_COMP8)?;
    let comp0xc = rd32(c, C_COMP0XC)?;
    let l = rd32(c, C_L)?;
    let mask = rd32(c, C_MASK)?;
    let n = rd32(c, C_N)?;
    let ft0 = rd32(c, C_FT0)?;

    if wb.len() < WB_MIN_LEN {
        return Err(TrukLpcError::RegionTooSmall);
    }

    // ---- 8c24-8c94: copy 20 descriptor words to wb+0x4f38 ----
    // source(0) = descriptor + band*4 + comp0xc*4 + 0x10 - comp0*0x50.
    // The loop's `r7 += comp0*4` and `r9 = memw(r7)` are in one packet,
    // so the load observes the packet-start r7: word k is read at
    // source(0) + comp0*4*k (not k+1).
    let copy_base = (band as isize) * 4 + (comp0xc as isize) * 4 + 0x10 - (comp0 as isize) * 0x50;
    for k in 0..20usize {
        let off = copy_base + (comp0 as isize) * 4 * k as isize;
        if off < 0 {
            return Err(TrukLpcError::RegionTooSmall);
        }
        let w = rd32(c, off as usize)?;
        wr32(wb, WB_COPY_OFF + 4 * k, w)?;
    }

    // ---- 8c98-8dac: gain-scaling gate ----
    let mut gain_shift = 0i32;
    if (mask & (1i32.wrapping_shl((band as u32) & 31))) != 0 && comp8 == 0 {
        // 8cbc packet: ws[0x2038] |= 1<<band (packet-start register reads).
        let bit = 1i32.wrapping_shl((band as u32) & 31);
        let cur = rd32(ws, WS_MASK_OFF)?;
        wr32(ws, WS_MASK_OFF, cur | bit)?;

        // max(|4f84|, |4f80|, |4f7c|, |4f78|)
        let mut max_abs = 0i32;
        for off in WB_SCALE_OFFS {
            let v = hex_abs(rd32(wb, off)?);
            if v > max_abs {
                max_abs = v;
            }
        }
        // r3 = bit_length(max_abs >> 1); shift = max(r3 - 7, 0).
        let half = (max_abs as u32) >> 1;
        let bits = (32 - half.leading_zeros()) as i32;
        let shift = (bits - 7).max(0);
        gain_shift = shift;
        wr32(ws, WS_SHIFT_OFF, shift)?;

        // Export the four shifted words (descending offsets).
        for (i, off) in WB_SCALE_OFFS.iter().enumerate() {
            let v = rd32(wb, *off)?;
            let sv = v >> (shift as u32);
            wr32(wb, *off, sv)?;
            wr32(ws, WS_EXPORT_OFF + 4 * i, sv)?;
        }
        // Restore phase (lossy ASR-then-ASL, matching the vendor).
        for off in WB_SCALE_OFFS {
            let sv = rd32(wb, off)?;
            wr32(wb, off, sv.wrapping_shl(shift as u32))?;
        }
    }

    // ---- 8db0-8e1c: setup for the sample loop ----
    // Sample row pointer = C + comp8*4 + 0x10 + band*4.
    let sample_row = (comp8 as isize) * 4 + 0x10 + (band as isize) * 4;
    let sample_stride = (comp0 as isize) * 4;
    let r26 = 0x1e - ft0; // sample shift (30 - FT0)
    let pred_shift = 0x19 - ft0; // 25 - FT0 (sp+0x10)

    if n > 0 {
        let sample_count = n as usize;
        if l > 0 {
            let l_usize = l as usize;
            // ws/history window is ws+0x30; coefficients come from the
            // copied record at ws+0x26e4 (word L-1-k descending from
            // ws+0x26e0+4L).
            for i in 0..sample_count {
                let sample = rd32(c, {
                    let off = sample_row + (i as isize) * sample_stride;
                    if off < 0 {
                        return Err(TrukLpcError::RegionTooSmall);
                    }
                    off as usize
                })?;

                // Predictor MAC, pair k = 0..L-1 (oldest history first,
                // coefficient window descending from ws+0x26e0+4L).
                let mut acc: i64 = 0;
                for k in 0..l_usize {
                    let coeff_off = WS_COEF_OFF + 4 * (l_usize - 1 - k);
                    let coeff = rd32(ws, coeff_off)?;
                    let hist_idx = i as i32 - l + k as i32;
                    let hist = if hist_idx >= 0 {
                        rd32_rel(ws, WS_HIST_OFF, hist_idx)?
                    } else {
                        rd32_rel(wb, WB_RECON_OFF, hist_idx)?
                    };
                    acc = acc.wrapping_add((coeff as i64).wrapping_mul(hist as i64));
                }
                let shifted = asr64(acc, pred_shift);
                let pred = convergent_round(shifted);

                let code = asr32(sample, r26);
                let recon = shl32(code, r26);
                let residual = code.wrapping_sub(pred);

                wr32(ws, WS_CODE_OFF + 4 * i, residual)?;
                wr32(ws, WS_HIST_OFF + 4 * i, recon)?;
                wr32(wb, WB_RECON_OFF + 4 * i, recon)?;
            }
        } else {
            // L <= 0 path (0x8f44): prediction is 0, sample counter r17
            // starts at 0.
            for i in 0..sample_count {
                let sample = rd32(c, {
                    let off = sample_row + (i as isize) * sample_stride;
                    if off < 0 {
                        return Err(TrukLpcError::RegionTooSmall);
                    }
                    off as usize
                })?;
                let code = asr32(sample, r26);
                let recon = shl32(code, r26);
                let residual = code; // pred = 0
                wr32(ws, WS_CODE_OFF + 4 * i, residual)?;
                wr32(ws, WS_HIST_OFF + 4 * i, recon)?;
                wr32(wb, WB_RECON_OFF + 4 * i, recon)?;
            }
        }
    }

    // ---- 8f88-90b4: 16-block residual cost tail ----
    wr32(ws, WS_MAX_COST_OFF, 0)?;
    let mut remaining = n;
    let mut max_cost = 0i32;
    let mut res_index = 0usize;
    for k in 0..16usize {
        let slot = WS_BLOCK_COST_OFF + 4 * k;
        let take = remaining.min(0x40);
        if remaining <= 0 {
            // 8fa8 -> 900c: store 0 in this slot and continue; the
            // vendor's loop1 zeroes every remaining slot.
            wr32(ws, slot, 0)?;
            remaining = remaining.wrapping_sub(take);
            continue;
        }
        let take_usize = take as usize;
        let mut raw_or: u32 = 0;
        let mut sign_or: u32 = 0;
        for _ in 0..take_usize {
            let w = rd32(ws, WS_CODE_OFF + 4 * res_index)?;
            res_index += 1;
            raw_or |= w as u32;
            sign_or |= (w ^ (w >> 31)) as u32;
        }
        if raw_or == 0 {
            // 9028: store 0 and continue with the next block.
            wr32(ws, slot, 0)?;
            remaining = remaining.wrapping_sub(take);
            continue;
        }
        wr32(ws, slot, 1)?;
        let cost = if sign_or == 0 { 1 } else { tail_cost(sign_or) };
        wr32(ws, slot, cost)?;
        if cost > max_cost {
            max_cost = cost;
            wr32(ws, WS_MAX_COST_OFF, max_cost)?;
        }
        remaining = remaining.wrapping_sub(take);
    }
    let mut sum = 0i32;
    let mut or = 0i32;
    for k in 0..16usize {
        let cost = rd32(ws, WS_BLOCK_COST_OFF + 4 * k)?;
        sum = sum.wrapping_add(cost);
        or |= cost;
    }
    wr32(ws, 0x14, sum)?;
    wr32(ws, 0x18, or)?;
    wr32(ws, 0x20, 0)?;

    Ok(TrukLpcReport {
        n,
        max_cost,
        cost_sum: sum,
        cost_or: or,
        gain_shift,
    })
}

#[cfg(test)]
mod qemu_cases {
    use super::*;

    fn put32(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn get32(buf: &[u8], off: usize) -> i32 {
        i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    #[test]
    fn qemu_posneg() {
        let mut c = [0u8; 0x2a24];
        put32(&mut c, 0, 1);
        put32(&mut c, 8, 20);
        put32(&mut c, 0xc, 20);
        put32(&mut c, 0x21b0, 8);
        put32(&mut c, 0x21bc, 0);
        put32(&mut c, 0x22f4, 0x10);
        put32(&mut c, 0x29cc, 20);
        let copy = [
            -300, -250, -200, -150, -100, -50, 0, 50, 100, 150, 200, 250, -120, -80, -40, 10, 60,
            110, 160, 210,
        ];
        for (i, v) in copy.iter().enumerate() {
            put32(&mut c, 0x10 + 4 * i, *v);
        }
        let samples = [
            0, 81920, -49152, 163840, 114688, -327680, 245760, 16384, -131072, 196608, 409600,
            -491520, 65536, 147456, -278528, 360448, 0, -16384, 540672, -737280,
        ];
        for (i, v) in samples.iter().enumerate() {
            put32(&mut c, 96 + 4 * i, *v);
        }
        let mut ws = [0u8; 0x4f38];
        let coeffs = [
            134217728, -67108864, 33554432, -16777216, 8388608, -4194304, 2097152, -1048576,
        ];
        for (i, v) in coeffs.iter().enumerate() {
            put32(&mut ws, 0x26e4 + 4 * i, *v);
        }
        let mut wb = [0u8; 0x5200];
        let rep = ax_block_truk_lpc(TrukLpcArgs {
            c: &c,
            ws: &mut ws,
            wb: &mut wb,
            band: 0,
        })
        .unwrap();
        assert_eq!(rep.cost_sum, 8);
        assert_eq!(rep.cost_or, 8);
        assert_eq!(rep.max_cost, 8);
        assert_eq!(get32(&ws, 0x14), 8);
        assert_eq!(get32(&ws, 0x18), 8);
        assert_eq!(get32(&ws, 0x20), 0);
        assert_eq!(get32(&ws, 0x2038) as u32, 0u32);
        assert_eq!(get32(&ws, 0x2784), 0);
        assert_eq!(get32(&ws, 0x2684), rep.max_cost);
        let costs = [8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for (i, v) in costs.iter().enumerate() {
            assert_eq!(get32(&ws, 0x2688 + 4 * i), *v, "cost/dense idx {}", i);
        }
        let exports = [0, 0, 0, 0];
        for (i, v) in exports.iter().enumerate() {
            assert_eq!(get32(&ws, 0x26d4 + 4 * i), *v);
        }
        let residual = [
            0, 5, -8, 16, -6, -21, 35, -24, 4, 14, 12, -48, 43, -15, -14, 38, -30, 14, 27, -75,
        ];
        for (i, v) in residual.iter().enumerate() {
            assert_eq!(get32(&ws, 0x1030 + 4 * i), *v, "residual {}", i);
        }
        let recon = [
            0, 81920, -49152, 163840, 114688, -327680, 245760, 16384, -131072, 196608, 409600,
            -491520, 65536, 147456, -278528, 360448, 0, -16384, 540672, -737280,
        ];
        for (i, v) in recon.iter().enumerate() {
            assert_eq!(get32(&ws, 0x30 + 4 * i), *v, "recon {}", i);
        }
        let wb_copy = [
            -300, -250, -200, -150, -100, -50, 0, 50, 100, 150, 200, 250, -120, -80, -40, 10, 60,
            110, 160, 210,
        ];
        for (i, v) in wb_copy.iter().enumerate() {
            assert_eq!(get32(&wb, 0x4f38 + 4 * i), *v, "wb_copy {}", i);
        }
        let wb_recon = [
            0, 81920, -49152, 163840, 114688, -327680, 245760, 16384, -131072, 196608, 409600,
            -491520, 65536, 147456, -278528, 360448, 0, -16384, 540672, -737280,
        ];
        for (i, v) in wb_recon.iter().enumerate() {
            assert_eq!(get32(&wb, 0x4f88 + 4 * i), *v, "wb_recon {}", i);
        }
    }
    #[test]
    fn qemu_scale() {
        let mut c = [0u8; 0x2a24];
        put32(&mut c, 0, 1);
        put32(&mut c, 8, 0);
        put32(&mut c, 0xc, 20);
        put32(&mut c, 0x21b0, 8);
        put32(&mut c, 0x21bc, 1);
        put32(&mut c, 0x22f4, 0x10);
        put32(&mut c, 0x29cc, 12);
        let copy = [
            4096,
            -8192,
            12288,
            -16384,
            20480,
            -24576,
            28672,
            -32768,
            36864,
            -40960,
            45056,
            -49152,
            286331153,
            -572662306,
            858993459,
            -1145324612,
            305419896,
            -591751049,
            11259375,
            -64,
        ];
        for (i, v) in copy.iter().enumerate() {
            put32(&mut c, 0x10 + 4 * i, *v);
        }
        let mut ws = [0u8; 0x4f38];
        let coeffs = [
            16777216, -8388608, 4194304, -2097152, 1048576, -524288, 262144, -131072,
        ];
        for (i, v) in coeffs.iter().enumerate() {
            put32(&mut ws, 0x26e4 + 4 * i, *v);
        }
        let mut wb = [0u8; 0x5200];
        let rep = ax_block_truk_lpc(TrukLpcArgs {
            c: &c,
            ws: &mut ws,
            wb: &mut wb,
            band: 0,
        })
        .unwrap();
        assert_eq!(rep.cost_sum, 13);
        assert_eq!(rep.cost_or, 13);
        assert_eq!(rep.max_cost, 13);
        assert_eq!(get32(&ws, 0x14), 13);
        assert_eq!(get32(&ws, 0x18), 13);
        assert_eq!(get32(&ws, 0x20), 0);
        assert_eq!(get32(&ws, 0x2038) as u32, 1u32);
        assert_eq!(get32(&ws, 0x2784), 22);
        assert_eq!(get32(&ws, 0x2684), rep.max_cost);
        let costs = [13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for (i, v) in costs.iter().enumerate() {
            assert_eq!(get32(&ws, 0x2688 + 4 * i), *v, "cost/dense idx {}", i);
        }
        let exports = [-1, 2, -142, 72];
        for (i, v) in exports.iter().enumerate() {
            assert_eq!(get32(&ws, 0x26d4 + 4 * i), *v);
        }
        let residual = [2324, -1155, 560, -255, 94, -40, 2, -3, 2, -3, 3, -4];
        for (i, v) in residual.iter().enumerate() {
            assert_eq!(get32(&ws, 0x1030 + 4 * i), *v, "residual {}", i);
        }
        let recon = [
            0, -16384, 0, -16384, 16384, -32768, 16384, -32768, 32768, -49152, 32768, -49152,
        ];
        for (i, v) in recon.iter().enumerate() {
            assert_eq!(get32(&ws, 0x30 + 4 * i), *v, "recon {}", i);
        }
        let wb_copy = [
            4096,
            -8192,
            12288,
            -16384,
            20480,
            -24576,
            28672,
            -32768,
            36864,
            -40960,
            45056,
            -49152,
            286331153,
            -572662306,
            858993459,
            -1145324612,
            301989888,
            -595591168,
            8388608,
            -4194304,
        ];
        for (i, v) in wb_copy.iter().enumerate() {
            assert_eq!(get32(&wb, 0x4f38 + 4 * i), *v, "wb_copy {}", i);
        }
        let wb_recon = [
            0, -16384, 0, -16384, 16384, -32768, 16384, -32768, 32768, -49152, 32768, -49152,
        ];
        for (i, v) in wb_recon.iter().enumerate() {
            assert_eq!(get32(&wb, 0x4f88 + 4 * i), *v, "wb_recon {}", i);
        }
    }
    #[test]
    fn qemu_lzero() {
        let mut c = [0u8; 0x2a24];
        put32(&mut c, 0, 1);
        put32(&mut c, 8, 20);
        put32(&mut c, 0xc, 20);
        put32(&mut c, 0x21b0, 0);
        put32(&mut c, 0x21bc, 0);
        put32(&mut c, 0x22f4, 0x10);
        put32(&mut c, 0x29cc, 10);
        let copy = [
            100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116,
            117, 118, 119,
        ];
        for (i, v) in copy.iter().enumerate() {
            put32(&mut c, 0x10 + 4 * i, *v);
        }
        let samples = [
            2015232, -7471104, 12926976, -16564224, 0, 16384, -16384, 536854528, -536870912, 688128,
        ];
        for (i, v) in samples.iter().enumerate() {
            put32(&mut c, 96 + 4 * i, *v);
        }
        let mut ws = [0u8; 0x4f38];
        let coeffs = [0, 0, 0, 0, 0, 0, 0, 0];
        for (i, v) in coeffs.iter().enumerate() {
            put32(&mut ws, 0x26e4 + 4 * i, *v);
        }
        let mut wb = [0u8; 0x5200];
        let rep = ax_block_truk_lpc(TrukLpcArgs {
            c: &c,
            ws: &mut ws,
            wb: &mut wb,
            band: 0,
        })
        .unwrap();
        assert_eq!(rep.cost_sum, 16);
        assert_eq!(rep.cost_or, 16);
        assert_eq!(rep.max_cost, 16);
        assert_eq!(get32(&ws, 0x14), 16);
        assert_eq!(get32(&ws, 0x18), 16);
        assert_eq!(get32(&ws, 0x20), 0);
        assert_eq!(get32(&ws, 0x2038) as u32, 0u32);
        assert_eq!(get32(&ws, 0x2784), 0);
        assert_eq!(get32(&ws, 0x2684), rep.max_cost);
        let costs = [16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for (i, v) in costs.iter().enumerate() {
            assert_eq!(get32(&ws, 0x2688 + 4 * i), *v, "cost/dense idx {}", i);
        }
        let exports = [0, 0, 0, 0];
        for (i, v) in exports.iter().enumerate() {
            assert_eq!(get32(&ws, 0x26d4 + 4 * i), *v);
        }
        let residual = [123, -456, 789, -1011, 0, 1, -1, 32767, -32768, 42];
        for (i, v) in residual.iter().enumerate() {
            assert_eq!(get32(&ws, 0x1030 + 4 * i), *v, "residual {}", i);
        }
        let recon = [
            2015232, -7471104, 12926976, -16564224, 0, 16384, -16384, 536854528, -536870912, 688128,
        ];
        for (i, v) in recon.iter().enumerate() {
            assert_eq!(get32(&ws, 0x30 + 4 * i), *v, "recon {}", i);
        }
        let wb_copy = [
            100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116,
            117, 118, 119,
        ];
        for (i, v) in wb_copy.iter().enumerate() {
            assert_eq!(get32(&wb, 0x4f38 + 4 * i), *v, "wb_copy {}", i);
        }
        let wb_recon = [
            2015232, -7471104, 12926976, -16564224, 0, 16384, -16384, 536854528, -536870912, 688128,
        ];
        for (i, v) in wb_recon.iter().enumerate() {
            assert_eq!(get32(&wb, 0x4f88 + 4 * i), *v, "wb_recon {}", i);
        }
    }
    #[test]
    fn qemu_tail70() {
        let mut c = [0u8; 0x2a24];
        put32(&mut c, 0, 1);
        put32(&mut c, 8, 20);
        put32(&mut c, 0xc, 20);
        put32(&mut c, 0x21b0, 0);
        put32(&mut c, 0x21bc, 0);
        put32(&mut c, 0x22f4, 0x10);
        put32(&mut c, 0x29cc, 70);
        let copy = [
            -30, -23, -16, -9, -2, 5, 12, 19, 26, 33, 40, 47, 54, 61, 68, 75, 82, 89, 96, 103,
        ];
        for (i, v) in copy.iter().enumerate() {
            put32(&mut c, 0x10 + 4 * i, *v);
        }
        let samples = [
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            16384,
            -16384,
            32768,
            -32768,
            2147467264,
            -2147483648,
        ];
        for (i, v) in samples.iter().enumerate() {
            put32(&mut c, 96 + 4 * i, *v);
        }
        let mut ws = [0u8; 0x4f38];
        let coeffs = [0, 0, 0, 0, 0, 0, 0, 0];
        for (i, v) in coeffs.iter().enumerate() {
            put32(&mut ws, 0x26e4 + 4 * i, *v);
        }
        let mut wb = [0u8; 0x5200];
        let rep = ax_block_truk_lpc(TrukLpcArgs {
            c: &c,
            ws: &mut ws,
            wb: &mut wb,
            band: 0,
        })
        .unwrap();
        assert_eq!(rep.cost_sum, 18);
        assert_eq!(rep.cost_or, 18);
        assert_eq!(rep.max_cost, 18);
        assert_eq!(get32(&ws, 0x14), 18);
        assert_eq!(get32(&ws, 0x18), 18);
        assert_eq!(get32(&ws, 0x20), 0);
        assert_eq!(get32(&ws, 0x2038) as u32, 0u32);
        assert_eq!(get32(&ws, 0x2784), 0);
        assert_eq!(get32(&ws, 0x2684), rep.max_cost);
        let costs = [0, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for (i, v) in costs.iter().enumerate() {
            assert_eq!(get32(&ws, 0x2688 + 4 * i), *v, "cost/dense idx {}", i);
        }
        let exports = [0, 0, 0, 0];
        for (i, v) in exports.iter().enumerate() {
            assert_eq!(get32(&ws, 0x26d4 + 4 * i), *v);
        }
        let residual = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 1, -1, 2, -2, 131071, -131072,
        ];
        for (i, v) in residual.iter().enumerate() {
            assert_eq!(get32(&ws, 0x1030 + 4 * i), *v, "residual {}", i);
        }
        let recon = [
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            16384,
            -16384,
            32768,
            -32768,
            2147467264,
            -2147483648,
        ];
        for (i, v) in recon.iter().enumerate() {
            assert_eq!(get32(&ws, 0x30 + 4 * i), *v, "recon {}", i);
        }
        let wb_copy = [
            -30, -23, -16, -9, -2, 5, 12, 19, 26, 33, 40, 47, 54, 61, 68, 75, 82, 89, 96, 103,
        ];
        for (i, v) in wb_copy.iter().enumerate() {
            assert_eq!(get32(&wb, 0x4f38 + 4 * i), *v, "wb_copy {}", i);
        }
        let wb_recon = [
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            16384,
            -16384,
            32768,
            -32768,
            2147467264,
            -2147483648,
        ];
        for (i, v) in wb_recon.iter().enumerate() {
            assert_eq!(get32(&wb, 0x4f88 + 4 * i), *v, "wb_recon {}", i);
        }
    }
}
