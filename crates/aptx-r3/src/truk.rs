//! Mirror of `axBlock_TRUK` (`0x90cc`).
//!
//! The lossless quantizer core called from the strategy table: it walks
//! the per-band sample row, reduces every sample to its shifted code
//! (`sample >> (30 - FT0)`), writes the reconstruction (`code << shift`)
//! and code arrays and accumulates the per-sample statistics, then runs
//! the shared 16-block residual-cost tail.
//!
//! Unlike [`crate::truklpc::ax_block_truk_lpc`] this handler has no
//! descriptor copy, no gain-scaling gate and no predictor: the code is
//! simply the shifted sample and `ws[0x26cc]` is added to `ws[0x20]` once
//! per sample. The tail block is identical in structure to the one in
//! `axBlock_TRUK_LPC` and reads the code array at `ws+0x1030`.

use crate::truklpc::tail_cost;

/// `ws` offsets touched by the handler.
pub const WS_HIST_OFF: usize = 0x30;
pub const WS_CODE_OFF: usize = 0x1030;
pub const WS_COST: usize = 0x14;
pub const WS_OR: usize = 0x18;
pub const WS_PEAK: usize = 0x1C;
pub const WS_SCALE_SUM: usize = 0x20;
pub const WS_MAX_COST_OFF: usize = 0x2684;
pub const WS_BLOCK_COST_OFF: usize = 0x2688;
pub const WS_PRED_OFF: usize = 0x26CC;
/// Composer offsets read by the handler.
pub const C_COMP0: usize = 0x0;
pub const C_COMP8: usize = 0x8;
pub const C_FT0: usize = 0x22F4;
pub const C_N: usize = 0x29CC;

/// Errors returned by [`ax_block_truk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrukError {
    /// A caller-supplied region is too small for the access the vendor
    /// routine performs.
    RegionTooSmall,
}

/// Arguments for [`ax_block_truk`].
pub struct TrukArgs<'a> {
    /// Composer/descriptor memory (`C`, also passed as `r1`).
    pub c: &'a [u8],
    /// Strategy work buffer (`ws`), at least `0x4f38` bytes.
    pub ws: &'a mut [u8],
    /// Band index (`r2` at entry).
    pub band: i32,
}

/// Summary written to the work sheet by the handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrukReport {
    /// Number of samples processed (`C[0x29cc]`).
    pub n: i32,
    /// `ws[0x2684]`: maximum block cost.
    pub max_cost: i32,
    /// `ws[0x14]`: sum of the 16 block costs.
    pub cost_sum: i32,
    /// `ws[0x18]`: OR of the 16 block costs.
    pub cost_or: i32,
    /// `ws[0x1c]`: OR of `|sample|` accumulated in the sample loop.
    pub sample_peak: i32,
}

fn rd32(buf: &[u8], off: usize) -> Result<i32, TrukError> {
    let end = off.checked_add(4).ok_or(TrukError::RegionTooSmall)?;
    if end > buf.len() {
        return Err(TrukError::RegionTooSmall);
    }
    Ok(i32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn wr32(buf: &mut [u8], off: usize, v: i32) -> Result<(), TrukError> {
    let end = off.checked_add(4).ok_or(TrukError::RegionTooSmall)?;
    if end > buf.len() {
        return Err(TrukError::RegionTooSmall);
    }
    buf[off..end].copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn hex_abs(v: i32) -> i32 {
    if v == i32::MIN { i32::MAX } else { v.abs() }
}

fn asr32(v: i32, shift: i32) -> i32 {
    let s = (shift as u32) & 31;
    v >> s
}

fn shl32(v: i32, shift: i32) -> i32 {
    let s = (shift as u32) & 31;
    v.wrapping_shl(s)
}

/// Mirror of `axBlock_TRUK` (`0x90cc`).
pub fn ax_block_truk(args: TrukArgs<'_>) -> Result<TrukReport, TrukError> {
    let TrukArgs { c, ws, band } = args;
    if ws.len() < crate::process::WS_LEN {
        return Err(TrukError::RegionTooSmall);
    }

    let comp0 = *c.get(C_COMP0).ok_or(TrukError::RegionTooSmall)?;
    let comp8 = rd32(c, C_COMP8)?;
    let ft0 = rd32(c, C_FT0)?;
    let n = rd32(c, C_N)?;

    let shift = 0x1e_i32.wrapping_sub(ft0);
    let sample_row = 0x10isize + (comp8 as isize) * 4 + (band as isize) * 4;
    let stride = (comp0 as isize) * 4;

    if n > 0 {
        for i in 0..n as usize {
            let off = sample_row + (i as isize) * stride;
            if off < 0 {
                return Err(TrukError::RegionTooSmall);
            }
            let sample = rd32(c, off as usize)?;
            let code = asr32(sample, shift);
            let recon = shl32(code, shift);
            let sign = sample >> 31;
            let abs_sample = hex_abs(sample);
            let sign_norm = sample ^ sign;
            // r13 = extractu(sign_norm, width 26, shift 5).
            let cost_inc = ((sign_norm as u32) >> 5) & 0x03ff_ffff;

            let pred = rd32(ws, WS_PRED_OFF)?;
            let scale_sum = rd32(ws, WS_SCALE_SUM)?;
            wr32(ws, WS_SCALE_SUM, scale_sum.wrapping_add(pred))?;
            let peak = rd32(ws, WS_PEAK)?;
            wr32(ws, WS_PEAK, peak | abs_sample)?;
            let or = rd32(ws, WS_OR)?;
            wr32(ws, WS_OR, or | recon)?;
            let sum = rd32(ws, WS_COST)?;
            wr32(ws, WS_COST, sum.wrapping_add(cost_inc as i32))?;

            wr32(ws, WS_HIST_OFF + 4 * i, recon)?;
            wr32(ws, WS_CODE_OFF + 4 * i, code)?;
        }
    }
    let sample_peak = rd32(ws, WS_PEAK)?;

    // ---- 16-block residual cost tail (identical shape to TRUK_LPC) ----
    wr32(ws, WS_MAX_COST_OFF, 0)?;
    let mut remaining = n;
    let mut max_cost = 0i32;
    let mut idx = 0usize;
    for k in 0..16usize {
        let slot = WS_BLOCK_COST_OFF + 4 * k;
        let take = remaining.min(0x40);
        if remaining <= 0 {
            wr32(ws, slot, 0)?;
            remaining = remaining.wrapping_sub(take);
            continue;
        }
        let take_usize = take as usize;
        let mut raw_or: u32 = 0;
        let mut sign_or: u32 = 0;
        for _ in 0..take_usize {
            let w = rd32(ws, WS_CODE_OFF + 4 * idx)?;
            idx += 1;
            raw_or |= w as u32;
            sign_or |= (w ^ (w >> 31)) as u32;
        }
        if raw_or == 0 {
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
    wr32(ws, WS_COST, sum)?;
    wr32(ws, WS_OR, or)?;
    wr32(ws, WS_SCALE_SUM, 0)?;

    Ok(TrukReport {
        n,
        max_cost,
        cost_sum: sum,
        cost_or: or,
        sample_peak,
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

    fn run(
        n: i32,
        comp0: i32,
        comp8: i32,
        ft0: i32,
        pred: i32,
        samples: &[(usize, i32)],
    ) -> (TrukReport, [u8; 0x4f38]) {
        let mut c = [0u8; 0x2a24];
        c[0] = comp0 as u8;
        put32(&mut c, 8, comp8);
        put32(&mut c, 0x22f4, ft0);
        put32(&mut c, 0x29cc, n);
        for (idx, v) in samples {
            put32(
                &mut c,
                0x10 + comp8 as usize * 4 + idx * comp0 as usize * 4,
                *v,
            );
        }
        let mut ws = [0u8; 0x4f38];
        put32(&mut ws, 0x26cc, pred);
        let rep = ax_block_truk(TrukArgs {
            c: &c,
            ws: &mut ws,
            band: 0,
        })
        .unwrap();
        (rep, ws)
    }

    #[test]
    fn qemu_normal() {
        let mut samples = [(0usize, 0i32); 20];
        let want_code = [
            0, 5, -8, 16, -6, -21, 35, -24, 4, 14, 12, -48, 43, -15, -14, 38, -30, 14, 27, -75,
        ];
        for (i, &v) in want_code.iter().enumerate() {
            samples[i] = (i, v << 14);
        }
        let (rep, ws) = run(20, 1, 0x14, 0x10, 7, &samples);
        assert_eq!(rep.cost_sum, 8);
        assert_eq!(rep.cost_or, 8);
        assert_eq!(rep.max_cost, 8);
        assert_eq!(rep.sample_peak, 2080768);
        assert_eq!(get32(&ws, 0x14), 8);
        assert_eq!(get32(&ws, 0x18), 8);
        assert_eq!(get32(&ws, 0x1c), 2080768);
        assert_eq!(get32(&ws, 0x20), 0);
        assert_eq!(get32(&ws, 0x2684), 8);
        for i in 0..16 {
            let want = if i == 0 { 8 } else { 0 };
            assert_eq!(get32(&ws, 0x2688 + 4 * i), want, "cost {}", i);
        }
        let want_code = [
            0, 5, -8, 16, -6, -21, 35, -24, 4, 14, 12, -48, 43, -15, -14, 38, -30, 14, 27, -75,
        ];
        let want_recon = [
            0, 81920, -131072, 262144, -98304, -344064, 573440, -393216, 65536, 229376, 196608,
            -786432, 704512, -245760, -229376, 622592, -491520, 229376, 442368, -1228800,
        ];
        for i in 0..20 {
            assert_eq!(get32(&ws, 0x1030 + 4 * i), want_code[i], "code {}", i);
            assert_eq!(get32(&ws, 0x30 + 4 * i), want_recon[i], "recon {}", i);
        }
    }

    #[test]
    fn qemu_tail70() {
        let mut samples = [(0usize, 0i32); 70];
        for (i, slot) in samples.iter_mut().enumerate() {
            let v = match i {
                64 => 1,
                65 => -1,
                66 => 2,
                67 => -2,
                68 => 0x1ffff,
                69 => -0x20000,
                _ => 0,
            };
            *slot = (i, v);
        }
        let (rep, ws) = run(70, 1, 0x14, 0x10, 7, &samples);
        assert_eq!(rep.cost_sum, 4);
        assert_eq!(rep.cost_or, 4);
        assert_eq!(rep.max_cost, 4);
        assert_eq!(rep.sample_peak, 262143);
        assert_eq!(get32(&ws, 0x14), 4);
        assert_eq!(get32(&ws, 0x18), 4);
        assert_eq!(get32(&ws, 0x1c), 262143);
        assert_eq!(get32(&ws, 0x20), 0);
        assert_eq!(get32(&ws, 0x2684), 4);
        for i in 0..16 {
            let want = if i == 1 { 4 } else { 0 };
            assert_eq!(get32(&ws, 0x2688 + 4 * i), want, "cost {}", i);
        }
        let want_tail = [0, -1, 0, -1, 7, -8];
        for (i, want) in want_tail.iter().enumerate() {
            assert_eq!(get32(&ws, 0x1030 + 4 * (64 + i)), *want);
        }
        let want_tail_recon = [0, -16384, 0, -16384, 114688, -131072];
        for (i, want) in want_tail_recon.iter().enumerate() {
            assert_eq!(get32(&ws, 0x30 + 4 * (64 + i)), *want);
        }
    }

    #[test]
    fn qemu_zero_n() {
        let (rep, ws) = run(0, 1, 0x14, 0x10, 7, &[]);
        assert_eq!(rep.cost_sum, 0);
        assert_eq!(rep.cost_or, 0);
        assert_eq!(rep.max_cost, 0);
        assert_eq!(rep.sample_peak, 0);
        assert_eq!(get32(&ws, 0x2684), 0);
        for i in 0..16 {
            assert_eq!(get32(&ws, 0x2688 + 4 * i), 0);
        }
    }

    #[test]
    fn qemu_stride2() {
        let mut samples = [(0usize, 0i32); 12];
        for (i, slot) in samples.iter_mut().enumerate() {
            *slot = (i, (i as i32 * 7 - 20) << 14);
        }
        let (rep, ws) = run(12, 2, 0x20, 0x10, -3, &samples);
        assert_eq!(rep.cost_sum, 7);
        assert_eq!(rep.cost_or, 7);
        assert_eq!(rep.max_cost, 7);
        assert_eq!(rep.sample_peak, 1032192);
        assert_eq!(get32(&ws, 0x14), 7);
        assert_eq!(get32(&ws, 0x18), 7);
        assert_eq!(get32(&ws, 0x1c), 1032192);
        assert_eq!(get32(&ws, 0x20), 0);
        for i in 0..16 {
            let want = if i == 0 { 7 } else { 0 };
            assert_eq!(get32(&ws, 0x2688 + 4 * i), want, "cost {}", i);
        }
        let want_code = [-20, -13, -6, 1, 8, 15, 22, 29, 36, 43, 50, 57];
        let want_recon = [
            -327680, -212992, -98304, 16384, 131072, 245760, 360448, 475136, 589824, 704512,
            819200, 933888,
        ];
        for i in 0..12 {
            assert_eq!(get32(&ws, 0x1030 + 4 * i), want_code[i]);
            assert_eq!(get32(&ws, 0x30 + 4 * i), want_recon[i]);
        }
    }
}
