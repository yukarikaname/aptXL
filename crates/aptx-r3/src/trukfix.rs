//! Mirror of `axBlock_TRUK_Fix` (`0x92a0`) and its predictor-selection
//! helper `axFixPredictor_findBestPredictor` (`0xa8b0`).
//!
//! The Lossless fixed-predictor block handler: copies the 20-word
//! descriptor record into the work buffer, selects one of four fixed
//! predictors by comparing five 64-bit residual cost sums, optionally
//! applies the four-word gain-scaling gate, runs the mode-specific
//! sample/reconstruction loop and finishes with the shared 16-block
//! residual-cost tail.
//!
//! Hexagon packet semantics reproduced here:
//!
//! * in the mode-1 loop, `code = (sample >> shift) - (prev >> shift)`
//!   while the reconstruction is `(sample >> shift) << shift` (the same
//!   packet reads the pre-subtraction shifted sample);
//! * in the fixed-predictor loops the window is
//!   `wb+0x4f78+4*i .. wb+0x4f84+4*i` and the reconstruction is stored
//!   at `ws+0x30+4*i` / `wb+0x4f88+4*i`;
//! * the statistics OR/accumulate use the packet-start register values
//!   (sign-normalised value OR'd unmasked into `ws[0x18]` and the
//!   26-bit masked value summed into `ws[0x14]`);
//! * the tail is identical to [`crate::truklpc`]'s 16-block table.

use crate::truklpc::tail_cost;

/// Work-buffer offset of the 20-word descriptor copy.
pub const WB_COPY_OFF: usize = 0x4F38;
/// Work-buffer offset of the reconstructed-sample output stream.
pub const WB_RECON_OFF: usize = 0x4F88;
/// Work-buffer offsets of the four gain-scaled words (descending order
/// the vendor uses when exporting).
pub const WB_SCALE_OFFS: [usize; 4] = [0x4F84, 0x4F80, 0x4F7C, 0x4F78];
/// Work-buffer words consumed by the copy/scale area.
pub const WB_MIN_LEN: usize = 0x4F88;
/// Base of the four initial history words read by the predictor windows.
pub const WB_HIST_BASE: usize = 0x4F78;

/// `ws` offsets touched by the handler.
pub const WS_MODE_OFF: usize = 0x10;
pub const WS_COST: usize = 0x14;
pub const WS_OR: usize = 0x18;
pub const WS_PEAK: usize = 0x1C;
pub const WS_SCALE_SUM: usize = 0x20;
pub const WS_HIST_OFF: usize = 0x30;
pub const WS_CODE_OFF: usize = 0x1030;
pub const WS_MASK_OFF: usize = 0x2038;
pub const WS_MAX_COST_OFF: usize = 0x2684;
pub const WS_BLOCK_COST_OFF: usize = 0x2688;
pub const WS_PRED_OFF: usize = 0x26CC;
pub const WS_EXPORT_OFF: usize = 0x26D4;
pub const WS_SHIFT_OFF: usize = 0x2784;

/// Composer offsets read by the handler.
pub const C_COMP0: usize = 0x0;
pub const C_COMP8: usize = 0x8;
pub const C_COMP0XC: usize = 0xC;
pub const C_MASK: usize = 0x21BC;
/// Template word 8 (`template = C + 0x22d0`, `template[8]` at `C+0x22d8`).
pub const C_TEMPLATE8: usize = 0x22D8;
pub const C_FT0: usize = 0x22F4;
pub const C_N: usize = 0x29CC;

/// Errors returned by [`ax_block_truk_fix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrukFixError {
    /// One of the caller-supplied regions is too small for the access
    /// the vendor routine performs for this `N`/`band`.
    RegionTooSmall,
}

/// Arguments for [`ax_block_truk_fix`].
pub struct TrukFixArgs<'a> {
    /// Composer/descriptor memory (`C`), at least `0x29d0` bytes plus
    /// the descriptor copy/sample rows.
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
pub struct TrukFixReport {
    /// Number of samples processed (`C[0x29cc]`).
    pub n: i32,
    /// Selected predictor mode stored at `ws[0x10]` (1..=4; 0 maps to 1).
    pub mode: i32,
    /// `ws[0x2684]`: maximum block cost.
    pub max_cost: i32,
    /// `ws[0x14]`: sum of the 16 block costs.
    pub cost_sum: i32,
    /// `ws[0x18]`: OR of the 16 block costs.
    pub cost_or: i32,
    /// `ws[0x2784]` when the gain gate ran (0 otherwise).
    pub gain_shift: i32,
}

pub(crate) fn rd32(buf: &[u8], off: usize) -> Result<i32, TrukFixError> {
    let end = off.checked_add(4).ok_or(TrukFixError::RegionTooSmall)?;
    if end > buf.len() {
        return Err(TrukFixError::RegionTooSmall);
    }
    Ok(i32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

pub(crate) fn wr32(buf: &mut [u8], off: usize, v: i32) -> Result<(), TrukFixError> {
    let end = off.checked_add(4).ok_or(TrukFixError::RegionTooSmall)?;
    if end > buf.len() {
        return Err(TrukFixError::RegionTooSmall);
    }
    buf[off..end].copy_from_slice(&v.to_le_bytes());
    Ok(())
}

pub(crate) fn rd32_off(buf: &[u8], off: isize) -> Result<i32, TrukFixError> {
    if off < 0 {
        return Err(TrukFixError::RegionTooSmall);
    }
    rd32(buf, off as usize)
}

pub(crate) fn hex_abs(v: i32) -> i32 {
    if v == i32::MIN { i32::MAX } else { v.abs() }
}

pub(crate) fn asr32(v: i32, shift: i32) -> i32 {
    let s = (shift as u32) & 31;
    v >> s
}

pub(crate) fn shl32(v: i32, shift: i32) -> i32 {
    let s = (shift as u32) & 31;
    v.wrapping_shl(s)
}

pub(crate) fn read_sample(
    c: &[u8],
    sample_row: isize,
    stride_bytes: isize,
    i: usize,
) -> Result<i32, TrukFixError> {
    let off = sample_row
        .checked_add(stride_bytes.saturating_mul(i as isize))
        .ok_or(TrukFixError::RegionTooSmall)?;
    rd32_off(c, off)
}

/// The five 64-bit absolute-residual cost sums computed by
/// `axFixPredictor_findBestPredictor` (`0xa8b0`), before selection.
///
/// The five candidates are the raw sample (index 0), constant
/// (`s - h3`), linear (`s - 2h3 + h2`), quadratic
/// (`s - 3h3 + 3h2 - h1`) and cubic (`s - 4h3 + 6h2 - 4h1 + h0`)
/// predictors, with the history updated after every sample.
pub fn find_best_predictor_costs(
    c: &[u8],
    sample_row: isize,
    stride_bytes: isize,
    n: i32,
    wb: &[u8],
) -> Result<[u64; 5], TrukFixError> {
    let mut costs = [0u64; 5];
    if n <= 0 {
        return Ok(costs);
    }
    let mut h0 = rd32(wb, WB_HIST_BASE)?;
    let mut h1 = rd32(wb, WB_HIST_BASE + 4)?;
    let mut h2 = rd32(wb, WB_HIST_BASE + 8)?;
    let mut h3 = rd32(wb, WB_HIST_BASE + 12)?;
    for i in 0..n as usize {
        let s = read_sample(c, sample_row, stride_bytes, i)?;
        let r1 = s.wrapping_sub(h3);
        let d1 = h3.wrapping_sub(h2);
        let e1 = h2.wrapping_sub(h1);
        let e2 = h1.wrapping_sub(h0);
        let r2 = r1.wrapping_sub(d1);
        let d2 = d1.wrapping_sub(e1);
        let r3 = r2.wrapping_sub(d2);
        let d3 = d2.wrapping_sub(e1.wrapping_sub(e2));
        let r4 = r3.wrapping_sub(d3);
        let res = [
            hex_abs(s),
            hex_abs(r1),
            hex_abs(r2),
            hex_abs(r3),
            hex_abs(r4),
        ];
        for k in 0..5 {
            costs[k] = costs[k].wrapping_add(res[k] as u64);
        }
        h0 = h1;
        h1 = h2;
        h2 = h3;
        h3 = s;
    }
    Ok(costs)
}

/// Mirror of `axFixPredictor_findBestPredictor` (`0xa8b0`).
///
/// Returns the index (0..=4) of the predictor with the smallest
/// 64-bit absolute-residual cost sum. Ties keep the earlier index.
pub fn find_best_predictor(
    c: &[u8],
    sample_row: isize,
    stride_bytes: isize,
    n: i32,
    wb: &[u8],
) -> Result<i32, TrukFixError> {
    if n == 0 {
        return Ok(0);
    }
    let costs = find_best_predictor_costs(c, sample_row, stride_bytes, n, wb)?;
    let mut best = if costs[0] > costs[1] { 1usize } else { 0usize };
    for idx in 2..5 {
        if costs[best] > costs[idx] {
            best = idx;
        }
    }
    Ok(best as i32)
}

/// Mirror of `axBlock_TRUK_Fix` (`0x92a0`).
pub fn ax_block_truk_fix(args: TrukFixArgs<'_>) -> Result<TrukFixReport, TrukFixError> {
    let TrukFixArgs { c, ws, wb, band } = args;
    if ws.len() < crate::process::WS_LEN {
        return Err(TrukFixError::RegionTooSmall);
    }
    if wb.len() < WB_MIN_LEN {
        return Err(TrukFixError::RegionTooSmall);
    }

    let comp0 = *c.get(C_COMP0).ok_or(TrukFixError::RegionTooSmall)? as i32;
    let comp8 = rd32(c, C_COMP8)?;
    let comp0xc = rd32(c, C_COMP0XC)?;
    let mask = rd32(c, C_MASK)?;
    let n = rd32(c, C_N)?;
    let ft0 = rd32(c, C_FT0)?;
    let tmpl8 = rd32(c, C_TEMPLATE8)?;

    // ---- 92d0-9308: copy 20 descriptor words to wb+0x4f38 ----
    let copy_base = (band as isize) * 4 + (comp0xc as isize) * 4 + 0x10 - (comp0 as isize) * 0x50;
    for k in 0..20usize {
        let off = copy_base + (comp0 as isize) * 4 * k as isize;
        let w = rd32_off(c, off)?;
        wr32(wb, WB_COPY_OFF + 4 * k, w)?;
    }

    // ---- 931c-933c: select predictor ----
    let sample_row = (comp8 as isize) * 4 + 0x10 + (band as isize) * 4;
    let stride_bytes = (comp0 as isize) * 4;
    let raw_mode = find_best_predictor(c, sample_row, stride_bytes, n, wb)?;
    let mode = if raw_mode == 0 { 1 } else { raw_mode };
    wr32(ws, WS_MODE_OFF, mode)?;

    // ---- 9348-945c: gain-scaling gate ----
    let mut gain_shift = 0i32;
    let bit = 1i32.wrapping_shl((band as u32) & 31);
    if (mask & bit) != 0 && tmpl8 == 0 {
        // 9368-936c: ws[0x2038] |= 1<<band (packet-start register).
        let cur = rd32(ws, WS_MASK_OFF)?;
        wr32(ws, WS_MASK_OFF, cur | bit)?;

        let mut max_abs = 0i32;
        for off in WB_SCALE_OFFS {
            let v = hex_abs(rd32(wb, off)?);
            if v > max_abs {
                max_abs = v;
            }
        }
        let half = (max_abs as u32) >> 1;
        let bits = if half == 0 {
            0
        } else {
            (32 - half.leading_zeros()) as i32
        };
        let shift = (bits - 7).max(0);
        gain_shift = shift;
        wr32(ws, WS_SHIFT_OFF, shift)?;

        for (i, off) in WB_SCALE_OFFS.iter().enumerate() {
            let v = rd32(wb, *off)?;
            let sv = asr32(v, shift);
            wr32(wb, *off, sv)?;
            wr32(ws, WS_EXPORT_OFF + 4 * i, sv)?;
        }
        for off in WB_SCALE_OFFS {
            let sv = rd32(wb, off)?;
            wr32(wb, off, shl32(sv, shift))?;
        }
    }

    // ---- 9460-95dc: per-sample fixed-predictor loop ----
    let sh = 0x1eu32.wrapping_sub(ft0 as u32) as i32;
    if n > 0 {
        let scale_val = rd32(ws, WS_PRED_OFF)?;
        if mode == 1 {
            let mut prev = rd32(wb, 0x4f84)?;
            let mut sum14 = rd32(ws, WS_COST)?;
            let mut or18 = rd32(ws, WS_OR)? as u32;
            let mut or1c = rd32(ws, WS_PEAK)? as u32;
            let mut sum20 = rd32(ws, WS_SCALE_SUM)?;
            for i in 0..n as usize {
                let sample = read_sample(c, sample_row, stride_bytes, i)?;
                let shifted = asr32(sample, sh);
                let code = shifted.wrapping_sub(asr32(prev, sh));
                let recon = shl32(shifted, sh);
                wr32(ws, WS_CODE_OFF + 4 * i, code)?;

                let stat = shl32(code, sh);
                let signnorm = stat ^ asr32(stat, 31);
                let masked = ((signnorm as u32) >> 5) & ((1u32 << 26) - 1);
                sum20 = sum20.wrapping_add(scale_val);
                or1c |= hex_abs(sample) as u32;
                or18 |= signnorm as u32;
                sum14 = sum14.wrapping_add(masked as i32);

                wr32(ws, WS_HIST_OFF + 4 * i, recon)?;
                wr32(wb, WB_RECON_OFF + 4 * i, recon)?;
                prev = recon;
            }
            wr32(ws, WS_COST, sum14)?;
            wr32(ws, WS_OR, or18 as i32)?;
            wr32(ws, WS_PEAK, or1c as i32)?;
            wr32(ws, WS_SCALE_SUM, sum20)?;
        } else {
            let mut sum14 = rd32(ws, WS_COST)?;
            let mut or18 = rd32(ws, WS_OR)? as u32;
            let mut or1c = rd32(ws, WS_PEAK)? as u32;
            let mut sum20 = rd32(ws, WS_SCALE_SUM)?;
            for i in 0..n as usize {
                let h0 = rd32(wb, WB_HIST_BASE + 4 * i)?;
                let h1 = rd32(wb, WB_HIST_BASE + 4 + 4 * i)?;
                let h2 = rd32(wb, WB_HIST_BASE + 8 + 4 * i)?;
                let h3 = rd32(wb, WB_HIST_BASE + 12 + 4 * i)?;
                let pred = match mode {
                    4 => {
                        let t = h1.wrapping_add(h3);
                        shl32(t, 2)
                            .wrapping_sub(h2.wrapping_mul(6))
                            .wrapping_sub(h0)
                    }
                    3 => h1.wrapping_add(h3.wrapping_sub(h2).wrapping_mul(3)),
                    _ => shl32(h3, 1).wrapping_sub(h2),
                };
                let sample = read_sample(c, sample_row, stride_bytes, i)?;
                let shifted = asr32(sample, sh);
                let code = shifted.wrapping_sub(asr32(pred, sh));
                let recon = shl32(shifted, sh);
                wr32(ws, WS_CODE_OFF + 4 * i, code)?;

                let stat = shl32(code, sh);
                let signnorm = stat ^ asr32(stat, 31);
                let masked = ((signnorm as u32) >> 5) & ((1u32 << 26) - 1);
                sum20 = sum20.wrapping_add(scale_val);
                or1c |= hex_abs(sample) as u32;
                or18 |= signnorm as u32;
                sum14 = sum14.wrapping_add(masked as i32);

                wr32(ws, WS_HIST_OFF + 4 * i, recon)?;
                wr32(wb, WB_RECON_OFF + 4 * i, recon)?;
            }
            wr32(ws, WS_COST, sum14)?;
            wr32(ws, WS_OR, or18 as i32)?;
            wr32(ws, WS_PEAK, or1c as i32)?;
            wr32(ws, WS_SCALE_SUM, sum20)?;
        }
    }

    // ---- 95e0-9714: 16-block residual cost tail ----
    wr32(ws, WS_MAX_COST_OFF, 0)?;
    let mut remaining = n;
    let mut max_cost = 0i32;
    let mut res_index = 0usize;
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
            let w = rd32(ws, WS_CODE_OFF + 4 * res_index)?;
            res_index += 1;
            raw_or |= w as u32;
            sign_or |= (w ^ (w >> 31)) as u32;
        }
        if raw_or == 0 {
            wr32(ws, slot, 0)?;
        } else {
            wr32(ws, slot, 1)?;
            let cost = if sign_or == 0 { 1 } else { tail_cost(sign_or) };
            wr32(ws, slot, cost)?;
            if cost > max_cost {
                max_cost = cost;
                wr32(ws, WS_MAX_COST_OFF, max_cost)?;
            }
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

    Ok(TrukFixReport {
        n,
        mode,
        max_cost,
        cost_sum: sum,
        cost_or: or,
        gain_shift,
    })
}

#[cfg(test)]
mod qemu_cases {
    use super::*;

    struct Case {
        name: &'static str,
        n: i32,
        comp0: i32,
        comp8: i32,
        comp0xc: i32,
        ft: i32,
        band: i32,
        mask: i32,
        tmpl8: i32,
        copy: &'static [i32],
        samples: &'static [i32],
        mode: i32,
        ws_sum: i32,
        ws_or: i32,
        ws_peak: i32,
        ws_zero: i32,
        max_cost: i32,
        costs: &'static [i32],
        mask_2038: u32,
        gain_shift: i32,
        exports: &'static [i32],
        residual: &'static [i32],
        recon: &'static [i32],
        wb_copy: &'static [i32],
        wb_recon: &'static [i32],
    }

    fn put32(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn get32(buf: &[u8], off: usize) -> i32 {
        i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }
    fn get32u(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    const BASIC: Case = Case {
        name: "basic",
        n: 12,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        samples: &[
            -327680, -245760, -163840, -81920, 0, 81920, 163840, 245760, 327680, 409600, 491520,
            573440,
        ],
        mode: 2,
        ws_sum: 6,
        ws_or: 6,
        ws_peak: 1032192,
        ws_zero: 0,
        max_cost: 6,
        costs: &[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[-20, 26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            -327680, -245760, -163840, -81920, 0, 81920, 163840, 245760, 327680, 409600, 491520,
            573440,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        wb_recon: &[
            -327680, -245760, -163840, -81920, 0, 81920, 163840, 245760, 327680, 409600, 491520,
            573440,
        ],
    };

    const RAMP: Case = Case {
        name: "ramp",
        n: 16,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        samples: &[
            -4915200, -3276800, -1638400, 0, 1638400, 3276800, 4915200, 6553600, 8192000, 9830400,
            11468800, 13107200, 14745600, 16384000, 18022400, 19660800,
        ],
        mode: 2,
        ws_sum: 10,
        ws_or: 10,
        ws_peak: 33488896,
        ws_zero: 0,
        max_cost: 10,
        costs: &[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[-300, 401, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            -4915200, -3276800, -1638400, 0, 1638400, 3276800, 4915200, 6553600, 8192000, 9830400,
            11468800, 13107200, 14745600, 16384000, 18022400, 19660800,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        wb_recon: &[
            -4915200, -3276800, -1638400, 0, 1638400, 3276800, 4915200, 6553600, 8192000, 9830400,
            11468800, 13107200, 14745600, 16384000, 18022400, 19660800,
        ],
    };

    const MODE1_CONST: Case = Case {
        name: "mode1_const",
        n: 8,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 1638400,
            1638400, 1638400, 1638400,
        ],
        samples: &[
            1638400, 1638400, 1638400, 1638400, 1638400, 1638400, 1638400, 1638400,
        ],
        mode: 1,
        ws_sum: 0,
        ws_or: 0,
        ws_peak: 1638400,
        ws_zero: 0,
        max_cost: 0,
        costs: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            1638400, 1638400, 1638400, 1638400, 1638400, 1638400, 1638400, 1638400,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 1638400,
            1638400, 1638400, 1638400,
        ],
        wb_recon: &[
            1638400, 1638400, 1638400, 1638400, 1638400, 1638400, 1638400, 1638400,
        ],
    };

    const MODE2_LINEAR: Case = Case {
        name: "mode2_linear",
        n: 10,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, -163840,
            -81920, 0, 81920,
        ],
        samples: &[
            163840, 245760, 327680, 409600, 491520, 573440, 655360, 737280, 819200, 901120,
        ],
        mode: 2,
        ws_sum: 0,
        ws_or: 0,
        ws_peak: 1032192,
        ws_zero: 0,
        max_cost: 0,
        costs: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            163840, 245760, 327680, 409600, 491520, 573440, 655360, 737280, 819200, 901120,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, -163840,
            -81920, 0, 81920,
        ],
        wb_recon: &[
            163840, 245760, 327680, 409600, 491520, 573440, 655360, 737280, 819200, 901120,
        ],
    };

    const MODE3_QUAD: Case = Case {
        name: "mode3_quad",
        n: 10,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 147456,
            81920, 49152, 49152,
        ],
        samples: &[
            81920, 147456, 245760, 376832, 540672, 737280, 966656, 1228800, 1523712, 1851392,
        ],
        mode: 3,
        ws_sum: 0,
        ws_or: 0,
        ws_peak: 2080768,
        ws_zero: 0,
        max_cost: 0,
        costs: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            81920, 147456, 245760, 376832, 540672, 737280, 966656, 1228800, 1523712, 1851392,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 147456,
            81920, 49152, 49152,
        ],
        wb_recon: &[
            81920, 147456, 245760, 376832, 540672, 737280, 966656, 1228800, 1523712, 1851392,
        ],
    };

    const MODE4_CUBIC: Case = Case {
        name: "mode4_cubic",
        n: 10,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, -1638400,
            -655360, -65536, 229376,
        ],
        samples: &[
            327680, 327680, 327680, 425984, 720896, 1310720, 2293760, 3768320, 5832704, 8585216,
        ],
        mode: 4,
        ws_sum: 0,
        ws_or: 0,
        ws_peak: 16744448,
        ws_zero: 0,
        max_cost: 0,
        costs: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            327680, 327680, 327680, 425984, 720896, 1310720, 2293760, 3768320, 5832704, 8585216,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, -1638400,
            -655360, -65536, 229376,
        ],
        wb_recon: &[
            327680, 327680, 327680, 425984, 720896, 1310720, 2293760, 3768320, 5832704, 8585216,
        ],
    };

    const ZERO_N: Case = Case {
        name: "zero_n",
        n: 0,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        samples: &[],
        mode: 1,
        ws_sum: 0,
        ws_or: 0,
        ws_peak: 0,
        ws_zero: 0,
        max_cost: 0,
        costs: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[],
        recon: &[],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        wb_recon: &[],
    };

    const TAIL70: Case = Case {
        name: "tail70",
        n: 70,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        samples: &[
            -327680, -278528, -229376, -180224, -131072, -81920, -32768, 16384, 65536, 114688,
            163840, 212992, 262144, 311296, 360448, 409600, 458752, 507904, 557056, 606208, 655360,
            704512, 753664, 802816, 851968, 901120, 950272, 999424, 1048576, 1097728, 1146880,
            1196032, 1245184, 1294336, 1343488, 1392640, 1441792, 1490944, 1540096, 1589248,
            1638400, 1687552, 1736704, 1785856, 1835008, 1884160, 1933312, 1982464, 2031616,
            2080768, 2129920, 2179072, 2228224, 2277376, 2326528, 2375680, 2424832, 2473984,
            2523136, 2572288, 2621440, 2670592, 2719744, 2768896, 1, -1, 2, -2, 131071, -131072,
        ],
        mode: 1,
        ws_sum: 15,
        ws_or: 15,
        ws_peak: 4194303,
        ws_zero: 0,
        max_cost: 9,
        costs: &[6, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[
            -20, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
            3, 3, 3, 3, 3, 3, 3, -169, -1, 1, -1, 8, -15,
        ],
        recon: &[
            -327680, -278528, -229376, -180224, -131072, -81920, -32768, 16384, 65536, 114688,
            163840, 212992, 262144, 311296, 360448, 409600, 458752, 507904, 557056, 606208, 655360,
            704512, 753664, 802816, 851968, 901120, 950272, 999424, 1048576, 1097728, 1146880,
            1196032, 1245184, 1294336, 1343488, 1392640, 1441792, 1490944, 1540096, 1589248,
            1638400, 1687552, 1736704, 1785856, 1835008, 1884160, 1933312, 1982464, 2031616,
            2080768, 2129920, 2179072, 2228224, 2277376, 2326528, 2375680, 2424832, 2473984,
            2523136, 2572288, 2621440, 2670592, 2719744, 2768896, 0, -16384, 0, -16384, 114688,
            -131072,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        wb_recon: &[
            -327680, -278528, -229376, -180224, -131072, -81920, -32768, 16384, 65536, 114688,
            163840, 212992, 262144, 311296, 360448, 409600, 458752, 507904, 557056, 606208, 655360,
            704512, 753664, 802816, 851968, 901120, 950272, 999424, 1048576, 1097728, 1146880,
            1196032, 1245184, 1294336, 1343488, 1392640, 1441792, 1490944, 1540096, 1589248,
            1638400, 1687552, 1736704, 1785856, 1835008, 1884160, 1933312, 1982464, 2031616,
            2080768, 2129920, 2179072, 2228224, 2277376, 2326528, 2375680, 2424832, 2473984,
            2523136, 2572288, 2621440, 2670592, 2719744, 2768896, 0, -16384, 0, -16384, 114688,
            -131072,
        ],
    };

    const GAIN_ON: Case = Case {
        name: "gain_on",
        n: 8,
        comp0: 1,
        comp8: 0,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 1,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 305419896,
            -591751049, 11259375, -64,
        ],
        samples: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
        mode: 1,
        ws_sum: 9,
        ws_or: 9,
        ws_peak: 1032192,
        ws_zero: 0,
        max_cost: 9,
        costs: &[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 1,
        gain_shift: 22,
        exports: &[-1, 2, -142, 72],
        residual: &[223, 9, 9, 9, 9, 9, 9, 9],
        recon: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
        wb_copy: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520, 126, 133, 140, 147,
            154, 161, 168, 175, 301989888, -595591168, 8388608, -4194304,
        ],
        wb_recon: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
    };

    const GAIN_TMPL8: Case = Case {
        name: "gain_tmpl8",
        n: 8,
        comp0: 1,
        comp8: 0,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 1,
        tmpl8: 1,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 305419896,
            -591751049, 11259375, -64,
        ],
        samples: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
        mode: 1,
        ws_sum: 6,
        ws_or: 6,
        ws_peak: 1032192,
        ws_zero: 0,
        max_cost: 6,
        costs: &[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[-32, 9, 9, 9, 9, 9, 9, 9],
        recon: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
        wb_copy: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520, 126, 133, 140, 147,
            154, 161, 168, 175, 305419896, -591751049, 11259375, -64,
        ],
        wb_recon: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
    };

    const GAIN_MASKOFF: Case = Case {
        name: "gain_maskoff",
        n: 8,
        comp0: 1,
        comp8: 0,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 305419896,
            -591751049, 11259375, -64,
        ],
        samples: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
        mode: 1,
        ws_sum: 6,
        ws_or: 6,
        ws_peak: 1032192,
        ws_zero: 0,
        max_cost: 6,
        costs: &[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[-32, 9, 9, 9, 9, 9, 9, 9],
        recon: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
        wb_copy: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520, 126, 133, 140, 147,
            154, 161, 168, 175, 305419896, -591751049, 11259375, -64,
        ],
        wb_recon: &[
            -540672, -393216, -245760, -98304, 49152, 196608, 344064, 491520,
        ],
    };

    const STRIDE2: Case = Case {
        name: "stride2",
        n: 12,
        comp0: 2,
        comp8: 64,
        comp0xc: 60,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        samples: &[
            -327680, -212992, -98304, 16384, 131072, 245760, 360448, 475136, 589824, 704512,
            819200, 933888,
        ],
        mode: 2,
        ws_sum: 6,
        ws_or: 6,
        ws_peak: 1032192,
        ws_zero: 0,
        max_cost: 6,
        costs: &[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[-20, 28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            -327680, -212992, -98304, 16384, 131072, 245760, 360448, 475136, 589824, 704512,
            819200, 933888,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        wb_recon: &[
            -327680, -212992, -98304, 16384, 131072, 245760, 360448, 475136, 589824, 704512,
            819200, 933888,
        ],
    };

    const BAND1: Case = Case {
        name: "band1",
        n: 10,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 1,
        mask: 2,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        samples: &[
            -655360, -475136, -294912, -114688, 65536, 245760, 425984, 606208, 786432, 966656,
        ],
        mode: 2,
        ws_sum: 7,
        ws_or: 7,
        ws_peak: 1032192,
        ws_zero: 0,
        max_cost: 7,
        costs: &[7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 2,
        gain_shift: 0,
        exports: &[203, 196, 189, 182],
        residual: &[-40, 52, 0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            -655360, -475136, -294912, -114688, 65536, 245760, 425984, 606208, 786432, 966656,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        wb_recon: &[
            -655360, -475136, -294912, -114688, 65536, 245760, 425984, 606208, 786432, 966656,
        ],
    };

    const FT11: Case = Case {
        name: "ft11",
        n: 8,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 17,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        samples: &[
            -819200, -606208, -393216, -180224, 32768, 245760, 458752, 671744,
        ],
        mode: 2,
        ws_sum: 8,
        ws_or: 8,
        ws_peak: 1032192,
        ws_zero: 0,
        max_cost: 8,
        costs: &[8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[-100, 127, 0, 0, 0, 0, 0, 0],
        recon: &[
            -819200, -606208, -393216, -180224, 32768, 245760, 458752, 671744,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 182, 189,
            196, 203,
        ],
        wb_recon: &[
            -819200, -606208, -393216, -180224, 32768, 245760, 458752, 671744,
        ],
    };

    const CONST_BIG: Case = Case {
        name: "const_big",
        n: 12,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 1,
        tmpl8: 0,
        copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 1048576,
            1048576, 1048576, 1048576,
        ],
        samples: &[
            1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576,
            1048576, 1048576, 1048576,
        ],
        mode: 1,
        ws_sum: 0,
        ws_or: 0,
        ws_peak: 1048576,
        ws_zero: 0,
        max_cost: 0,
        costs: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 1,
        gain_shift: 13,
        exports: &[128, 128, 128, 128],
        residual: &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        recon: &[
            1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576,
            1048576, 1048576, 1048576,
        ],
        wb_copy: &[
            70, 77, 84, 91, 98, 105, 112, 119, 126, 133, 140, 147, 154, 161, 168, 175, 1048576,
            1048576, 1048576, 1048576,
        ],
        wb_recon: &[
            1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576, 1048576,
            1048576, 1048576, 1048576,
        ],
    };

    const RAND0: Case = Case {
        name: "rand0",
        n: 14,
        comp0: 2,
        comp8: 64,
        comp0xc: 60,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 1,
        copy: &[
            -1654784, -1015808, 1458176, 376832, -1933312, -147456, -2244608, 344064, -1097728,
            1425408, 1982464, -1818624, 1851392, 1359872, -1720320, -311296, 2899968, 2867200,
            -2523136, 1163264,
        ],
        samples: &[
            2883584, 180224, 1622016, 950272, -1884160, -2048000, -1556480, 2752512, -2637824,
            -1687552, -425984, -589824, -3080192, 557056,
        ],
        mode: 1,
        ws_sum: 10,
        ws_or: 10,
        ws_peak: 4177920,
        ws_zero: 0,
        max_cost: 10,
        costs: &[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[
            105, -165, 88, -41, -173, -10, 30, 263, -329, 58, 77, -10, -152, 222,
        ],
        recon: &[
            2883584, 180224, 1622016, 950272, -1884160, -2048000, -1556480, 2752512, -2637824,
            -1687552, -425984, -589824, -3080192, 557056,
        ],
        wb_copy: &[
            -1654784, -1015808, 1458176, 376832, -1933312, -147456, -2244608, 344064, -1097728,
            1425408, 1982464, -1818624, 1851392, 1359872, -1720320, -311296, 2899968, 2867200,
            -2523136, 1163264,
        ],
        wb_recon: &[
            2883584, 180224, 1622016, 950272, -1884160, -2048000, -1556480, 2752512, -2637824,
            -1687552, -425984, -589824, -3080192, 557056,
        ],
    };

    const RAND1: Case = Case {
        name: "rand1",
        n: 11,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 1,
        tmpl8: 1,
        copy: &[
            -3260416, -3227648, 2277376, -1916928, 3178496, 1589248, -1785856, -884736, -2457600,
            2195456, 196608, -2392064, 2424832, 1556480, -1753088, 2899968, -131072, -1327104,
            1114112, 1720320,
        ],
        samples: &[
            2670592, -524288, -2949120, -1343488, -2277376, 901120, -1474560, 2899968, 3063808,
            1376256, 2326528,
        ],
        mode: 1,
        ws_sum: 10,
        ws_or: 10,
        ws_peak: 4177920,
        ws_zero: 0,
        max_cost: 10,
        costs: &[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[58, -195, -148, 98, -57, 194, -145, 267, 10, -103, 58],
        recon: &[
            2670592, -524288, -2949120, -1343488, -2277376, 901120, -1474560, 2899968, 3063808,
            1376256, 2326528,
        ],
        wb_copy: &[
            -3260416, -3227648, 2277376, -1916928, 3178496, 1589248, -1785856, -884736, -2457600,
            2195456, 196608, -2392064, 2424832, 1556480, -1753088, 2899968, -131072, -1327104,
            1114112, 1720320,
        ],
        wb_recon: &[
            2670592, -524288, -2949120, -1343488, -2277376, 901120, -1474560, 2899968, 3063808,
            1376256, 2326528,
        ],
    };

    const RAND2: Case = Case {
        name: "rand2",
        n: 6,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 1,
        mask: 2,
        tmpl8: 1,
        copy: &[
            1064960, -2195456, -2932736, -1900544, -753664, -3211264, -2031616, -1359872, -344064,
            1245184, -409600, -1966080, -49152, -573440, -3178496, -2867200, -2768896, 2686976,
            442368, -2621440,
        ],
        samples: &[-32768, -1785856, -3194880, 3194880, 2686976, -196608],
        mode: 1,
        ws_sum: 10,
        ws_or: 10,
        ws_peak: 3915776,
        ws_zero: 0,
        max_cost: 10,
        costs: &[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[158, -107, -86, 390, -31, -176],
        recon: &[-32768, -1785856, -3194880, 3194880, 2686976, -196608],
        wb_copy: &[
            1064960, -2195456, -2932736, -1900544, -753664, -3211264, -2031616, -1359872, -344064,
            1245184, -409600, -1966080, -49152, -573440, -3178496, -2867200, -2768896, 2686976,
            442368, -2621440,
        ],
        wb_recon: &[-32768, -1785856, -3194880, 3194880, 2686976, -196608],
    };

    const RAND3: Case = Case {
        name: "rand3",
        n: 7,
        comp0: 2,
        comp8: 64,
        comp0xc: 60,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            -3162112, 1966080, 835584, -557056, 3194880, 1835008, 245760, 1327104, -1589248,
            -229376, 3162112, 2277376, 2572288, -2277376, 1376256, -2031616, -2621440, 868352,
            -1900544, -475136,
        ],
        samples: &[
            -1343488, -1572864, -1916928, -1916928, -868352, -2031616, 1228800,
        ],
        mode: 1,
        ws_sum: 9,
        ws_or: 9,
        ws_peak: 2080768,
        ws_zero: 0,
        max_cost: 9,
        costs: &[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[-53, -14, -21, 0, 64, -71, 199],
        recon: &[
            -1343488, -1572864, -1916928, -1916928, -868352, -2031616, 1228800,
        ],
        wb_copy: &[
            -3162112, 1966080, 835584, -557056, 3194880, 1835008, 245760, 1327104, -1589248,
            -229376, 3162112, 2277376, 2572288, -2277376, 1376256, -2031616, -2621440, 868352,
            -1900544, -475136,
        ],
        wb_recon: &[
            -1343488, -1572864, -1916928, -1916928, -868352, -2031616, 1228800,
        ],
    };

    const RAND4: Case = Case {
        name: "rand4",
        n: 3,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 0,
        copy: &[
            2228224, 868352, -1736704, 1818624, -2473984, -1064960, 950272, 3014656, 114688,
            -2736128, 3014656, 573440, 212992, -1753088, -1245184, -1736704, -3063808, -163840,
            -507904, -1802240,
        ],
        samples: &[32768, -1785856, -1785856],
        mode: 1,
        ws_sum: 8,
        ws_or: 8,
        ws_peak: 1818624,
        ws_zero: 0,
        max_cost: 8,
        costs: &[8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[112, -111, 0],
        recon: &[32768, -1785856, -1785856],
        wb_copy: &[
            2228224, 868352, -1736704, 1818624, -2473984, -1064960, 950272, 3014656, 114688,
            -2736128, 3014656, 573440, 212992, -1753088, -1245184, -1736704, -3063808, -163840,
            -507904, -1802240,
        ],
        wb_recon: &[32768, -1785856, -1785856],
    };

    const RAND5: Case = Case {
        name: "rand5",
        n: 19,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 0,
        tmpl8: 1,
        copy: &[
            -557056, -2277376, -2719744, 2113536, 573440, 2949120, -1654784, 1982464, 1933312,
            1507328, -1589248, 2998272, -2146304, 1163264, -1327104, -507904, 1474560, -835584,
            -2228224, 1228800,
        ],
        samples: &[
            999424, 2539520, 3178496, 2342912, -2785280, -1097728, 3227648, 294912, -2916352,
            -229376, 1048576, 1212416, 1523712, -2375680, 1998848, 3080192, -2719744, -1982464,
            -163840,
        ],
        mode: 1,
        ws_sum: 10,
        ws_or: 10,
        ws_peak: 4177920,
        ws_zero: 0,
        max_cost: 10,
        costs: &[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[
            -14, 94, 39, -51, -313, 103, 264, -179, -196, 164, 78, 10, 19, -238, 267, 66, -354, 45,
            111,
        ],
        recon: &[
            999424, 2539520, 3178496, 2342912, -2785280, -1097728, 3227648, 294912, -2916352,
            -229376, 1048576, 1212416, 1523712, -2375680, 1998848, 3080192, -2719744, -1982464,
            -163840,
        ],
        wb_copy: &[
            -557056, -2277376, -2719744, 2113536, 573440, 2949120, -1654784, 1982464, 1933312,
            1507328, -1589248, 2998272, -2146304, 1163264, -1327104, -507904, 1474560, -835584,
            -2228224, 1228800,
        ],
        wb_recon: &[
            999424, 2539520, 3178496, 2342912, -2785280, -1097728, 3227648, 294912, -2916352,
            -229376, 1048576, 1212416, 1523712, -2375680, 1998848, 3080192, -2719744, -1982464,
            -163840,
        ],
    };

    const RAND6: Case = Case {
        name: "rand6",
        n: 2,
        comp0: 2,
        comp8: 64,
        comp0xc: 60,
        ft: 16,
        band: 1,
        mask: 2,
        tmpl8: 1,
        copy: &[
            2473984, -196608, 81920, -704512, 475136, 1835008, -1064960, -671744, 2899968, 851968,
            737280, -2867200, -1064960, 458752, -3031040, -1441792, -393216, -2146304, -3260416,
            2392064,
        ],
        samples: &[1966080, -2588672],
        mode: 1,
        ws_sum: 10,
        ws_or: 10,
        ws_peak: 4161536,
        ws_zero: 0,
        max_cost: 10,
        costs: &[10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 0,
        gain_shift: 0,
        exports: &[0, 0, 0, 0],
        residual: &[-26, -278],
        recon: &[1966080, -2588672],
        wb_copy: &[
            2473984, -196608, 81920, -704512, 475136, 1835008, -1064960, -671744, 2899968, 851968,
            737280, -2867200, -1064960, 458752, -3031040, -1441792, -393216, -2146304, -3260416,
            2392064,
        ],
        wb_recon: &[1966080, -2588672],
    };

    const RAND7: Case = Case {
        name: "rand7",
        n: 1,
        comp0: 1,
        comp8: 20,
        comp0xc: 20,
        ft: 16,
        band: 0,
        mask: 1,
        tmpl8: 0,
        copy: &[
            49152, 835584, -1753088, -999424, -360448, -1540096, -770048, 2801664, -638976, -32768,
            -2654208, 1884160, -753664, -196608, -2949120, 229376, -1687552, -1933312, -2605056,
            -2080768,
        ],
        samples: &[-720896],
        mode: 3,
        ws_sum: 6,
        ws_or: 6,
        ws_peak: 720896,
        ws_zero: 0,
        max_cost: 6,
        costs: &[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mask_2038: 1,
        gain_shift: 14,
        exports: &[-127, -159, -118, -103],
        residual: &[-22],
        recon: &[-720896],
        wb_copy: &[
            49152, 835584, -1753088, -999424, -360448, -1540096, -770048, 2801664, -638976, -32768,
            -2654208, 1884160, -753664, -196608, -2949120, 229376, -1687552, -1933312, -2605056,
            -2080768,
        ],
        wb_recon: &[-720896],
    };

    const CASES: &[&Case] = &[
        &BASIC,
        &RAMP,
        &MODE1_CONST,
        &MODE2_LINEAR,
        &MODE3_QUAD,
        &MODE4_CUBIC,
        &ZERO_N,
        &TAIL70,
        &GAIN_ON,
        &GAIN_TMPL8,
        &GAIN_MASKOFF,
        &STRIDE2,
        &BAND1,
        &FT11,
        &CONST_BIG,
        &RAND0,
        &RAND1,
        &RAND2,
        &RAND3,
        &RAND4,
        &RAND5,
        &RAND6,
        &RAND7,
    ];

    #[test]
    fn qemu_trukfix_all_cases() {
        for c in CASES {
            let mut cb = [0u8; 0x2a24];
            put32(&mut cb, 0, c.comp0);
            put32(&mut cb, 8, c.comp8);
            put32(&mut cb, 0xc, c.comp0xc);
            put32(&mut cb, 0x21bc, c.mask);
            put32(&mut cb, 0x22d8, c.tmpl8);
            put32(&mut cb, 0x22f4, c.ft);
            put32(&mut cb, 0x29cc, c.n);
            let copy_base = (c.band * 4 + c.comp0xc * 4 + 0x10 - c.comp0 * 0x50) as usize;
            for (k, v) in c.copy.iter().enumerate() {
                put32(&mut cb, copy_base + (c.comp0 as usize) * 4 * k, *v);
            }
            let sample_off = (0x10 + c.comp8 * 4 + c.band * 4) as usize;
            for (i, v) in c.samples.iter().enumerate() {
                put32(&mut cb, sample_off + (c.comp0 as usize) * 4 * i, *v);
            }
            let mut ws = [0u8; 0x4f38];
            let mut wb = [0u8; 0x5200];
            // The probe initialized ws[0x26cc] to 7 before the call.
            put32(&mut ws, 0x26cc, 7);
            let rep = ax_block_truk_fix(TrukFixArgs {
                c: &cb,
                ws: &mut ws,
                wb: &mut wb,
                band: c.band,
            })
            .unwrap();
            assert_eq!(rep.n, c.n, "{} n", c.name);
            assert_eq!(rep.mode, c.mode, "{} mode", c.name);
            assert_eq!(rep.cost_sum, c.ws_sum, "{} sum", c.name);
            assert_eq!(rep.cost_or, c.ws_or, "{} or", c.name);
            assert_eq!(rep.max_cost, c.max_cost, "{} max", c.name);
            assert_eq!(rep.gain_shift, c.gain_shift, "{} gain_shift", c.name);
            assert_eq!(get32(&ws, 0x10), c.mode, "{} ws10", c.name);
            assert_eq!(get32(&ws, 0x14), c.ws_sum, "{} ws14", c.name);
            assert_eq!(get32(&ws, 0x18), c.ws_or, "{} ws18", c.name);
            assert_eq!(get32(&ws, 0x1c), c.ws_peak, "{} ws1c", c.name);
            assert_eq!(get32(&ws, 0x20), c.ws_zero, "{} ws20", c.name);
            assert_eq!(get32(&ws, 0x2684), c.max_cost, "{} ws2684", c.name);
            assert_eq!(get32u(&ws, 0x2038), c.mask_2038, "{} ws2038", c.name);
            assert_eq!(get32(&ws, 0x2784), c.gain_shift, "{} ws2784", c.name);
            for k in 0..16 {
                assert_eq!(
                    get32(&ws, 0x2688 + 4 * k),
                    c.costs[k],
                    "{} cost{}",
                    c.name,
                    k
                );
            }
            for (k, v) in c.exports.iter().enumerate() {
                assert_eq!(get32(&ws, 0x26d4 + 4 * k), *v, "{} export{}", c.name, k);
            }
            for (k, v) in c.residual.iter().enumerate() {
                assert_eq!(get32(&ws, 0x1030 + 4 * k), *v, "{} residual{}", c.name, k);
            }
            for (k, v) in c.recon.iter().enumerate() {
                assert_eq!(get32(&ws, 0x30 + 4 * k), *v, "{} recon{}", c.name, k);
                assert_eq!(
                    get32(&wb, 0x4f88 + 4 * k),
                    c.wb_recon[k],
                    "{} wb_recon{}",
                    c.name,
                    k
                );
            }
            for (k, v) in c.wb_copy.iter().enumerate() {
                assert_eq!(get32(&wb, 0x4f38 + 4 * k), *v, "{} wb_copy{}", c.name, k);
            }
        }
    }
}

/// QEMU-captured `axFixPredictor_findBestPredictor` cost pairs
/// (`fbp_cases.json`, breakpoint at `0xa9d0`).
#[cfg(test)]
mod qemu_fbp_cases {
    use super::*;

    struct FbpCase {
        name: &'static str,
        n: i32,
        stride: i32,
        samples: &'static [i32],
        hist: &'static [i32],
        costs: &'static [u64; 5],
    }

    fn put32(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    const CASES: &[FbpCase] = &[
        FbpCase {
            name: "N1_0",
            n: 1,
            stride: 1,
            samples: &[1638400],
            hist: &[0, 0, 0, 0],
            costs: &[1638400, 1638400, 1638400, 1638400, 1638400],
        },
        FbpCase {
            name: "N2_1",
            n: 2,
            stride: 1,
            samples: &[1638400, 1802240],
            hist: &[0, 0, 0, 0],
            costs: &[3440640, 1802240, 3112960, 4751360, 6389760],
        },
        FbpCase {
            name: "N3_2",
            n: 3,
            stride: 1,
            samples: &[1638400, 1802240, 2048000],
            hist: &[0, 0, 0, 0],
            costs: &[5488640, 2048000, 3194880, 6307840, 11059200],
        },
        FbpCase {
            name: "N5_3",
            n: 5,
            stride: 1,
            samples: &[1638400, 1802240, 2048000, 2621440, 1474560],
            hist: &[163840, 655360, 1146880, 1638400],
            costs: &[9584640, 2129920, 2785280, 3522560, 4997120],
        },
        FbpCase {
            name: "N4_4",
            n: 4,
            stride: 1,
            samples: &[-49152, 114688, -180224, 327680],
            hist: &[-81920, 32768, -16384, 65536],
            costs: &[671744, 1081344, 1736704, 2801664, 4636672],
        },
        FbpCase {
            name: "N3_5",
            n: 3,
            stride: 2,
            samples: &[16384, 32768, 49152],
            hist: &[0, 0, 0, 0],
            costs: &[98304, 49152, 16384, 32768, 65536],
        },
        FbpCase {
            name: "N2_6",
            n: 2,
            stride: 1,
            samples: &[-1638400, 1638400],
            hist: &[0, 0, 0, 0],
            costs: &[3276800, 4915200, 6553600, 8192000, 9830400],
        },
        FbpCase {
            name: "N1_7",
            n: 1,
            stride: 1,
            samples: &[-1638400],
            hist: &[0, 0, 0, 0],
            costs: &[1638400, 1638400, 1638400, 1638400, 1638400],
        },
    ];

    #[test]
    fn qemu_fbp_costs() {
        for c in CASES {
            let mut cb = [0u8; 0x1000];
            for (i, v) in c.samples.iter().enumerate() {
                put32(&mut cb, (i as i32 * c.stride * 4) as usize, *v);
            }
            let mut wb = [0u8; 0x4f88];
            for (i, v) in c.hist.iter().enumerate() {
                put32(&mut wb, 0x4f78 + 4 * i, *v);
            }
            let got = find_best_predictor_costs(&cb, 0, (c.stride * 4) as isize, c.n, &wb).unwrap();
            assert_eq!(&got, c.costs, "{}", c.name);
            let best = find_best_predictor(&cb, 0, (c.stride * 4) as isize, c.n, &wb).unwrap();
            let min = c.costs.iter().copied().min().unwrap();
            let want = c.costs.iter().position(|&v| v == min).unwrap() as i32;
            assert_eq!(best, want, "{} selection", c.name);
        }
    }
}
