//! Mirror of `axBlock_R3_FIX` (`0x8694`) — the R3-quantizer strategies
//! (1/2) at the operating point.
//!
//! The recipe (round-20 points 27-28): `axBlock_R3_FIX` is pure
//! ORCHESTRATION over already-mirrored primitives — the TRUK_Fix
//! skeleton (`trukfix.rs`) matches phase for phase, and the 16-block
//! cost tail is verbatim the TRUK_Fix tail. The phase order, corrected
//! from the disassembly (the clear path's first R3Q runs BEFORE the
//! scaling chain):
//!
//! ```text
//! Phase 0  record[variant] fields (C+0x1b60/64/68 + variant·0xd4)
//!          → ws+0x26c8/cc/d0 (the quantiser state — the blockr3q
//!            contract puts `state` at out+0x26c8); the 3-word copy
//!          20-word copy: C + variant·4 + comp0xc·4 + 0x10 − comp0·0x50
//!          (stride comp0·4) → wb+0x4f38 (the TRUK_Fix copy loop with
//!          `variant` in place of `band`)
//! Phase 1  mode = find_best_predictor(...), clamp ≥ 1 → ws+0x10
//! Phase 3  branch on C+0x21b8 bit(variant):
//!          SET   → delta path: DeltaWarmup when C+0x21c8 ≠ 0, else
//!                  DeltaUpdate when C+0x21c4 ≠ 0, else straight to
//!                  the tail — the vendor SKIPS the first R3Q here
//!          CLEAR → the 3-word record→state re-copy (0x8818-0x8830),
//!                  the FIRST run_block_r3q (0x8864), ws+0x2038 |=
//!                  1<<variant (0x8884), the clamp/shift table chain →
//!                  ws+0x26cc (0x8888-0x88cc), the ws+0x2784/88/8c
//!                  echo (0x88d0-0x88e4), the 4× divsi3 exports →
//!                  ws+0x26d4..e0 (0x88e8-0x8948) + the mpyi cascade
//!                  (0x894c-0x8988)
//! Phase 4  stats zeroing (ws+0x18/0x1c/0x20/0x24 — the blockr3q
//!          "caller zeroes stats before the call" contract) → the
//!          SECOND run_block_r3q → ws+0x14 = 0 (0x89e4)
//! Phase 5  the 16-block residual cost tail (verbatim the TRUK_Fix
//!          95e0-9714 tail: ≤64-word blocks over the code row, OR/XOR
//!          reduce → tail_cost → the ws+0x2688 slots, ws+0x2684 max)
//! ```
//!
//! The R3Q array windows (codes/recons/hist/samples/coef) are
//! CALLER-OWNED i32 slices — the crate forbids unsafe, so the byte
//! windows (ws+0x1030 / wb+0x4f88 / wb+0x4f78) are mapped by the
//! caller and copied back around the call (the witness does exactly
//! this; the front will own them natively).
//!
//! CERTAINTY LAYERS (the witness validates the flagged ones):
//! * certain — Phases 0/1/5, the Phase-3 branch gates, the scaling
//!   chain's arithmetic shape, the stats zeroing sets, the call order
//!   (pinned instruction-by-instruction, points 27-28);
//! * ASSUMPTION — the `coef` source (the template window ws+0x2030 is
//!   the candidate), the `order` (the record's `8` field is the
//!   candidate), the scaling chain's table + spill operands, the
//!   memcpy-60B destination (the Setup ctx), the delta calls' scalar
//!   arguments, and the second R3Q's register variations (the mirror
//!   passes the same buffers). Each is flagged inline.

use crate::blockr3q::{BandStats, run_block_r3q};
use crate::quant::{DeltaState, QuantError, QuantState, R3Quantizer};
use crate::trukfix::{
    C_COMP0, C_COMP0XC, C_COMP8, C_N, TrukFixError, WB_COPY_OFF, WB_MIN_LEN, WS_BLOCK_COST_OFF,
    WS_CODE_OFF, WS_COST, WS_EXPORT_OFF, WS_MASK_OFF, WS_MAX_COST_OFF, WS_MODE_OFF, WS_PRED_OFF,
    asr32, find_best_predictor, rd32, wr32,
};
use crate::truklpc::tail_cost;

/// `C+0x21b8` — the variant-bit branch source (the bitsclr test at
/// 0x8800; TRUK_Fix tests 0x21bc instead).
pub const C_D21B8: usize = 0x21B8;
/// `C+0x21c8` — the DeltaWarmup gate (0x8994).
pub const C_D21C8: usize = 0x21C8;
/// `C+0x21c4` — the DeltaUpdate gate (0x89b8).
pub const C_D21C4: usize = 0x21C4;
/// The record base (`C+0x1b10`) and stride (`0xd4` = REC_WORDS·4).
pub const REC_BASE: usize = 0x1B10;
pub const REC_STRIDE: usize = 0xD4;
/// The record field offsets inside the band block (the (0xf4, 8, −1)
/// triple: +0x50/+0x54/+0x58 → C+0x1b60/64/68 for variant 0).
pub const REC_FIELD0: usize = 0x50;
/// The quantiser state word offset (the blockr3q contract: state at
/// out+0x26c8) — also the Phase-0 record destination triple.
pub const WS_STATE_OFF: usize = 0x26C8;
/// The export chain length (the 4× divsi3 results, ws+0x26d4..e0).
pub const WS_EXPORT_LEN: usize = 4;
/// The stats words the Phase-4 pre-call zeroing clears
/// (0x18/0x1c/0x20/0x24 — energy_or/sample_peak/scale_sum/overflow).
pub const WS_PRE_STATS_OFFS: [usize; 4] = [0x18, 0x1C, 0x20, 0x24];
/// The shift-echo words (ws+0x2784/88/8c ← the state triple).
pub const WS_SHIFT_ECHO_OFFS: [usize; 3] = [0x2784, 0x2788, 0x278C];

/// The vendor byte windows (the composer `C` + the ws/wb staging).
/// Split from [`R3FixArgs`] so the caller's ctx-derived state keeps an
/// independent lifetime (a single unified lifetime would tie the ws/wb
/// borrows to the ctx borrow and block the post-call copy-backs).
pub struct R3FixWindows<'a> {
    /// The composer `C` window (≥ the fields read).
    pub c: &'a [u8],
    /// The ws staging (≥ WS_LEN).
    pub ws: &'a mut [u8],
    /// The shared work buffer (≥ WB_MIN_LEN + 4·N).
    pub wb: &'a mut [u8],
}

/// One `axBlock_R3_FIX` invocation's inputs.
///
/// Two lifetime parameters: `'a` covers the call-scoped borrows, `'q`
/// the quantiser's table lifetime. Keeping them apart matters — the
/// unified `&'a mut R3Quantizer<'a>` shape is invariant, which would
/// tie the caller's ctx borrow (and with it the ws/wb windows) to the
/// table lifetime and block the post-call copy-backs.
pub struct R3FixArgs<'a, 'q> {
    /// The band index (the sample-row geometry).
    pub band: i32,
    /// The strategy variant (1 or 2 — the dispatch's r5).
    pub variant: i32,
    /// The caller-injected quantiser (the nu_dq/nu_q/nu_logTable
    /// tables — the repo rule: never committed). Shared: the
    /// quantiser carries no mutable state (the delta state and the
    /// run state are separate args), and the shared borrow keeps the
    /// covariance that lets the caller's owner struct stay freely
    /// mutably borrowed alongside.
    pub quant: &'a R3Quantizer<'q>,
    /// The delta state for the warm-up / update paths.
    pub delta: &'a mut DeltaState,
    /// The quantiser state (the vendor's Setup ctx; seeded from the
    /// ws+0x26c8 triple, mutated in place).
    pub state: &'a mut QuantState,
    /// The per-band block statistics (the blockr3q in-place accumulator).
    pub stats: &'a mut BandStats,
    /// The predictor order (the MAC tap count). ASSUMPTION: the
    /// record's `8` field (REC_FIELD0+4) is the vendor's source.
    pub order: usize,
    /// The coefficient window (≥ order words). ASSUMPTION: the template
    /// window (ws+0x2030) is the vendor's source.
    pub coef: &'a [i32],
    /// The materialised sample row (≥ N words; the vendor reads the
    /// C+0x60 row through the descriptor pointer with stride comp0·4).
    pub samples: &'a [i32],
    /// The code row window (the vendor's ws+0x1030; caller-mapped).
    pub codes: &'a mut [i32],
    /// The recon window (the vendor's wb+0x4f88; caller-mapped).
    pub recons: &'a mut [i32],
    /// The history window (the vendor's wb+0x4f78; order+N words).
    pub hist: &'a mut [i32],
}

/// One `axBlock_R3_FIX` run's observables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct R3FixReport {
    /// The chosen predictor (ws+0x10, clamped ≥ 1).
    pub mode: i32,
    /// Whether the C+0x21b8 variant bit took the delta path.
    pub delta_path: bool,
    /// The DeltaWarmup gate fired (C+0x21c8).
    pub warmup: bool,
    /// The DeltaUpdate gate fired (C+0x21c4).
    pub update: bool,
    /// ws+0x26cc after the scaling chain (the clear path).
    pub pred_scaled: i32,
    /// The 16 block costs (ws+0x2688 slots).
    pub block_costs: [i32; 16],
    /// The max block cost (ws+0x2684).
    pub max_cost: i32,
}

/// An `axBlock_R3_FIX` failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum R3FixError {
    /// A region is smaller than the contract needs.
    RegionTooSmall,
    /// The quantiser failed.
    Quant(QuantError),
    /// The predictor search failed.
    TrukFix(TrukFixError),
}

impl From<QuantError> for R3FixError {
    fn from(e: QuantError) -> Self {
        Self::Quant(e)
    }
}
impl From<TrukFixError> for R3FixError {
    fn from(e: TrukFixError) -> Self {
        Self::TrukFix(e)
    }
}

/// Mirror of `axBlock_R3_FIX` (0x8694) — see the module docs for the
/// phase recipe and the certainty layers.
#[allow(clippy::too_many_lines)]
pub fn ax_block_r3_fix(
    R3FixWindows { c, ws, wb }: R3FixWindows<'_>,
    args: R3FixArgs<'_, '_>,
) -> Result<R3FixReport, R3FixError> {
    let R3FixArgs {
        band,
        variant,
        quant,
        delta,
        state,
        stats,
        order,
        coef,
        samples,
        codes,
        recons,
        hist,
    } = args;
    if ws.len() < crate::process::WS_LEN {
        return Err(R3FixError::RegionTooSmall);
    }
    if wb.len() < WB_MIN_LEN {
        return Err(R3FixError::RegionTooSmall);
    }

    let comp0 = *c.get(C_COMP0).ok_or(R3FixError::RegionTooSmall)? as i32;
    let comp8 = rd32(c, C_COMP8)?;
    let comp0xc = rd32(c, C_COMP0XC)?;
    let n = rd32(c, C_N)?;

    // ---- Phase 0a: the record[variant] fields → ws+0x26c8/cc/d0 ----
    // (0x86ac-0x8708: rec = C + variant·0xd4; +0x1b60 → 0x26c8,
    // +0x1b64 → 0x26cc, +0x1b68 → 0x26d0.)
    let rec = REC_BASE
        .checked_add(variant as usize * REC_STRIDE)
        .ok_or(R3FixError::RegionTooSmall)?;
    let f0 = rd32(c, rec + REC_FIELD0)?;
    let f1 = rd32(c, rec + REC_FIELD0 + 4)?;
    let f2 = rd32(c, rec + REC_FIELD0 + 8)?;
    wr32(ws, WS_STATE_OFF, f0)?;
    wr32(ws, WS_STATE_OFF + 4, f1)?;
    wr32(ws, WS_STATE_OFF + 8, f2)?;
    // The state words seed the mirror's quantiser state.
    state.l = f0;
    state.scale = f1;

    // ---- Phase 0b: the 20-word copy → wb+0x4f38 ----
    // (0x86f8-0x874c: source = C + variant·4 + comp0xc·4 + 0x10 −
    // comp0·0x50, stride comp0·4 words — the TRUK_Fix 92d0-9308 loop
    // with `variant` in place of `band`.)
    let copy_base = variant as isize * 4 + comp0xc as isize * 4 + 0x10 - comp0 as isize * 0x50;
    for k in 0..20usize {
        let off = copy_base + comp0 as isize * 4 * k as isize;
        let w = if off >= 0 { rd32(c, off as usize)? } else { 0 };
        wr32(wb, WB_COPY_OFF + 4 * k, w)?;
    }

    // ---- Phase 1: the predictor select (the TRUK_Fix 931c-933c
    // pattern) ----
    let sample_row = comp8 as isize * 4 + 0x10 + band as isize * 4;
    let stride_bytes = comp0 as isize * 4;
    let raw_mode = find_best_predictor(c, sample_row, stride_bytes, n, wb)?;
    let mode = if raw_mode == 0 { 1 } else { raw_mode };
    wr32(ws, WS_MODE_OFF, mode)?;

    // ---- Phase 3: the C+0x21b8 bit(variant) branch ----
    let bit = 1i32.wrapping_shl((variant as u32) & 31);
    let d21b8 = rd32(c, C_D21B8)?;
    let delta_path = (d21b8 & bit) != 0;
    let mut pred_scaled = rd32(ws, WS_PRED_OFF)?;
    let mut warmup = false;
    let mut update = false;

    // The R3Q run length (the caller's windows bound it).
    let n_usize = (n.max(0) as usize)
        .min(samples.len())
        .min(codes.len())
        .min(recons.len())
        .min(hist.len().saturating_sub(order));
    let hist_len = hist.len().min(order + n_usize);

    if delta_path {
        // SET → the delta path; the vendor SKIPS the first R3Q here
        // (0x8810 jumps straight to the tail).
        if rd32(c, C_D21C8)? != 0 {
            // DeltaWarmup (0x89a8). ASSUMPTION: the sample argument is
            // the row head (the vendor's r1 = the spilled row pointer).
            let head = if n_usize > 0 { samples[0] } else { 0 };
            let _ = quant.delta_warmup(delta, head);
            warmup = true;
        } else if rd32(c, C_D21C4)? != 0 {
            // DeltaUpdate (0x89c0). ASSUMPTION: ctx8 = the state scale
            // (the vendor's r2 = the ws state base region).
            delta.delta_update(state.scale);
            update = true;
        }
        // EXPERIMENT-26h stage 3 (ledger cont.6): DeltaState ==
        // QuantState — the vendor's delta ops write the quantiser
        // state (ws+0x26c8 = l/scale/ctx8) IN PLACE, so the phase-4
        // R3Q consumes the delta-op output. The mirror keeps them as
        // separate structs; sync the delta result into the state the
        // phase-4 R3Q reads. (f0: neither gate fires → no sync → the
        // state stays the record seed → the 480/480 match is safe.)
        if warmup || update {
            state.l = delta.d0;
            state.scale = delta.d1;
        }
    } else {
        // CLEAR → the 3-word record→state re-copy (0x8818-0x8830 —
        // the same record block, already landed in Phase 0a), then the
        // FIRST run_block_r3q (0x8864).
        run_block_r3q(
            quant,
            state,
            stats,
            &mut hist[..hist_len],
            coef,
            &samples[..n_usize],
            &mut codes[..n_usize],
            &mut recons[..n_usize],
            order,
            &mut [0i32; 2],
        );

        // ws+0x2038 |= 1<<variant (0x8884).
        let cur = rd32(ws, WS_MASK_OFF)?;
        wr32(ws, WS_MASK_OFF, cur | bit)?;

        // The clamp/shift table chain (0x8888-0x88cc):
        //   v = ws[0x26c8]; v &= ~1; v = max(v, 0); v = min(v, bound);
        //   idx = (v >> 5) & 0x7; shift = scale_sum + 3 − (v >> 8);
        //   ws[0x26cc] = table[idx] >> shift.
        // ASSUMPTION (flagged): the `bound`/`scale_sum` spills are the
        // caller's scale window and the record bound — the witness
        // pins them; the arithmetic shape is certain.
        let mut v = rd32(ws, WS_STATE_OFF)?;
        v &= !1;
        let bound = rd32(ws, WS_STATE_OFF + 4)?;
        let scale_sum = rd32(ws, 0x20)?; // ASSUMPTION: ws+0x20 (scale sum)
        v = v.max(0);
        v = v.min(bound);
        let idx = ((v as u32) >> 5) & 0x7;
        let shift = scale_sum.wrapping_add(3).wrapping_sub(asr32(v, 8));
        let table_val = quant_dq_at(quant, idx as usize);
        pred_scaled = asr32(table_val, shift);
        wr32(ws, WS_PRED_OFF, pred_scaled)?;

        // The shift echo (0x88d0-0x88e4): ws+0x2784/88/8c ← the state
        // triple.
        for (k, off) in WS_SHIFT_ECHO_OFFS.into_iter().enumerate() {
            let w = rd32(ws, WS_STATE_OFF + 4 * k)?;
            wr32(ws, off, w)?;
        }

        // The 4× divsi3 exports (0x88e8-0x8948): each divides a state
        // word by ws[0x26cc] → ws+0x26d4..e0. ASSUMPTION: the
        // numerators are the state cascade words.
        let denom = pred_scaled;
        for k in 0..WS_EXPORT_LEN {
            let num = rd32(ws, WS_STATE_OFF + 4 * k)?;
            let q = if denom != 0 {
                num.wrapping_div(denom)
            } else {
                0
            };
            wr32(ws, WS_EXPORT_OFF + 4 * k, q)?;
        }
        // The mpyi accumulator cascade (0x894c-0x8988): the exports
        // feed each other × ws[0x26cc].
        let mut accs = [0i32; WS_EXPORT_LEN];
        for (k, acc) in accs.iter_mut().enumerate() {
            *acc = rd32(ws, WS_EXPORT_OFF + 4 * k)?;
        }
        for k in (0..WS_EXPORT_LEN - 1).rev() {
            let next = accs[k + 1].wrapping_mul(pred_scaled);
            accs[k] = next;
        }
        for (k, acc) in accs.iter().enumerate() {
            wr32(ws, WS_EXPORT_OFF + 4 * k, *acc)?;
        }
    }

    // ---- Phase 4: the stats zeroing + the SECOND run_block_r3q ----
    // The vendor zeroes the out[0x18..0x24] words and the R3Q call
    // accumulates into them in place; the mirror's BandStats struct is
    // the same accumulator, so it resets alongside the byte words.
    for off in WS_PRE_STATS_OFFS {
        wr32(ws, off, 0)?;
    }
    *stats = BandStats::default();
    run_block_r3q(
        quant,
        state,
        stats,
        &mut hist[..hist_len],
        coef,
        &samples[..n_usize],
        &mut codes[..n_usize],
        &mut recons[..n_usize],
        order,
        &mut [0i32; 2],
    );
    wr32(ws, WS_COST, 0)?; // 0x89e4: ws+0x14 = 0 after the call

    // ---- Phase 5: the 16-block residual cost tail (verbatim the
    // TRUK_Fix 95e0-9714 tail over the code row) ----
    wr32(ws, WS_MAX_COST_OFF, 0)?;
    let mut remaining = n;
    let mut max_cost = 0i32;
    let mut res_index = 0usize;
    let mut block_costs = [0i32; 16];
    for (k, cost_slot) in block_costs.iter_mut().enumerate() {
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
        for j in 0..take_usize {
            // The code row: the caller-mapped window first, the ws
            // bytes beyond it (the vendor reads ws+0x1030+4·idx).
            let w = if res_index < codes.len() {
                codes[res_index]
            } else {
                rd32(ws, WS_CODE_OFF + 4 * res_index)?
            };
            res_index += 1;
            let _ = j;
            raw_or |= w as u32;
            sign_or |= (w ^ (w >> 31)) as u32;
        }
        let cost = if raw_or == 0 {
            0
        } else if sign_or == 0 {
            1
        } else {
            tail_cost(sign_or)
        };
        wr32(ws, slot, cost)?;
        *cost_slot = cost;
        if cost > max_cost {
            max_cost = cost;
            wr32(ws, WS_MAX_COST_OFF, max_cost)?;
        }
        remaining = remaining.wrapping_sub(take);
    }

    Ok(R3FixReport {
        mode,
        delta_path,
        warmup,
        update,
        pred_scaled,
        block_costs,
        max_cost,
    })
}

/// The quantiser's decision-level window at `idx` — the scaling
/// chain's table read through the injected dq arrays. ASSUMPTION
/// (point 28, still open): the vendor's scaling chain may read a
/// DIFFERENT rodata table (the 0x88a8 pointer load) — the dq window
/// is the mirror's best-evidenced source until that decode lands;
/// the neutral fallback keeps the chain total on an out-of-range idx.
fn quant_dq_at(quant: &R3Quantizer<'_>, idx: usize) -> i32 {
    quant.dq_at(idx).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quant::QuantTables;

    /// The small test tables (bits=2: levels = 2 → 3 entries).
    fn tables() -> QuantTables<'static> {
        static DQ: [i32; 3] = [-1, 1, 3];
        static INCR: [i16; 3] = [0, 1, 2];
        static LOG: [u32; 32] = [1u32 << 22; 32];
        QuantTables {
            dq: &DQ,
            incr: &INCR,
            log_table: &LOG,
        }
    }

    /// The region contracts reject the degenerate geometries.
    #[test]
    fn r3fix_rejects_small_regions() {
        let c = [0u8; 0x2A24];
        let mut ws = [0u8; 8];
        let mut wb = [0u8; 8];
        let t = tables();
        let quant = R3Quantizer::new(t, 2).expect("quant");
        let mut delta = DeltaState::default();
        let mut state = QuantState { l: 0, scale: 0 };
        let mut stats = BandStats::default();
        let mut samples = [0i32; 4];
        let coef = [0i32; 2];
        let mut codes = [0i32; 4];
        let mut recons = [0i32; 4];
        let mut hist = [0i32; 8];
        let err = ax_block_r3_fix(
            R3FixWindows {
                c: &c,
                ws: &mut ws,
                wb: &mut wb,
            },
            R3FixArgs {
                band: 0,
                variant: 1,
                quant: &quant,
                delta: &mut delta,
                state: &mut state,
                stats: &mut stats,
                order: 1,
                coef: &coef,
                samples: &mut samples,
                codes: &mut codes,
                recons: &mut recons,
                hist: &mut hist,
            },
        )
        .expect_err("small regions");
        assert_eq!(err, R3FixError::RegionTooSmall);
    }
}
