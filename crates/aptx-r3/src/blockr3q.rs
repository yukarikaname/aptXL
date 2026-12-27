//! Per-band DPCM quantisation loop — mirror of `AxBlockR3Q` (`0x7ee8`).
//!
//! The front-end core shared by the LPC and FIX strategies
//! (`axBlock_R3_LPC` / `axBlock_R3_FIX`): per sample it runs the predictor
//! MAC, the convergent round of the Q27 prediction, the residual, the R3
//! quantiser ([`crate::quant::R3Quantizer`]), the reconstruct + queue
//! write-back and the block scale statistics. Every rule below is
//! vendor-verified under qemu by `tools/validate_blockr3q` (see
//! `docs/ARCHITECTURE.md` §5.3).
//!
//! Hexagon / vendor semantics this mirror relies on:
//!
//! * `extractu(Rs, #A, #B)` as printed by the disassembler is
//!   `(Rs >> B) & ((1 << A) - 1)` — the first immediate is the *width*,
//!   the second the *shift* (pinned by three independent vendor data
//!   points: the round-argument packing, the convergent-round tie
//!   correction and the quantiser log-table index).
//! * `addasl(Rs, Rt, #u)` is `Rs + (Rt << u)` (qemu micro-test).
//! * Instructions sharing an execution group with a taken jump still
//!   execute (the jump commits at group end): the vendor's entry jump at
//!   `0x7f5c` does *not* skip the `0x7f60` overflow-accumulator zero and
//!   descriptor save, and the `0x7f24` skip branch does *not* skip the
//!   `0x7f30` ctx8 store. The mirror models that unconditional behaviour.
//! * The predictor output is Q27: the 64-bit round argument is
//!   `v = acc << 5`, so `q = convergent_round(v) = round(acc / 2^27)`
//!   (ties to even).
//! * The `0x80a4` `|=` reads `r2` *before* the same-group
//!   `extractu` write commits (same-packet old-value rule): `out[0x18]`
//!   accumulates the raw `xa`, while `out[0x14]` accumulates the
//!   post-`extractu` value.
//! * The vendor's "absolute value" for the statistics is
//!   `xa = d ^ (d >> 31)` — off by one for negative `d` (`~d`, not
//!   `|d|`). Reproduced exactly.

use crate::quant::{QuantState, R3Quantizer, convergent_round};

/// Per-band block statistics — the `AxBlockR3Q` out-struct accumulators
/// (offsets from the band's out base).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BandStats {
    /// `out[0x14]`: Σ `((d ^ (d >> 31)) >> 5) & 0x3ff_ffff` with
    /// `d = (sample >> 1) − (recon >> 1)` (post-`extractu` value).
    pub energy: i32,
    /// `out[0x18]`: OR of the raw `d ^ (d >> 31)` values (the same-group
    /// read precedes the `extractu` commit).
    pub energy_or: i32,
    /// `out[0x1c]`: OR of `|sample|`.
    pub sample_peak: i32,
    /// `out[0x20]`: Σ of the post-Run quantiser scale.
    pub scale_sum: i32,
    /// `out[0x24]`: `(r20 > 0x3ff_ffff)` — the vendor's block-overflow
    /// flag. `r20` only ever OR-s `{0, 1, 0xffff_ffff}` (the convergent
    /// round's exit `r2`), so signed this never exceeds the threshold
    /// and the flag is effectively always 0 — reproduced faithfully.
    pub overflow: i32,
}

/// Run one block, mirroring `AxBlockR3Q`.
///
/// # Buffer contracts
///
/// * `hist` holds `order + samples.len()` words: `hist[0..order]` is the
///   initial reconstruction history; the window for sample `i` is
///   `hist[i..i + order]` (oldest first) and the reconstruction for
///   sample `i` is written to `hist[order + i]`.
/// * `coef` holds at least `order` words; tap `k` of the MAC reads
///   `coef[order - 1 - k]` — the coefficient window descends and is
///   fixed for the whole block (verified by `tools/validate_blockr3q`
///   with a period-6 coefficient pattern).
/// * `codes` / `recons` need `samples.len()` words.
/// * `scratch` (the vendor's `elem + 8k + 0xa4` pair) is zeroed at entry
///   by the vendor and ends as the running max of `|residual|` /
///   `|sample|`. It is write-only state — nothing in the live path
///   consumes it — but it is part of the observed vendor behaviour.
///
/// `stats` accumulates in place (the vendor's caller zeroes it before
/// the call); `state` is the quantiser state at `out+0x26c8`. The vendor
/// also stores the band descriptor's `ctx8` field (`PBUF[3]`) to
/// `out+0x26d0` unconditionally on both paths — the caller mirrors that
/// one-word store.
// The argument count mirrors the vendor's register-passed interface
// (band descriptor, history, coefficients, queues, scratch).
#[allow(clippy::too_many_arguments)]
pub fn run_block_r3q(
    quant: &R3Quantizer,
    state: &mut QuantState,
    stats: &mut BandStats,
    hist: &mut [i32],
    coef: &[i32],
    samples: &[i32],
    codes: &mut [i32],
    recons: &mut [i32],
    order: usize,
    scratch: &mut [i32; 2],
) {
    // Unconditional entry writes: the scratch pair and the overflow
    // accumulator are zeroed (0x7f08/0x7f10 and the 0x7f60 group).
    scratch[0] = 0;
    scratch[1] = 0;
    // r20 — the overflow accumulator — starts at 0 on every call.
    let mut r20: u32 = 0;

    let count = samples.len();
    if count == 0 {
        // 0x7f24 skip path: only out[0x24] is written.
        stats.overflow = 0;
        return;
    }

    for i in 0..count {
        // 1. Predictor MAC (64-bit): tap k multiplies the history window
        //    word hist[i+k] with coef[order-1-k]. order == 0 bypasses to
        //    acc = 0 (0x7f84 gate).
        let mut acc: i64 = 0;
        for k in 0..order {
            acc += (hist[i + k] as i64) * (coef[order - 1 - k] as i64);
        }

        // 2. Q27 convergent round: v = acc << 5 (64-bit), q = CR(v).
        let v = acc.wrapping_shl(5);
        let q = convergent_round(v);

        // 3. Overflow accumulator takes the CR exit r2: bit 32 of v, or
        //    0xffff_ffff on an exact tie with an even integer part (the
        //    tie-correction addend's low half).
        r20 |= cr_exit_r2(v);

        let sample = samples[i];
        let abs_sample = sample.wrapping_abs();
        let residual = sample.wrapping_sub(q);
        let abs_res = residual.wrapping_abs();

        // 4. Scratch max-tracking (write-only): scratch[1] tracks
        //    |sample| (0x8034/0x8048, before the Run call), scratch[0]
        //    tracks |residual| (0x803c/0x8058 — the vendor reads the
        //    pre-Run r5/p0 there).
        if abs_sample > scratch[1] {
            scratch[1] = abs_sample;
        }
        let mut res = residual;
        let code = quant.run(state, &mut res);
        if abs_res > scratch[0] {
            scratch[0] = abs_res;
        }

        // 5. Reconstruct (saturating) and queue: code -> out+0x1030,
        //    recon -> out+0x30 and the history write-back.
        let recon = q.saturating_add(res);
        codes[i] = code;
        recons[i] = recon;
        hist[order + i] = recon;

        // 6. Scale statistics.
        stats.sample_peak |= abs_sample;
        stats.scale_sum = stats.scale_sum.wrapping_add(state.scale);
        let d = (sample >> 1).wrapping_sub(recon >> 1);
        let xa = d ^ (d >> 31);
        stats.energy_or |= xa;
        stats.energy = stats.energy.wrapping_add((xa >> 5) & 0x3ff_ffff);
    }

    // 0x80c0: signed compare against 0x3ff_ffff.
    stats.overflow = if (r20 as i32) > 0x3ff_ffff { 1 } else { 0 };
}

/// The convergent round's exit `r2` — what `AxBlockR3Q` OR-s into its
/// overflow accumulator (`0x8010`). Non-tie: bit 32 of `v`. Exact tie
/// (`ct0(v) == 31`): the tie-correction addend's low half —
/// `0xffff_ffff` when bit 32 is 0 (the vendor then decrements q), else 0.
fn cr_exit_r2(v: i64) -> u32 {
    if v.trailing_zeros() == 31 {
        if (v >> 32) & 1 == 0 { u32::MAX } else { 0 }
    } else {
        ((v >> 32) & 1) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quant::QuantTables;

    /// Small synthetic B=2 quantiser tables (mirror the probe's).
    const DQ2: [i32; 3] = [-16_777_216, 16_777_216, 50_331_648];
    const INCR2: [i16; 3] = [0, 5, -3];
    const fn log2() -> [u32; 32] {
        let mut t = [0u32; 32];
        let mut i = 0;
        while i < 32 {
            t[i] = (1u32 << 22) + (i as u32) * 0x10000;
            i += 1;
        }
        t
    }
    const LOG2: [u32; 32] = log2();

    fn quant2() -> R3Quantizer<'static> {
        R3Quantizer::new(
            QuantTables {
                dq: &DQ2,
                incr: &INCR2,
                log_table: &LOG2,
            },
            2,
        )
        .expect("valid")
    }

    #[test]
    fn zero_count_writes_only_overflow() {
        let q = quant2();
        let mut state = QuantState {
            l: 0,
            scale: 1 << 20,
        };
        let mut stats = BandStats {
            energy: 7,
            ..Default::default()
        };
        let mut hist = [0i32; 3];
        let mut scratch = [9, 9];
        let mut codes = [0i32; 1];
        let mut recons = [0i32; 1];
        run_block_r3q(
            &q,
            &mut state,
            &mut stats,
            &mut hist,
            &[1],
            &[],
            &mut codes,
            &mut recons,
            3,
            &mut scratch,
        );
        assert_eq!(stats.overflow, 0);
        // Untouched accumulators survive the skip path.
        assert_eq!(stats.energy, 7);
        // Scratch is still zeroed at entry.
        assert_eq!(scratch, [0, 0]);
        assert_eq!(
            state,
            QuantState {
                l: 0,
                scale: 1 << 20
            }
        );
    }

    #[test]
    fn order_zero_bypasses_the_mac() {
        let q = quant2();
        let mut state = QuantState {
            l: 0,
            scale: 1 << 20,
        };
        let mut stats = BandStats::default();
        // history words would corrupt the prediction if read.
        let mut hist = [0x7fff_ffffi32; 4];
        let coef = [0x7fff_ffffi32; 1];
        let samples = [4096i32];
        let mut codes = [0i32; 1];
        let mut recons = [0i32; 1];
        let mut scratch = [0i32; 2];
        run_block_r3q(
            &q,
            &mut state,
            &mut stats,
            &mut hist,
            &coef,
            &samples,
            &mut codes,
            &mut recons,
            0,
            &mut scratch,
        );
        // acc = 0 -> q = 0 -> residual = sample; the B=2 quantiser maps
        // 4096 to code 0 with recon 2^25 (the vendor's B=2 behaviour).
        assert_eq!(codes, [0]);
        assert_eq!(recons, [33_554_432]);
        assert_eq!(hist[0], 33_554_432);
        assert_eq!(scratch, [4096, 4096]);
    }

    #[test]
    fn coefficient_window_descends() {
        let q = quant2();
        let mut state = QuantState {
            l: 0,
            scale: 1 << 20,
        };
        let mut stats = BandStats::default();
        // order = 2, history [1, 0], coef [c0, c1]: tap 0 reads coef[1],
        // tap 1 reads coef[0]. acc = 1*c1 + 0*c0 = c1.
        let mut hist = [1i32, 0, 0, 0];
        let coef = [123i32, 7];
        let samples = [0i32];
        let mut codes = [0i32; 1];
        let mut recons = [0i32; 1];
        let mut scratch = [0i32; 2];
        run_block_r3q(
            &q,
            &mut state,
            &mut stats,
            &mut hist,
            &coef,
            &samples,
            &mut codes,
            &mut recons,
            2,
            &mut scratch,
        );
        // acc = 7 -> q = round(7 / 2^27) = 0 -> residual = 0.
        assert_eq!(codes[0], 0);
        // The window descends: swapping the coefficients would give
        // acc = 123 — still q = 0, so assert via a larger history value.
        let mut hist2 = [1 << 24i32, 0, 0, 0];
        let mut state2 = QuantState {
            l: 0,
            scale: 1 << 20,
        };
        let mut codes2 = [0i32; 1];
        let mut recons2 = [0i32; 1];
        let mut scratch2 = [0i32; 2];
        let mut stats2 = BandStats::default();
        run_block_r3q(
            &q,
            &mut state2,
            &mut stats2,
            &mut hist2,
            &[1 << 20, 1 << 24],
            &samples,
            &mut codes2,
            &mut recons2,
            2,
            &mut scratch2,
        );
        // tap 0: 2^24 * coef[1] = 2^24 * 2^24 = 2^48; tap 1: 0.
        // q = round(2^48 / 2^27) = 2^21 = 2097152.
        // residual = 0 - 2097152 = -2097152.
        assert_ne!(codes2[0], 0, "q must be nonzero for the descended coef");
        let _ = recons2;
    }

    #[test]
    fn cr_exit_r2_tie_and_nontie() {
        // Non-tie: bit 32 of v (arithmetic shift).
        assert_eq!(cr_exit_r2(0), 0);
        assert_eq!(cr_exit_r2(1i64 << 32), 1);
        assert_eq!(cr_exit_r2(-(1i64 << 32)), 1);
        assert_eq!(cr_exit_r2(-(1i64 << 33)), 0);
        // Exact tie (ct0 == 31): bit 32 == 0 -> 0xffff_ffff (q decremented).
        assert_eq!(cr_exit_r2(1i64 << 31), u32::MAX);
        // bit 32 == 1 -> 0.
        assert_eq!(cr_exit_r2(3i64 << 31), 0);
    }
}
#[cfg(test)]
mod vendor_cmp {
    use super::*;
    use crate::quant::QuantTables;

    /// Synthetic B=2 quantiser tables (mirror the probe).
    const DQ2: [i32; 3] = [-16777216, 16777216, 50331648];
    const INCR2: [i16; 3] = [0, 5, -3];
    const fn log2() -> [u32; 32] {
        let mut t = [0u32; 32];
        let mut i = 0;
        while i < 32 {
            t[i] = (1u32 << 22) + (i as u32) * 0x10000;
            i += 1;
        }
        t
    }
    const LOG2: [u32; 32] = log2();

    fn quant2() -> R3Quantizer<'static> {
        R3Quantizer::new(
            QuantTables {
                dq: &DQ2,
                incr: &INCR2,
                log_table: &LOG2,
            },
            2,
        )
        .expect("valid")
    }

    #[test]
    fn vendor_blockr3q_matches() {
        // Generated by `blockr3q_probe.py emit <so>`: vendor
        // outputs observed under qemu for the fixtures below
        // (B=2 tables, scale0 = 2^20). hist = initial history
        // words; coef = the coefficient window (tap k reads
        // coef[order-1-k]).
        // == base: order=3 N=4 L0=0 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [256i32, 65536i32, 16777216i32, 0i32, 0i32, 0i32, 0i32];
            let coef = [1i32, 1i32, 1i32];
            let samples = [4096i32, -4096i32, 8192i32, -2048i32];
            let mut codes = [0i32; 4];
            let mut recons = [0i32; 4];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                3,
                &mut scratch,
            );
            assert_eq!(codes, [0, -2, 1, -2]);
            assert_eq!(recons, [33554432, -96, 96, -96]);
            assert_eq!(stats.energy, 524441);
            assert_eq!(stats.energy_or, 16777215);
            assert_eq!(stats.sample_peak, 14336);
            assert_eq!(stats.scale_sum, 4);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 0);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [8192, 8192]);
        }
        // == n1: order=3 N=1 L0=0 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [256i32, 65536i32, 16777216i32, 0i32];
            let coef = [1i32, 1i32, 1i32];
            let samples = [4096i32];
            let mut codes = [0i32; 1];
            let mut recons = [0i32; 1];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                3,
                &mut scratch,
            );
            assert_eq!(codes, [0]);
            assert_eq!(recons, [33554432]);
            assert_eq!(stats.energy, 524223);
            assert_eq!(stats.energy_or, 16775167);
            assert_eq!(stats.sample_peak, 4096);
            assert_eq!(stats.scale_sum, 1);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 5);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [4096, 4096]);
        }
        // == q3: order=3 N=1 L0=100 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 100,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [134217728i32, 134217728i32, 134217728i32, 0i32];
            let coef = [1i32, 1i32, 1i32];
            let samples = [4096i32];
            let mut codes = [0i32; 1];
            let mut recons = [0i32; 1];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                3,
                &mut scratch,
            );
            assert_eq!(codes, [0]);
            assert_eq!(recons, [33554435]);
            assert_eq!(stats.energy, 524224);
            assert_eq!(stats.energy_or, 16775168);
            assert_eq!(stats.sample_peak, 4096);
            assert_eq!(stats.scale_sum, 1);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 105);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [4093, 4096]);
        }
        // == order0: order=0 N=4 L0=0 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [0i32, 0i32, 0i32, 0i32];
            let coef = [0i32];
            let samples = [4096i32, -4096i32, 8192i32, -2048i32];
            let mut codes = [0i32; 4];
            let mut recons = [0i32; 4];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                0,
                &mut scratch,
            );
            assert_eq!(codes, [0, -2, 1, -2]);
            assert_eq!(recons, [33554432, -96, 96, -96]);
            assert_eq!(stats.energy, 524441);
            assert_eq!(stats.energy_or, 16777215);
            assert_eq!(stats.sample_peak, 14336);
            assert_eq!(stats.scale_sum, 4);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 0);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [8192, 8192]);
        }
        // == order1: order=1 N=4 L0=0 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [16i32, 0i32, 0i32, 0i32, 0i32];
            let coef = [1i32];
            let samples = [4096i32, -4096i32, 8192i32, -2048i32];
            let mut codes = [0i32; 4];
            let mut recons = [0i32; 4];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                1,
                &mut scratch,
            );
            assert_eq!(codes, [0, -2, 1, -2]);
            assert_eq!(recons, [33554432, -96, 96, -96]);
            assert_eq!(stats.energy, 524441);
            assert_eq!(stats.energy_or, 16777215);
            assert_eq!(stats.sample_peak, 14336);
            assert_eq!(stats.scale_sum, 4);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 0);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [8192, 8192]);
        }
        // == order2: order=2 N=4 L0=0 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [16i32, 256i32, 0i32, 0i32, 0i32, 0i32];
            let coef = [1i32, 1i32];
            let samples = [4096i32, -4096i32, 8192i32, -2048i32];
            let mut codes = [0i32; 4];
            let mut recons = [0i32; 4];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                2,
                &mut scratch,
            );
            assert_eq!(codes, [0, -2, 1, -2]);
            assert_eq!(recons, [33554432, -96, 96, -96]);
            assert_eq!(stats.energy, 524441);
            assert_eq!(stats.energy_or, 16777215);
            assert_eq!(stats.sample_peak, 14336);
            assert_eq!(stats.scale_sum, 4);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 0);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [8192, 8192]);
        }
        // == order4: order=4 N=4 L0=0 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [16i32, 256i32, 4096i32, 65536i32, 0i32, 0i32, 0i32, 0i32];
            let coef = [1i32, 1i32, 1i32, 1i32];
            let samples = [4096i32, -4096i32, 8192i32, -2048i32];
            let mut codes = [0i32; 4];
            let mut recons = [0i32; 4];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                4,
                &mut scratch,
            );
            assert_eq!(codes, [0, -2, 1, -2]);
            assert_eq!(recons, [33554432, -96, 96, -96]);
            assert_eq!(stats.energy, 524441);
            assert_eq!(stats.energy_or, 16777215);
            assert_eq!(stats.sample_peak, 14336);
            assert_eq!(stats.scale_sum, 4);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 0);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [8192, 8192]);
        }
        // == bpat: order=3 N=4 L0=0 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [256i32, 65536i32, 16777216i32, 0i32, 0i32, 0i32, 0i32];
            let coef = [256i32, 4096i32, 65536i32];
            let samples = [4096i32, -4096i32, 8192i32, -2048i32];
            let mut codes = [0i32; 4];
            let mut recons = [0i32; 4];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                3,
                &mut scratch,
            );
            assert_eq!(codes, [0, -2, -2, -2]);
            assert_eq!(recons, [33554466, 512, 9120, 16288]);
            assert_eq!(stats.energy, 524595);
            assert_eq!(stats.energy_or, 16776191);
            assert_eq!(stats.sample_peak, 14336);
            assert_eq!(stats.scale_sum, 4);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 0);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [18432, 8192]);
        }
        // == l100: order=3 N=4 L0=100 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 100,
                scale: 1 << 20,
            };
            let mut stats = BandStats::default();
            let mut hist = [256i32, 65536i32, 16777216i32, 0i32, 0i32, 0i32, 0i32];
            let coef = [1i32, 1i32, 1i32];
            let samples = [4096i32, -4096i32, 8192i32, -2048i32];
            let mut codes = [0i32; 4];
            let mut recons = [0i32; 4];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                3,
                &mut scratch,
            );
            assert_eq!(codes, [0, -2, 1, -2]);
            assert_eq!(recons, [33554432, -96, 96, -96]);
            assert_eq!(stats.energy, 524441);
            assert_eq!(stats.energy_or, 16777215);
            assert_eq!(stats.sample_peak, 14336);
            assert_eq!(stats.scale_sum, 4);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 96);
            assert_eq!(state.scale, 1);
            assert_eq!(scratch, [8192, 8192]);
        }
        // == n0: order=3 N=0 L0=0 ==
        {
            let q = quant2();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut stats = BandStats {
                energy: 0x1234,
                ..Default::default()
            };
            let mut hist = [256i32, 65536i32, 16777216i32];
            let coef = [1i32, 1i32, 1i32];
            let samples: [i32; 0] = [];
            let mut codes = [0i32; 0];
            let mut recons = [0i32; 0];
            let mut scratch = [0i32; 2];
            run_block_r3q(
                &q,
                &mut state,
                &mut stats,
                &mut hist,
                &coef,
                &samples,
                &mut codes,
                &mut recons,
                3,
                &mut scratch,
            );
            assert_eq!(codes, []);
            assert_eq!(recons, []);
            // skip path: accumulators untouched, overflow 0
            assert_eq!(stats.energy, 0x1234);
            assert_eq!(stats.energy_or, 0);
            assert_eq!(stats.sample_peak, 0);
            assert_eq!(stats.scale_sum, 0);
            assert_eq!(stats.overflow, 0);
            assert_eq!(state.l, 0);
            assert_eq!(state.scale, 1048576);
            assert_eq!(scratch, [0, 0]);
        }
    }
}
