//! Mirror of `AxCompressorRun` (`0xc734`) — the encoder's per-frame
//! engine and **input front door**: it pumps `PCM<<6` words from the
//! input ring into the CWBuf, advances the pump counters, and triggers
//! the quantize [`crate::process::compressor_process`] when enough has
//! accumulated.
//!
//! # Decoded structure (rounds 16a)
//!
//! ```text
//! entry:  r16 = composer C, r17 = io struct (state+0xc)
//!   [C+0x29c0] = 2                       (breadcrumb: ComprRun ran)
//!   mode = [C+0x12a5]; if (mode & ~1) != 0x10 → the 8-band CMFB path
//!                                            (0xc800, NOT mirrored)
//! GRice/Lossless path (the oracle's route):
//!   avail = io[8] − io[4]                (ring bytes pending)
//!   n     = min(cap − pend, avail & ~7)  (cap = [C+0x29c8],
//!                                         pend = [C+0x29e4])
//!   if n > 0:
//!     pump loop (n iterations):
//!       dst = C+0x10 + pend·comp0·4 + comp8·4 (+ i·comp0·4)
//!       src = io[0] + io[4] + (loop offset)
//!       *dst = (*src) << 6               (PCM << 6 into the CWBuf)
//!     io[4]  += io[0x18]·n               (cursor advance; step = io[0x18])
//!     [C+0x29f0] -= n                    (budget)
//!     pend   += n
//! Process trigger (0xc864):
//!   r = min([C+0x29dc] − [C+0x29e0], cap)
//!   if r <= pend+n → call AxCompressorProcess(C)
//!   [C+0x29e0] += [C+0x29e8]
//! ```
//!
//! # The copy addressing is NOT statically decodable
//!
//! The pump loop body (0xc7a4–0xc7d0) uses `loop0` hardware-loop
//! semantics, an `insert(r3,#2,#0)` bit-field op, `addasl`, and heavy
//! register reuse across the loop boundary; the per-iteration source /
//! destination offsets do not resolve cleanly from static analysis, and
//! the captured pump witness (`dest60`) is POST-RUN — the quantizer's
//! in-place write-back has already overwritten the pumped PCM with the
//! code matrix (round 15w), so the witness cannot validate the pump's
//! output addressing either.
//!
//! This module therefore mirrors the **reliably-decoded engine** (mode
//! split, the `n` computation, the counter updates, the Process trigger)
//! and expresses the copy as an explicit strided `PCM<<6` transfer whose
//! word offsets are caller-supplied (`src_word`, `dst_word`, `stride`).
//! Pinning those three offsets to the vendor's exact addressing needs a
//! watchpoint on the CWBuf during the pump (before the quantizer's
//! in-place overwrite) — the instrumentation is documented in
//! `tools/qemu-oracle/README.md`. Until then the offsets are parameters,
//! not guesses.

/// The `n` word count the pump moves this frame (round 16a decode).
///
/// `n = min(cap − pend, (io_avail − io_cursor) & ~7)`, clamped at 0.
/// `cap` = `[C+0x29c8]`, `pend` = `[C+0x29e4]`; the oracle's c=8 config
/// is cap-bound (`n = 8 = N`).
pub fn pump_word_count(cap: i32, pend: i32, io_avail: i32, io_cursor: i32) -> i32 {
    let avail = io_avail.wrapping_sub(io_cursor) & !7;
    let room = cap.wrapping_sub(pend);
    if room < avail {
        if room > 0 { room } else { 0 }
    } else if avail > 0 {
        avail
    } else {
        0
    }
}

/// The GRice/Lossless path selector (round 16a): the pump takes the
/// CMFB/8-band route only when the mode byte's low bit is clear AND the
/// result is not 0x10.
pub fn is_grice_path(mode_byte: u8) -> bool {
    (mode_byte & !1) == 0x10
}

/// The Process-trigger gate (0xc864 decode): the quantize Process runs
/// when `min(d29dc − d29e0, cap) <= pend_after`, where `pend_after` is
/// the pend updated by this frame's pump.
pub fn process_triggers(d29dc: i32, d29e0: i32, cap: i32, pend_after: i32) -> bool {
    let diff = d29dc.wrapping_sub(d29e0);
    let r = if diff < cap { diff } else { cap };
    // 0xc88c: `if (min(diff,cap) >gts pend_after) jump skip` — Process
    // runs when NOT(min > pend), i.e. min <= pend.
    r <= pend_after
}

/// One pump frame's counter deltas (round 16a decode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PumpCounters {
    /// `io[4] += io_step · n` — the ring cursor advance.
    pub cursor_delta: i32,
    /// `[C+0x29f0] -= n` — the budget decrement.
    pub budget_delta: i32,
    /// `pend += n`.
    pub pend_delta: i32,
}

/// The counter updates the pump applies after moving `n` words.
pub fn pump_counters(n: i32, io_step: i32) -> PumpCounters {
    PumpCounters {
        cursor_delta: io_step.wrapping_mul(n),
        budget_delta: n.wrapping_neg(),
        pend_delta: n,
    }
}

/// The `PCM<<6` copy the pump loop performs — the input front door's
/// data movement. `n` consecutive PCM words move from
/// `ring[src_word ..]` into the CWBuf at `dst_word`, each shifted left
/// by 6 (the PCM<<6 scaling), landing `stride` words apart
/// (`cwbuf[dst_word + i·stride] = ring[src_word + i] << 6`).
///
/// The source is CONSECUTIVE (the ring is the linear PCM sample stream);
/// the destination stride is the CWBuf's band-interleave scale (the
/// vendor's `comp0`-driven scatter). The word offsets and stride are
/// CALLER-SUPPLIED (see the module docs: the vendor's exact addressing
/// is not statically decodable and needs a pump-time CWBuf watchpoint to
/// pin). The `<<6` transform and the consecutive-source / strided-dest
/// copy contract are decode-pinned.
pub fn pump_copy(
    ring: &[i32],
    src_word: usize,
    cwbuf: &mut [i32],
    dst_word: usize,
    stride: usize,
    n: usize,
) -> Result<(), PumpCopyError> {
    for i in 0..n {
        let s = src_word.checked_add(i).ok_or(PumpCopyError)?;
        let d = dst_word
            .checked_add(i.wrapping_mul(stride))
            .ok_or(PumpCopyError)?;
        let sample = *ring.get(s).ok_or(PumpCopyError)?;
        let dst = cwbuf.get_mut(d).ok_or(PumpCopyError)?;
        *dst = sample.wrapping_shl(6);
    }
    Ok(())
}

/// A pump copy ran past a buffer bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PumpCopyError;

#[cfg(test)]
mod tests {
    use super::*;

    /// The oracle c=8 witness: cap = 8, pend = 0, a large available
    /// window → n = 8 (cap-bound, = N).
    #[test]
    fn pump_count_cap_bound() {
        // io_avail − io_cursor = 0x60000 − 0x40 = 0x5ffc0; &~7 = 0x5ffc0.
        // min(cap−pend = 8, 0x5ffc0) = 8.
        assert_eq!(pump_word_count(8, 0, 0x60000, 0x40), 8);
    }

    /// pend-bound: cap − pend < available → n = cap − pend.
    #[test]
    fn pump_count_pend_bound() {
        assert_eq!(pump_word_count(8, 6, 0x60000, 0x40), 2);
    }

    /// available-bound: a tiny ring window → n = avail & ~7.
    #[test]
    fn pump_count_avail_bound() {
        // avail = 0x40 − 0x0 = 0x40; &~7 = 0x40 = 64; cap−pend = 8 → 8.
        // Make cap large so avail binds:
        assert_eq!(pump_word_count(100, 0, 0x40, 0x0), 64);
        // avail = 0x13 & ~7 = 0x10 = 16; cap−pend = 100 → 16.
        assert_eq!(pump_word_count(100, 0, 0x53, 0x40), 16);
    }

    /// Full / negative room clamps to 0.
    #[test]
    fn pump_count_clamps() {
        assert_eq!(pump_word_count(8, 8, 0x60000, 0x40), 0); // pend == cap
        assert_eq!(pump_word_count(8, 12, 0x60000, 0x40), 0); // pend > cap
        assert_eq!(pump_word_count(8, 0, 0x40, 0x40), 0); // empty ring
    }

    /// The GRice path selector: mode 0x10/0x11 → GRice; others → CMFB.
    #[test]
    fn grice_path_selector() {
        assert!(is_grice_path(0x10));
        assert!(is_grice_path(0x11)); // & ~1 == 0x10
        assert!(!is_grice_path(0x06));
        assert!(!is_grice_path(0x07));
        assert!(!is_grice_path(0x00));
    }

    /// The Process trigger: runs when min(d29dc−d29e0, cap) <= pend_after.
    #[test]
    fn process_trigger_gate() {
        // min(0x29dc−0x29e0, cap): diff = 100−0 = 100, cap = 8 → r = 8.
        // pend_after = 8 → 8 <= 8 → trigger.
        assert!(process_triggers(100, 0, 8, 8));
        // pend_after = 7 → 8 <= 7 false → no trigger.
        assert!(!process_triggers(100, 0, 8, 7));
        // diff-bound: d29dc−d29e0 = 4 < cap 8 → r = 4; pend_after 4 → trigger.
        assert!(process_triggers(4, 0, 8, 4));
        assert!(!process_triggers(4, 0, 8, 3));
    }

    /// The counter deltas: cursor += step·n, budget −= n, pend += n.
    #[test]
    fn counter_deltas() {
        let c = pump_counters(8, 0x780);
        assert_eq!(c.cursor_delta, 8 * 0x780);
        assert_eq!(c.budget_delta, -8);
        assert_eq!(c.pend_delta, 8);
    }

    /// The strided PCM<<6 copy contract: n words move ring→cwbuf, each
    /// <<6, advancing by stride.
    #[test]
    fn pump_copy_contract() {
        // Ring: a ramp of PCM halfword-patterns (i·0x61) as words.
        let ring = [
            0x00, 0x61, 0xc2, 0x123, 0x184, 0x1e5, 0x246, 0x2a7, 0x308, 0x369, 0x3ca, 0x42b, 0x48c,
            0x4ed, 0x54e, 0x5af,
        ];
        let mut cwbuf = [0i32; 16];
        // Copy 8 words from ring[2..], stride 1, to cwbuf[4..].
        pump_copy(&ring, 2, &mut cwbuf, 4, 1, 8).expect("copy ok");
        for i in 0..8 {
            assert_eq!(cwbuf[4 + i], ring[2 + i] << 6, "word {i}");
        }
        // Untouched regions stay zero.
        assert_eq!(cwbuf[0], 0);
        assert_eq!(cwbuf[3], 0);
        assert_eq!(cwbuf[12], 0);
    }

    /// A strided copy (stride > 1) lands each word at the right slot.
    #[test]
    fn pump_copy_strided() {
        let ring = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let mut cwbuf = [0i32; 32];
        // 4 words, stride 2, from ring[0..], to cwbuf[0..].
        pump_copy(&ring, 0, &mut cwbuf, 0, 2, 4).expect("copy ok");
        assert_eq!(cwbuf[0], 0 << 6);
        assert_eq!(cwbuf[2], 1 << 6);
        assert_eq!(cwbuf[4], 2 << 6);
        assert_eq!(cwbuf[6], 3 << 6);
        assert_eq!(cwbuf[1], 0, "odd slots untouched");
        assert_eq!(cwbuf[7], 0);
    }

    /// An out-of-bounds copy is an error, not a panic.
    #[test]
    fn pump_copy_bounds() {
        let ring = [1i32; 4];
        let mut cwbuf = [0i32; 4];
        assert!(pump_copy(&ring, 2, &mut cwbuf, 0, 1, 4).is_err()); // ring OOB
        assert!(pump_copy(&ring, 0, &mut cwbuf, 2, 1, 4).is_err()); // cwbuf OOB
    }
}
