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
//! # The copy addressing — WITNESS-PINNED (round 18)
//!
//! The round-18 pump witness (`.scratch/pump_witness.log` — the probe
//! at the `0xc890` Process-call site: POST-pump, PRE-quantize, so the
//! round-15w in-place write-back has not run yet) pins the loop body
//! (0xc7a4–0xc7d0) exactly:
//!
//! ```text
//! dst_i = C+0x10 + comp8·4 + pend·byte0·4 + i·(byte0·4)   [bytes]
//! src_i = io[0] + io[4] + i·r18                            [bytes]
//! r18   = (io_step & ~3) | ((comp8·4 + pend·byte0·4) & 3)  [the insert's
//!         low bits are always 0 — both terms are ·4 → r18 = io_step & ~3]
//! *dst_i = (*src_i) << 6
//! ```
//!
//! with `comp8 = [C+8]`, `byte0 = memub(C+0)`, `pend = [C+0x29e4]`
//! (pre-pump), `io_step = io[0x18]`, `io[4]` = the ring cursor (BYTES,
//! advanced `io_step·n` after the loop — the witness shows 0 → 0x40).
//! The witness reproduces byte-exact: frame 0 (io[0] = 0x52000,
//! pend = 0, comp8 = 0x14, byte0 = 1) → `dst = cwbuf[20..28]` =
//! `C+0x60..C+0x7C` = the driver's planted PCM (`hw[k] = (k·0x61) &
//! 0xFFFF`) shifted <<6 at an 8-byte SOURCE stride (2 words — the
//! consecutive-source reading was refuted) and a 4-byte DEST stride.
//!
//! The same-packet old-value rule resolves the loop-body ordering: the
//! `r5 += r18` / `r3 += r4` writes are NOT `.new` when the read/store
//! consume `r5`/`r3` → the first iteration reads `src_base` and stores
//! `dst_base` (post-increment form).
//!
//! One open static ambiguity: the `n` computation's avail term — the
//! `0xc774` `divsi3` (r0/r1 convention, double-confirmed via
//! BitPoolAdjust) reads `((io[8] − io[4]) / io_step) & ~7`, while the
//! round-16a decode recorded `(io[8] − io[4]) & ~7`. The oracle's
//! c=8 config is cap-bound (`n = 8` either way) — [`pump_word_count`]
//! keeps the tested form; the witness cannot separate them.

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
/// data movement. `n` PCM words move from `ring[src_word + i·src_stride]`
/// into the CWBuf at `dst_word + i·dst_stride`, each shifted left by 6
/// (the PCM<<6 scaling):
/// `cwbuf[dst_word + i·dst_stride] = ring[src_word + i·src_stride] << 6`.
///
/// The strides are witness-pinned (round 18): the vendor's source stride
/// is `r18/4 = (io_step & ~3)/4` WORDS — 2 for the oracle's `io_step = 8`
/// (each pumped word packs two s16 halfwords out of every four — the
/// consecutive-source reading was refuted by the witness) — and the
/// destination stride is `byte0` (`[C+0]`, the CWBuf band-interleave
/// scale). Use [`pump_plan`] to derive every offset from the vendor's
/// field set.
pub fn pump_copy(
    ring: &[i32],
    src_word: usize,
    src_stride: usize,
    cwbuf: &mut [i32],
    dst_word: usize,
    dst_stride: usize,
    n: usize,
) -> Result<(), PumpCopyError> {
    for i in 0..n {
        let s = src_word
            .checked_add(i.wrapping_mul(src_stride))
            .ok_or(PumpCopyError)?;
        let d = dst_word
            .checked_add(i.wrapping_mul(dst_stride))
            .ok_or(PumpCopyError)?;
        let sample = *ring.get(s).ok_or(PumpCopyError)?;
        let dst = cwbuf.get_mut(d).ok_or(PumpCopyError)?;
        *dst = sample.wrapping_shl(6);
    }
    Ok(())
}

/// The decoded pump addressing plan (round 18 witness — see the module
/// docs): everything [`pump_copy`] needs for one frame, computed from
/// the vendor's field set.
///
/// ```text
/// dst_off = comp8·4 + pend·byte0·4        (bytes from C+0x10)
/// r18     = (io_step & ~3) | (dst_off & 3)  (the insert's low bits are
///          always 0 — both terms are ·4 → r18 = io_step & ~3)
/// src     = io[0] + io[4] − ring_base      (bytes; io[4] = the cursor)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PumpPlan {
    /// The word count moved (the `n` computation).
    pub n: usize,
    /// The source word offset into the ring slice.
    pub src_word: usize,
    /// The source stride (words) — `r18 / 4`.
    pub src_stride: usize,
    /// The destination word offset into the CWBuf slice (C+0x10-relative).
    pub dst_word: usize,
    /// The destination stride (words) — `byte0`.
    pub dst_stride: usize,
    /// The counter deltas (cursor += io_step·n bytes, budget −= n,
    /// pend += n).
    pub counters: PumpCounters,
}

/// Derive the pump plan from the vendor's field set. Errors on a
/// negative `n`, a degenerate source stride, or unaligned/negative byte
/// offsets (the vendor writes through raw pointers with no bounds
/// checks — the mirror validates instead).
#[allow(clippy::too_many_arguments)]
pub fn pump_plan(
    cap: i32,
    pend: i32,
    io_avail: i32,
    io_cursor: i32,
    io_step: i32,
    io_src: i32,
    ring_base: i32,
    comp8: i32,
    byte0: i32,
) -> Result<PumpPlan, PumpCopyError> {
    let n = pump_word_count(cap, pend, io_avail, io_cursor);
    if n < 0 {
        return Err(PumpCopyError);
    }
    let n = n as usize;
    if byte0 <= 0 || io_step < 4 {
        return Err(PumpCopyError);
    }
    // The dest offset (bytes from C+0x10): comp8·4 + pend·byte0·4.
    let dst_off = comp8
        .wrapping_mul(4)
        .wrapping_add(pend.wrapping_mul(byte0).wrapping_mul(4));
    // r18 = (io_step & ~3) | (dst_off & 3) — dst_off is always ·4, so
    // the low bits are 0 (the witness: io_step = 8 → r18 = 8).
    let r18 = (io_step & !3) | (dst_off & 3);
    if r18 < 4 || r18 % 4 != 0 || dst_off < 0 || dst_off % 4 != 0 {
        return Err(PumpCopyError);
    }
    let src_byte = io_src.wrapping_add(io_cursor).wrapping_sub(ring_base);
    if src_byte < 0 || src_byte % 4 != 0 {
        return Err(PumpCopyError);
    }
    Ok(PumpPlan {
        n,
        src_word: (src_byte / 4) as usize,
        src_stride: (r18 / 4) as usize,
        dst_word: (dst_off / 4) as usize,
        dst_stride: byte0 as usize,
        counters: pump_counters(n as i32, io_step),
    })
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
        // Copy 8 words from ring[2..], src stride 1, to cwbuf[4..].
        pump_copy(&ring, 2, 1, &mut cwbuf, 4, 1, 8).expect("copy ok");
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
        // 4 words, src stride 1, dst stride 2, from ring[0..], cwbuf[0..].
        pump_copy(&ring, 0, 1, &mut cwbuf, 0, 2, 4).expect("copy ok");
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
        assert!(pump_copy(&ring, 2, 1, &mut cwbuf, 0, 1, 4).is_err()); // ring OOB
        assert!(pump_copy(&ring, 0, 1, &mut cwbuf, 2, 1, 4).is_err()); // cwbuf OOB
        assert!(pump_copy(&ring, 0, 3, &mut cwbuf, 0, 1, 4).is_err()); // src stride OOB
    }

    /// The round-18 pump witness reproduction (`.scratch/pump_witness.log`
    /// hits #1/#2, frame 0/1 @0xc890 — post-pump, pre-quantize): the
    /// plan + the copy reproduce the vendor's cwbuf words 20..28
    /// (C+0x60..C+0x7C) byte-exact from the driver's planted PCM
    /// (`hw[k] = (k·0x61) & 0xFFFF`, restarting per 0x780-byte ring
    /// slot).
    #[test]
    fn pump_plan_witness_frame0_frame1() {
        // Frame 0 (hit #1): io[0] = ENC_RING = 0x52000, io[4] = 0 (pre),
        // io[8] = 0x60000, io[0x18] = 8; cap = 8, pend = 0; comp8 = 0x14,
        // byte0 = 1 (the witness ctrs dump).
        let plan = pump_plan(8, 0, 0x60000, 0, 8, 0x52000, 0x52000, 0x14, 1).expect("plan ok");
        assert_eq!(plan.n, 8);
        assert_eq!(plan.src_word, 0);
        assert_eq!(plan.src_stride, 2, "r18 = 8 bytes = 2 words");
        assert_eq!(plan.dst_word, 20, "C+0x10 + 0x50 → cwbuf[20] = C+0x60");
        assert_eq!(plan.dst_stride, 1, "byte0 = 1");
        assert_eq!(plan.counters.cursor_delta, 64, "io[4]: 0 → 0x40");
        assert_eq!(plan.counters.pend_delta, 8);
        assert_eq!(plan.counters.budget_delta, -8);

        // The planted PCM: word j = hw[2j] | hw[2j+1]<<16, hw[k] =
        // (k·0x61) & 0xFFFF — the ring spans both frames' slots (the
        // pattern restarts per 0x780-byte slot = 480 words).
        let mut ring = [0i32; 512];
        for (j, slot) in ring.iter_mut().enumerate() {
            let w = j % 480; // the within-slot word index
            let lo = (2 * w * 0x61) & 0xFFFF;
            let hi = ((2 * w + 1) * 0x61) & 0xFFFF;
            *slot = ((lo | (hi << 16)) as u32) as i32;
        }

        // The witness cwbuf words 20..28 (hit #1):
        let want: [u32; 8] = [
            0x18400000, 0x79406100, 0xda40c200, 0x3b412300, 0x9c418400, 0xfd41e500, 0x5e424600,
            0xbf42a700,
        ];
        let mut cwbuf = [0i32; 40];
        pump_copy(
            &ring,
            plan.src_word,
            plan.src_stride,
            &mut cwbuf,
            plan.dst_word,
            plan.dst_stride,
            plan.n,
        )
        .expect("copy ok");
        for (i, w) in want.iter().enumerate() {
            assert_eq!(cwbuf[20 + i] as u32, *w, "cwbuf[{}]", 20 + i);
        }
        // The untouched regions stay zero (band 0 head + past the matrix).
        assert_eq!(cwbuf[19], 0);
        assert_eq!(cwbuf[28], 0);

        // Frame 1 (hit #2): io[0] = 0x52780 → src_word = 0x780/4 = 480;
        // the pattern restarts per slot → the same cwbuf words.
        let plan1 = pump_plan(8, 0, 0x60000, 0, 8, 0x52780, 0x52000, 0x14, 1).expect("plan ok");
        assert_eq!(plan1.src_word, 480);
        let mut cwbuf1 = [0i32; 40];
        pump_copy(
            &ring,
            plan1.src_word,
            plan1.src_stride,
            &mut cwbuf1,
            plan1.dst_word,
            plan1.dst_stride,
            plan1.n,
        )
        .expect("copy ok");
        for (i, w) in want.iter().enumerate() {
            assert_eq!(cwbuf1[20 + i] as u32, *w, "frame1 cwbuf[{}]", 20 + i);
        }
    }

    /// The plan validates the degenerate geometries (the vendor writes
    /// through raw pointers; the mirror errors instead).
    #[test]
    fn pump_plan_rejects_degenerate() {
        // A full ring (pend == cap) → n = 0, not an error.
        assert_eq!(
            pump_plan(8, 8, 0x60000, 0, 8, 0x52000, 0x52000, 0x14, 1).map(|p| p.n),
            Ok(0)
        );
        // A source pointer behind the ring base → error.
        assert!(pump_plan(8, 0, 0x60000, 0, 8, 0x51000, 0x52000, 0x14, 1).is_err());
        // byte0 = 0 → degenerate dst stride → error.
        assert!(pump_plan(8, 0, 0x60000, 0, 8, 0x52000, 0x52000, 0x14, 0).is_err());
    }
}
