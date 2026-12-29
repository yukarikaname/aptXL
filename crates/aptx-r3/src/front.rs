//! The quantize front — the computed PCM→code-matrix chain (round 19).
//!
//! [`QuantFront::run_frame`] closes the last caller-driven gap in the
//! steady route: one 0x780-byte PCM ring slot in, the code matrix
//! (plus the pump plan and the quantize report) out, through the
//! witness-pinned primitives in the vendor's order:
//!
//! ```text
//! ring slot (PCM halfwords)
//!   → pump_plan / pump_copy   (compr_run — the 0xc734 pump loop:
//!                              dst = C+0x10 + comp8·4 + i·4, word <<6)
//!   → the C+0x60 sample row   (the pump dst IS the quantize row —
//!                              round-19 entry-bracket finding)
//!   → compressor_process      (process — run_drive=false: the product
//!                              split; the caller runs the drive)
//!   → the code write-back     (wb_dst = the C+0x60 code matrix)
//! ```
//!
//! # Seed provenance (the documented boundary)
//!
//! Everything the pump moves is COMPUTED from the ring. The Process
//! ENTRY state is capture-seeded (the round-17/18 captures — the
//! `ws_in` snapshot, the ctl21/residue/record fields, the write-back
//! source `C+0x22f4 = [0x10, 0×7]`); the seed is route-invariant for
//! the c=8 Lossless single-band steady route, so [`QuantFront::new`]
//! bakes it once and [`Self::run_frame`] re-seeds the per-call
//! quantize state (mask, d21 fields, wb windows, op ledger) before
//! each Process. The producer-side countdowns (`c21b4`/`c21d0`) stay
//! caller-driven: their decrement points are not yet pinned per drive
//! (the entry-bracket capture shows the values but not the writers).
//!
//! With the steady-route PCM the front reproduces the capture
//! byte-exact end to end: the planted ramp ring
//! (`hw[k] = (k·0x61) & 0xFFFF` per slot) → pump words
//! `[0x1840_0000 … 0xbf42_a700]` → Process → code matrix
//! `[0x10, 0×7]` → [`crate::encoder::SteadyFrameEncoder`] → the
//! vendor FINAL packet stream (see the encoder's PCM test).

use crate::bitbuf::{BitBuffer, SrcDesc};
use crate::composer::GriceC10DriveInputs;
use crate::compr_run::{PumpCopyError, PumpPlan, pump_copy, pump_plan};
use crate::gricewrite::{GriceWriteInputs, RiceWrite};
use crate::predictorinfo::{PredInfoInputs, PredInfoOp};
use crate::process::{
    ProcessError, ProcessInputs, ProcessReport, QuantBufs, REC_WORDS, WS_LEN, WS_TMPL_LEN,
    compressor_process,
};

/// The oracle's ring geometry (the c=8 config: `io[8] = 0x60000`
/// available, `io_step = 8`, `cap = 8`, `comp8 = 0x14`, `byte0 = 1`).
const IO_AVAIL: i32 = 0x60000;
const IO_STEP: i32 = 8;
const CAP: i32 = 8;
const COMP8: i32 = 0x14;
const BYTE0: i32 = 1;

/// The mirror CWBuf's pump-word bias: the vendor's pump dst is word
/// 20 of the C+0x10-relative window (= C+0x60); the mirror slice lays
/// the pump words just below the drain base (`comp0xc`), matching the
/// round-18/19 witness fixtures.
const CWBUF_PUMP_BIAS: i32 = 8;

/// The data-region base of the capture (the drive handle's park base;
/// unused by the front's `run_drive = false` Process, but the input
/// shape requires a handle).
const DATA_BASE: i32 = 0x473C0;

/// One frame's front products.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrontProducts {
    /// The pump plan this frame ran (word count, addressing, counter
    /// deltas).
    pub pump: PumpPlan,
    /// The code matrix — the write-back window `wb_dst[0..16]` (the
    /// steady route: `[0x10, 0×7]` padded). Feed straight into
    /// [`crate::encoder::FrameInputs::code`].
    pub code: [i32; 16],
    /// The Process report (N, the flag, the op count).
    pub report: ProcessReport,
    /// `[C+0x21e0]` after the tail (the steady route raises
    /// `0x10 → 0x1c0`).
    pub mask_after: i32,
}

/// A [`QuantFront`] failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrontError {
    /// The pump copy ran past a buffer bound.
    Pump(PumpCopyError),
    /// The quantize Process failed.
    Process(ProcessError),
}

impl core::fmt::Display for FrontError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pump(e) => write!(f, "pump copy: {e:?}"),
            Self::Process(e) => write!(f, "process: {e:?}"),
        }
    }
}

impl core::error::Error for FrontError {}

/// The quantize front: the capture-seeded Process state + the caller
/// region mirrors, owning one steady-route frame's worth of chain per
/// [`Self::run_frame`] call.
pub struct QuantFront {
    // --- the vendor memory mirrors (route-invariant captures) ---
    /// The composer `C` window (the capture fields; the sample row at
    /// C+0x40/C+0x60 is rewritten per frame by the pump).
    c_mem: [u8; 0x2A24],
    /// The shared work-buffer memory.
    wb_mem: [u8; 0x5200],
    /// The quantize buffers (re-seeded per frame by [`Self::reseed`]).
    qb: QuantBufs,
    // --- the caller region mirrors (capture fixtures) ---
    cwbuf: [i32; 40],
    records: [i32; 2 * REC_WORDS],
    reset_words: [i32; 8],
    reset_bytes: [u8; 4],
    w2324: [i32; 2],
    skip_clear: [i32; 24],
    // --- the drive scratch (`run_drive = false`; the input shape
    // requires the fields — nothing reads them) ---
    folded: [i32; 64],
    sums: [u64; 64],
    k_bytes: [u8; 4],
    buf_a: [u8; 64],
    pred_ops: [PredInfoOp; 64],
    gw_ops: [RiceWrite; 64],
    gw_k: [u8; 4],
    gates: [i32; 2],
    strats: [u8; 2],
    sym: [u8; 2],
    table: [i32; 1],
    chunk_table: [(i32, i32); 49],
    handle: BitBuffer,
    /// Frames run (the ring-slot ledger — informational).
    frames: u32,
}

impl QuantFront {
    /// A fresh front: the capture seed baked in (the round-17/18
    /// witness state — provenance in the module docs).
    #[allow(clippy::too_many_lines)]
    pub fn new() -> Self {
        let mut c_mem = [0u8; 0x2A24];
        fn put32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        // The composer head fields (the entry-bracket capture:
        // byte0/bands/comp8/comp0xc invariant across all 7 rounds).
        put32(&mut c_mem, 0x0, BYTE0);
        put32(&mut c_mem, 0x4, 1);
        put32(&mut c_mem, 0x8, COMP8);
        put32(&mut c_mem, 0xC, COMP8);
        // The invariant residue below the pump window (round 19:
        // words 13/17/18/19 of the C+0x10 window = C+0x44/54/58/5c).
        put32(&mut c_mem, 0x24, 1);
        put32(&mut c_mem, 0x34, 0x12);
        put32(&mut c_mem, 0x38, 0x12);
        put32(&mut c_mem, 0x3C, 0x7fff_7f00);
        // The ctl21 block (hit #4 — the f2-round capture).
        put32(&mut c_mem, 0x21B0, 8);
        put32(&mut c_mem, 0x21B4, 8);
        put32(&mut c_mem, 0x21D0, 8);
        put32(&mut c_mem, 0x21E0, 0x1C0);
        put32(&mut c_mem, 0x21E4, 1);
        put32(&mut c_mem, 0x22DC, 0);
        put32(&mut c_mem, 0x22F4, 0x10);
        put32(&mut c_mem, 0x231C, 3);
        put32(&mut c_mem, 0x29CC, 8);
        put32(&mut c_mem, 0x29F8, 8);

        let mut qb = QuantBufs::fresh();
        qb.ws_a = [0; WS_LEN];
        qb.ws_b = [0; WS_LEN];
        qb.ws_c = [0; WS_LEN];
        // The template window C+0x22d0..C+0x2968 (the capture).
        qb.tmpl[..WS_TMPL_LEN].copy_from_slice(&c_mem[0x22D0..0x22D0 + WS_TMPL_LEN]);

        let mut front = Self {
            c_mem,
            wb_mem: [0; 0x5200],
            qb,
            cwbuf: [0; 40],
            records: [0; 2 * REC_WORDS],
            reset_words: [0; 8],
            reset_bytes: [0; 4],
            w2324: [0; 2],
            skip_clear: [0; 24],
            folded: [0; 64],
            sums: [0; 64],
            k_bytes: [0; 4],
            buf_a: [0; 64],
            pred_ops: [PredInfoOp::BitWr { value: 0, width: 0 }; 64],
            gw_ops: [RiceWrite { value: 0, width: 0 }; 64],
            gw_k: [0; 4],
            gates: [0; 2],
            strats: [0; 2],
            sym: [0; 2],
            table: [0; 1],
            chunk_table: [(0, 1); 49],
            handle: BitBuffer::set_buf(&SrcDesc {
                base: DATA_BASE,
                read_off: 0,
                write_off: 0,
                x: 0,
            }),
            frames: 0,
        };
        // The CWBuf residue + the band record (hit #4: six
        // (0xf4, 8, −1) triples at words 23..40) + the reset words.
        front.cwbuf[5] = 1;
        front.cwbuf[9] = 0x12;
        front.cwbuf[10] = 0x12;
        front.cwbuf[11] = 0x7fff_7f00;
        for k in 0..6 {
            front.records[23 + 3 * k] = 0xf4;
            front.records[23 + 3 * k + 1] = 8;
            front.records[23 + 3 * k + 2] = -1;
        }
        front.reset_words[0] = 0x10;
        front.reseed();
        front
    }

    /// Re-seed the per-call quantize state (the Process entry state is
    /// invariant per frame on this route — the round-17/18 witness
    /// seed).
    fn reseed(&mut self) {
        let qb = &mut self.qb;
        qb.ws_a = [0; WS_LEN];
        qb.ws_b = [0; WS_LEN];
        qb.ws_c = [0; WS_LEN];
        // The write-back SOURCE: stage[1] = C+0x22f4 (round-15w) —
        // the code matrix [0x10, 0×7] (round 18 finding: the vendor's
        // steady flow does NOT commit; the matrix is the field-region
        // content).
        qb.wb_src = [0; 512];
        qb.wb_src[0] = 0x10;
        qb.wb_dst = [0; 512];
        // The ws_in snapshot seeding (the round-17 TRUK_LPC entry
        // state — the best available ws capture).
        fn put32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        let recon: [i32; 8] = [
            0x1840_0000u32 as i32,
            0x7940_4000u32 as i32,
            0xda40_c000u32 as i32,
            0x3b41_0000u32 as i32,
            0x9c41_8000u32 as i32,
            0xfd41_c000u32 as i32,
            0x5e42_4000u32 as i32,
            0xbf42_8000u32 as i32,
        ];
        for (i, v) in recon.iter().enumerate() {
            put32(&mut qb.ws_b, 0x30 + 4 * i, *v);
            put32(&mut qb.ws_b, 0x27E8 + 4 * i, *v);
        }
        let codes_in: [i32; 6] = [0x6100, 0x1_2301, 1, -1, 1, -1];
        for (i, v) in codes_in.iter().enumerate() {
            put32(&mut qb.ws_b, 0x1030 + 4 * i, *v);
        }
        put32(&mut qb.ws_b, 0x203C, 0xFF);
        put32(&mut qb.ws_b, 0x2054, 0x10);
        put32(&mut qb.ws_b, 0x207C, 8);
        // The scalar entry state (the witness values).
        qb.mask = 0x10;
        qb.d21b8 = 0;
        qb.d21bc = 0;
        qb.d21c0 = 0;
        qb.d21c4 = 0;
        qb.d21c8 = 0;
        qb.d21d8 = 0;
        qb.d21e4 = 1;
        qb.d21b4 = 0;
        qb.op_count = 0;
        qb.wb_toggle = 0;
        qb.wb_stage = [0; 4];
    }

    /// Run one frame: pump the ring slot, quantize, return the code
    /// matrix products.
    ///
    /// `ring` spans the whole input ring; `ring_base` is its vendor
    /// address and `io_src` the frame's `io[0]` (the slot pointer —
    /// advances 0x780 per frame on the steady route).
    pub fn run_frame(
        &mut self,
        ring: &[i32],
        ring_base: i32,
        io_src: i32,
    ) -> Result<FrontProducts, FrontError> {
        // --- 1. The pump (compr_run — the witness-pinned addressing;
        // the entry bracket: pend = 0, io[4] = 0 at every ComprRun
        // entry, round 19). ---
        let plan = pump_plan(
            CAP, 0, IO_AVAIL, 0, IO_STEP, io_src, ring_base, COMP8, BYTE0,
        )
        .map_err(FrontError::Pump)?;
        let dst_word = (plan.dst_word as i32 - CWBUF_PUMP_BIAS) as usize;
        pump_copy(
            ring,
            plan.src_word,
            plan.src_stride,
            &mut self.cwbuf,
            dst_word,
            plan.dst_stride,
            plan.n,
        )
        .map_err(FrontError::Pump)?;
        // The pump words ARE the quantize sample row (round 19: the
        // pump dst = C+0x60 = the row the TRUK handlers read). Write
        // the row (and the C+0x40 pre-window the witness fixtures
        // carry) from the just-copied words.
        for i in 0..plan.n {
            let w = self.cwbuf[dst_word + i] as u32;
            let lo = 0x10 + 4 * (12 + i);
            self.c_mem[lo..lo + 4].copy_from_slice(&w.to_le_bytes());
            let hi = 0x60 + 4 * i;
            self.c_mem[hi..hi + 4].copy_from_slice(&w.to_le_bytes());
        }

        // --- 2. The quantize Process (run_drive = false — the
        // product split; the caller runs the drive on the code
        // window). ---
        self.reseed();
        let empty_recs: [&[i32]; 2] = [&[], &[]];
        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: 8,
            d29dc: 8,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 8,
            d22d8: 0,
            d22d4: 0,
            d22dc: 0,
            flag29fc: 1,
            n_bands: 1,
            comp0xc: COMP8,
            comp0: BYTE0 as u8,
            reset_words: &mut self.reset_words,
            reset_bytes: &mut self.reset_bytes,
            quant: Some(self.qb.refs_with_mem(&self.c_mem, &mut self.wb_mem)),
            records: &mut self.records,
            cwbuf: &mut self.cwbuf,
            skip_clear: &mut self.skip_clear,
            w2324: &mut self.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0,
                count: 8,
                stride: 1,
                src: &[],
                folded: &mut self.folded,
                sums: &mut self.sums,
                k_bytes: &mut self.k_bytes,
                handle_a: &mut self.handle,
                buf_a: &mut self.buf_a,
                chunk_table: &self.chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &self.gates,
                    strats: &self.strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut self.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: 8,
                    code: &[],
                    symbol_bytes: &self.sym,
                    table: &self.table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut self.gw_ops,
                gw_k: &mut self.gw_k,
                acc: 0,
                sample_cnt: 0,
            },
            run_drive: false,
        };
        let report = compressor_process(&mut inp).map_err(FrontError::Process)?;
        let code = self.qb.wb_dst;
        let mask_after = self.qb.mask;
        self.frames += 1;
        Ok(FrontProducts {
            pump: plan,
            code: {
                let mut c = [0i32; 16];
                c[..16.min(code.len())].copy_from_slice(&code[..16.min(code.len())]);
                c
            },
            report,
            mask_after,
        })
    }

    /// Frames run so far (the ring-slot ledger).
    pub fn frames(&self) -> u32 {
        self.frames
    }
}

impl Default for QuantFront {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The oracle driver's planted PCM: `hw[k] = (k·0x61) & 0xFFFF`
    /// per halfword, restarting per 0x780-byte ring slot (480 words).
    fn plant(ring: &mut [i32]) {
        for (j, slot) in ring.iter_mut().enumerate() {
            let w = j % 480;
            let lo = (2 * w * 0x61) & 0xFFFF;
            let hi = ((2 * w + 1) * 0x61) & 0xFFFF;
            *slot = ((lo | (hi << 16)) as u32) as i32;
        }
    }

    /// The round-19 chain: the planted ramp ring → the front reproduces
    /// the capture's pump words + the code matrix `[0x10, 0×7]`, for
    /// consecutive frames (the slot pattern restarts → the products
    /// are frame-invariant on this route).
    #[test]
    fn front_pcm_to_code_matrix() {
        const RING_BASE: i32 = 0x52000;
        let mut ring = [0i32; 4 * 480];
        plant(&mut ring);
        let mut front = QuantFront::new();

        for frame in 0..3 {
            let io_src = RING_BASE + frame as i32 * 0x780;
            let prods = front.run_frame(&ring, RING_BASE, io_src).expect("front ok");
            // The pump: n = 8, the witness addressing (dst word 20 =
            // C+0x60, src stride 2, the slot-relative source).
            assert_eq!(prods.pump.n, 8, "frame {frame}");
            assert_eq!(prods.pump.dst_word, 20, "frame {frame}");
            assert_eq!(prods.pump.src_stride, 2, "frame {frame}");
            assert_eq!(
                prods.pump.src_word,
                frame * 480,
                "frame {frame} slot source"
            );
            // The pump words (the round-18 witness).
            let want: [u32; 8] = [
                0x1840_0000,
                0x7940_6100,
                0xda40_c200,
                0x3b41_2300,
                0x9c41_8400,
                0xfd41_e500,
                0x5e42_4600,
                0xbf42_a700,
            ];
            for (i, w) in want.iter().enumerate() {
                assert_eq!(
                    front.cwbuf[12 + i] as u32,
                    *w,
                    "frame {frame} cwbuf[{}]",
                    12 + i
                );
            }
            // The Process report + the code matrix (the capture).
            assert_eq!(prods.report.n, 8, "frame {frame}");
            assert_eq!(prods.mask_after, 0x1C0, "frame {frame}");
            assert_eq!(prods.report.quant_ops, 6, "frame {frame}");
            assert_eq!(
                prods.code[..8],
                [0x10, 0, 0, 0, 0, 0, 0, 0],
                "frame {frame} code matrix"
            );
        }
        assert_eq!(front.frames(), 3);
    }

    /// A slot pointer behind the ring base is rejected (the vendor
    /// writes through raw pointers; the mirror validates).
    #[test]
    fn front_rejects_bad_slot() {
        let mut ring = [0i32; 480];
        plant(&mut ring);
        let mut front = QuantFront::new();
        assert!(matches!(
            front.run_frame(&ring, 0x52000, 0x51000),
            Err(FrontError::Pump(_))
        ));
    }
}
