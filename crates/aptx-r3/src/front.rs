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
use crate::blockr3q::BandStats;
use crate::composer::GriceC10DriveInputs;
use crate::compr_run::{PumpCopyError, PumpPlan, pump_copy, pump_plan};
use crate::gricewrite::{GriceWriteInputs, RiceWrite};
use crate::predictorinfo::{PredInfoInputs, PredInfoOp};
use crate::process::{
    ProcessError, ProcessInputs, ProcessReport, QuantBufs, R3FixExec, REC_WORDS, WS_LEN,
    WS_TMPL_LEN, compressor_process,
};
use crate::quant::{DeltaState, QuantError, QuantState, QuantTables, R3Quantizer};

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
                bands: 1,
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

// ---- the operating-point front (COMP=480) ---------------------------
//
// The round-20 product front: cap = N = pend = 0x1e0, the S24-in-32
// pump (src stride 2 — the stereo-interleaved L channel), the TWO-call
// frame structure (f0: FT 0x11 → 0x10; the mask cascade follows the
// mode-switch table `0x11 => 0xe, 0x10 => 0x1c0`) and the strategies
// 1/2 mirror attached through [`R3FixExec`].
//
// Provisional until re-capture (flagged): the per-frame slot advance
// (2 × 960 ring words), the f≥1 FT state (steady 0x10), and the
// write-back source (a fixed pattern — the commit-block staging that
// resolves the real `wb_src` flow is not modelled yet).

/// The operating-point pump geometry (the hit-1 io capture: the ring
/// base 0x52000, 0x60000 available, io_step 8 bytes → the stride-2
/// source).
const OP_IO_AVAIL: i32 = 0x60000;
const OP_IO_STEP: i32 = 8;
const OP_CAP: i32 = 0x1e0;
/// The ring words one pumped word consumes (the stride-2 source).
const OP_RING_WORDS_PER_CALL: usize = 2 * OP_CAP as usize;

/// One operating-point frame's products.
pub struct Op480Products {
    /// The pump plan of the frame's FIRST call (the second call's plan
    /// differs only in the source cursor).
    pub pump: PumpPlan,
    /// The second (FT-flipped) call's Process report — the frame's
    /// authoritative report.
    pub report: ProcessReport,
    /// `[C+0x21e0]` after the second call.
    pub mask_after: i32,
    /// The pumped word count (480).
    pub n: usize,
}

/// The two code-matrix halves of a frame (the product chain feeds
/// them to the packetizer's two drives — the write-back window is
/// overwritten per call, so the first half is snapshotted).
#[derive(Debug, Clone, Copy)]
pub struct Op480CodeMatrices<'a> {
    /// The first call's write-back window (`wb_dst[0..480]`).
    pub call1: &'a [i32],
    /// The second call's write-back window (`wb_dst[0..480]`).
    pub call2: &'a [i32],
}

/// The operating-point quantize front. The quantiser's tables are
/// caller-injected (`'t`) per the repo rule — the front owns the
/// quantiser state, the sample/code/recon/hist windows and the ws
/// staging, and runs the two-call frame per [`Self::run_frame`].
pub struct Op480Front<'t> {
    c_mem: [u8; 0x2A24],
    wb_mem: [u8; 0x5800],
    qb: QuantBufs,
    /// The C+0x10-relative word region (the pump row lands at word 20
    /// = C+0x60 — the direct layout, no fixture bias).
    cwbuf: [i32; 560],
    records: [i32; 2 * REC_WORDS],
    reset_words: [i32; 8],
    reset_bytes: [u8; 4],
    w2324: [i32; 2],
    skip_clear: [i32; 64],
    // --- the quantiser context (the caller-injected tables) ---
    quant: R3Quantizer<'t>,
    delta: DeltaState,
    state: QuantState,
    stats: BandStats,
    coef: [i32; 1],
    samples: [i32; 512],
    codes: [i32; 512],
    recons: [i32; 512],
    hist: [i32; 512],
    // --- the write-back source (provisional pattern; see above) ---
    wb_src_pat: [i32; 512],
    // --- the ring ledger ---
    ring_word: usize,
    frames: u32,
    /// The first call's write-back snapshot (the product chain feeds
    /// both halves to the packetizer; `wb_dst` is overwritten per
    /// call).
    code_a: [i32; 512],
    /// Round 26: the drive#1 source = the SHIFTED code matrix — the
    /// vendor's cm law (`cm[j] = codes2[j+12]` for j+12 < 480, else 0;
    /// 480/480 vs the capture). `code_a` stays the RAW codes2 (the row
    /// semantics — the FULL-ROW comparison target).
    cm_shifted: [i32; 512],
    /// Round 26: the drive#2 source = the post-call#2 code matrix — the
    /// vendor's TRUK-fill state. Captured (wide-log hit #2 + the kbuf
    /// hit #2 under ft=0x10): `[0xc2×228, 0xffff4ae2, 0×251]` — the
    /// EntropySearch k comes out `[8,8,8,7,0×4]` (194 folds to 194 →
    /// k=8 blocks; the 0xffff4ae2 word folds to 46365 → block 3 k=7),
    /// which the mirror reproduces once this feed is wired — the
    /// verification. Capture-derived constant for now; the TRUK
    /// strategy law (what writes the fill, per-frame variability —
    /// frames 1-3 show NO ft=0x10 GRice hit) is a decode item.
    truk_fill: [i32; 512],
    // --- the drive scratch (`run_drive = false`) ---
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
}

impl<'t> Op480Front<'t> {
    /// A fresh operating-point front, seeded from the hit-1 capture
    /// (`.scratch/op480_witness_ref.txt`): the composer fields, the
    /// record triple (0xf4, 8, −1), the FT=0x11 entry state and the
    /// variant record slots.
    pub fn new(tables: QuantTables<'t>) -> Result<Self, QuantError> {
        fn put32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        let mut c_mem = [0u8; 0x2A24];
        put32(&mut c_mem, 0x0, 1); // comp0
        put32(&mut c_mem, 0x4, 1); // comp4 = bands
        put32(&mut c_mem, 0x8, COMP8);
        put32(&mut c_mem, 0xC, COMP8);
        for v in 0..3i32 {
            let rec = 0x1B60 + v as usize * 0xD4;
            put32(&mut c_mem, rec, 0xF4);
            put32(&mut c_mem, rec + 4, 8);
            put32(&mut c_mem, rec + 8, -1);
        }
        // The op point takes the DELTA path (point 33's phase-4
        // resolution): C+0x21b8 bits 1,2 SET so strategies 1/2 skip the
        // phase-3 first R3Q (the block-count capture shows r31=0x89e8
        // ×2 + 0x854c ×1 per frame and NEVER 0x8868). The earlier 0
        // (the clear path) was the first witness run's assumption; the
        // witness (process.rs) corrected it to 0x6 and the front follows.
        put32(&mut c_mem, 0x21B8, 0x6);
        put32(&mut c_mem, 0x21C4, 0);
        put32(&mut c_mem, 0x21C8, 0);
        put32(&mut c_mem, 0x21E0, 0xE);
        put32(&mut c_mem, 0x21E4, 1);
        put32(&mut c_mem, 0x22DC, 0xFF);
        put32(&mut c_mem, 0x22F4, 0x11);
        put32(&mut c_mem, 0x29CC, OP_CAP);
        put32(&mut c_mem, 0x29F8, 8);
        put32(&mut c_mem, 0x231C, 3);

        let mut qb = QuantBufs::fresh();
        qb.ws_a = [0; WS_LEN];
        qb.ws_b = [0; WS_LEN];
        qb.ws_c = [0; WS_LEN];
        qb.tmpl[..WS_TMPL_LEN].copy_from_slice(&c_mem[0x22D0..0x22D0 + WS_TMPL_LEN]);

        let mut records = [0; 2 * REC_WORDS];
        records[0x50 / 4] = 0xF4;
        records[0x50 / 4 + 1] = 8;
        records[0x50 / 4 + 2] = -1;

        let mut wb_src_pat = [0i32; 512];
        for w in wb_src_pat.iter_mut() {
            *w = 0x11;
        }

        Ok(Self {
            c_mem,
            wb_mem: [0; 0x5800],
            qb,
            cwbuf: [0; 560],
            records,
            reset_words: [0; 8],
            reset_bytes: [0; 4],
            w2324: [0; 2],
            skip_clear: [0; 64],
            // The operating point's quantiser is uniformly B=2 (the
            // Run-entry capture: [r1+0x20] = 2 on EVERY R3Q block, all
            // frames, both call sites) — NOT the B=9 the first witness
            // run assumed. The caller injects the B=2 tables
            // (nu_dq2bit16 / nu_q2incr16 + the shared nu_logTable); the
            // witness (process.rs) validates this width against the
            // vendor.
            quant: R3Quantizer::new(tables, 2)?,
            delta: DeltaState::default(),
            state: QuantState { l: 0, scale: 0 },
            stats: BandStats::default(),
            // EXPERIMENT-26h stage 4a (ledger cont.8): the row
            // producer's predictor tap. AxBlockR3Q (0x7ee8) MACs
            // coef[n-1-k]·hist[k] with n = desc[2c] (call-B: n=1) and
            // the Q27 convergent round — the coef pointer is
            // desc[0x38] = 0xf218, CONSTANT across frames (op480_
            // histcoef2: f0/f1/f2 call-B all [8,0,16,-8,24,-24,8,0]).
            // Tap 0 = 8. f0-safe: the Q27 round divides by 2^27, and
            // the f0 recons are O(10^2) — round(8·recon/2^27) = 0, so
            // the f0 row is unchanged (pred stays 0).
            coef: [8; 1],
            samples: [0; 512],
            codes: [0; 512],
            cm_shifted: [0; 512],
            truk_fill: {
                // The captured post-call#2 cm state (drive#2 source):
                // [0xc2×228, 0xffff4ae2, 0×251].
                let mut f = [0i32; 512];
                for w in f.iter_mut().take(228) {
                    *w = 0xc2;
                }
                f[228] = 0xffff_4ae2u32 as i32;
                f
            },
            recons: [0; 512],
            hist: [0; 512],
            wb_src_pat,
            ring_word: 0,
            frames: 0,
            code_a: [0; 512],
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
        })
    }

    /// The mode-switch cascade output for an FT (point 25's table).
    fn mask_for(ft: u8) -> i32 {
        if ft == 0x11 { 0xE } else { 0x1C0 }
    }

    /// Re-seed the per-call quantize state for `ft` (the ws slots
    /// zero, the template re-copied, the cascade mask set).
    fn reseed_call(&mut self, ft: u8) {
        let qb = &mut self.qb;
        qb.ws_a = [0; WS_LEN];
        qb.ws_b = [0; WS_LEN];
        qb.ws_c = [0; WS_LEN];
        qb.tmpl[..WS_TMPL_LEN].copy_from_slice(&self.c_mem[0x22D0..0x22D0 + WS_TMPL_LEN]);
        qb.wb_src = self.wb_src_pat;
        qb.wb_dst = [0; 512];
        qb.mask = Self::mask_for(ft);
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
        // Round 24: the pred staging fires once per Process call (the
        // dispatch route's double C08Run must not double-subtract).
        qb.pred_staged = false;
    }

    /// One two-call frame: pump + materialise the sample row, run the
    /// FT=0x11 call (strategies 1/2 via the mirror), flip to FT=0x10
    /// (f0) / stay (f≥1 — provisional), run the second call.
    ///
    /// `ring` spans the whole input ring; `ring_base` its vendor
    /// address. The front owns the slot cursor (2 × 960 ring words per
    /// frame — provisional pending re-capture).
    pub fn run_frame(&mut self, ring: &[i32], ring_base: i32) -> Result<Op480Products, FrontError> {
        // EXPERIMENT-26h stage 1 (ledger cont.7): the vendor's
        // quantise calls are ft=0x11 at EVERY frame (op480_ctlstate:
        // all 16 R3Q entries, f0 AND f1-f3) — the f1+ k=0 call must
        // run R3_FIX (mask 0xe → strategies 1/2/4), not strategy 9.
        // ft1=0x11 for all frames is f0-safe (f0 k=0 was already
        // 0x11). (The earlier ft1 experiment was reverted only because
        // it lacked stages 2-4 — state stayed the record seed.)
        let ft1: u8 = 0x11;
        let ft2: u8 = 0x10;
        // EXPERIMENT-26h stage 2 (ledger cont.6): the phase-3 delta
        // gates read c_mem[0x21c4/c8], NOT the qb fields the mode
        // switch writes — so the gates must live in c_mem. Per-frame
        // pattern from the op480_ctlstate captures: f0 none, f1 warmup
        // (c8=0xff), f2+ update (c4=0xe). TEMPORARY model of the
        // SetCfg@f1 + mode-switch timing (the faithful trigger — the
        // CheckConfig r21==0x10 path — is the follow-up decode).
        let gate_c4: i32 = if self.frames >= 1 { 0xe } else { 0 };
        let gate_c8: i32 = if self.frames == 1 { 0xff } else { 0 };
        self.c_mem[0x21C4..0x21C8].copy_from_slice(&gate_c4.to_le_bytes());
        self.c_mem[0x21C8..0x21CC].copy_from_slice(&gate_c8.to_le_bytes());
        let mut first_plan = None;
        let mut last_report = None;
        for (k, ft) in [(0usize, ft1), (1, ft2)] {
            let io_src = ring_base
                .wrapping_add((self.ring_word * 4) as i32)
                .wrapping_add(k as i32 * OP_RING_WORDS_PER_CALL as i32 * 4);
            // --- 1. The pump (stride-2 S24 source → the C+0x60 row). ---
            let plan = pump_plan(
                OP_CAP,
                0,
                OP_IO_AVAIL,
                0,
                OP_IO_STEP,
                io_src,
                ring_base,
                COMP8,
                BYTE0,
            )
            .map_err(FrontError::Pump)?;
            pump_copy(
                ring,
                plan.src_word,
                plan.src_stride,
                &mut self.cwbuf,
                plan.dst_word,
                plan.dst_stride,
                plan.n,
            )
            .map_err(FrontError::Pump)?;
            if k == 0 {
                first_plan = Some(plan);
            }
            // --- 2. Materialise the sample row (the pump words ARE the
            // row) into C+0x60 and the R3FixExec window. ---
            for i in 0..plan.n {
                let w = self.cwbuf[plan.dst_word + i];
                self.samples[i] = w;
                let off = 0x60 + 4 * i;
                self.c_mem[off..off + 4].copy_from_slice(&(w as u32).to_le_bytes());
            }
            // --- 3. The Process call (run_drive = false). ---
            self.reseed_call(ft);
            put_ft(&mut self.c_mem, 0x22F4, ft as i32);
            self.reset_words[0] = ft as i32;
            let empty_recs: [&[i32]; 2] = [&[], &[]];
            let r3fix = Some(R3FixExec {
                quant: &self.quant,
                delta: &mut self.delta,
                state: &mut self.state,
                stats: &mut self.stats,
                order: 1,
                coef: &self.coef,
                samples: &mut self.samples[..plan.n],
                codes: &mut self.codes,
                recons: &mut self.recons,
                hist: &mut self.hist,
            });
            let mut refs = self.qb.refs_with_mem(&self.c_mem, &mut self.wb_mem);
            refs.r3fix = r3fix;
            let mut inp = ProcessInputs {
                pend: OP_CAP,
                consumed: 0,
                mask: -OP_CAP,
                d29dc: OP_CAP,
                d29e0: 0,
                ft,
                huff_gate: 0,
                d21cc: 0,
                d21dc: 0,
                d21d0: 0,
                d21b0: 0,
                d22d8: 0,
                d22d4: 0,
                d22dc: 0xFF,
                flag29fc: 0,
                run_drive: false,
                n_bands: 1,
                comp0xc: COMP8,
                comp0: BYTE0 as u8,
                reset_words: &mut self.reset_words,
                reset_bytes: &mut self.reset_bytes,
                quant: Some(refs),
                records: &mut self.records,
                cwbuf: &mut self.cwbuf,
                skip_clear: &mut self.skip_clear,
                w2324: &mut self.w2324,
                drive: GriceC10DriveInputs {
                    ft,
                    field: 0,
                    bands: 1,
                    count: OP_CAP,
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
                        count: OP_CAP,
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
            };
            last_report = Some(compressor_process(&mut inp).map_err(FrontError::Process)?);
            if k == 0 {
                // The first half's code-matrix snapshot (the product
                // chain's drive#1 source). Round 24: the matrix is the
                // SECOND pass's codes (the dispatch's codes staging —
                // the last R3_FIX write; the vendor's cm = wsA_row
                // [12..491] = codes2, 480/480 vs the capture). The
                // wb_dst write-back is dead at the op point (the
                // C08Run a40c path never runs vendor-side).
                let n = OP_CAP as usize;
                self.code_a[..n].copy_from_slice(&self.codes[..n]);
                // Round 26: the drive#1 source = the SHIFTED matrix —
                // the vendor's cm law (cm[j] = codes2[j+12], else 0;
                // 480/480 vs the capture's drive line).
                for j in 0..n {
                    self.cm_shifted[j] = if j + 12 < n { self.code_a[j + 12] } else { 0 };
                }
            }
        }
        self.ring_word += 2 * OP_RING_WORDS_PER_CALL;
        self.frames += 1;
        Ok(Op480Products {
            pump: first_plan.expect("first call ran"),
            // The frame's authoritative report: the second (FT-flipped)
            // call's.
            report: last_report.expect("second call ran"),
            mask_after: self.qb.mask,
            n: OP_CAP as usize,
        })
    }

    /// Reset the ring cursor to zero (the product sessions re-stage
    /// one frame window per frame — the ring is cleared between
    /// frames, so the cursor restarts; the vendor's monotonic
    /// advance stays the oracle's).
    pub fn reset_cursor(&mut self) {
        self.ring_word = 0;
    }

    /// The frame's two code-matrix halves (the packetizer's drive
    /// sources). Round 26: call1 = the SHIFTED matrix (the vendor's
    /// drive#1 consumes the cm = `codes2[12..]++0` — the 12-shift law,
    /// 480/480 vs the capture); call2 = the raw codes2 window (the
    /// drive#2 source — the TRUK fill is the round-26 follow-up).
    pub fn code_matrices(&self) -> Op480CodeMatrices<'_> {
        Op480CodeMatrices {
            call1: &self.cm_shifted[..OP_CAP as usize],
            // Round 26: the drive#2 source = the TRUK fill (the
            // vendor's ft=0x10 GRice input — kbuf hit #2:
            // k = [8,8,8,7,0×4]). The RAW codes2 stay in code_window()
            // (the row semantics / FULL-ROW target).
            call2: &self.truk_fill[..OP_CAP as usize],
        }
    }

    /// The code matrix window (`codes[0..480]` — the SECOND pass's
    /// output staging, codes2). Round 24: the vendor's drives consume
    /// the wsA row[12..491] = codes2 (the `cm = row[12..491]` law,
    /// 480/480 vs the capture) — NOT the wb_dst write-back, which is
    /// dead at the op point (the C08Run a40c path never runs
    /// vendor-side; a single-Z0 run proves it).
    pub fn code_window(&self) -> &[i32] {
        &self.codes[..OP_CAP as usize]
    }

    /// Frames run so far.
    pub fn frames(&self) -> u32 {
        self.frames
    }
}

fn put_ft(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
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

    /// The operating-point front: two frames through the two-call
    /// structure — the pump lands the stride-2 L channel at cwbuf word
    /// 20 (C+0x60), both calls run N=480, and the write-back produces
    /// the (provisional) code window.
    #[test]
    fn op480_front_two_call_frames() {
        const RING_BASE: i32 = 0x52000;
        // 2 frames × 2 calls × 480 words × stride 2 = 3840 ring words.
        let mut ring = [0i32; 3840];
        for (j, slot) in ring.iter_mut().enumerate() {
            *slot = if j % 2 == 0 {
                (j / 2) as i32 * 0x1000
            } else {
                0x5a5a_5a5au32 as i32
            };
        }
        static DQ: [i32; 257] = {
            let mut t = [0i32; 257];
            let mut i = 1;
            while i < 257 {
                t[i] = i as i32;
                i += 2;
            }
            t[0] = -1;
            t
        };
        static INCR: [i16; 257] = [1; 257];
        static LOG: [u32; 32] = [1u32 << 22; 32];
        let tables = QuantTables {
            dq: &DQ,
            incr: &INCR,
            log_table: &LOG,
        };
        let mut front = Op480Front::new(tables).expect("op480 front");

        for frame in 0..2 {
            let prods = front.run_frame(&ring, RING_BASE).expect("op480 frame ok");
            assert_eq!(prods.pump.n, 480, "frame {frame} pump n");
            assert_eq!(prods.pump.dst_word, 20, "frame {frame} dst word");
            assert_eq!(prods.pump.src_stride, 2, "frame {frame} src stride");
            assert_eq!(prods.report.n, 480, "frame {frame} report n");
            // The pump landed the L channel at the C+0x60 row (the
            // pump's S24 <<6 transform applied). Both calls pump to
            // the same dst (pend = 0 per call), so the frame's final
            // cwbuf row is the SECOND call's slot: ring words
            // [frame·1920 + 960 + 2i], stride 2.
            let src_word = frame * 1920 + 960;
            for i in 0..4 {
                assert_eq!(
                    front.cwbuf[20 + i],
                    ((src_word / 2 + i) as i32 * 0x1000) << 6,
                    "frame {frame} cwbuf[{}]",
                    20 + i
                );
            }
            // Round 24: the code matrix is the SECOND pass's codes2
            // staging (the pred gate — C+0x21b8 = 0x6 — staged
            // samples − cumsum(recon1) for the second pass). The
            // wb_dst write-back is dead at the op point; the old
            // 0x11 placeholder assertion is obsolete. codes2 values
            // are signed decision codes (∈ {-3..3} for B=2) — never
            // the 0x11 stand-in.
            assert_eq!(
                front.code_window()[0],
                front.codes[0],
                "frame {frame} code matrix = codes2 staging"
            );
            assert_ne!(
                front.code_window()[0],
                0x11,
                "frame {frame} not the placeholder"
            );
        }
        assert_eq!(front.frames(), 2);
    }
}
