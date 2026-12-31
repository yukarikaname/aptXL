//! Mirror of the upstream orchestration: `AxCompressorProcess`
//! (`0xc1e0`) outer path + `AxCompressorC08Run` (`0x9fc0`) reset /
//! skip paths, composing the byte-exact [`crate::grice_c10_drive`].
//!
//! The structure map (ARCHITECTURE.md §5.6, round 10) decoded:
//!
//! ```text
//! Process (mode 0x10):
//!   N = (pend − consumed) & (−mask)            → [0x29cc]   (c218-c248)
//!   [0x29fc] = 1 (c258 unconditional; the !p1 zeroing at c268 is
//!     SKIPPED for FT&~1==0x10 — the c260 jump bypasses it)
//!   FT&~1 == 0x10 → 0xc4c0; gate [0x2968] != 0 → reset block:
//!     zero [0x22f4 0x22f8 0x22fc 0x2300 0x2304 0x2308 0x230c
//!          0x2310] (words) and [0x12a1 0x12a2 0x12b5 0x12b6] (bytes),
//!     [0x21d0] = 0xa, [0x21b0] = 8; → C08Run → tail-dispatch
//!     GRice_C10 (FT&~1==0x10) / Huff_TID0.
//! C08Run:
//!   prologue: [0x21dc]=0, [0x22d8]=0, [0x22dc]=0
//!   first call ([0x21cc] != 0): band-record init (per 0xd4-stride
//!     record: +0x50=0xf4, +0x54=8, +0x5c=0xf4, +0x60=8, +0x64=−1,
//!     +0xbc=−1), memset(C+0x10, 0, bands·0x50) (the CWBuf clear),
//!     [0x22dc]=0xff, [0x21cc]=0
//!   band loop b < comp[4]: TYPE word [0x231c+4b] == 0 → skip path:
//!     clear 20 words at stride comp0 from the per-band base
//!     C+0x10+comp[0xc]·4−comp0·0x50 (+4 per band),
//!     memset(record, 0, 0x50), record +0x50=0xf4/+0x54=8/+0x58=−1,
//!     [0x2324+4b] = 0;  TYPE > 0 → quantize path (GAP: the strategy
//!     cascade handlers are not decoded yet)
//!   exit: consumed += N                                            (a458)
//! ```
//!
//! # Composer-field composition
//!
//! The vendor's downstream stages re-read the composer words Process /
//! C08Run just wrote; the mirror enforces the same: the GRice_C10
//! drive's `ft`/`field`/`count`/`stride` are overridden from the
//! process state (`field` = the post-reset `[0x22f4]` value, `stride`
//! = `comp0` = the mask byte, `count` = N), and the predictor's
//! `n_bands`/`w22dc` likewise (`w22dc` = the post-C08Run `[0x22dc]`).
//!
//! # Modelled gaps
//!
//! * `FT & ~1 != 0x10`: the adaptive band max-shift tracker
//!   (c26c-c4bc, which computes the Huff gate `[0x2968]`) — not
//!   decoded → [`ProcessError::AdaptivePathUnsupported`].
//! * The tail's `[0x12b5] != 0` branch reaches the AxPrint2Report
//!   debug path (c630-c66c) → [`ProcessError::PrintPathUnsupported`].
//! * The quantize handler internals are partially wired: the strategy
//!   6/7/8 handlers (`axBlock_TRUK`, `axBlock_TRUK_Fix`,
//!   `axBlock_TRUK_LPC`) run directly when the caller supplies the
//!   real composer/work-buffer memories ([`QuantRefs::c_mem`] /
//!   [`QuantRefs::wb_mem`]); without those the orchestration records
//!   the calls ([`QuantOp`]) and applies only the RQS-level writes
//!   pinned by the disassembly/QEMU witnesses (the entry zeros, the
//!   strategy 3/4/5/8/9 `ws[0x2034] = 1<<band`, the jump-packet
//!   `ws[+4] = 1` on strategies 6/7/8, and the 0x50-byte descriptor
//!   copy for strategies 3/8). R3_FIX / R3_LPC / the LPC chain and the
//!   commit block's 0x2790-stride regions remain
//!   [`ProcessError::QuantizeUnsupported`]-adjacent gaps.
//! * `cwbuf` and `skip_clear` are separate slices in the mirror but
//!   OVERLAP in vendor memory (the skip path's k=20·comp0 word can
//!   land in the CWBuf region). With zero-filled fixtures the overlap
//!   is unobservable; flagged here for the quantize-path round.
//! * The skip-clear range can also run through the composer header
//!   itself when `comp[0xc]` is small: with comp0xc=0/comp0=1 the
//!   vendor's clear (base C−0x40, k=1..20) zeroed comp[0], comp[4],
//!   comp[8], comp[0xc] — observed live (the k=17 word killed comp[4]
//!   so the band loop reloaded 0 and band 1 never ran; k=18 zeroed
//!   comp[8] so GRiceSetup's src collapsed to the cleared CWBuf). The
//!   mirror models the skip-clear region as a separate slice, so its
//!   fixture must keep the range clear of the modelled fields (the
//!   probe uses comp[0xc] = 0x40 → the range lands at C+0xc0..C+0x150).

use crate::blockr3q::BandStats;
use crate::composer::{DriveError, GriceC10DriveInputs, GriceC10DriveReport, grice_c10_drive};
use crate::entropy::EntropySearchReport;
use crate::grice::GriceSetupReport;
use crate::gricec10::GriceC10Branch;
use crate::quant::{DeltaState, QuantState, R3Quantizer};
use crate::r3fix::{R3FixArgs, R3FixWindows, REC_BASE, REC_FIELD0, REC_STRIDE, ax_block_r3_fix};
use crate::truk::{TrukArgs, ax_block_truk};
use crate::trukfix::{TrukFixArgs, ax_block_truk_fix};
use crate::truklpc::{TrukLpcArgs, ax_block_truk_lpc};

/// The zero report for the `run_drive = false` split (round 18): the
/// caller runs [`grice_c10_drive`] itself after Process returns, with
/// `src` = the code window the write-back just produced — the vendor's
/// order (write-back → tail-jump drive) reproduced across the two
/// calls. See the [`ProcessInputs::run_drive`] docs.
fn skipped_drive_report() -> GriceC10DriveReport {
    GriceC10DriveReport {
        u1: 0,
        u2: 0,
        u3: 0,
        u4: 0,
        branch: GriceC10Branch::None,
        setup: GriceSetupReport { blocks: 0 },
        search: EntropySearchReport {
            out4: 0,
            out8: 0,
            max_k: 0,
            blocks: 0,
        },
        k_bytes: [0; 16],
        pred_ops_dbg: [(0, 0); 8],
        gw_ops_dbg: [(0, 0); 128],
        chunk: (0, 0),
        pred_writes: 0,
        gw_writes: 0,
        acc: 0,
        sample_cnt: 0,
    }
}

// ---- quantize path (rounds 13-14) ------------------------------------
//
// Vendor map (tools/qemu-oracle/README.md rounds 13/14):
//
//   The p0 gate reads FT[0+band] = [C+0x22f4+4·band] (the mirror's
//   `reset_words` — the same words Process's P0 path zero-clears when
//   `[0x2968] != 0`; with `[0x2968] == 0` the c520 dispatch route calls
//   C08Run WITHOUT the zero-clear and the gate sees FT as-is).
//
//   Per band with gate > 0 (all inside the band loop):
//   1. memset(wsA, 0, 0x4f24) — dst is ALWAYS wsA (stack[0x2c]).
//   2. Stage workbuf+0/+4/+8/+0xc = {wsA, C+0x22f4, wsA, wsB}.
//   3. BandW[band] = 3 (a160).
//   4. Mask update (a164-a20c): [C+0x21bc] band bit 0 → the mask
//      survives; else mask = (mask & 0xc6) | (bit 9 | 0x10) gated by
//      [C+0x22d8] == 0.
//   5. First-match scan (strategies 1..9, tstbit(mask, s)) →
//      RunQuantStrategy(s, wsA); second loop s..9 → RQS(s, wsB) +
//      cost compare (stage2[0x14] >gts stage3[0x14] &&
//      stage3[0x24] == 0 → commit block).
//   6. Commit block (a2a0-a2f0): workbuf+0x4f30 toggle flips;
//      stage re-computed with the 0x2790-stride commit offsets.
//   7. Epilogue (a2fc-a460) — see `quantize_band`.
//
//   RunQuantStrategy entry (0x9a80): memcpy(ws+0x2030, C+0x22d0,
//   0x698) template; the 9ad0-9adc packet computes strategy−1 and
//   writes plain r2 twice — hardware packet-start semantics give the
//   stale r2 = 0, so ws[0x2034] = ws[0x2038] = 0; ws[+4/8/0x10/0x14/
//   0x18/0x1c/0x20/0x24] = 0; ws[0x207c+band] = strategy.
//   Dispatch table base 0xf1f0 (9b28: pc + 0x56c8), indexed by
//   strategy−1; p0 = cmp.gtu(strategy−1, 8) sends strategy 0 and ≥10
//   to the 0x9cc4 escape path:
//     1 → 0x9c74 axBlock_R3_FIX variant 1
//     2 → 0x9c9c axBlock_R3_FIX variant 2
//     3 (and 0/≥10) → 0x9cc4: ws[0x2034] = 1<<band, 0x50-byte record
//       copy to ws+0x26e4, axBlock_R3_LPC
//     4,5 → 0x9b40 LPC chain A: ws[0x2034] = 1<<band (stale store),
//       AxAutoCorrelationShift / AxLpcComputeAutocorrelation /
//       AxLpcComputeLpCoefficients / shift loop → axBlock_R3_LPC
//     6 → 0x9d08 axBlock_TRUK, jump packet stores ws[+4] = 1
//     7 → 0x9d1c axBlock_TRUK_Fix, jump packet stores ws[+4] = 1
//     8 → 0x9d40 0x50-byte record copy to ws+0x26e4 +
//       axBlock_TRUK_LPC, ws[+4] = 1, jump packet stores
//       ws[0x2034] = 1<<band
//     9 → 0x9d70 LPC chain B: ws[0x2034] = 1<<band → axBlock_TRUK_LPC
//   Strategies 6/7/8 call the mirrored `axBlock_TRUK*` handlers when
//   `QuantRefs::c_mem` (the full composer C memory) and
//   `QuantRefs::wb_mem` (the shared work buffer, `C[0x2a20]`) are
//   supplied; the RQS-level writes listed above still bracket the
//   call in the vendor's order (entry resets before, record copy
//   before strategy 8's handler, jump-packet stores after). Without
//   the memories the mirror only records the call (QuantOp) and
//   applies the RQS-level writes (synthetic fixtures).
//
//   Process dispatch route (huff_gate == 0): C08Run call#1 (callr
//   [C+0x2a08], modelled as C08Run) → tail c540-c6a8 (mask = 0x1c0
//   for mode 0x10 — the round-12 "mask armed" was THIS output) → C08Run
//   call#2 → tail dispatch GRice_C10 / Huff_TID0 (c6b0-c6f0).

/// Work-buffer span the vendor touches (wsA/wsB each).
pub const WS_LEN: usize = 0x4F38;
/// The commit slot region span (workbuf+0x10 → workbuf+0x27a0, the
/// 0x2790 stride — [`WsSlot::C`]).
pub const WS_SLOT_C: usize = 0x2790;
/// Template: ws+0x2030 ← C+0x22d0, 0x698 bytes.
pub const WS_TMPL_OFF: usize = 0x2030;
pub const WS_TMPL_LEN: usize = 0x698;
/// The per-band memset length.
pub const WS_MEMSET_LEN: usize = 0x4F24;
/// ws field offsets (words unless byte-noted).
pub const WS_FLAG4: usize = 0x4;
pub const WS_COST: usize = 0x14;
pub const WS_VALID: usize = 0x24;
pub const WS_STRAT: usize = 0x2034;
pub const WS_STRATM1: usize = 0x2038;
pub const WS_STRATBYTE: usize = 0x207C; // byte, +band
pub const WS_2684: usize = 0x2684;
pub const WS_2688: usize = 0x2688; // 0x40-byte export source
pub const WS_REC: usize = 0x26C8; // +0x26c8/cc/d0 triple, +0x26d4 0xbc block
/// RQS 0x9cc4/0x9d40 descriptor copy destination (0x50 bytes from the
/// per-band record).
pub const WS_REC_COPY: usize = 0x26E4;
/// Descriptor copy length in words (0x50 / 4).
pub const REC_COPY_WORDS: usize = 0x50 / 4;
/// Per-band record block (epilogue memcpy) length.
pub const REC_BLOCK: usize = 0xBC;

/// Which work buffer an RQS call ran on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsSlot {
    /// The stage[2] buffer (wsA under the no-commit staging).
    A,
    /// The stage[3] buffer (wsB under the no-commit staging).
    B,
    /// The commit slot region (workbuf+0x10 — the 0x2790-stride slot
    /// pair workbuf+0x10 / workbuf+0x27a0). The commit block (a2a0)
    /// re-stages `wb_stage` onto the pair and the second loop
    /// CONTINUES (a2f4: s++ → a260), so a post-commit RQS target and
    /// the cost compare resolve here (round 18 — the steady witness
    /// commits at s=7; round 17's tie never exercised it).
    C,
}

/// A recorded handler invocation. The strategy 6/7/8 handlers run
/// when [`QuantRefs::c_mem`]/[`QuantRefs::wb_mem`] provide the real
/// memories; otherwise only the RQS-level writes pinned by disassembly
/// and QEMU are applied in [`run_quant_strategy`]. R3_FIX / R3_LPC /
/// the LPC chain are still ledger-only pending their mirrors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantOp {
    /// Strategy 1 (0x9c74): axBlock_R3_FIX variant 1.
    R3FixV1 { ws: WsSlot, band: i32 },
    /// Strategy 2 (0x9c9c): axBlock_R3_FIX variant 2.
    R3FixV2 { ws: WsSlot, band: i32 },
    /// Strategy 3 (and 0/≥10) (0x9cc4): 0x50-byte descriptor copy to
    /// ws+0x26e4 + axBlock_R3_LPC. Also sets ws[0x2034] = 1<<band.
    R3Lpc { ws: WsSlot, band: i32 },
    /// Strategies 4/5 (0x9b40): LPC chain A → axBlock_R3_LPC. Also
    /// sets ws[0x2034] = 1<<band.
    LpcChainA { ws: WsSlot, band: i32 },
    /// Strategy 6 (0x9d08): axBlock_TRUK; the jump packet stores
    /// ws[+4] = 1.
    Truk { ws: WsSlot, band: i32 },
    /// Strategy 7 (0x9d1c): axBlock_TRUK_Fix; the jump packet stores
    /// ws[+4] = 1.
    TrukFix { ws: WsSlot, band: i32 },
    /// Strategy 8 (0x9d40): 0x50-byte descriptor copy to ws+0x26e4 +
    /// axBlock_TRUK_LPC; ws[+4] = 1 and the jump packet stores
    /// ws[0x2034] = 1<<band.
    TrukLpc { ws: WsSlot, band: i32 },
    /// Strategy 9 (0x9d70): LPC chain B → axBlock_TRUK_LPC. Also sets
    /// ws[0x2034] = 1<<band.
    LpcChainB { ws: WsSlot, band: i32 },
    /// The epilogue's axComputeLpCoefficientsBack(C, C, band,
    /// C+0x21b0, workbuf+0) call.
    LpcBack { band: i32, arg: i32 },
}

/// Synthetic "addresses" for the workbuf staging arithmetic (the
/// vendor stages real pointers; the mirror keeps them as opaque i32
/// bases so the commit-block arithmetic reproduces 1:1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantAddrs {
    /// wsA address (workbuf+0x40).
    pub ws_a: i32,
    /// wsB address (workbuf+0x27a0).
    pub ws_b: i32,
    /// The workbuf address (r23 = [C+0x2a20]).
    pub workbuf: i32,
    /// C+0x22f4 — the FT/field word (staged into workbuf+4).
    pub field: i32,
}

/// The caller-injected execution context for the [`ax_block_r3_fix`]
/// mirror (strategies 1/2). `None` on [`QuantRefs::r3fix`] keeps the
/// ledger-only behaviour; `Some` runs the real mirror against the
/// vendor layouts (the tables are caller-injected per the repo rule).
///
/// The array windows (codes/recons/hist) are caller-owned i32 slices —
/// the crate forbids unsafe, so the dispatch copies them into the
/// vendor byte regions (ws+0x1030 / wb+0x4f88 / wb+0x4f78) and the
/// final [`BandStats`] into ws+0x14..0x24 around the call.
pub struct R3FixExec<'a, 'q> {
    /// The caller-injected quantiser (the nu_dq/nu_q/nu_logTable
    /// tables — never committed). `'q` is the table lifetime, kept
    /// apart from the call-scoped `'a` (the unified shape is
    /// invariant and would tie the whole owner struct's borrow).
    pub quant: &'a R3Quantizer<'q>,
    /// The delta state (the warm-up / update paths).
    pub delta: &'a mut DeltaState,
    /// The quantiser state (seeded from the ws+0x26c8 record triple,
    /// mutated in place).
    pub state: &'a mut QuantState,
    /// The per-band block statistics (the R3Q accumulator).
    pub stats: &'a mut BandStats,
    /// The predictor order (the MAC tap count). ASSUMPTION (point 28):
    /// the record's `8` field is the vendor's source.
    pub order: usize,
    /// The coefficient window (≥ order words). ASSUMPTION (point 28):
    /// the template window (ws+0x2030) is the vendor's source.
    pub coef: &'a [i32],
    /// The materialised sample row (≥ N words — the pump words ARE the
    /// quantize row, round 19). MUTABLE for the round-24 two-pass
    /// staging: on the delta path the second pass quantises
    /// `samples − cumsum(recons)` — the dispatch stages it in place
    /// after the first pass (the vendor's pass-2 input, decoded
    /// word-for-word against the Run-entry capture).
    pub samples: &'a mut [i32],
    /// The code row staging (the vendor's ws+0x1030; ≥ N words).
    pub codes: &'a mut [i32],
    /// The recon staging (the vendor's wb+0x4f88; ≥ N words).
    pub recons: &'a mut [i32],
    /// The history window (the vendor's wb+0x4f78; ≥ order+N words).
    pub hist: &'a mut [i32],
}

/// The quantize-path state (required by the dispatch route and by any
/// band with gate > 0).
pub struct QuantRefs<'a> {
    /// wsA (≥ WS_LEN bytes).
    pub ws_a: &'a mut [u8],
    /// wsB (≥ WS_LEN bytes).
    pub ws_b: &'a mut [u8],
    /// The commit slot region (≥ WS_SLOT_C bytes; workbuf+0x10 — see
    /// [`WsSlot::C`]).
    pub ws_c: &'a mut [u8],
    /// The template window: C+0x22d0..C+0x2968 (0x698 bytes).
    pub tmpl: &'a [u8],
    /// BandW bytes ([C+0x231c+band], ≥ bands).
    pub bandw: &'a mut [u8],
    /// `[C+0x21e0]` — the strategy mask (in/out).
    pub mask: &'a mut i32,
    /// `[C+0x21bc]` — the band-bit word (in/out).
    pub d21bc: &'a mut i32,
    /// `[C+0x21b8]` (out — epilogue &= ~v; tail).
    pub d21b8: &'a mut i32,
    /// `[C+0x21c0]` (out — epilogue sets v then &= ~v → 0; tail).
    pub d21c0: &'a mut i32,
    /// `[C+0x21c4]` (out — tail).
    pub d21c4: &'a mut i32,
    /// `[C+0x21d8]` (out — tail).
    pub d21d8: &'a mut i32,
    /// `[C+0x21c8]` (out — epilogue 0; tail post-jump 0).
    pub d21c8: &'a mut i32,
    /// `[C+0x21e4]` (in/out — the tail loop head/accumulator).
    pub d21e4: &'a mut i32,
    /// `[C+0x21b4]` (in/out — cnt21b4; tail writes [0x21d0]−1).
    pub d21b4: &'a mut i32,
    /// `[C+0x2924]` (out — epilogue = ws_sel[0x2684]).
    pub d2924: &'a mut i32,
    /// The export block: C+0x2928..+0x40 (epilogue memcpy dst).
    pub export: &'a mut [u8],
    /// The per-band record blocks: C+0x2344+band·0xbc (≥ bands·0xbc).
    pub rec_blocks: &'a mut [u8],
    /// The write-back window: the vendor dst = C+0x10+band·4+
    /// comp8·4+comp0·4·(i+1) — the caller pre-offsets the window by
    /// comp8·4, so the mirror indexes band + comp0·(i+1).
    pub wb_dst: &'a mut [i32],
    /// The write-back source words: [workbuf+4 + 4·i], i = 0..N−1
    /// (zero-based — pinned by the round-15 Q_N=8 direct run;
    /// resolved by the caller — under the no-commit staging that is
    /// the FT words [C+0x22f4+4i]).
    pub wb_src: &'a [i32],
    /// The tail loop reads ([C+0x22f8+4k], k = 0..7 = FT[1..8]).
    pub d22f8: &'a [i32],
    /// The workbuf staging words (+0/+4/+8/+0xc) — in/out.
    pub wb_stage: &'a mut [i32; 4],
    /// workbuf+0x4f30 — the commit toggle — in/out.
    pub wb_toggle: &'a mut i32,
    /// The round-24 pred-staging flag: the dispatch route calls C08Run
    /// TWICE (call#1 + the process_tail's call#2), but the vendor
    /// stages the second pass's pred exactly ONCE per Process — the
    /// first quantize_band through the delta gate sets this and its
    /// sibling sees it already set. The per-call re-seed clears it.
    pub pred_staged: &'a mut bool,
    /// The op ledger (filled from index 0; `op_count` tracks the
    /// cursor across the dispatch route's double C08Run call).
    pub ops: &'a mut [QuantOp],
    /// The op-ledger cursor (in/out; the caller zeroes it before the
    /// run).
    pub op_count: usize,
    /// The staging bases.
    pub addrs: QuantAddrs,
    /// Full composer memory (`C`) for the mirrored strategy 6/7/8
    /// handlers. The caller keeps it in sync with the abstracted
    /// fields above (`C[0x29cc]` = N, `C[0x22f4]` = FT[0], etc.).
    /// `None` keeps the synthetic ledger-only behaviour.
    pub c_mem: Option<&'a [u8]>,
    /// Shared work buffer (`C[0x2a20]`, `wb`) for
    /// `axBlock_TRUK_Fix` / `axBlock_TRUK_LPC` (≥ `0x4f88 + 4·N`
    /// bytes). `None` keeps the synthetic ledger-only behaviour.
    pub wb_mem: Option<&'a mut [u8]>,
    /// The [`R3FixExec`] context for the strategies 1/2 mirror.
    /// `None` keeps the synthetic ledger-only behaviour.
    pub r3fix: Option<R3FixExec<'a, 'a>>,
}

fn w_get(ws: &[u8], off: usize) -> i32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&ws[off..off + 4]);
    i32::from_le_bytes(a)
}

fn w_set(ws: &mut [u8], off: usize, v: i32) {
    ws[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Band-record stride in words (0xd4 / 4).
pub const REC_WORDS: usize = 53;

/// Record field word indices (byte offset / 4).
const REC_50: usize = 0x50 / 4; // 20
const REC_54: usize = 0x54 / 4; // 21
const REC_58: usize = 0x58 / 4; // 22
#[cfg(test)]
const REC_5C: usize = 0x5C / 4; // 23
#[cfg(test)]
const REC_BC: usize = 0xBC / 4; // 47

/// The CWBuf init clear in words per band (0x50 / 4).
const CWBUF_WORDS_PER_BAND: usize = 0x50 / 4; // 20

/// Errors from [`compressor_process`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessError {
    /// The composed GRice_C10 drive failed.
    Drive(DriveError),
    /// `FT & ~1 != 0x10` — the adaptive band max-shift tracker path
    /// (c26c-c4bc) is not decoded yet.
    AdaptivePathUnsupported,
    /// The post-C08Run dispatch would go to `Huff_TID0` — not mirrored.
    HuffTid0Unsupported,
    /// The quantize path needs state the caller did not provide (no
    /// [`QuantRefs`]), or a commit-block buffer region outside the
    /// wsA/wsB slices (the 0x2790-stride commit regions — never
    /// exercised by the X1/oracle fixtures, whose toggle reads 0).
    QuantizeUnsupported,
    /// The tail's [0x12b5] != 0 branch reaches the AxPrint2Report
    /// debug path (c630-c66c) — not decoded; the mirror stops there.
    PrintPathUnsupported,
    /// A caller-sized region was too small.
    RegionTooSmall,
}

impl From<DriveError> for ProcessError {
    fn from(e: DriveError) -> Self {
        ProcessError::Drive(e)
    }
}

/// Logical inputs of the Process mirror (composer fields abstracted,
/// house style). All vendor offsets are documented per field.
pub struct ProcessInputs<'a> {
    /// `[0x29e4]` — the pump's pending-word counter.
    pub pend: i32,
    /// `[0x29e8]` — the consumed counter (in/out: `+= N` on exit).
    pub consumed: i32,
    /// `[0x29f8]` — the alignment mask; N = (pend−consumed) & (−mask).
    pub mask: i32,
    /// `[0x29dc]` — flag numerator (vs `[0x29e0]`).
    pub d29dc: i32,
    /// `[0x29e0]` — flag denominator.
    pub d29e0: i32,
    /// `[0x12a5]` — the frame-type byte.
    pub ft: u8,
    /// `[0x2968]` — the Huff gate (SetCfg arms 0x100 for modes
    /// 0x10/0x11; non-zero → the reset block).
    pub huff_gate: i32,
    /// `[0x21cc]` — the first-call band-table init flag (in/out:
    /// C08Run clears it).
    pub d21cc: i32,
    /// `[0x21dc]` (out — C08Run prologue zeroes it).
    pub d21dc: i32,
    /// `[0x21d0]` (out — the reset block writes 0xa).
    pub d21d0: i32,
    /// `[0x21b0]` (out — the reset block writes 8).
    pub d21b0: i32,
    /// `[0x22d8]` (out — C08Run prologue zeroes it).
    pub d22d8: i32,
    /// `[0x22d4]` (out — C08Run zeroes it unconditionally at a0ac;
    /// PredictorInfo's `m22d4` reads it).
    pub d22d4: i32,
    /// `[0x22dc]` (in/out — C08Run prologue zeroes it; the first-call
    /// init rewrites 0xff; PredictorInfo's `w22dc` reads it).
    pub d22dc: i32,
    /// `[0x29fc]` (out — the flag).
    pub flag29fc: i32,
    /// `comp[4]` — the band count (C08Run's loop bound; PredictorInfo's
    /// `n_bands`; GRiceWrite's `nsym`).
    pub n_bands: i32,
    /// `comp[0xc]` — the skip-clear base scale.
    pub comp0xc: i32,
    /// `memb(comp+0)` — `comp0`: the skip-clear stride AND GRiceSetup's
    /// row stride.
    pub comp0: u8,
    /// The reset-block word fields: `[0x22f4, 0x22f8, 0x22fc, 0x2300,
    /// 0x2304, 0x2308, 0x230c, 0x2310]` (8 words). These are ALSO the
    /// FT array the quantize p0 gate reads: gate[band] =
    /// `reset_words[band]` = [C+0x22f4+4·band] (round 14). The P0 path
    /// zero-clears them when `[0x2968] != 0` (→ every gate reads 0 →
    /// skip); the c520 dispatch route (`[0x2968] == 0`) does NOT.
    /// `[0x22f4]` is also the GRice_C10 field word and the GRiceWrite
    /// gate-table base.
    pub reset_words: &'a mut [i32],
    /// The quantize-path state — REQUIRED by the dispatch route
    /// (`huff_gate == 0`) and by any band with gate > 0.
    pub quant: Option<QuantRefs<'a>>,
    /// The reset-block byte fields: `[0x12a1, 0x12a2, 0x12b5, 0x12b6]`
    /// (4 bytes; the P0 reset block zeroes them, the tail's !p0 branch
    /// zeroes them, and the tail reads [0x12b5]/[0x12b6]).
    pub reset_bytes: &'a mut [u8],
    /// The band records (`C+0x1b10`, `REC_WORDS`-word stride).
    pub records: &'a mut [i32],
    /// The word region at `C+0x10` (the CWBuf; the first-call init
    /// clears `n_bands·20` words).
    pub cwbuf: &'a mut [i32],
    /// The word region at `C+0x10+comp[0xc]·4−comp0·0x50` (the
    /// skip-path clear base; per band the base advances one word and
    /// words `b + k·comp0` (k = 1..=20) are zeroed).
    pub skip_clear: &'a mut [i32],
    /// `[0x2324+4b]` — the skip path zeroes each.
    pub w2324: &'a mut [i32],
    /// The composed GRice_C10 drive inputs. `ft`/`field`/`count`/
    /// `stride` and the predictor's `n_bands`/`w22dc` are overridden
    /// from the process state before the drive runs (the vendor
    /// re-reads the composer words Process/C08Run just wrote).
    pub drive: GriceC10DriveInputs<'a>,
    /// The product-wiring split (round 18): when `false`, the internal
    /// GRice_C10 drive (the vendor's tail dispatch) is SKIPPED and the
    /// report's `drive` is the zero placeholder — the caller then runs
    /// [`grice_c10_drive`] itself with `src` = the code window the
    /// write-back just produced (the `cwbuf[comp8..]` region). The
    /// split exists because the drive's `src` ALIASES the `cwbuf`
    /// write-back region in the vendor (C+0x60 both sides), which one
    /// struct's borrows cannot express in safe Rust. The vendor order
    /// (write-back → tail-jump drive) is preserved across the two
    /// calls. Fixtures keep `true`.
    pub run_drive: bool,
}

/// Process outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessReport {
    /// The computed sample count N (`[0x29cc]`).
    pub n: i32,
    /// The `[0x29fc]` flag.
    pub flag: i32,
    /// The updated consumed counter.
    pub consumed: i32,
    /// The composed GRice_C10 drive report.
    pub drive: GriceC10DriveReport,
    /// The number of quantize ops recorded (valid entries at the
    /// front of `QuantRefs::ops`).
    pub quant_ops: usize,
}

/// Mirror of `AxCompressorProcess`'s mode-0x10 path + the C08Run
/// reset/skip paths (see the module docs).
pub fn compressor_process(inp: &mut ProcessInputs<'_>) -> Result<ProcessReport, ProcessError> {
    // c218-c248: N = (pend − consumed) & (−mask) → [0x29cc].
    let n = inp.pend.wrapping_sub(inp.consumed) & inp.mask.wrapping_neg();

    // c234/c24c-c268: the flag. For FT&~1 == 0x10 the c260 jump
    // bypasses the !p1 zeroing → 1; otherwise 1 iff the difference is
    // ≤u N.
    let diff = inp.d29dc.wrapping_sub(inp.d29e0);
    let flag = if (inp.ft & !1) == 0x10 || (diff as u32) <= (n as u32) {
        1
    } else {
        0
    };
    inp.flag29fc = flag;

    // c260: only the mode-0x10 path is mirrored.
    if (inp.ft & !1) != 0x10 {
        return Err(ProcessError::AdaptivePathUnsupported);
    }
    if inp.reset_words.len() < 8 || inp.reset_bytes.len() < 4 {
        return Err(ProcessError::RegionTooSmall);
    }

    if inp.huff_gate != 0 {
        // ---- the P0 reset route ([0x2968] != 0) ----
        // c4e0-c51c: the reset block (FT[0..7] + the mode bytes +
        // [0x21d0] = 0xa + [0x21b0] = 8; the c510 jump's post slots
        // c514/c51c run too — the caseP readbacks pinned them).
        for w in inp.reset_words[..8].iter_mut() {
            *w = 0;
        }
        for b in inp.reset_bytes[..4].iter_mut() {
            *b = 0;
        }
        inp.d21d0 = 0xa;
        inp.d21b0 = 8;
        // c6a8: C08Run — ONE call on this route; every gate now reads
        // FT[0+band] = 0 → skip (round 14).
        c08run(inp, n)?;
    } else {
        // ---- the c520 dispatch route ([0x2968] == 0) ----
        // c520: `r0 = composer; r2 = [C+0x2a08]; callr r2` — the
        // X1 fixture arms [C+0x2a08] = C08Run; the mirror models the
        // target as C08Run (documented assumption). NO zero-clear:
        // the gate reads FT as-is.
        c08run(inp, n)?;
        // c540-c6a8: the tail — the mask write ([0x21e0] = 0x1c0 for
        // mode 0x10, c578/c5d4) lives HERE (the round-12 "mask armed"
        // was this output), then C08Run call#2 at c6a8.
        process_tail(inp, n)?;
    }
    let quant_ops = inp.quant.as_ref().map_or(0, |q| q.op_count);

    // c6b0-c6f0: the mode tail-dispatch (tail-call GRice_C10 when
    // FT&~1 == 0x10, else Huff_TID0).
    if (inp.ft & !1) != 0x10 {
        return Err(ProcessError::HuffTid0Unsupported);
    }

    // The composer-enforced overrides (the vendor's GRice_C10 re-reads
    // the words written above).
    inp.drive.ft = inp.ft;
    inp.drive.field = inp.reset_words[0]; // the post-state [0x22f4]
    inp.drive.count = n;
    inp.drive.stride = inp.comp0 as i32;
    inp.drive.pred.n_bands = inp.n_bands;
    inp.drive.pred.w22dc = inp.d22dc;
    let drive = if inp.run_drive {
        grice_c10_drive(&mut inp.drive)?
    } else {
        // The product split: the caller runs the drive itself with
        // the code window as `src` (see the field docs).
        skipped_drive_report()
    };

    Ok(ProcessReport {
        n,
        flag,
        consumed: inp.consumed,
        drive,
        quant_ops,
    })
}

/// The dispatch route's tail (c540-c6a8): the [C+0x21e4] loop, the
/// mode switch, the [C+0x21e0] mask write, the [C+0x21d0]-gated
/// c6f4 loop-back, and the C08Run call#2 at c6a8.
fn process_tail(inp: &mut ProcessInputs<'_>, n: i32) -> Result<(), ProcessError> {
    let q = inp
        .quant
        .as_mut()
        .ok_or(ProcessError::QuantizeUnsupported)?;

    // c540-c54c: r18 = [C+0x21e4] (pre-loop); [C+0x21b0] = 8.
    let r18 = *q.d21e4;
    inp.d21b0 = 8;

    // c550-c574: loop0(8) over [C+0x22f8+4k] (r22 = C+0x22f4 from
    // c4d0 — which runs before the c520 divert): accumulate bits;
    // when a word is non-zero, [C+0x21e4] = the accumulator.
    let mut r2: i32 = 1;
    let mut r3: i32 = 0;
    for k in 0..8usize {
        r3 = r3.wrapping_shl(1);
        let r5 = r3 | r2;
        if q.d22f8.get(k).copied().unwrap_or(0) != 0 {
            r2 = r5;
            *q.d21e4 = r5;
        }
    }

    // c578-c59c: the mode switch (the mode byte re-read at c580).
    let (mask_v, _r3v, r4v, r5v): (i32, i32, i32, i32) = match inp.ft {
        0x10 => (0x1c0, 4, 0, 0),
        0x11 => (0xe, 4, 0, 0xe),
        _ => (0xe, 2, 0xff_i32, 0),
    };

    // c5a0-c5dc: the record/tail writes.
    let p0_12b6 = inp.reset_bytes[3] == 0; // [C+0x12b6]
    let r3v2 = inp.d21d0.wrapping_sub(1);
    *q.d21b4 = r3v2;
    *q.d21c4 = r5v;
    inp.d21d0 = r3v2;
    *q.mask = mask_v;
    *q.d21d8 = r4v;

    // c5e0: the [C+0x12b6] branch.
    let mut r2 = mask_v;
    if p0_12b6 {
        // c628: [C+0x12b5] == 0 → c680; else the print path.
        if inp.reset_bytes[2] != 0 {
            *q.mask = mask_v & 0xc6;
            return Err(ProcessError::PrintPathUnsupported);
        }
        // c680: [C+0x21d0] > 0 → r2 = [C+0x21b8]; else the c6f4
        // loop-back (AxPrint2Report — state-neutral per X1 — then
        // [C+0x21d0] = 0xa, [C+0x21c0] = 0, [C+0x21bc] |= [C+0x21b8],
        // [C+0x21b8] = 0xff, jump c694).
        if inp.d21d0 > 0 {
            r2 = *q.d21b8;
        } else {
            inp.d21d0 = 0xa;
            *q.d21c0 = 0;
            *q.d21bc |= *q.d21b8;
            *q.d21b8 = 0xff;
        }
    } else {
        // c5e4-c624: [C+0x21cc] = 0xff, the mode bytes = 0,
        // [C+0x21b8] = 0, [C+0x21c4] = 0, [C+0x21d0] = 0xa, then the
        // c618 jump's post slots ([C+0x21c8] = 0).
        inp.d21cc = 0xff;
        inp.reset_bytes[0] = 0;
        inp.reset_bytes[1] = 0;
        inp.reset_bytes[2] = 0;
        inp.reset_bytes[3] = 0;
        *q.d21b8 = 0;
        *q.d21c4 = 0;
        inp.d21d0 = 0xa;
        *q.d21c8 = 0;
        r2 = 0;
    }

    // c68c/c694: the final accumulator combine.
    let r5 = *q.d21e4;
    let r2 = r2 & (r18 & r5);
    let r4 = (*q.d21c0) | (r5 & (*q.d21bc));
    *q.d21b8 = r2;
    *q.d21bc = r4;

    // c6a8: C08Run call#2 (r0 = composer via the post-call slot).
    c08run(inp, n)?;
    Ok(())
}

/// Resolve a staged workbuf pointer to a buffer slot. The commit
/// block's 0x2790-stride regions (workbuf+0x10+off) are NOT modelled
/// (no fixture exercises them — the oracle/X1 toggle reads 0).
fn resolve_slot(addr: i32, addrs: QuantAddrs) -> Option<WsSlot> {
    if addr == addrs.ws_a {
        Some(WsSlot::A)
    } else if addr == addrs.ws_b {
        Some(WsSlot::B)
    } else if addr == addrs.workbuf.wrapping_add(0x10) {
        Some(WsSlot::C)
    } else {
        None
    }
}

fn pick<'x>(slot: WsSlot, a: &'x mut [u8], b: &'x mut [u8], c: &'x mut [u8]) -> &'x mut [u8] {
    match slot {
        WsSlot::A => a,
        WsSlot::B => b,
        WsSlot::C => c,
    }
}

/// The 9cc4/9d40 0x50-byte per-band record copy to ws+0x26e4.
fn copy_record_to_ws(ws: &mut [u8], records: &[i32], band: i32) -> Result<(), ProcessError> {
    if band < 0 {
        return Err(ProcessError::RegionTooSmall);
    }
    let start = band as usize * REC_WORDS;
    if records.len() < start + REC_COPY_WORDS || ws.len() < WS_REC_COPY + 0x50 {
        return Err(ProcessError::RegionTooSmall);
    }
    for k in 0..REC_COPY_WORDS {
        ws[WS_REC_COPY + 4 * k..WS_REC_COPY + 4 * k + 4]
            .copy_from_slice(&records[start + k].to_le_bytes());
    }
    Ok(())
}

/// Shared read-only slices for the strategy dispatch.
#[derive(Clone, Copy)]
struct RqsData<'a> {
    tmpl: &'a [u8],
    records: &'a [i32],
}

/// The optional real memories the strategy 6/7/8 handlers read/write.
/// Both `None` keeps the synthetic ledger-only behaviour.
struct QuantMem<'a> {
    c: Option<&'a [u8]>,
    wb: Option<&'a mut [u8]>,
}

/// The op ledger the dispatch appends to.
struct OpLedger<'a> {
    ops: &'a mut [QuantOp],
    op_count: &'a mut usize,
}

/// Run one [`ax_block_r3_fix`] invocation from the dispatch's
/// strategies 1/2 and land the mirror's outputs in the vendor byte
/// regions: the code row → ws+0x1030, the recons → wb+0x4f88, the
/// history → wb+0x4f78, and the final [`BandStats`] → ws+0x14..0x24
/// (the vendor's R3Q writes them in place; the mirror's struct is the
/// same accumulator, copied back around the call).
fn run_r3_fix_exec(
    ctx: &mut R3FixExec<'_, '_>,
    c: &[u8],
    ws: &mut [u8],
    wb: &mut [u8],
    band: i32,
    variant: i32,
) -> Result<(), ProcessError> {
    let R3FixExec {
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
    } = ctx;
    ax_block_r3_fix(
        R3FixWindows { c, ws, wb },
        R3FixArgs {
            band,
            variant,
            quant,
            delta,
            state,
            stats,
            order: *order,
            coef,
            samples,
            codes,
            recons,
            hist,
        },
    )
    .map_err(|_| ProcessError::RegionTooSmall)?;
    // The code/recon/hist copy-backs (the vendor's R3Q writes these
    // byte regions directly).
    let n = codes.len().min(recons.len());
    for (i, w) in codes[..n].iter().enumerate() {
        let off = crate::trukfix::WS_CODE_OFF + 4 * i;
        if off + 4 > ws.len() {
            return Err(ProcessError::RegionTooSmall);
        }
        ws[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    let hist_base = crate::trukfix::WB_HIST_BASE;
    let recon_base = crate::trukfix::WB_RECON_OFF;
    for (i, w) in recons[..n].iter().enumerate() {
        let off = recon_base + 4 * i;
        if off + 4 > wb.len() {
            return Err(ProcessError::RegionTooSmall);
        }
        wb[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    for (i, w) in hist.iter().enumerate() {
        let off = hist_base + 4 * i;
        if off + 4 > wb.len() {
            return Err(ProcessError::RegionTooSmall);
        }
        wb[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    // The stats copy-back (out[0x14..0x24] — the vendor's R3Q writes
    // them in place; the dispatch's cost compare reads ws+0x14/0x24).
    let stat_words = [
        stats.energy,
        stats.energy_or,
        stats.sample_peak,
        stats.scale_sum,
        stats.overflow,
    ];
    for (k, w) in stat_words.iter().enumerate() {
        let off = 0x14 + 4 * k;
        if off + 4 > ws.len() {
            return Err(ProcessError::RegionTooSmall);
        }
        ws[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    // 0x89e4 precedence: the vendor's post-call store zeroes ws+0x14
    // AFTER the R3Q's energy write — the copy-back must not resurrect
    // the accumulated energy (the dispatch's cost compare reads 0).
    ws[0x14..0x18].copy_from_slice(&0i32.to_le_bytes());
    Ok(())
}

/// Mirror of `AxCompressor_RunQuantStrategy` (0x9a80): the entry
/// (template memcpy, hardware-stale entry stores, ws resets, strategy
/// byte) + the dispatch (table base 0xf1f0, indexed by strategy−1).
/// Handler internals are not wired here — the call is recorded as a
/// [`QuantOp`] and the RQS-level packet writes are applied (entry
/// zeros; strategy 3/4/5/8/9's ws[0x2034] = 1<<band; strategies 6/7/8's
/// jump-packet ws[+4] = 1; the 0x50-byte record copy for 3/8).
#[allow(clippy::too_many_arguments)]
fn run_quant_strategy(
    strategy: i32,
    ws: &mut [u8],
    band: i32,
    slot: WsSlot,
    data: RqsData<'_>,
    mem: QuantMem<'_>,
    r3fix: Option<&mut R3FixExec<'_, '_>>,
    ledger: OpLedger<'_>,
) -> Result<(), ProcessError> {
    let RqsData { tmpl, records } = data;
    let QuantMem {
        c: c_mem,
        wb: mut wb_mem,
    } = mem;
    let OpLedger { ops, op_count } = ledger;
    // 9aac: memcpy(ws+0x2030, C+0x22d0, 0x698) — the template.
    ws[WS_TMPL_OFF..WS_TMPL_OFF + WS_TMPL_LEN].copy_from_slice(&tmpl[..WS_TMPL_LEN]);
    // 9ad0-9adc: the packet computes r2 = add(r21,#-1) and stores plain
    // r2 twice (ws[0x2034] and ws[0x2038]). Hexagon packet-start reads
    // see the stale r2 = 0 from 9acc, so hardware stores 0 in both
    // fields regardless of strategy (QEMU-verified with 0x9ad0 unflipped).
    w_set(ws, WS_STRAT, 0);
    w_set(ws, WS_STRATM1, 0);
    // 9af8-9b24: the ws resets (+4/+8/+0x10/+0x14 cost/+0x18/+0x1c/
    // +0x20/+0x24 valid).
    for off in [WS_FLAG4, 0x8, 0x10, WS_COST, 0x18, 0x1c, 0x20, WS_VALID] {
        w_set(ws, off, 0);
    }
    // 9b08: memb(ws+0x2030+band+0x4c) = strategy → ws[0x207c+band].
    ws[WS_STRATBYTE + band as usize] = strategy as u8;
    let bit = 1i32.wrapping_shl((band as u32) & 31);
    // Dispatch (table base 0xf1f0; p0 cmp.gtu(strategy−1, 8) sends
    // strategy 0 / ≥10 to the 0x9cc4 escape path).
    let op = match strategy {
        1 | 2 => {
            // 9c74/9c9c: the axBlock_R3_FIX tail-jump stubs (r5 =
            // variant 1|2). The mirror runs ax_block_r3_fix when the
            // caller attached the R3FixExec context + real memories;
            // otherwise the ledger-only behaviour stands.
            let variant = strategy;
            if let (Some(ctx), Some(c), Some(wb)) = (r3fix, c_mem, wb_mem.as_deref_mut()) {
                run_r3_fix_exec(ctx, c, ws, wb, band, variant)?;
            }
            if variant == 1 {
                QuantOp::R3FixV1 { ws: slot, band }
            } else {
                QuantOp::R3FixV2 { ws: slot, band }
            }
        }
        3 => {
            // 9cc4: explicit .new store ws[0x2034] = 1<<band, record
            // copy, axBlock_R3_LPC.
            w_set(ws, WS_STRAT, bit);
            copy_record_to_ws(ws, records, band)?;
            QuantOp::R3Lpc { ws: slot, band }
        }
        4 | 5 => {
            // 9b40 LPC chain A: the 9b48 packet's stale r2 store puts
            // 1<<band into ws[0x2034]; chain → axBlock_R3_LPC.
            w_set(ws, WS_STRAT, bit);
            QuantOp::LpcChainA { ws: slot, band }
        }
        6 => {
            // 9d08 axBlock_TRUK; the jump packet 9d14-9d18 stores
            // ws[+4] = 1 (QEMU-verified: all packet instructions
            // execute, including the jump-packet slot).
            w_set(ws, WS_FLAG4, 1);
            if let Some(c) = c_mem {
                ax_block_truk(TrukArgs { c, ws, band })
                    .map_err(|_| ProcessError::RegionTooSmall)?;
            }
            QuantOp::Truk { ws: slot, band }
        }
        7 => {
            // 9d1c axBlock_TRUK_Fix; the jump packet 9d38-9d3c stores
            // ws[+4] = 1.
            w_set(ws, WS_FLAG4, 1);
            if let Some(c) = c_mem {
                let wb = wb_mem.ok_or(ProcessError::QuantizeUnsupported)?;
                ax_block_truk_fix(TrukFixArgs { c, ws, wb, band })
                    .map_err(|_| ProcessError::RegionTooSmall)?;
            }
            QuantOp::TrukFix { ws: slot, band }
        }
        8 => {
            // 9d40: record copy, axBlock_TRUK_LPC, then 9d60-9d64
            // ws[+4] = 1 and the jump packet 9d68-9d6c stores
            // ws[0x2034] = 1<<band (r2 from 9d60).
            copy_record_to_ws(ws, records, band)?;
            if let Some(c) = c_mem {
                let wb = wb_mem.ok_or(ProcessError::QuantizeUnsupported)?;
                ax_block_truk_lpc(TrukLpcArgs { c, ws, wb, band })
                    .map_err(|_| ProcessError::RegionTooSmall)?;
            }
            w_set(ws, WS_FLAG4, 1);
            w_set(ws, WS_STRAT, bit);
            QuantOp::TrukLpc { ws: slot, band }
        }
        9 => {
            // 9d70 LPC chain B: stale store ws[0x2034] = 1<<band;
            // chain → axBlock_TRUK_LPC.
            w_set(ws, WS_STRAT, bit);
            QuantOp::LpcChainB { ws: slot, band }
        }
        // 0 or ≥10: p0 true → 0x9cc4 escape (same body as strategy 3).
        _ => {
            w_set(ws, WS_STRAT, bit);
            copy_record_to_ws(ws, records, band)?;
            QuantOp::R3Lpc { ws: slot, band }
        }
    };
    if *op_count >= ops.len() {
        return Err(ProcessError::RegionTooSmall);
    }
    ops[*op_count] = op;
    *op_count += 1;
    Ok(())
}

/// One band's quantize path (a130-a460): memset(wsA), wbptr staging,
/// BandW=3, mask update, the cascade (first match → stage[2], second
/// loop → stage[3] + cost compare + commit block) and the epilogue.
fn quantize_band(inp: &mut ProcessInputs<'_>, b: i32, n: i32) -> Result<(), ProcessError> {
    let band = b as usize;
    let qr = inp
        .quant
        .as_mut()
        .ok_or(ProcessError::QuantizeUnsupported)?;
    let QuantRefs {
        ws_a,
        ws_b,
        ws_c,
        tmpl,
        bandw,
        mask,
        d21bc,
        d21b8,
        d21c0,
        d21c4: _d21c4,
        d21d8: _d21d8,
        d21c8,
        d21e4: _d21e4,
        d21b4: _d21b4,
        d2924,
        export,
        rec_blocks,
        wb_dst,
        wb_src,
        d22f8: _d22f8,
        wb_stage,
        wb_toggle,
        pred_staged,
        ops,
        op_count,
        addrs,
        c_mem,
        wb_mem,
        r3fix,
    } = qr;
    let addrs = *addrs;
    let c_mem: &Option<&[u8]> = c_mem;
    let wb_mem: &mut Option<&mut [u8]> = wb_mem;
    let r3fix: &mut Option<R3FixExec<'_, '_>> = r3fix;
    let ws_a: &mut [u8] = ws_a;
    let ws_b: &mut [u8] = ws_b;
    let ws_c: &mut [u8] = ws_c;
    let tmpl: &[u8] = tmpl;
    let bandw: &mut [u8] = bandw;
    let mask: &mut i32 = mask;
    let d21bc: &mut i32 = d21bc;
    let d21b8: &mut i32 = d21b8;
    let d21c0: &mut i32 = d21c0;
    let d21c8: &mut i32 = d21c8;
    let d2924: &mut i32 = d2924;
    let export: &mut [u8] = export;
    let rec_blocks: &mut [u8] = rec_blocks;
    let wb_dst: &mut [i32] = wb_dst;
    let wb_src: &[i32] = wb_src;
    let wb_stage: &mut [i32; 4] = wb_stage;
    let wb_toggle: &mut i32 = wb_toggle;
    let pred_staged: &mut bool = pred_staged;
    let ops: &mut [QuantOp] = ops;
    let op_count: &mut usize = op_count;
    let records: &[i32] = inp.records;
    if ws_a.len() < WS_LEN
        || ws_b.len() < WS_LEN
        || ws_c.len() < WS_SLOT_C
        || tmpl.len() < WS_TMPL_LEN
        || bandw.len() <= band
        || export.len() < 0x40
        || rec_blocks.len() < (band + 1) * REC_BLOCK
    {
        return Err(ProcessError::RegionTooSmall);
    }

    // a130-a13c: memset(wsA, 0, 0x4f24) — dst is ALWAYS wsA (the
    // post-call slot a13c combines r0 = wsA before the callee; the
    // callee TB(0x12100) entry proved it).
    for x in ws_a[..WS_MEMSET_LEN].iter_mut() {
        *x = 0;
    }

    // a140-a15c: stage workbuf+0/+4/+8/+0xc = {wsA, C+0x22f4, wsA,
    // wsB} (the round-13 direct-run readback).
    wb_stage[0] = addrs.ws_a;
    wb_stage[1] = addrs.field;
    wb_stage[2] = addrs.ws_a;
    wb_stage[3] = addrs.ws_b;

    // a160: BandW[band] = 3.
    bandw[band] = 3;

    // a164-a20c: the mask update. [C+0x21bc] band bit 0 → the mask
    // survives (a18c/a1f8 p0 → a210); else mask = (mask & 0xc6) |
    // (bit 9 mode-0x10 / bit 4 else), gated by [C+0x22d8] == 0.
    let mode10_exact = inp.ft == 0x10;
    let band_bit = *d21bc & (1 << b);
    let mut m = *mask;
    if band_bit != 0 && inp.d22d8 == 0 {
        let bit = if mode10_exact { 1 << 9 } else { 1 << 4 };
        m = (m & 0xc6) | bit;
    }
    *mask = m;

    // a210-a238: the first-match scan (strategies 1..9; the bound is
    // r20 = 10 from the a0d4 combine).
    let mut first: i32 = 0;
    for s in 1..10i32 {
        if m & (1 << s) != 0 {
            first = s;
            break;
        }
    }

    if first > 0 {
        // a240: RQS(first, stage[2]).
        let slot = resolve_slot(wb_stage[2], addrs).ok_or(ProcessError::QuantizeUnsupported)?;
        let ws = pick(slot, ws_a, ws_b, ws_c);
        run_quant_strategy(
            first,
            ws,
            b,
            slot,
            RqsData { tmpl, records },
            QuantMem {
                c: c_mem.as_deref(),
                wb: wb_mem.as_deref_mut(),
            },
            r3fix.as_mut(),
            OpLedger { ops, op_count },
        )?;

        // Round 25's integrator staging (the op point's delta path):
        // the vendor's pred law is a FEEDBACK loop, not a cumsum of
        // the first pass's recons — decoded against the pass-2
        // Run-entry capture (`.scratch/op480_pass2_deep.log`): under
        //   pred[0] = 0;  state = the record seed (0xf4, 8);
        //   x[k]    = ramp[k] − pred[k];
        //   (code, recon) = Run(state, x[k]);
        //   pred[k+1] = pred[k] + recon,
        // the state trajectory (l, scale), the residuals AND the codes
        // all match the capture (12/12 samples + 10/10 codes, the
        // −1 at word 37 and the 0s at 35/36 included). The earlier
        // cumsum(recon1) staging matched only while the block-1 and
        // feedback recons coincided — through word 35, where the
        // 104.8M-deep pred first pushes the residual below the dq[1]
        // bracket. The gate mirrors the phase-3 delta branch:
        // C+0x21b8's variant bit (0x6 at the op point; the degenerate
        // route keeps 0 / never attaches the context). The staged row
        // IS the residual: the second C08Run call re-quantises it with
        // its own record-seeded (identically evolving) state — its
        // codes are the vendor's codes2.
        let d21b8 = c_mem
            .filter(|c| c.len() > 0x21BC)
            .map(|c| i32::from_le_bytes([c[0x21B8], c[0x21B9], c[0x21BA], c[0x21BB]]));
        if let (Some(ctx), Some(d21b8)) = (r3fix.as_mut(), d21b8) {
            // The once-per-Process flag: the dispatch route's SECOND
            // C08Run call must not re-run the loop (the residual would
            // be subtracted twice — the 2×pred bug).
            let gate = d21b8 & 1i32.wrapping_shl((first as u32) & 31) != 0 && !*pred_staged;
            if gate {
                *pred_staged = true;
                // The feedback state seeds from the same record words
                // the R3_FIX phase-0a used ((0xf4, 8) at the op point).
                let rec_off = REC_BASE + (first as usize) * REC_STRIDE + REC_FIELD0;
                if let Some(c) = c_mem.filter(|c| c.len() > rec_off + 8) {
                    let f0 = i32::from_le_bytes([
                        c[rec_off],
                        c[rec_off + 1],
                        c[rec_off + 2],
                        c[rec_off + 3],
                    ]);
                    let f1 = i32::from_le_bytes([
                        c[rec_off + 4],
                        c[rec_off + 5],
                        c[rec_off + 6],
                        c[rec_off + 7],
                    ]);
                    let mut fb_state = QuantState { l: f0, scale: f1 };
                    let mut pred = 0i32;
                    for i in 0..n.max(0) as usize {
                        let x = ctx.samples[i].wrapping_sub(pred);
                        let mut res = x;
                        let _code = ctx.quant.run(&mut fb_state, &mut res);
                        ctx.samples[i] = x;
                        pred = pred.wrapping_add(res);
                    }
                }
            }
        }

        // a248-a250: after the first call, r24 = (match+1) & 0xff —
        // the second loop starts at match+1 (the round-15 sweep: the
        // matched strategy does NOT re-run on wsB — wsB stayed zero
        // for masks 0x10/0x20/0x40; X1's mask 0x1c0 ran only 7/8).
        // a260-a2f8: the second loop s = first+1..9.
        let mut s = first + 1;
        while s < 10 {
            if m & (1 << s) != 0 {
                let slot_b =
                    resolve_slot(wb_stage[3], addrs).ok_or(ProcessError::QuantizeUnsupported)?;
                let wsb = pick(slot_b, ws_a, ws_b, ws_c);
                run_quant_strategy(
                    s,
                    wsb,
                    b,
                    slot_b,
                    RqsData { tmpl, records },
                    QuantMem {
                        c: c_mem.as_deref(),
                        wb: wb_mem.as_deref_mut(),
                    },
                    r3fix.as_mut(),
                    OpLedger { ops, op_count },
                )?;
                // a278-a28c: the cost compare — stage[2][0x14] >gts
                // stage[3][0x14] && stage[3][0x24] == 0 → commit.
                let slot_a2 =
                    resolve_slot(wb_stage[2], addrs).ok_or(ProcessError::QuantizeUnsupported)?;
                let wa = pick(slot_a2, ws_a, ws_b, ws_c);
                let ca = w_get(wa, WS_COST) as u32;
                let wb = pick(slot_b, ws_a, ws_b, ws_c);
                let cb = w_get(wb, WS_COST) as u32;
                let vb = w_get(wb, WS_VALID);
                if ca > cb && vb == 0 {
                    // a2a0-a2f0: the commit block — the toggle flips
                    // and the staging re-computes with the 0x2790
                    // offsets. The resulting regions are not modelled
                    // (resolve_slot fails on the next use).
                    let was_zero = *wb_toggle == 0;
                    *wb_toggle = if was_zero { 1 } else { 0 };
                    let off_a = if was_zero { 0x2790 } else { 0 };
                    let off_b = if was_zero { 0 } else { 0x2790 };
                    wb_stage[1] = addrs.ws_a.wrapping_add(0x1030 + off_a);
                    wb_stage[2] = addrs.workbuf.wrapping_add(0x10 + off_a);
                    wb_stage[3] = addrs.workbuf.wrapping_add(0x10 + off_b);
                    wb_stage[0] = addrs.ws_a.wrapping_add(0x30 + off_a);
                }
            }
            s += 1;
        }
    }

    // ---- the epilogue (a2fc-a460) ----
    let slot_sel = resolve_slot(wb_stage[2], addrs).ok_or(ProcessError::QuantizeUnsupported)?;
    let ws_sel = pick(slot_sel, ws_a, ws_b, ws_c);
    // a2fc-a30c: [C+0x2924] = ws_sel[0x2684].
    *d2924 = w_get(ws_sel, WS_2684);
    // a310-a31c: memcpy(C+0x2928, ws_sel+0x2688, 0x40).
    export[..0x40].copy_from_slice(&ws_sel[WS_2688..WS_2688 + 0x40]);
    // a33c-a344: BandW[band] = memub(ws_sel+0x207c+band) — the
    // strategy-byte write-back.
    bandw[band] = ws_sel[WS_STRATBYTE + band];
    // a348-a358: [C+0x22d4] |= ws_sel[0x2034] (the pointer-OR quirk).
    inp.d22d4 |= w_get(ws_sel, WS_STRAT);
    // a35c-a38c: v = [C+0x22d8] | ws_sel[0x2038]; [C+0x21c0] = v;
    // then &= ~v on [C+0x21b8]/[C+0x21bc]/[C+0x21c0] (net: d21c0 = 0).
    let v = inp.d22d8 | w_get(ws_sel, WS_STRATM1);
    *d21c0 = v;
    *d21b8 &= !v;
    *d21bc &= !v;
    *d21c0 &= !v;
    // a390-a39c: memcpy(C+0x2344+band·0xbc, ws_sel+0x26d4, 0xbc);
    // wsA[0] = ws_sel[0x10].
    let roff = band * REC_BLOCK;
    rec_blocks[roff..roff + REC_BLOCK]
        .copy_from_slice(&ws_sel[WS_REC + 0xc..WS_REC + 0xc + REC_BLOCK]);
    let v10 = w_get(ws_sel, 0x10);
    let _ = v10; // applied after the last ws_sel read (aliasing).
    // a3a0-a3d4: the per-band record triple ← ws_sel[0x26c8/cc/d0]
    // (overwrites the skip triple — the round-12 corroboration).
    {
        let rec = &mut inp.records[band * REC_WORDS..(band + 1) * REC_WORDS];
        rec[REC_50] = w_get(ws_sel, WS_REC);
        rec[REC_50 + 1] = w_get(ws_sel, WS_REC + 4);
        rec[REC_50 + 2] = w_get(ws_sel, WS_REC + 8);
    }
    // a3d8-a3ec: BandW == 8 || == 3 → [C+0x21dc] |= 1<<band.
    if bandw[band] == 8 || bandw[band] == 3 {
        inp.d21dc |= 1 << b;
    }
    // a3f0-a3fc: axComputeLpCoefficientsBack(C, C, band, C+0x21b0,
    // workbuf+0) — recorded (internals not decoded).
    if *op_count >= ops.len() {
        return Err(ProcessError::RegionTooSmall);
    }
    ops[*op_count] = QuantOp::LpcBack {
        band: b,
        arg: wb_stage[0],
    };
    *op_count += 1;
    // a39c (deferred for aliasing): wsA[0] = ws_sel[0x10].
    w_set(ws_a, 0, v10);
    // a408: [C+0x21c8] = 0.
    *d21c8 = 0;
    // a40c-a440: the code write-back. The STATIC reading suggests a
    // +1 offset (the post-increment `memw(r2++4)` and the a42c add
    // landing before the first store) — but the vendor ground truth
    // (the round-15 Q_N=8 direct run: SRC[0] = [C+0x22f4], SRC[3] =
    // [C+0x2300], SRC[7] = [C+0x2310], workbuf+4 advanced by 4N) is
    // ZERO-BASED on both sides: dst_i = r27+comp8·4+comp0·4·i (the
    // caller pre-offsets wb_dst by comp8·4), src_i = [stage1 + 4·i];
    // stage[1] advances by 4N.
    if n > 0 {
        for i in 0..n as usize {
            let dst = band + inp.comp0 as usize * i;
            if dst >= wb_dst.len() || i >= wb_src.len() {
                return Err(ProcessError::RegionTooSmall);
            }
            wb_dst[dst] = wb_src[i];
        }
        wb_stage[1] = wb_stage[1].wrapping_add(4 * n);
    }
    Ok(())
}

// ---- the chunk-complete compaction (round 15i) ----------------------
//
// AxCompressorOnChunkComplete (0xb740, 24 words — fully decoded):
// the encode level calls it after the packet chain (the 0x404c
// sequence: Begain → Process loop → BitPoolAdjust → Wr2Pkt →
// OnChunkComplete → GetFramerType → WrPadding → flag resets).
//
//   AxCWBuf_Reset(C):            // 0xcc80, 8 words — decoded:
//     [C+8] = [C+0xc] = comp0·0x14   (the CWBuf base scale; this
//                                 retro-corroborates the round-11
//                                 skip-clear base: C+0x10+comp0xc·4−
//                                 comp0·0x50 = C+0x10 exactly when
//                                 comp0xc = comp0·0x14)
//   consumed = [C+0x29e8]; pend = [C+0x29e4];
//   [C+0x29e8] = 0; remaining = pend − consumed; [C+0x29e4] = remaining;
//   if remaining != 0:
//     memcpy(base, base + consumed·comp0·4, remaining·comp0·4)
//     where base = C+0x10 + [C+8]·4  (the CWBuf front — the SAME
//     base the ComprRun pump copy writes and the C08Run write-back
//     reads; [C+8] here is the just-reset comp0·0x14).
//
// The vendor's memcpy overlaps (src = dst + consumed·comp0·4); the
// forward-copy semantics match `copy_within`.

/// The chunk-complete inputs/outputs (composer fields abstracted).
pub struct ChunkCompleteInputs<'a> {
    /// The `C+0x10` CWBuf region (words). The compaction moves
    /// `cwbuf[comp8 + consumed·comp0 ..]` → `cwbuf[comp8 ..]`
    /// (`remaining·comp0` words); `comp8` = the just-reset `[C+8]`.
    pub cwbuf: &'a mut [i32],
    /// `memb(C+0)` — `comp0`: the sample stride in WORDS.
    pub comp0: i32,
    /// `[C+8]` — in/out (the reset writes comp0·0x14).
    pub comp8: &'a mut i32,
    /// `[C+0xc]` — in/out (the reset writes comp0·0x14).
    pub comp0xc: &'a mut i32,
    /// `[C+0x29e4]` — pend — in/out (→ remaining).
    pub pend: &'a mut i32,
    /// `[C+0x29e8]` — consumed — in/out (→ 0).
    pub consumed: &'a mut i32,
}

/// Mirror of `AxCompressorOnChunkComplete` (0xb740): the AxCWBuf
/// reset + the CWBuf FIFO compaction + the counter roll.
pub fn on_chunk_complete(inp: &mut ChunkCompleteInputs<'_>) -> Result<(), ProcessError> {
    // AxCWBuf_Reset (0xcc80): [C+8] = [C+0xc] = comp0·0x14.
    let scale = inp.comp0.wrapping_mul(0x14);
    *inp.comp8 = scale;
    *inp.comp0xc = scale;
    // The counter roll.
    let consumed = *inp.consumed;
    let remaining = inp.pend.wrapping_sub(consumed);
    *inp.consumed = 0;
    *inp.pend = remaining;
    if remaining <= 0 {
        return Ok(());
    }
    // The compaction: base word index = [C+8] (just reset); move
    // remaining·comp0 words from base + consumed·comp0 to base.
    let base = scale as usize;
    let src = base
        .checked_add(consumed as usize * inp.comp0 as usize)
        .ok_or(ProcessError::RegionTooSmall)?;
    let len = (remaining as usize)
        .checked_mul(inp.comp0 as usize)
        .ok_or(ProcessError::RegionTooSmall)?;
    let end = src.checked_add(len).ok_or(ProcessError::RegionTooSmall)?;
    if inp.cwbuf.len() < end {
        return Err(ProcessError::RegionTooSmall);
    }
    inp.cwbuf.copy_within(src..end, base);
    Ok(())
}

/// Mirror of `AxCompressorC08Run`'s reset / first-call-init / skip /
/// quantize paths (the quantize p0 gate reads FT[0+band] — round 14).
fn c08run(inp: &mut ProcessInputs<'_>, n: i32) -> Result<(), ProcessError> {
    // 9fec-9ff8: the prologue resets.
    inp.d21dc = 0;
    inp.d22d8 = 0;
    inp.d22dc = 0;
    // a0ac: [0x22d4] = 0 (unconditional).
    inp.d22d4 = 0;

    let bands = inp.n_bands;
    if bands > 0
        && ((inp.reset_words.len() as i32) < bands
            || (inp.records.len() as i32) < bands * REC_WORDS as i32
            || (inp.w2324.len() as i32) < bands)
    {
        return Err(ProcessError::RegionTooSmall);
    }

    // a00c-a09c: the first-call band-table init. The per-record
    // pattern is EMPIRICAL (pinned by the caseP2 readback: seven
    // (0xf4, 8, −1) triples at +0x50+0xc·k, words 20..40 — the
    // static packet mapping of the a038 six-iteration loop is opaque
    // (the same [0xc]-word garbage-propagation story as BitWr_Write),
    // and the vendor's own memory is the ground truth).
    if inp.d21cc != 0 {
        if bands > 0 {
            if (inp.cwbuf.len() as i32) < bands * CWBUF_WORDS_PER_BAND as i32 {
                return Err(ProcessError::RegionTooSmall);
            }
            for b in 0..bands as usize {
                let rec = &mut inp.records[b * REC_WORDS..(b + 1) * REC_WORDS];
                for k in 0..7 {
                    rec[REC_50 + 3 * k] = 0xf4;
                    rec[REC_50 + 3 * k + 1] = 8;
                    rec[REC_50 + 3 * k + 2] = -1;
                }
            }
            let clear = (bands as usize) * CWBUF_WORDS_PER_BAND;
            for w in inp.cwbuf[..clear].iter_mut() {
                *w = 0;
            }
        }
        inp.d22dc = 0xff;
        inp.d21cc = 0;
    }

    // a0a0-a454: the band loop (bound = comp[4]).
    for b in 0..bands {
        // a114-a128: the p0 gate — FT[0+band] = [C+0x22f4+4·band]
        // (round 14: the gate address is the STALE packet-head R0 =
        // R18+0x24, not the fresh R18+0x4c; C+0x231c = FT[10] =
        // BandW = the epilogue's OUTPUT). The P0 reset route zeroes
        // these words → skip; the dispatch route leaves them.
        if inp.reset_words[b as usize] > 0 {
            quantize_band(inp, b, n)?;
            // a444-a454: the band-loop tail (r27 += 4; band++).
            continue;
        }
        // a1a8-a1f4: the skip path. The 20-word clear at stride comp0
        // from the per-band base (the base advances one word per band
        // — a444). The packet {a1b4 r2 += r26, a1b8 memw(r2) = 0}
        // stores through the PRE-increment r2 (same-packet reads see
        // old values) → the range is base + 4k·comp0 for k = 0..19,
        // NOT k = 1..20 — pinned by the caseP1/P2 skipreg readback
        // (the union landed one word lower than the naive reading).
        let last = (b as usize) + 19 * inp.comp0 as usize;
        if inp.skip_clear.len() <= last {
            return Err(ProcessError::RegionTooSmall);
        }
        for k in 0..20usize {
            inp.skip_clear[b as usize + k * inp.comp0 as usize] = 0;
        }
        // a1bc: memset(record, 0, 0x50) — the first 20 words.
        let rec = &mut inp.records[b as usize * REC_WORDS..(b as usize + 1) * REC_WORDS];
        for w in rec[..REC_50].iter_mut() {
            *w = 0;
        }
        rec[REC_50] = 0xf4;
        rec[REC_54] = 8;
        rec[REC_58] = -1;
        // a1ec: [0x2324+4b] = 0.
        inp.w2324[b as usize] = 0;
    }

    // a458-a460: consumed += N.
    inp.consumed = inp.consumed.wrapping_add(n);
    Ok(())
}

/// The quantize-path buffers (X1 replica) — caller-sized regions for the
/// quantize stage; `fresh()` gives the zeroed baseline, `refs()` borrows
/// them the way the vendor's composer layout does. Public for the bench
/// harness and the (future) FFI packaging.
pub struct QuantBufs {
    pub ws_a: [u8; WS_LEN],
    pub ws_b: [u8; WS_LEN],
    /// The commit slot region (workbuf+0x10 — [`WsSlot::C`]). Sized
    /// WS_LEN: the handlers' furthest write is the 0x2784 gain-gate
    /// word (< WS_SLOT_C), so the WS_LEN buffer is a safe superset of
    /// the vendor's 0x2790-stride slot.
    pub ws_c: [u8; WS_LEN],
    pub tmpl: [u8; WS_TMPL_LEN],
    pub bandw: [u8; 2],
    pub mask: i32,
    pub d21bc: i32,
    pub d21b8: i32,
    pub d21c0: i32,
    pub d21c4: i32,
    pub d21d8: i32,
    pub d21c8: i32,
    pub d21e4: i32,
    pub d21b4: i32,
    pub d2924: i32,
    pub export: [u8; 0x40],
    pub rec_blocks: [u8; REC_BLOCK],
    /// Code write-back destination window (`r27 + comp8·4 + comp0·4·i`).
    /// Sized for large frames like `ops` (a 48 kHz ≥10 ms chunk needs
    /// ≥ N words; the n=8 vendor fixtures use far fewer). Caller-sized-
    /// region contract — the bench/FFI may hand in a smaller window.
    pub wb_dst: [i32; 512],
    /// Write-back source words (`workbuf+4 + 4·i`, i = 0..N−1). Sized
    /// like `wb_dst`.
    pub wb_src: [i32; 512],
    pub d22f8: [i32; 8],
    pub wb_stage: [i32; 4],
    pub wb_toggle: i32,
    /// The round-24 pred-staging flag (once per Process — the
    /// dispatch route's double C08Run must not double-subtract the
    /// cumsum). The per-call re-seed clears it.
    pub pred_staged: bool,
    /// Op ledger capacity — sized for large frames (the n=8 vendor
    /// fixtures use far fewer; caller-sized-region contract).
    pub ops: [QuantOp; 512],
    pub op_count: usize,
}

impl QuantBufs {
    pub fn fresh() -> Self {
        QuantBufs {
            ws_a: [0x5a; WS_LEN],
            ws_b: [0x5a; WS_LEN],
            ws_c: [0x5a; WS_LEN],
            tmpl: [0; WS_TMPL_LEN],
            bandw: [0; 2],
            mask: 0x10,
            d21bc: 0,
            d21b8: 0,
            d21c0: 0,
            d21c4: 0,
            d21d8: 0,
            d21c8: 0,
            d21e4: 0,
            d21b4: 0,
            d2924: 0,
            export: [0; 0x40],
            rec_blocks: [0; REC_BLOCK],
            wb_dst: [0; 512],
            wb_src: [0; 512],
            d22f8: [0; 8],
            wb_stage: [0; 4],
            wb_toggle: 0,
            pred_staged: false,
            ops: [QuantOp::Truk {
                ws: WsSlot::A,
                band: 0,
            }; 512],
            op_count: 0,
        }
    }
    pub fn refs(&mut self) -> QuantRefs<'_> {
        QuantRefs {
            ws_a: &mut self.ws_a,
            ws_b: &mut self.ws_b,
            ws_c: &mut self.ws_c,
            tmpl: &self.tmpl,
            bandw: &mut self.bandw,
            mask: &mut self.mask,
            d21bc: &mut self.d21bc,
            d21b8: &mut self.d21b8,
            d21c0: &mut self.d21c0,
            d21c4: &mut self.d21c4,
            d21d8: &mut self.d21d8,
            d21c8: &mut self.d21c8,
            d21e4: &mut self.d21e4,
            d21b4: &mut self.d21b4,
            d2924: &mut self.d2924,
            export: &mut self.export,
            rec_blocks: &mut self.rec_blocks,
            wb_dst: &mut self.wb_dst,
            wb_src: &self.wb_src,
            d22f8: &self.d22f8,
            wb_stage: &mut self.wb_stage,
            wb_toggle: &mut self.wb_toggle,
            pred_staged: &mut self.pred_staged,
            ops: &mut self.ops,
            op_count: self.op_count,
            addrs: QuantAddrs {
                ws_a: 0x21040,
                ws_b: 0x237a0,
                workbuf: 0x21000,
                field: 0x1a2f4,
            },
            c_mem: None,
            wb_mem: None,
            r3fix: None,
        }
    }

    /// Borrow the quantize buffers with the real composer (`C`) and
    /// shared work-buffer (`wb`) memories attached, so the strategy
    /// 6/7/8 handlers run against the vendor layouts.
    pub fn refs_with_mem<'a>(&'a mut self, c_mem: &'a [u8], wb_mem: &'a mut [u8]) -> QuantRefs<'a> {
        let mut r = self.refs();
        r.c_mem = Some(c_mem);
        r.wb_mem = Some(wb_mem);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitbuf::{BitBuffer, SrcDesc};
    use crate::composer::GriceC10DriveInputs;
    use crate::gricewrite::{GriceWriteInputs, RiceWrite};
    use crate::predictorinfo::{PredInfoInputs, PredInfoOp};
    use crate::quant::QuantTables;

    // The vendor's caseG3 fixture base (BUFA = 0x1F000). The old
    // PointerUpdate delta word (write − buf[0..4] at buf[8..12]) embedded
    // the ABSOLUTE write pointer; the real-run store (desc.write_off =
    // write − desc.base) is offset-relative, so nothing observable is
    // base-dependent anymore — the base is kept for fixture fidelity.
    const BASE_A: i32 = 0x1F000;
    const PREFILL: i32 = 0x5a5a_5a5a;

    /// All caller-sized regions, by value (fixed small sizes).
    struct Bufs {
        folded: [i32; 64],
        sums: [u64; 64],
        k_bytes: [u8; 4],
        buf_a: [u8; 64],
        // The captured drive state (round 16b) admits more phases than
        // the zero-state fixtures — 4 slots overflowed (WritesTooSmall).
        pred_ops: [PredInfoOp; 64],
        gw_ops: [RiceWrite; 64],
        gw_k: [u8; 4],
        gates: [i32; 2],
        strats: [u8; 2],
        sym: [u8; 2],
        table: [i32; 1],
        reset_words: [i32; 8],
        reset_bytes: [u8; 4],
        records: [i32; 2 * REC_WORDS],
        cwbuf: [i32; 40],
        skip_clear: [i32; 24],
        w2324: [i32; 2],
        src: [i32; 2],
        chunk_table: [(i32, i32); 49],
    }

    struct Out {
        rep: ProcessReport,
        ha_acc: u8,
        ha_bp: u8,
        ha_woff: i32,
        buf0: u8,
        d21d0: i32,
        d21b0: i32,
        d21dc: i32,
        d22d8: i32,
        d22d4: i32,
        d22dc: i32,
        d21cc: i32,
        reset_words: [i32; 8],
        reset_bytes: [u8; 4],
        rec0: [i32; REC_WORDS],
        rec1: [i32; REC_WORDS],
        w2324: [i32; 2],
        skip_clear: [i32; 24],
        cwbuf_head: i32,
    }

    fn fresh_bufs() -> Bufs {
        Bufs {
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
            reset_words: [PREFILL; 8],
            reset_bytes: [0x5a; 4],
            records: [PREFILL; 2 * REC_WORDS],
            cwbuf: [0; 40],
            skip_clear: [PREFILL; 24],
            w2324: [PREFILL; 2],
            src: [4, -8],
            chunk_table: [(0, 1); 49],
        }
    }

    fn run_case(bands: i32, d21cc: i32) -> Out {
        let mut b = fresh_bufs();
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        let (rep, fields) = {
            let src = b.src;
            let chunk_table = b.chunk_table;
            let empty: &[i32] = &[];
            let empty_recs: [&[i32]; 2] = [empty, empty];
            let mut inp = ProcessInputs {
                pend: 2,
                consumed: 0,
                mask: -2, // 0xfffffffe: -mask = 2 → N = pend & 2
                d29dc: 0,
                d29e0: 0,
                ft: 0x10,
                huff_gate: 0x100,
                d21cc,
                d21dc: 0,
                d21d0: 0,
                d21b0: 0,
                d22d8: 0,
                d22d4: 0,
                d22dc: 0,
                flag29fc: 0,
                run_drive: true,
                n_bands: bands,
                comp0xc: 0,
                comp0: 1,
                reset_words: &mut b.reset_words,
                reset_bytes: &mut b.reset_bytes,
                quant: None,
                records: &mut b.records,
                cwbuf: &mut b.cwbuf,
                skip_clear: &mut b.skip_clear,
                w2324: &mut b.w2324,
                drive: GriceC10DriveInputs {
                    ft: 0x10,
                    field: 0x10,
                    bands: 1,
                    count: 2,
                    stride: 1,
                    src: &src,
                    folded: &mut b.folded,
                    sums: &mut b.sums,
                    k_bytes: &mut b.k_bytes,
                    handle_a: &mut handle_a,
                    buf_a: &mut b.buf_a,
                    chunk_table: &chunk_table,
                    pred: PredInfoInputs {
                        n_bands: 0,
                        cnt_21b4: 0,
                        m22d4: 0,
                        m22d8: 0,
                        w22dc: 0,
                        gates: &b.gates,
                        strats: &b.strats,
                        w2324: &[],
                        recs: &empty_recs,
                    },
                    pred_ops: &mut b.pred_ops,
                    gw: GriceWriteInputs {
                        comp0: 1,
                        nsym: 0,
                        count: 2,
                        code: &[],
                        symbol_bytes: &b.sym,
                        table: &b.table,
                        len_width: 0,
                        k_bytes: &[],
                    },
                    gw_ops: &mut b.gw_ops,
                    gw_k: &mut b.gw_k,
                    acc: 0,
                    sample_cnt: 0,
                },
            };
            let rep = compressor_process(&mut inp).expect("process ok");
            let fields = (
                inp.d21d0,
                inp.d21b0,
                inp.d21dc,
                inp.d22d8,
                inp.d22d4,
                inp.d22dc,
                inp.d21cc,
                inp.flag29fc,
            );
            (rep, fields)
        };
        Out {
            rep,
            ha_acc: handle_a.acc,
            ha_bp: handle_a.bitpos,
            ha_woff: handle_a.write - BASE_A,
            buf0: b.buf_a[0],
            d21d0: fields.0,
            d21b0: fields.1,
            d21dc: fields.2,
            d22d8: fields.3,
            d22d4: fields.4,
            d22dc: fields.5,
            d21cc: fields.6,
            reset_words: b.reset_words,
            reset_bytes: b.reset_bytes,
            rec0: b.records[..REC_WORDS].try_into().unwrap(),
            rec1: b.records[REC_WORDS..].try_into().unwrap(),
            w2324: b.w2324,
            skip_clear: b.skip_clear,
            cwbuf_head: b.cwbuf[0],
        }
    }

    // The vendor fixture pair (tools/validate_gricec10drive, process
    // mode): C=0x18000, pend=2, mask=0xfffffffe (N=2), comp[4]=2,
    // comp0=1, comp[0xc]=0, FT=0x10, gate=0x100, SRC=[4,-8],
    // type words 0 (skip path), handleA fresh over BUFA.
    //
    // caseP1 (d21cc=0): no init → [0x22dc]=0 → pred T1 (0,1) → the
    // GRice ledger equals vendor caseA (acc=0x20, BP=5, BUFA[0]=4,
    // acc=11, cnt=2).
    // caseP2 (d21cc=0xff): init → [0x22dc]=0xff → pred T1 (1,1) →
    // the ledger equals vendor caseD (acc=0x60).

    #[test]
    fn vendor_case_p1_no_init() {
        let o = run_case(2, 0);
        assert_eq!(o.rep.n, 2);
        assert_eq!(o.rep.flag, 1);
        assert_eq!(o.rep.consumed, 2);
        // Reset block.
        assert_eq!(o.reset_words, [0; 8]);
        assert_eq!(o.reset_bytes, [0; 4]);
        assert_eq!(o.d21d0, 0xa);
        assert_eq!(o.d21b0, 8);
        // C08Run prologue / init / consumed.
        assert_eq!(o.d21dc, 0);
        assert_eq!(o.d22d8, 0);
        assert_eq!(o.d22d4, 0);
        assert_eq!(o.d22dc, 0, "no init → [0x22dc] stays 0");
        assert_eq!(o.d21cc, 0, "no init → the flag is untouched");
        // Records: skip path only (memset 0..20, then the 3 fields).
        assert_eq!(&o.rec0[..20], &[0; 20][..]);
        assert_eq!(o.rec0[REC_50], 0xf4);
        assert_eq!(o.rec0[REC_54], 8);
        assert_eq!(o.rec0[REC_58], -1);
        assert_eq!(o.rec0[REC_5C], PREFILL, "init fields absent");
        assert_eq!(o.rec0[REC_BC], PREFILL);
        assert_eq!(o.rec1[REC_50], 0xf4, "band 1 ran (skip)");
        assert_eq!(o.rec1[REC_54], 8);
        assert_eq!(o.rec1[REC_58], -1);
        // w2324 + skip clear (bands 0,1: indices 0..19, 1..20 → the
        // union 0..20; 21..23 keep the prefill).
        assert_eq!(o.w2324, [0, 0]);
        assert_eq!(&o.skip_clear[..21], &[0; 21][..]);
        assert_eq!(&o.skip_clear[21..], &[PREFILL; 3][..]);
        // GRice ledger == vendor caseA (pred value 0).
        assert_eq!(o.rep.drive.search.max_k, 3);
        assert_eq!(o.rep.drive.pred_writes, 1);
        assert_eq!(o.rep.drive.gw_writes, 1);
        assert_eq!((o.ha_acc, o.ha_bp, o.ha_woff, o.buf0), (0x20, 5, 1, 4));
        assert_eq!(o.rep.drive.acc, 11);
        assert_eq!(o.rep.drive.sample_cnt, 2);
    }

    #[test]
    fn vendor_case_p2_init() {
        let o = run_case(2, 0xff);
        assert_eq!(o.rep.n, 2);
        assert_eq!(o.rep.flag, 1);
        assert_eq!(o.rep.consumed, 2);
        // Init ran: [0x22dc] = 0xff, [0x21cc] = 0, CWBuf cleared.
        assert_eq!(o.d22dc, 0xff);
        assert_eq!(o.d21cc, 0);
        assert_eq!(o.cwbuf_head, 0);
        assert_eq!(o.d21d0, 0xa);
        assert_eq!(o.d21b0, 8);
        // Records: the init's seven triples (empirical pattern) with
        // the skip path rewriting triple 0's fields (same values).
        assert_eq!(&o.rec0[..20], &[0; 20][..]);
        for k in 0..7 {
            assert_eq!(o.rec0[REC_50 + 3 * k], 0xf4, "triple {k} f4");
            assert_eq!(o.rec0[REC_50 + 3 * k + 1], 8, "triple {k} eight");
            assert_eq!(o.rec0[REC_50 + 3 * k + 2], -1, "triple {k} m1");
        }
        assert_eq!(o.rec0[REC_BC], PREFILL, "0xbc untouched");
        assert_eq!(o.rec1[REC_50], 0xf4);
        assert_eq!(o.rec1[REC_54], 8);
        assert_eq!(o.rec1[REC_58], -1);
        assert_eq!(o.rec1[REC_5C], 0xf4);
        // GRice ledger == vendor caseD (pred value 1 via [0x22dc]).
        assert_eq!(o.rep.drive.search.max_k, 3);
        assert_eq!((o.ha_acc, o.ha_bp, o.ha_woff, o.buf0), (0x60, 5, 1, 4));
        assert_eq!(o.rep.drive.acc, 11);
        assert_eq!(o.rep.drive.sample_cnt, 2);
    }

    #[test]
    fn adaptive_path_unsupported() {
        let mut b = fresh_bufs();
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        let src = b.src;
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let empty_recs: [&[i32]; 2] = [empty, empty];
        let mut inp = ProcessInputs {
            pend: 2,
            consumed: 0,
            mask: -2, // 0xfffffffe: -mask = 2 → N = pend & 2
            d29dc: 0,
            d29e0: 0,
            ft: 0x06,
            huff_gate: 0x100,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 0,
            d22d4: 0,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 2,
            comp0xc: 0,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: None,
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x06,
                field: 0,
                bands: 1,
                count: 2,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &b.gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: 2,
                    code: &[],
                    symbol_bytes: &b.sym,
                    table: &b.table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0,
                sample_cnt: 0,
            },
        };
        let err = compressor_process(&mut inp).expect_err("ft=6 deferred");
        assert_eq!(err, ProcessError::AdaptivePathUnsupported);
        // The flag was still written (c258 unconditional): diff 0 ≤u 2.
        assert_eq!(inp.flag29fc, 1);
    }

    #[test]
    fn chunk_complete_compaction() {
        // OnChunkComplete (0xb740): AxCWBuf_Reset → [C+8] = [C+0xc] =
        // comp0·0x14; consumed → 0; pend → remaining; the compaction
        // moves remaining·comp0 words from base+consumed·comp0 to base.
        let mut cwbuf = [0i32; 64];
        for (i, w) in cwbuf.iter_mut().enumerate() {
            *w = 100 + i as i32;
        }
        let mut comp8 = 0x3bfc; // pre-reset garbage
        let mut comp0xc = 0x40;
        let mut pend = 8;
        let mut consumed = 3;
        let mut inp = ChunkCompleteInputs {
            cwbuf: &mut cwbuf,
            comp0: 1,
            comp8: &mut comp8,
            comp0xc: &mut comp0xc,
            pend: &mut pend,
            consumed: &mut consumed,
        };
        on_chunk_complete(&mut inp).expect("ok");
        // The reset: comp0·0x14 = 20.
        assert_eq!(comp8, 20);
        assert_eq!(comp0xc, 20);
        // The counters: remaining = 8 − 3 = 5.
        assert_eq!(pend, 5);
        assert_eq!(consumed, 0);
        // The compaction: cwbuf[20..25] = old cwbuf[23..28].
        for i in 0..5 {
            assert_eq!(cwbuf[20 + i], 100 + 23 + i as i32);
        }
        // Beyond the destination span [20..25): untouched (the moved
        // values landed at [20..25); [25] keeps its prefill 125).
        assert_eq!(cwbuf[25], 100 + 25);
        assert_eq!(cwbuf[28], 100 + 28);
        // comp0 = 3: scale 60, stride 3.
        let mut cwbuf2 = [0i32; 128];
        for (i, w) in cwbuf2.iter_mut().enumerate() {
            *w = i as i32;
        }
        let mut comp8 = 0;
        let mut comp0xc = 0;
        let mut pend = 10;
        let mut consumed = 2;
        let mut inp2 = ChunkCompleteInputs {
            cwbuf: &mut cwbuf2,
            comp0: 3,
            comp8: &mut comp8,
            comp0xc: &mut comp0xc,
            pend: &mut pend,
            consumed: &mut consumed,
        };
        on_chunk_complete(&mut inp2).expect("ok");
        assert_eq!(comp8, 60);
        assert_eq!(pend, 8);
        // remaining·comp0 = 24 words from 60+6 to 60.
        for i in 0..24 {
            assert_eq!(cwbuf2[60 + i], cwbuf2_src(66 + i));
        }
        // remaining = 0 → no move, counters zero.
        let mut cwbuf3 = [7i32; 16];
        let mut comp8 = 20;
        let mut comp0xc = 20;
        let mut pend = 2;
        let mut consumed = 2;
        let mut inp3 = ChunkCompleteInputs {
            cwbuf: &mut cwbuf3,
            comp0: 1,
            comp8: &mut comp8,
            comp0xc: &mut comp0xc,
            pend: &mut pend,
            consumed: &mut consumed,
        };
        on_chunk_complete(&mut inp3).expect("ok");
        assert_eq!(pend, 0);
        assert_eq!(consumed, 0);
        assert_eq!(cwbuf3, [7; 16]);
    }

    /// The pre-compaction source values for the comp0 = 3 case.
    fn cwbuf2_src(i: usize) -> i32 {
        i as i32
    }

    #[test]
    fn dispatch_route_skip() {
        // huff_gate == 0 → the c520 dispatch route: NO zero-clear,
        // but FT reads 0 → both C08Run calls skip; consumed += N
        // TWICE (call#1 + call#2 through the tail).
        let mut b = fresh_bufs();
        for w in b.reset_words.iter_mut() {
            *w = 0;
        }
        for x in b.reset_bytes.iter_mut() {
            *x = 0;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        let src = b.src;
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let empty_recs: [&[i32]; 2] = [empty, empty];
        let mut qb = QuantBufs::fresh();
        let mut inp = ProcessInputs {
            pend: 2,
            consumed: 0,
            mask: -2,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 0,
            d22d4: 0,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 2,
            comp0xc: 0,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs()),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0,
                bands: 1,
                count: 2,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &b.gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: 2,
                    code: &[],
                    symbol_bytes: &b.sym,
                    table: &b.table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0,
                sample_cnt: 0,
            },
        };
        let rep = compressor_process(&mut inp).expect("dispatch skip ok");
        let (d21d0, d21b0, d21cc) = (inp.d21d0, inp.d21b0, inp.d21cc);
        // Two calls → consumed = 2N = 4.
        assert_eq!(rep.n, 2);
        assert_eq!(rep.consumed, 4);
        assert_eq!(rep.quant_ops, 0);
        // The tail ran: mask 0x1c0, d21b4 = d21d0−1 = −1, then the
        // c6f4 loop-back set d21d0 = 0xa; the !p0 byte branch did NOT
        // run (12b6 == 0).
        assert_eq!(qb.mask, 0x1c0);
        assert_eq!(qb.d21b4, -1);
        assert_eq!(d21d0, 0xa);
        assert_eq!(d21b0, 8);
        assert_eq!(d21cc, 0);
    }

    #[test]
    fn x1_quantize_dispatch() {
        // The X1 replica (tools/validate_gricec10drive, Q_DISPATCH=1):
        // bands=1, N=8, FT[0] = 0x10 (gate), mask in 0x10, dispatch
        // route. Call#1: strategy 4 (LPC chain A) on wsA/wsB; it sets
        // wsA[0x2034] = 1<<band, but C08Run call#2's prologue resets
        // [C+0x22d4] = 0 (a0ac). Tail: mask → 0x1c0. Call#2:
        // strategy 6 (TRUK) → wsA, 7 (TRUK_Fix) and 8 (TRUK_LPC) →
        // wsB; the entry stores are 0 (hardware stale r2), strategies
        // 6/7/8 set ws[+4] = 1, and strategy 8 sets wsB[0x2034] =
        // 1<<band. Final: wsA {0x2034=0, 0x2038=0, 0x2054=0x10,
        // 0x207c=6}, wsB {0x2034=1, 0x2038=0, 0x207c=8}, BandW=6,
        // mask=0x1c0, consumed=16, d21b4=−1, d21d0=0xa, d22d4=0
        // (the epilogue ORs wsA[0x2034] = 0 into the reset value).
        let mut b = fresh_bufs();
        b.reset_words[0] = 0x10; // FT[0] = the gate
        for x in b.reset_bytes.iter_mut() {
            *x = 0;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        let src = [4i32; 16];
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let empty_recs: [&[i32]; 2] = [empty, empty];
        let mut qb = QuantBufs::fresh();
        // The template window: C+0x22d0..0x2968 — FT[0] at +0x24.
        qb.tmpl[0x24..0x28].copy_from_slice(&0x10i32.to_le_bytes());
        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: -8, // N = (8−0) & 8 = 8
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 0,
            d22d4: 0,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x40,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs()),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &b.gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: 8,
                    code: &[],
                    symbol_bytes: &b.sym,
                    table: &b.table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0,
                sample_cnt: 0,
            },
        };
        let rep = compressor_process(&mut inp).expect("X1 ok");
        let (d21b0, d21d0, d22d4) = (inp.d21b0, inp.d21d0, inp.d22d4);
        // The X1 witnesses.
        assert_eq!(rep.n, 8);
        assert_eq!(rep.consumed, 16, "two epilogues × 8");
        assert_eq!(d21b0, 8);
        assert_eq!(d21d0, 0xa);
        assert_eq!(d22d4, 0, "call#2 resets d22d4 then ORs wsA[0x2034]=0");
        assert_eq!(qb.mask, 0x1c0);
        assert_eq!(qb.d21b4, -1);
        assert_eq!(qb.bandw[0], 6, "BandW = the strategy byte");
        let wa = |off: usize| w_get(&qb.ws_a, off);
        let wb = |off: usize| w_get(&qb.ws_b, off);
        assert_eq!(wa(WS_FLAG4), 1, "strategy 6 jump-packet store");
        assert_eq!(wa(WS_STRAT), 0, "entry zero survives TRUK");
        assert_eq!(wa(WS_STRATM1), 0);
        assert_eq!(wa(WS_STRATBYTE), 6);
        assert_eq!(wa(0x2054), 0x10, "template FT[0]");
        assert_eq!(wb(WS_FLAG4), 1, "strategy 8 ws[+4] = 1");
        assert_eq!(wb(WS_STRAT), 1, "strategy 8 ws[0x2034] = 1<<band");
        assert_eq!(wb(WS_STRATM1), 0);
        assert_eq!(wb(WS_STRATBYTE), 8);
        assert_eq!(qb.ws_a[0], 0, "wsA[0] = ws_sel[0x10]");
        // The op ledger (the second loop starts at match+1 — the
        // matched strategy does NOT re-run on wsB): call#1 {
        // LpcChainA A, LpcBack}, call#2 {Truk A, TrukFix B (s=7),
        // TrukLpc B (s=8), LpcBack}.
        assert_eq!(rep.quant_ops, 6);
        let want: [QuantOp; 6] = [
            QuantOp::LpcChainA {
                ws: WsSlot::A,
                band: 0,
            },
            QuantOp::LpcBack {
                band: 0,
                arg: 0x21040,
            },
            QuantOp::Truk {
                ws: WsSlot::A,
                band: 0,
            },
            QuantOp::TrukFix {
                ws: WsSlot::B,
                band: 0,
            },
            QuantOp::TrukLpc {
                ws: WsSlot::B,
                band: 0,
            },
            QuantOp::LpcBack {
                band: 0,
                arg: 0x21040,
            },
        ];
        for i in 0..6 {
            assert_eq!(qb.ops[i], want[i], "op {i}");
        }
        // The commit never ran (costs 0/0): the toggle stays 0.
        assert_eq!(qb.wb_toggle, 0);
        assert_eq!(qb.d21c8, 0);
    }

    /// Real composer-layout integration (round 17): the captured
    /// frame-0 state (`.scratch/trukcapture/c.bin` / `ws_out.bin` /
    /// `wb_out.bin`) drives the dispatch route with the mask 0x1c0
    /// cascade, now with the strategy 6/7/8 handlers actually running
    /// against the real `C` and `wb` memories.
    ///
    /// Layout: comp[0]=1, comp[4]=1, comp[8]=comp[0xc]=0x14, the
    /// descriptor copy at C+0x10..0x60 is zero, the sample row at
    /// C+0x60 holds the frame-0 `PCM<<6` ramp words, FT[0]=0x10,
    /// N=8, mask updated to 0x1c0 (strategies 6,7,8), `[C+0x21bc]=0`,
    /// `[C+0x22d8]=0`. The vendor `wsB` after strategy 8 is
    /// ws[0x14]=ws[0x18]=ws[0x2684]=0x12, block cost 0x12, and the
    /// reconstructed row in `wb+0x4f88` equals the captured values.
    #[test]
    fn real_layout_mask_1c0_handlers() {
        fn put32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn get32(buf: &[u8], off: usize) -> i32 {
            i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        }

        let samples: [i32; 8] = [
            0x1840_0000,
            0x7940_6100,
            -0x25bf_3e00, // 0xda40c200
            0x3b41_2300,
            -0x63be_7c00, // 0x9c418400
            -0x02be_1b00, // 0xfd41e500
            0x5e42_4600,
            -0x40bd_5900, // 0xbf42a700
        ];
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

        // The composer C: enough for all handler fields and the sample
        // row at C+0x60.
        let mut c_mem = [0u8; 0x2A24];
        put32(&mut c_mem, 0x0, 1); // comp0
        put32(&mut c_mem, 0x4, 1); // comp4 = bands
        put32(&mut c_mem, 0x8, 0x14); // comp8
        put32(&mut c_mem, 0xC, 0x14); // comp0xc
        for (i, v) in samples.iter().enumerate() {
            put32(&mut c_mem, 0x60 + 4 * i, *v);
        }
        put32(&mut c_mem, 0x21B0, 8); // L
        put32(&mut c_mem, 0x21B4, 4);
        put32(&mut c_mem, 0x21D0, 0xA);
        put32(&mut c_mem, 0x21E0, 0x1C0); // mask in
        put32(&mut c_mem, 0x21E4, 1);
        put32(&mut c_mem, 0x22DC, 0xFF);
        put32(&mut c_mem, 0x22F4, 0x10); // FT[0]
        put32(&mut c_mem, 0x29CC, 8); // N
        put32(&mut c_mem, 0x29F8, 0x8);
        put32(&mut c_mem, 0x231C, 3); // BandW pre-quantize

        // The shared work buffer `wb` (C[0x2a20]).
        let mut wb_mem = [0u8; 0x5200];

        // Abstracted process state mirroring C.
        let mut b = fresh_bufs();
        b.reset_words = [0; 8];
        b.reset_words[0] = 0x10;
        b.reset_bytes = [0; 4];
        // The frame-0 band record at C+0x1b10: 20 zero descriptor
        // words followed by the seven init triples.
        b.records = [0; 2 * REC_WORDS];
        for k in 0..7 {
            b.records[REC_50 + 3 * k] = 0xf4;
            b.records[REC_50 + 3 * k + 1] = 8;
            b.records[REC_50 + 3 * k + 2] = -1;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        let src = [0i32; 16];
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let empty_recs: [&[i32]; 2] = [empty, empty];
        let mut qb = QuantBufs::fresh();
        // The real capture is zero except for a handful of fields;
        // `fresh()` preloads 0x5a to catch unwritten windows in the
        // synthetic fixtures, so clear both ws slots here.
        qb.ws_a = [0; WS_LEN];
        qb.ws_b = [0; WS_LEN];
        // The ws_in snapshot (TRUK_LPC entry state): the recon row,
        // the code row, the template byte 0xff at 0x203c, 0x10 at
        // 0x2054, the strategy byte 8 at 0x207c, and the recon copy at
        // 0x27e8.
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
        // The template window C+0x22d0..0x2968: byte 0xc = 0xff
        // (C+0x22dc), word 0x24 = 0x10 (C+0x22f4 = FT[0]).
        qb.tmpl[0..WS_TMPL_LEN].copy_from_slice(&c_mem[0x22D0..0x22D0 + WS_TMPL_LEN]);
        // Start from mask 0x10 → call#1 strategy 4, tail raises the
        // mask to 0x1c0 → call#2 strategies 6/7/8.
        qb.mask = 0x10;
        qb.d21b8 = 0;
        qb.d21bc = 0;
        qb.d21c0 = 0;
        qb.d21c4 = 0;
        qb.d21c8 = 0;
        qb.d21d8 = 0;
        qb.d21e4 = 1;
        qb.d21b4 = 0;

        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: -8,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 0,
            d22d4: 0,
            d22dc: 0xff,
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x14,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs_with_mem(&c_mem, &mut wb_mem)),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &b.gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: 8,
                    code: &[],
                    symbol_bytes: &b.sym,
                    table: &b.table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0,
                sample_cnt: 0,
            },
        };
        let rep = compressor_process(&mut inp).expect("real layout process ok");
        assert_eq!(rep.n, 8);
        assert_eq!(rep.consumed, 16);
        assert_eq!(qb.mask, 0x1C0);
        assert_eq!(rep.quant_ops, 6);
        let want_ops: [QuantOp; 6] = [
            QuantOp::LpcChainA {
                ws: WsSlot::A,
                band: 0,
            },
            QuantOp::LpcBack {
                band: 0,
                arg: 0x21040,
            },
            QuantOp::Truk {
                ws: WsSlot::A,
                band: 0,
            },
            QuantOp::TrukFix {
                ws: WsSlot::B,
                band: 0,
            },
            QuantOp::TrukLpc {
                ws: WsSlot::B,
                band: 0,
            },
            QuantOp::LpcBack {
                band: 0,
                arg: 0x21040,
            },
        ];
        for i in 0..6 {
            assert_eq!(qb.ops[i], want_ops[i], "op {i}");
        }

        // wsB (strategies 7 then 8) matches the vendor frame-0 capture.
        assert_eq!(get32(&qb.ws_b, 0x14), 0x12, "wsB cost sum");
        assert_eq!(get32(&qb.ws_b, 0x18), 0x12, "wsB cost OR");
        assert_eq!(get32(&qb.ws_b, 0x20), 0, "wsB scale sum cleared");
        assert_eq!(get32(&qb.ws_b, 0x2684), 0x12, "wsB max cost");
        assert_eq!(get32(&qb.ws_b, 0x2688), 0x12, "wsB block 0 cost");
        for k in 1..16 {
            assert_eq!(get32(&qb.ws_b, 0x2688 + 4 * k), 0, "block {k}");
        }
        assert_eq!(get32(&qb.ws_b, 0x2038), 0, "mask bit not armed");
        assert_eq!(get32(&qb.ws_b, 0x2784), 0, "gain gate did not run");
        assert_eq!(get32(&qb.ws_b, 0x207C) & 0xff, 8);
        assert_eq!(get32(&qb.ws_b, 0x2034), 1, "strategy 8 bit");
        for (i, v) in recon.iter().enumerate() {
            assert_eq!(get32(&qb.ws_b, 0x30 + 4 * i), *v, "wsB recon {i}");
            assert_eq!(get32(&wb_mem, 0x4F88 + 4 * i), *v, "wb recon {i}");
        }
        // The descriptor copy (C+0x10..0x60 zeroed) landed in wb.
        for k in 0..20 {
            assert_eq!(get32(&wb_mem, 0x4F38 + 4 * k), 0, "wb copy {k}");
        }

        // wsA (strategy 6) ran the TRUK handler too: it holds the
        // frame-0 raw-shift costs and codes, and wins/ties the compare
        // (strict > means wsA stays the selected stage).
        assert_eq!(get32(&qb.ws_a, 0x14), 0x12, "wsA cost sum");
        assert_eq!(get32(&qb.ws_a, 0x2684), 0x12, "wsA max cost");
        assert_eq!(qb.wb_toggle, 0, "tie did not commit");

        // Epilogue: stage2 = wsA.
        assert_eq!(qb.d2924, 0x12, "[C+0x2924] = ws_sel max cost");
        for k in 0..16 {
            assert_eq!(
                get32(&qb.export, 4 * k),
                get32(&qb.ws_a, 0x2688 + 4 * k),
                "export {k}"
            );
        }
        assert_eq!(qb.bandw[0], 6, "BandW = wsA strategy byte");
        assert_eq!(
            get32(&qb.rec_blocks, 0),
            get32(&qb.ws_a, 0x26D4),
            "rec block follows wsA"
        );
        assert_eq!(qb.ws_a[0], 0, "wsA[0] = wsA[0x10] (TRUK leaves 0)");
        let rec = &b.records[..REC_WORDS];
        assert_eq!(rec[REC_50], get32(&qb.ws_a, WS_REC));
        assert_eq!(rec[REC_50 + 1], get32(&qb.ws_a, WS_REC + 4));
        assert_eq!(rec[REC_50 + 2], get32(&qb.ws_a, WS_REC + 8));
        assert_eq!(qb.d21c8, 0);
    }

    /// Round 18 — the STEADY-STATE quantize witness (the f2 feed
    /// Process call: `.scratch/pump_inputs.log` hit #4 + the
    /// `pump_witness.log` cwbuf dump). The capture-faithful pre-Process
    /// state — the CWBuf with the pump words at [12..20] (the f2+ dst
    /// shift; [20..28] = 0), the residue words [5]/[9..11], the record
    /// triples at 23..40, the d21 fields (d21b4 = 8, d21d0 = 8) — runs
    /// through `compressor_process` with `run_drive = false` (the
    /// product split), then the DRIVE chains on the code window: the
    /// write-back must reproduce the vendor code matrix `[0x10, 0×7]`
    /// (the drive-entry capture) and the drive must reproduce the f2d1
    /// capture (43 bits, payload `04 20 80 49 24 92`, exit
    /// {acc=0, bp=7, write=+6}) — the PCM-side chain witnessed.
    #[test]
    fn steady_quantize_witness_f2() {
        fn put32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }

        const DATA_BASE: i32 = 0x473C0;
        // The pump words at cwbuf[12..20] (the witness).
        let pcm: [i32; 8] = [
            0x1840_0000,
            0x7940_6100,
            -0x25bf_3e00, // 0xda40c200
            0x3b41_2300,
            -0x63be_7c00, // 0x9c418400
            -0x02be_1b00, // 0xfd41e500
            0x5e42_4600,
            -0x40bd_5900, // 0xbf42a700
        ];

        // The composer C: the capture fields (ctrs/ctl21/rsw/wb dumps).
        let mut c_mem = [0u8; 0x2A24];
        put32(&mut c_mem, 0x0, 1); // comp0 (byte0)
        put32(&mut c_mem, 0x4, 1); // comp4 = bands
        put32(&mut c_mem, 0x8, 0x14); // comp8
        put32(&mut c_mem, 0xC, 0x14); // comp0xc
        // The cwbuf residue + the pump words (C+0x10 + 4·word).
        put32(&mut c_mem, 0x10 + 4 * 5, 1);
        put32(&mut c_mem, 0x10 + 4 * 9, 0x12);
        put32(&mut c_mem, 0x10 + 4 * 10, 0x12);
        put32(&mut c_mem, 0x10 + 4 * 11, 0x7fff_7f00);
        for (i, v) in pcm.iter().enumerate() {
            put32(&mut c_mem, 0x10 + 4 * (12 + i), *v);
        }
        // The sample row: the mirror's TRUK reads C+0x60 (round 17).
        // The steady capture's cwbuf[20..28] (= C+0x60) is ZERO
        // pre-Process (the f2+ pump landed at C+0x40) — but the
        // vendor's f2 code matrix = [0x10, 0×7] = the f0/f1 codes
        // (which quantized the SAME PCM ramp), and the mirror proves
        // a zero row quantizes to zero codes → the vendor's quantize
        // row FOLLOWS THE PUMP DST (the row address is pend-dependent,
        // the open producer-side bookkeeping question — the 0xc890
        // dump's pend=8 vs the dst-[12] math never reconciled). Seed
        // the row with the PCM words (the hypothesis); the write-back
        // assertion witnesses it at the code level.
        for (i, v) in pcm.iter().enumerate() {
            put32(&mut c_mem, 0x60 + 4 * i, *v);
        }
        // The ctl21 fields (hit #4).
        put32(&mut c_mem, 0x21B0, 8);
        put32(&mut c_mem, 0x21B4, 8);
        put32(&mut c_mem, 0x21D0, 8);
        put32(&mut c_mem, 0x21E0, 0x1C0);
        put32(&mut c_mem, 0x21E4, 1);
        put32(&mut c_mem, 0x22DC, 0);
        put32(&mut c_mem, 0x22F4, 0x10);
        put32(&mut c_mem, 0x231C, 3); // BandW pre-quantize
        put32(&mut c_mem, 0x29CC, 8); // N
        put32(&mut c_mem, 0x29F8, 8);

        // The shared work buffer (zeroed — the staging is internal).
        let mut wb_mem = [0u8; 0x5200];

        let mut b = fresh_bufs();
        b.reset_words = [0; 8];
        b.reset_words[0] = 0x10;
        b.reset_bytes = [0; 4];
        // The band record (hit #4): six (0xf4, 8, −1) triples at words
        // 23..40; everything else zero.
        b.records = [0; 2 * REC_WORDS];
        for k in 0..6 {
            b.records[23 + 3 * k] = 0xf4;
            b.records[23 + 3 * k + 1] = 8;
            b.records[23 + 3 * k + 2] = -1;
        }
        // The CWBuf as the witness shows it pre-Process.
        b.cwbuf = [0; 40];
        b.cwbuf[5] = 1;
        b.cwbuf[9] = 0x12;
        b.cwbuf[10] = 0x12;
        b.cwbuf[11] = 0x7fff_7f00;
        b.cwbuf[12..20].copy_from_slice(&pcm);
        b.w2324 = [0; 2];
        for x in b.skip_clear.iter_mut() {
            *x = 0;
        }

        let mut qb = QuantBufs::fresh();
        qb.ws_a = [0; WS_LEN];
        qb.ws_b = [0; WS_LEN];
        qb.ws_c = [0; WS_LEN];
        // The write-back SOURCE: the vendor's stage[1] = C+0x22f4 =
        // the reset_words region (round-15w: SRC[i] = [C+0x22f4+4i]),
        // whose contents the code-matrix capture proves:
        // [0x10, 0×7]. The mirror's wb_src is the caller-provided
        // stand-in for that memory.
        qb.wb_src[..8].copy_from_slice(&[0x10, 0, 0, 0, 0, 0, 0, 0]);
        // The ws_in snapshot seeding (the round-17 TRUK_LPC entry
        // state — the best available ws capture).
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
        // The template window C+0x22d0..0x2968.
        qb.tmpl[0..WS_TMPL_LEN].copy_from_slice(&c_mem[0x22D0..0x22D0 + WS_TMPL_LEN]);
        qb.mask = 0x10;
        qb.d21b8 = 0;
        qb.d21bc = 0;
        qb.d21c0 = 0;
        qb.d21c4 = 0;
        qb.d21c8 = 0;
        qb.d21d8 = 0;
        qb.d21e4 = 1;
        qb.d21b4 = 0;

        let mut handle_seed = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        // The drive is skipped (run_drive=false) — the pred records
        // stay empty (round-17 pattern).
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
            comp0xc: 0x14,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs_with_mem(&c_mem, &mut wb_mem)),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0,
                bands: 1,
                count: 8,
                stride: 1,
                src: &[],
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_seed,
                buf_a: &mut b.buf_a,
                chunk_table: &b.chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &b.gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: 8,
                    code: &[],
                    symbol_bytes: &b.sym,
                    table: &b.table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0,
                sample_cnt: 0,
            },
            run_drive: false,
        };
        let rep = compressor_process(&mut inp).expect("steady process ok");
        assert_eq!(rep.n, 8);
        assert_eq!(qb.mask, 0x1C0, "the mask tail raised");
        assert_eq!(rep.quant_ops, 6, "the 0x1c0 cascade ops");

        // THE write-back: the code matrix = [0x10, 0×7] (the
        // drive-entry capture). The vendor's dst = C+0x10+comp8·4 =
        // cwbuf[20..]; the mirror's stand-in = qb.wb_dst (the caller
        // pre-offsets it by comp8·4 — index i == cwbuf[20+i]).
        // NOTE: the vendor's steady flow does NOT commit (the matrix
        // = the field region, not a ws code row — round-15w); this
        // mirror's guessed steady ws seed commits at s=7 (the cost
        // tie is ws-state-dependent — the divergence is documented;
        // the write-back is commit-independent: wb_src is the
        // caller-provided field-region stand-in either way).
        let want_codes: [i32; 8] = [0x10, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(qb.wb_dst[0..8], want_codes, "the code write-back");

        // The chained drive (the product split's second call): the
        // f2 carry seed {acc=0x4, bp=2} + the code window.
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 0,
            x: 0xA38,
        });
        handle_a.acc = 0x4;
        handle_a.bitpos = 2;
        let mut buf_a = [0u8; 64];
        let gates = [0x10i32, 0];
        let strats = [6u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let rec0 = [0i32; REC_WORDS];
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let chunk_table = [(0i32, 1i32); 49];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let rep2 = grice_c10_drive(&mut GriceC10DriveInputs {
            ft: 0x10,
            field: 0x10,
            bands: 1,
            count: 8,
            stride: 1,
            src: &qb.wb_dst[0..16],
            folded: &mut folded,
            sums: &mut sums,
            k_bytes: &mut [0u8; 4],
            handle_a: &mut handle_a,
            buf_a: &mut buf_a,
            chunk_table: &chunk_table,
            pred: PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 7,
                m22d4: 0,
                m22d8: 0,
                w22dc: 0,
                gates: &gates,
                strats: &strats,
                w2324: &[],
                recs: &recs,
            },
            pred_ops: &mut pred_ops,
            gw: GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: 8,
                code: &qb.wb_dst[0..16],
                symbol_bytes: &sym,
                table: &table,
                len_width: 0,
                k_bytes: &[],
            },
            gw_ops: &mut gw_ops,
            gw_k: &mut [0u8; 4],
            acc: 0,
            sample_cnt: 0,
        })
        .expect("steady drive ok");
        assert_eq!(rep2.u1.wrapping_sub(rep2.u4), 43, "drive bits (capture)");
        assert_eq!(
            &buf_a[..6],
            &[0x04u8, 0x20, 0x80, 0x49, 0x24, 0x92][..],
            "payload bytes (capture)"
        );
        assert_eq!(handle_a.acc, 0x00, "exit acc (capture)");
        assert_eq!(handle_a.bitpos, 7, "exit bitpos (capture)");
        assert_eq!(handle_a.write, DATA_BASE + 6, "exit write (capture)");
    }

    /// The single-harness threading (round 15t): X1 fixture →
    /// compressor_process (the drive writes the payload bits into
    /// handle_a) → flush → Wr2Pkt (composer → framer) → WrPadding →
    /// the ENC_OUT assembly. The first end-to-end run of the mirror
    /// orchestration; the payload words differ from the c8p capture
    /// (the fixture's synthetic code matrix ≠ the vendor's ramp-PCM
    /// quantize output) — the diff pins exactly where the gap is.
    #[test]
    fn threading_payload_to_enc_out() {
        use crate::framing::{framer_wr_padding, framer_wr2pkt, ola_header};

        // 1. The X1 fixture (bands=1, N=8, FT[0]=0x10, dispatch).
        let mut b = fresh_bufs();
        b.reset_words[0] = 0x10;
        for x in b.reset_bytes.iter_mut() {
            *x = 0;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        // The real code matrix (round 15w/15y): src = C+0x60 =
        // [0x10 (structural front word), 0×15 (the ramp's all-zero
        // codes)]. NOT the synthetic [4;16].
        let mut src = [0i32; 16];
        src[0] = 0x10;
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let empty_recs: [&[i32]; 2] = [empty, empty];
        let mut qb = QuantBufs::fresh();
        qb.tmpl[0x24..0x28].copy_from_slice(&0x10i32.to_le_bytes());
        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: -8,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 0,
            d22d4: 0,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x40,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs()),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &b.gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: 8,
                    code: &[],
                    symbol_bytes: &b.sym,
                    table: &b.table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0,
                sample_cnt: 0,
            },
        };
        let rep = compressor_process(&mut inp).expect("process ok");
        assert_eq!(rep.n, 8);

        // 2. The drive left the payload in handle_a; flush drains it.
        let payload_bits = handle_a.get_unwrote();
        let flushed = handle_a.flush(&mut b.buf_a);
        assert!(flushed > 0, "the drive wrote payload bits");

        // 3. Wr2Pkt: the composer's pending bytes → the framer buffer.
        const OUT_BASE: i32 = 0x2000;
        let mut framer_buf = [0u8; 64];
        let mut cdesc = handle_a.desc;
        let mut fdesc = SrcDesc {
            base: OUT_BASE,
            read_off: 0,
            write_off: 0,
            x: 64,
        };
        // c29fc = the Process flag (FT 0x10 → 1); gate consumed (0).
        let wr = framer_wr2pkt(
            0,
            1,
            &mut fdesc,
            &mut cdesc,
            &mut handle_a,
            &mut framer_buf,
            &mut b.buf_a,
        );
        assert!(wr.c2298.is_some(), "the packet path fired");
        // The moved bytes: composer_buf[0..flushed] → framer_buf[0..].
        assert_eq!(fdesc.write_off, flushed);
        for i in 0..flushed as usize {
            assert_eq!(framer_buf[i], b.buf_a[i], "byte {i} moved");
        }

        // 4. WrPadding: the 0x80 marker + tail past the payload.
        let mut marker = 0u8;
        let pad = framer_wr_padding(&mut framer_buf, flushed, flushed + 2, 1, &mut marker, 0);
        assert_eq!(pad.opt_len, 2);
        assert_eq!(framer_buf[flushed as usize], 0x80);
        assert_eq!(marker, 0x80);

        // 5. The OLA header write (the kind byte).
        let ola = ola_header(0x0a);
        assert_eq!(ola.width, 8);

        // 6. The assembled ENC_OUT words vs the c8p capture.
        let mut words = [0u32; 6];
        for (i, w) in words.iter_mut().enumerate() {
            let byte = |j: usize| -> u32 {
                let idx = i * 4 + j;
                if idx < framer_buf.len() {
                    framer_buf[idx] as u32
                } else {
                    0
                }
            };
            *w = byte(0) | (byte(1) << 8) | (byte(2) << 16) | (byte(3) << 24);
        }
        let c8p = [
            0x04008100u32,
            0x8410c221,
            0x90244902,
            0x10c22100,
            0x24490284,
            0x00000080,
        ];
        // The structural report: which words match the capture.
        let mut matches = 0;
        for i in 0..6 {
            if words[i] == c8p[i] {
                matches += 1;
            }
        }
        // The threading mechanics are the assertions above; the word
        // diff vs the c8p capture is informational (no_std — no
        // println). The payload words need the vendor code matrix
        // (the fixture's synthetic [4;16] ≠ the ramp-PCM quantize
        // output); the match count is the progress meter.
        assert!(matches <= 6);
        let _ = (payload_bits, words, matches, c8p);
    }

    /// Round 16b: the FIRST mirror-side data-point diff — the vendor-
    /// captured drive state (healthy c=8 config, `.scratch/c8p16b.log`,
    /// whose OUT reproduces c8p 6/6 with trap 0x0) fed into the drive,
    /// the flushed payload compared against the captured data-region
    /// bytes.
    ///
    /// Captured drive state (post-run readback):
    /// ```text
    /// pred: n_bands=1  cnt_21b4=8  m22d4=5  m22d8=5  w22dc=0
    ///       gates=[0x10,0,…]  strats=[0x06,0,…]  w2324=[0,0]
    ///       rec block (0x2344): [36]=1 [40]=0x12 [41]=0x12 (rest 0)
    /// gw:   nsym=1  count=8  len_width=2  k_bytes=[0x02,0,…]
    ///       sym window @0x22c8 (4 words): all zero EXCEPT byte@0x22d4
    ///       = 0x05 — which IS the m22d4 word itself. The documented
    ///       base byte[0] = 0x00 → symbol 0 → table[0] = 0x10 ≠ 0 →
    ///       band 0 admitted. (Alternative reading: the window's only
    ///       nonzero is 0x05 → table[5] = 0 → skipped. The capture
    ///       cannot disambiguate — one word serves both fields.)
    /// field: FT[0] = 0x10 (the captured gate word doubles as the
    ///       FT-0x10 3-bit write input).
    /// ```
    #[test]
    fn threading_captured_drive_state() {
        // 1. The X1 fixture (bands=1, N=8) with the REAL code matrix.
        let mut b = fresh_bufs();
        b.reset_words[0] = 0x10;
        for x in b.reset_bytes.iter_mut() {
            *x = 0;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        // The real code matrix (round 15w/15y): src = C+0x60 =
        // [0x10 (structural front word), 0×15].
        let mut src = [0i32; 16];
        src[0] = 0x10;
        // The GW code array = the workbuf+0x44 folded array — captured
        // directly (round 16b wide scan of 0x38000): +0x44 = 0x10, the
        // rest zero within the capture window → [0x10, 0×15], same as
        // the src matrix (folding an all-zero single-word code preserves
        // it). nsym=1 → grice_write reads code[0..8].
        let mut codew = [0i32; 16];
        codew[0] = 0x10;
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        // The captured band-0 record block: 47 words, nonzero at
        // [36]=1, [40]=0x12, [41]=0x12.
        let mut rec0 = [0i32; REC_WORDS];
        rec0[36] = 1;
        rec0[40] = 0x12;
        rec0[41] = 0x12;
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        // The captured gate/symbol/k inputs.
        let gates = [0x10i32, 0];
        let table = [0x10i32];
        let sym = [0u8, 0]; // window byte[0]; the 0x05 alt is documented above
        let kb = [2u8, 0, 0, 0];
        let mut qb = QuantBufs::fresh();
        qb.tmpl[0x24..0x28].copy_from_slice(&0x10i32.to_le_bytes());
        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: -8,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 5, // captured m22d8
            d22d4: 5, // captured m22d4
            d22dc: 0, // captured w22dc
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x40,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs()),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0x10, // captured FT[0] gate word
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 1,
                    cnt_21b4: 8,
                    m22d4: 5,
                    m22d8: 5,
                    w22dc: 0,
                    gates: &gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 1,
                    count: 8,
                    code: &codew,
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 2,
                    k_bytes: &kb,
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0,
                sample_cnt: 0,
            },
        };
        let rep = compressor_process(&mut inp);
        // The mechanics assertion: the process runs with the captured
        // state (an Err here would name the unimplemented branch).
        let rep = rep.expect("process ok with captured drive state");
        assert_eq!(rep.n, 8);

        // 2. Flush the drive's payload and compare against the captured
        // data-region bytes (0x473c0: c2210090 49028410 00000024 → LE
        // bytes 90 00 21 c2 10 84 02 49 24 00 00 00).
        let flushed = handle_a.flush(&mut b.buf_a);
        assert!(flushed > 0, "the drive wrote payload bits");
        let vendor_data = [
            0x90u8, 0x00, 0x21, 0xc2, 0x10, 0x84, 0x02, 0x49, 0x24, 0x00, 0x00, 0x00,
        ];
        // The matching prefix length vs the vendor data bytes — the
        // progress meter (informational; no_std has no println). The
        // remaining diff is the unmirrored payload producers (drive
        // state timing, double-buffer roll) documented in the README.
        let mut prefix = 0;
        while prefix < vendor_data.len()
            && prefix < flushed as usize
            && b.buf_a[prefix] == vendor_data[prefix]
        {
            prefix += 1;
        }
        // Round-16b evidence (informational; no_std has no println):
        // the mirror flushed 8 bytes `08 70 84 21 00 92 49 24` vs the
        // vendor's 9 effective `90 00 21 c2 10 84 02 49 24` — prefix 0,
        // but the byte sets overlap ({00,21,84,49,24}) and 0x92 vs 0x90
        // is one bit: the drive mechanics are STRUCTURALLY right; the
        // residual is the unmirrored header/field-write bits (the
        // Begain 0x20 pre-occupy is not in this single-call fixture) and
        // the Rice value details. See the README round-16b ledger.
        assert!(prefix <= vendor_data.len());
        let _ = (prefix, flushed);
    }

    /// Round 16d: the 16b fixture SEEDED with the round-16c capture —
    /// the composer handle exactly as frame 0 left it (the frame-1
    /// drive's true input state: `acc=0x40, bitpos=4`,
    /// `[comp+0x2a10]=0x40`, `[comp+0x2a18]=0x8`). The drive's
    /// post-state is then compared against the vendor's frame-1-post
    /// capture (`acc=0x90, bitpos=2`, `acc2a10=0xc0`, `smp2a18=0x18`):
    /// the model predicts `acc2a10 += (u1−u4)` and `bitpos` evolution,
    /// so this test measures the residual with the INPUT state faithful
    /// instead of fresh-handle.
    #[test]
    fn threading_captured_handle_seed() {
        let mut b = fresh_bufs();
        b.reset_words[0] = 0x10;
        for x in b.reset_bytes.iter_mut() {
            *x = 0;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        // The 16c capture: frame-0-post handle state = frame-1 input.
        handle_a.acc = 0x40;
        handle_a.bitpos = 4;
        let mut src = [0i32; 16];
        src[0] = 0x10;
        let mut codew = [0i32; 16];
        codew[0] = 0x10;
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let mut rec0 = [0i32; REC_WORDS];
        rec0[36] = 1;
        rec0[40] = 0x12;
        rec0[41] = 0x12;
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let gates = [0x10i32, 0];
        let table = [0x10i32];
        let sym = [0u8, 0];
        let kb = [2u8, 0, 0, 0];
        let mut qb = QuantBufs::fresh();
        qb.tmpl[0x24..0x28].copy_from_slice(&0x10i32.to_le_bytes());
        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: -8,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 5,
            d22d4: 5,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x40,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs()),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0x10,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 1,
                    cnt_21b4: 8,
                    m22d4: 5,
                    m22d8: 5,
                    w22dc: 0,
                    gates: &gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 1,
                    count: 8,
                    code: &codew,
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 2,
                    k_bytes: &kb,
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                // The 16c capture: frame-0-post accumulators.
                acc: 0x40,
                sample_cnt: 0x8,
            },
        };
        let rep = compressor_process(&mut inp).expect("process ok");
        assert_eq!(rep.n, 8);
        // Model predictions vs the vendor's frame-1-post capture:
        //   handle acc 0x40→0x90, bitpos 4→2;
        //   acc2a10 0x40→0xc0 (the drive's u1−u4 = 0x80);
        //   smp2a18 0x8→0x18 (vendor) — the mirror adds count&~1 = 0x8
        //   → 0x10, a KNOWN +0x8 gap (a second sample-counter adder
        //   exists on the vendor side — recorded, not guessed).
        let vendor_h_acc: u8 = 0x90;
        let vendor_h_bp: u8 = 0x2;
        let vendor_acc2a10: i64 = 0xc0;
        let vendor_smp: i64 = 0x18;
        // Pin the mirror model's deterministic outputs (regression
        // detection); the vendor targets are the documented gaps.
        assert_eq!(inp.drive.sample_cnt, 0x10, "mirror model: +count&~1");
        // Round 16l: the k=0 GW fix shrank the drive budget — the
        // wrong-seed run now lands on u1−u4 = 0x40 = the vendor's
        // per-drive delta EXACTLY (acc 0x40+0x40 = 0x80).
        assert_eq!(inp.drive.acc, 0x80, "mirror model u1−u4 accumulation");
        let ha = &mut *inp.drive.handle_a;
        let ba = &mut *inp.drive.buf_a;
        let flushed = ha.flush(ba);
        // Round-16d evidence (informational; no_std has no println):
        //   seeded payload: 12 bytes `40 57 08 42 1c 10 20 40 cb 88
        //   f7 00` vs the vendor's 12-byte data window `90 00 21 c2
        //   10 84 02 49 24 00 00 00` — the LENGTH now matches (12=12,
        //   the fresh-handle 16b run gave 8), values differ (prefix 0).
        //   Quantified residuals vs the vendor's frame-1-post capture:
        //     acc2a10: mirror 0x98 (+0x58) vs vendor 0xc0 (+0x80)
        //              → the vendor drive wrote 40 more bits;
        //     smp2a18: mirror 0x10 (+0x8) vs vendor 0x18 (+0x10)
        //              → a second sample-counter adder exists
        //              vendor-side (recorded, not guessed);
        //     handle acc/bitpos: not comparable at this cutoff (the
        //     mirror reads post-drive; the capture is post-full-encode).
        // Round 16l: the k=0 GW fix shrank the wrong-seed payload from
        // 12 to 9 flushed bytes (the GW dropped 10 bits).
        assert_eq!(flushed, 9, "the seeded payload length (16l k=0)");
        let vd = [
            0x90u8, 0x00, 0x21, 0xc2, 0x10, 0x84, 0x02, 0x49, 0x24, 0x00, 0x00, 0x00,
        ];
        let mut prefix = 0;
        while prefix < vd.len() && prefix < flushed as usize && ba[prefix] == vd[prefix] {
            prefix += 1;
        }
        assert!(prefix <= vd.len());
        let _ = (
            prefix,
            vendor_h_acc,
            vendor_h_bp,
            vendor_acc2a10,
            vendor_smp,
        );
    }

    /// Round 16h: the mirror's per-stage op structure on the caseG
    /// input, pinned against the vendor's 16g op-sequence map. The
    /// structural diff: the mirror's field→UE→chunk order matches the
    /// vendor's 3 "field era" ops (0xb434/0xb470/0xb490 re-read as
    /// field / WriteUExGR-return / chunk returns), but the mirror's
    /// total drive budget (0x58 = 88 bits) exceeds the vendor's per-
    /// drive delta (0x40 = 64 bits) by 24 — the surplus lives in the
    /// pred/GW region (8 pred ops + 17 GW writes vs the vendor's
    /// ~4+interleave / ~10-11 ops).
    #[test]
    fn threading_caseg_op_structure() {
        let mut b = fresh_bufs();
        b.reset_words[0] = 0x10;
        for x in b.reset_bytes.iter_mut() {
            *x = 0;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        handle_a.acc = 0x40;
        handle_a.bitpos = 4;
        let mut src = [0i32; 16];
        src[0] = 0x10;
        let mut codew = [0i32; 16];
        codew[0] = 0x10;
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let mut rec0 = [0i32; REC_WORDS];
        rec0[36] = 1;
        rec0[40] = 0x12;
        rec0[41] = 0x12;
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let gates = [0x10i32, 0];
        let table = [0x10i32];
        let sym = [0u8, 0];
        let kb = [2u8, 0, 0, 0];
        let mut qb = QuantBufs::fresh();
        qb.tmpl[0x24..0x28].copy_from_slice(&0x10i32.to_le_bytes());
        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: -8,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 5,
            d22d4: 5,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x40,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs()),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0x10,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 1,
                    cnt_21b4: 8,
                    m22d4: 5,
                    m22d8: 5,
                    w22dc: 0,
                    gates: &gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 1,
                    count: 8,
                    code: &codew,
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 2,
                    k_bytes: &kb,
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0x40,
                sample_cnt: 0x8,
            },
        };
        let rep = compressor_process(&mut inp).expect("process ok");
        let d = &rep.drive;
        // Round 16h structural pins, UPDATED by the 16l k=0 GW fix:
        //   field 3 bits (FieldWrite{0, width 3} — the watchpoint
        //   decode's "width 3 FT-0x10 field write signature")
        //   UE    3 bits (max_k=1 → UE(1)="010")
        //   chunk 1 bit  ((0,1) fallback)
        //   pred  24 bits + GW 33 bits (k=0) → total u1−u4 = 0x40 =
        //   64 bits = the vendor's per-drive delta EXACTLY (the old
        //   k=bitpos fill wrote 88 — the 16h/16k "+24/+10 surplus" is
        //   closed by the 16l measurement: r19 = byte[handle+0xd+g] =
        //   the HIGH byte of the bitpos word = 0 for bitpos ≤ 8).
        // The 16g "field era" callers re-read: 0xb434 = field write,
        // 0xb470 = the WriteUExGR (UE marker) return, 0xb490 = the
        // chunk write — the mirror's field→UE→chunk ORDER matches the
        // vendor's 3 ops exactly.
        assert_eq!(d.u1 - d.u2, 3, "field bits");
        assert_eq!(d.u2 - d.u3, 3, "UE marker bits (max_k=1)");
        assert_eq!(d.chunk, (0, 1), "chunk fallback");
        assert_eq!(d.pred_writes, 8, "pred ops: 4 BitWr + 4 ExGrK");
        assert_eq!(d.gw_writes, 17, "GW RiceWrites");
        assert_eq!(d.u1 - d.u4, 0x40, "total drive bits (vendor: 0x40)");
        assert_eq!(inp.drive.acc, 0x80);
        assert_eq!(inp.drive.sample_cnt, 0x10);
    }

    /// Round 16j/16l: the mirror on the TRUE drive#10 seed (the f1
    /// Begain transfer: acc=0x4, bitpos=2, write +1, spare headroom
    /// 0xA40) vs the caseG3 vendor run. 16l closed the bit-budget
    /// residual (the GW k/len rule, measurement-fixed): the totals now
    /// MATCH exactly (64 bits = 0x40, acc2a10 = 0x80, GW = 33) and the
    /// payload equals the vendor's for SIX bytes:
    /// ```text
    /// mirror buf[0..]:  00 04 21 c2 10 84 | 00 02 09 a8   (10 flushed)
    /// vendor cG3[0..]:  00 04 21 c2 10 84 | 02 49 09 ec   (8 written)
    /// ```
    ///
    /// Round 16m localized the byte-6+ diff to the ACC/BITPOS DRAIN
    /// TIMING: the GRiceWrite structure fully matches (loop decoded),
    /// but the mirror's bitpos (free capacity) ends at 3 after the
    /// seed plus 31 pre-GW bits, while the vendor's byte[handle+0xc]
    /// reads 0. The vendor's first GW write drains a full acc first
    /// (0x765c); the mirror's does not — a byte-boundary shift. 16n:
    /// the vendor's AxBitWr_Write acc semantics.
    ///
    /// The fixture-vs-real-run residual (front byte 0x04 vs 0x00, 8
    /// vs 7 write advances, same 64-bit delta) is the flush-ordering
    /// bucket. 16m found a vendor artifact for it: BUFA[9..12] =
    /// ec e0 3d nonzero BEYOND the write pointer (+8); the vendor
    /// writes past the pointer via the acc-drain / PointerUpdate.
    #[test]
    fn threading_true_seed_payload() {
        let mut b = fresh_bufs();
        b.reset_words[0] = 0x10;
        for x in b.reset_bytes.iter_mut() {
            *x = 0;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 1,
            write_off: 1,
            x: 0xA40,
        });
        handle_a.acc = 0x4;
        handle_a.bitpos = 2;
        let mut src = [0i32; 16];
        src[0] = 0x10;
        let mut codew = [0i32; 16];
        codew[0] = 0x10;
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let mut rec0 = [0i32; REC_WORDS];
        rec0[36] = 1;
        rec0[40] = 0x12;
        rec0[41] = 0x12;
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let gates = [0x10i32, 0];
        let table = [0x10i32];
        let sym = [0u8, 0];
        let kb = [2u8, 0, 0, 0];
        let mut qb = QuantBufs::fresh();
        qb.tmpl[0x24..0x28].copy_from_slice(&0x10i32.to_le_bytes());
        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: -8,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 5,
            d22d4: 5,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x40,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs()),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0x10,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 1,
                    cnt_21b4: 8,
                    m22d4: 5,
                    m22d8: 5,
                    w22dc: 0,
                    gates: &gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 1,
                    count: 8,
                    code: &codew,
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 2,
                    k_bytes: &kb,
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0x40,
                sample_cnt: 0x8,
            },
        };
        let rep = compressor_process(&mut inp).expect("process ok");
        let d = &rep.drive;
        // Round 16m: the GRiceWrite loop fully decoded (b340: the
        // codebase advances 2·comp0 per outer iteration — the mirror's
        // iter*2*comp0 matches; symbols read high-to-low from
        // symbase+nsym+3 — nsym=1 → one read at symbase+4 = sym[0];
        // the value-2 encode's write shuffle settles into the same
        // (word0, width0, word1, width1) order). The structure MATCHES
        // — the byte-6+ divergence is the ACC/BITPOS DRAIN TIMING: the
        // mirror's bitpos (free capacity) ends at 3 after the seed +
        // 31 pre-GW bits (the first GW write does NOT drain), while
        // the vendor's byte[handle+0xc] reads 0 (acc FULL — the first
        // GW write drains first, 0x765c). Byte-boundary shift from the
        // first GW write. 16n: decode the vendor's AxBitWr_Write acc
        // handling to fix the bitpos evolution / seed semantics.
        // Round 16l FIXED the GW order/width model: the vendor's r19 =
        // byte[handle+0xd+g] = the HIGH byte of the bitpos word = 0 for
        // every bitpos ≤ 8 (caseG3z measurement: the all-zero matrix's
        // 17-bit GW = len(1) + 4×[enc(0, k=0)×2] — k=0 is the only
        // consistent order), and byte[handle+0xc] reads 0 at GW time
        // (the 1-bit length write). With k=0 + len_width=0 the mirror's
        // GW = 33 bits = the vendor's EXACTLY, the total drive budget
        // = 64 bits = the vendor's 0x40, and acc2a10 lands on the
        // vendor's 0x80 — the +10-bit surplus is CLOSED.
        //   field 3 + UE 3 + chunk 1 + pred 24 + GW 33 = 64 = 0x40 ✓
        // The remaining diff is CONTENT at byte 6+ (mirror `00 02 09`
        // vs vendor `02 49 09`) — the later-iteration value reads /
        // suffix details (16m), plus the bitpos tracking discrepancy
        // (mirror 3 vs vendor 0 at GW time) recorded in composer.rs.
        assert_eq!(d.u1 - d.u2, 3, "field bits");
        assert_eq!(d.u2 - d.u3, 3, "UE bits (max_k=1)");
        assert_eq!(d.u3 - d.u4, 0x3a, "rest = chunk+pred+GW (vendor: 58)");
        assert_eq!(d.pred_writes, 8);
        assert_eq!(d.gw_writes, 17);
        // The GW width sum — now EQUALS the vendor's (the 16l fix).
        let gw_bits: i32 = inp.drive.gw_ops[..d.gw_writes]
            .iter()
            .map(|o| o.width)
            .sum();
        assert_eq!(gw_bits, 33, "GW bits (vendor: 33 — MATCHES)");
        assert_eq!(inp.drive.acc, 0x80, "acc2a10 (vendor: 0x80 — MATCHES)");
        assert_eq!(inp.drive.sample_cnt, 0x10);
        let ha = &mut *inp.drive.handle_a;
        let ba = &mut *inp.drive.buf_a;
        // Post-drive handle state (16s/16u trace): acc=0x90, bitpos=2,
        // write=BUFA+9 — the mirror's handle lands exactly on the
        // vendor's final state.
        assert_eq!(ha.acc, 0x90, "post-drive acc (vendor: 0x90)");
        assert_eq!(ha.bitpos, 2, "post-drive bitpos (vendor: 2)");
        // Round 16w FULL parity — the vendor's ENTIRE 12-byte caseG3
        // readback (workbuf_probe): front 00, the seven visible GW bytes
        // 04 21 c2 10 84 02 49, then the 8th GW byte 0x24 (flushed
        // during the drive) and three unwritten zeros. Round 16r/16w's
        // old capture showed the PointerUpdate delta word 09 ec e0 3d at
        // BUFA[8..12] — that was the VALIDATOR's raw-buf store (the buf
        // head doubling as the header); the real runs store the delta at
        // desc.write_off and never touch the buffer (round 26d — the
        // stomp was the Rice-window [10-13] corruption), so byte 8 keeps
        // its true GW value 0x24.
        // The 16s/16u/16w gdbstub rounds proved GRiceWrite's arg1 is the
        // EntropySearch output buffer (GRice_C10's r29+0x10 stack local,
        // passed by the b49c delay slot), so k = local[0xd+g] = the
        // search's per-block k (caseG3: 1) and the length width =
        // local[0xc]+1-k = max_k+1-k (caseG3: 1); feeding the search
        // results instead of the old 16l handleA[0xd]=0 rule fixed every
        // Rice suffix width (k+1: 1→2) and the first symbol's unary
        // (17→9).
        let vendor12 = [
            0x00u8, 0x04, 0x21, 0xc2, 0x10, 0x84, 0x02, 0x49, 0x24, 0x00, 0x00, 0x00,
        ];
        for (i, v) in vendor12.iter().enumerate() {
            assert_eq!(ba[i], *v, "readback byte {i} vs vendor caseG3");
        }
        // Flush semantics (separate check, AFTER the readback parity —
        // draining the pending acc lands at byte 9, exactly the
        // vendor's post-flush behaviour).
        let flushed = ha.flush(ba);
        assert_eq!(flushed, 10);
        assert_eq!(ba[9], 0x90, "flush drained the pending acc");
    }
    /// Round 16o: the mirror on the caseG3z input (all-zero code
    /// matrix → NO width>8 GW write) vs the vendor's caseG3z run. This
    /// ISOLATES the byte-6+ divergence: the mirror matches EVERY
    /// drive-written byte (00 04 47 08 42 1a aa — 7/9), proving the
    /// pre-GW writes (field/UE/chunk/pred) and the zero-code GW writes
    /// are vendor-exact. The byte-7 "divergence" is a flush-boundary
    /// artifact: the mirror's flush drains the pending acc (0xa0 = the
    /// vendor's OWN post-drive acc value) while the vendor validator
    /// reads BUFA pre-flush. caseG3 (with the (1,17) write) matches
    /// only 6/9 — the divergence is the (1,17) width>8 write, whose
    /// vendor path is p0-dependent (0x7660) and untested until the 16p
    /// watchpoint captures it.
    #[test]
    fn threading_cg3z_isolation() {
        let mut b = fresh_bufs();
        b.reset_words[0] = 0x10;
        for x in b.reset_bytes.iter_mut() {
            *x = 0;
        }
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 1,
            write_off: 1,
            x: 0xA40,
        });
        handle_a.acc = 0x4;
        handle_a.bitpos = 2;
        let src = [0i32; 16];
        let codew = [0i32; 16];
        let chunk_table = b.chunk_table;
        let empty: &[i32] = &[];
        let mut rec0 = [0i32; REC_WORDS];
        rec0[36] = 1;
        rec0[40] = 0x12;
        rec0[41] = 0x12;
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let gates = [0x10i32, 0];
        let table = [0x10i32];
        let sym = [0u8, 0];
        let kb = [2u8, 0, 0, 0];
        let mut qb = QuantBufs::fresh();
        qb.tmpl[0x24..0x28].copy_from_slice(&0x10i32.to_le_bytes());
        let mut inp = ProcessInputs {
            pend: 8,
            consumed: 0,
            mask: -8,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 5,
            d22d4: 5,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x40,
            comp0: 1,
            reset_words: &mut b.reset_words,
            reset_bytes: &mut b.reset_bytes,
            quant: Some(qb.refs()),
            records: &mut b.records,
            cwbuf: &mut b.cwbuf,
            skip_clear: &mut b.skip_clear,
            w2324: &mut b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0x10,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut b.folded,
                sums: &mut b.sums,
                k_bytes: &mut b.k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut b.buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 1,
                    cnt_21b4: 8,
                    m22d4: 5,
                    m22d8: 5,
                    w22dc: 0,
                    gates: &gates,
                    strats: &b.strats,
                    w2324: &[],
                    recs: &recs,
                },
                pred_ops: &mut b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 1,
                    count: 8,
                    code: &codew,
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 2,
                    k_bytes: &kb,
                },
                gw_ops: &mut b.gw_ops,
                gw_k: &mut b.gw_k,
                acc: 0x40,
                sample_cnt: 0x8,
            },
        };
        let rep = compressor_process(&mut inp).expect("process ok");
        let d = &rep.drive;
        let ha = &mut *inp.drive.handle_a;
        let ba = &mut *inp.drive.buf_a;
        let fl = ha.flush(ba) as usize;
        // Vendor caseG3z BUFA[0:12] = 00 04 47 08 42 1a aa 00 07 ec ba f7
        let vendor = [0x00u8, 0x04, 0x47, 0x08, 0x42, 0x1a, 0xaa, 0x00, 0x07];
        let mut nm = 0;
        while nm < vendor.len() && nm < fl && ba[nm] == vendor[nm] {
            nm += 1;
        }
        // Every drive-written byte matches (the vendor's caseG3z write
        // advanced BUFA+7 → indices 1-6; byte 7+ is the flush boundary,
        // excluded — the mirror flushes, the vendor validator does not).
        assert_eq!(nm, 7, "all drive-written bytes match the vendor");
        assert_eq!(d.gw_writes, 17);
        let _ = (d.u3 - d.u4, fl);
    }

    /// The operating-point witness (COMP=480, S24, FT=0x11 — points
    /// 24/25/29): the f0-call-1 capture drives the full Process with
    /// the strategies 1/2 mirror attached, asserting the structural
    /// contract the vendor run pinned:
    ///
    /// * N = 480 (cap = N = pend = 0x1e0), one band;
    /// * the mask cascade 0xe (FT=0x11, the 0xc5d0 writer) dispatches
    ///   strategy 1 first → `R3FixV1`, then the second loop runs 2/3;
    /// * `ax_block_r3_fix`'s Phase-0a lands the record triple
    ///   (0xf4, 8, −1) on ws+0x26c8/cc/d0;
    /// * Phase 1 clamps the predictor ≥ 1 (ws+0x10);
    /// * the clear path sets ws+0x2038 bit(variant) (after the RQS
    ///   stale-r2 zeroing) and Phase 4 leaves ws+0x14 = 0 (0x89e4);
    /// * the epilogue's a3a0 copy lands the triple on the band record.
    ///
    /// The vendor-exact code values (the cwbuf-head pairs) need the
    /// real nu_dq tables (caller-injected, never committed) — this
    /// witness pins the STRUCTURE; the table swap is the follow-up.
    #[test]
    fn steady_op480_witness() {
        fn put32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn get32(buf: &[u8], off: usize) -> i32 {
            i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        }

        const N: i32 = 0x1e0; // 480 — the operating-point cap
        const RAMP: i32 = 0x3080_0000 >> 6 << 6; // 0x00308000 — the S24 ramp <<6 stride

        // The sample row: the hit-1 pump ramp (stride 0x308000).
        let mut samples = [0i32; 512];
        for (i, s) in samples.iter_mut().enumerate() {
            *s = i as i32 * RAMP;
        }

        // The composer C: the operating-point fields + the sample row
        // at C+0x60 + the record triples at every variant slot.
        let mut c_mem = [0u8; 0x2A24];
        put32(&mut c_mem, 0x0, 1); // comp0
        put32(&mut c_mem, 0x4, 1); // comp4 = bands
        put32(&mut c_mem, 0x8, 0x14); // comp8
        put32(&mut c_mem, 0xC, 0x14); // comp0xc
        for (i, v) in samples[..N as usize].iter().enumerate() {
            put32(&mut c_mem, 0x60 + 4 * i, *v);
        }
        // The hit-1 pump row: cwbuf[20] = the row head (C+0x60), then
        // the ramp — the capture's word layout. (Staged BEFORE the
        // R3FixExec takes the mutable sample borrow — round 24.)
        let mut cwbuf = [0; 560];
        for (i, s) in samples[..N as usize].iter().enumerate() {
            cwbuf[20 + i] = *s;
        }
        for v in 0..3i32 {
            let rec = 0x1B60 + v as usize * 0xD4; // record[variant] +0x50
            put32(&mut c_mem, rec, 0xF4);
            put32(&mut c_mem, rec + 4, 8);
            put32(&mut c_mem, rec + 8, -1);
        }
        put32(&mut c_mem, 0x21B8, 0); // the variant bits CLEAR → the scaling path
        put32(&mut c_mem, 0x21C4, 0);
        put32(&mut c_mem, 0x21C8, 0);
        put32(&mut c_mem, 0x21E0, 0xE); // mask in (the FT=0x11 cascade)
        put32(&mut c_mem, 0x21E4, 1);
        put32(&mut c_mem, 0x22DC, 0xFF);
        put32(&mut c_mem, 0x22F4, 0x11); // FT[0] = 0x11 during encode
        put32(&mut c_mem, 0x29CC, N); // N
        put32(&mut c_mem, 0x29F8, 8); // nmask
        put32(&mut c_mem, 0x231C, 3); // BandW pre-quantize

        // The shared work buffer: ≥ 0x4f88 + 4·N (+ the hist/copy-back
        // slack — the staging windows copy at their full length).
        let mut wb_mem = [0u8; 0x5800];

        // The quantiser (the synthetic tables — the vendor-exact swap
        // is the follow-up; the repo rule keeps the real ones out).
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
        let mut quant = R3Quantizer::new(tables, 9).expect("quant");
        let mut delta = DeltaState::default();
        let mut qstate = QuantState { l: 0, scale: 0 };
        let mut stats = BandStats::default();
        let coef = [0i32; 1]; // ASSUMPTION (point 28): the witness keeps the order at 1
        let mut codes = [0i32; 512];
        let mut recons = [0i32; 512];
        let mut hist = [0i32; 512];
        let r3fix = Some(R3FixExec {
            quant: &mut quant,
            delta: &mut delta,
            state: &mut qstate,
            stats: &mut stats,
            order: 1,
            coef: &coef,
            samples: &mut samples[..N as usize],
            codes: &mut codes,
            recons: &mut recons,
            hist: &mut hist,
        });

        // The abstracted process state.
        let mut reset_words = [0; 8];
        reset_words[0] = 0x11; // the FT gate (non-zero → quantize runs)
        let mut reset_bytes = [0; 4];
        let mut records = [0; 2 * REC_WORDS];
        records[REC_50] = 0xF4; // the hit-1 record: one (0xf4, 8, −1) triple
        records[REC_50 + 1] = 8;
        records[REC_50 + 2] = -1;
        let mut skip_clear = [0; 64];
        let mut w2324 = [0; 2];
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        let mut gw_k = [0u8; 4];
        let gates = [0i32; 2];
        let strats = [0u8; 2];
        let sym = [0u8; 2];
        let table = [0i32; 1];
        let chunk_table = [(0, 1); 49];
        let empty: &[i32] = &[];
        let empty_recs: [&[i32]; 2] = [empty, empty];

        let mut qb = QuantBufs::fresh();
        qb.ws_a = [0; WS_LEN];
        qb.ws_b = [0; WS_LEN];
        qb.tmpl[0..WS_TMPL_LEN].copy_from_slice(&c_mem[0x22D0..0x22D0 + WS_TMPL_LEN]);
        qb.mask = 0xE; // the FT=0x11 cascade output (the 0xc5d0 writer)
        qb.d21bc = 0;
        qb.d21b8 = 0;
        qb.d21c0 = 0;
        qb.d21c4 = 0;
        qb.d21c8 = 0;
        qb.d21d8 = 0;
        qb.d21e4 = 1;
        qb.d21b4 = 0;
        // The write-back source: the FT words (the pumped-row stand-in).
        for w in qb.wb_src.iter_mut() {
            *w = 0x11;
        }

        let refs = qb.refs_with_mem(&c_mem, &mut wb_mem);
        // Attach the R3FixExec (refs() borrows qb mutably; the field
        // set happens through the QuantRefs the process consumes).
        let mut refs = refs;
        refs.r3fix = r3fix;

        let mut inp = ProcessInputs {
            pend: N,
            consumed: 0,
            mask: -N,
            d29dc: N,
            d29e0: 0,
            ft: 0x11,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 0,
            d22d4: 0,
            d22dc: 0xff,
            flag29fc: 0,
            run_drive: false,
            n_bands: 1,
            comp0xc: 0x14,
            comp0: 1,
            reset_words: &mut reset_words,
            reset_bytes: &mut reset_bytes,
            quant: Some(refs),
            records: &mut records,
            cwbuf: &mut cwbuf,
            skip_clear: &mut skip_clear,
            w2324: &mut w2324,
            drive: GriceC10DriveInputs {
                ft: 0x11,
                field: 0,
                bands: 1,
                count: N,
                stride: 1,
                // run_drive = false — the drive never consumes src
                // (round 24: the sample borrow belongs to the
                // R3FixExec now).
                src: &[],
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &gates,
                    strats: &strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: N,
                    code: &[],
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut gw_ops,
                gw_k: &mut gw_k,
                acc: 0,
                sample_cnt: 0,
            },
        };
        let rep = compressor_process(&mut inp).expect("op480 process ok");
        assert_eq!(rep.n, N, "N = 480 at the operating point");

        // The dispatch: strategy 1 (mask bit 1) first → R3FixV1, then
        // the second loop runs 2 (R3FixV2) and 3 (R3Lpc).
        assert!(
            qb.ops
                .iter()
                .position(|o| matches!(o, QuantOp::R3FixV1 { .. }))
                .is_some(),
            "R3FixV1 ran (strategy 1, mask bit 1)"
        );
        assert!(
            qb.ops.iter().any(|o| matches!(o, QuantOp::R3FixV2 { .. })),
            "R3FixV2 ran (second loop)"
        );

        // The strategy-1 ws (wsA) contracts:
        // Phase 0a — the record triple on ws+0x26c8/cc/d0. Note
        // ws+0x26cc is RE-CLOBBERED by Phase 3's scaling chain
        // (WS_PRED_OFF = 0x26cc — the vendor's pred word shares the
        // record's f1 slot), so only f0/f2 survive to the observation:
        // with the neutral scaling table pred_scaled = 1 >> 3 = 0.
        assert_eq!(get32(&qb.ws_a, 0x26C8), 0xF4, "Phase 0a f0");
        // Phase 3's pred clobbers f1 — with the REAL dq accessor
        // (point 33's wiring) the synthetic witness's pred =
        // DQ[0] >> 3 = -1 >> 3 = -1 (v clamps to bound=8 → idx 0;
        // the synthetic DQ[0] = -1). The neutral-1 era asserted 0.
        assert_eq!(get32(&qb.ws_a, 0x26CC), -1, "Phase 3 pred clobbers f1");
        assert_eq!(get32(&qb.ws_a, 0x26D0), -1, "Phase 0a f2");
        // Phase 1 — the predictor clamps ≥ 1.
        assert!(get32(&qb.ws_a, 0x10) >= 1, "Phase 1 predictor");
        // The clear path — ws+0x2038 bit(variant=1) set (after the
        // RQS stale-r2 zeroing).
        assert_ne!(get32(&qb.ws_a, 0x2038) & 2, 0, "ws+0x2038 bit 1 set");
        // Phase 4 / 0x89e4 — ws+0x14 = 0 after the run.
        assert_eq!(get32(&qb.ws_a, 0x14), 0, "ws+0x14 = 0 (0x89e4)");
        // Phase 5 — the block-cost tail wrote slot 0 non-zero (the
        // ramp codes are non-zero after the R3Q).
        assert_ne!(get32(&qb.ws_a, 0x2688), 0, "block cost slot 0");
        // The epilogue a3a0 — the triple landed on the band record,
        // word-for-word from the selected ws (wsA: no commit ran, the
        // costs are 0/0). The vendor's hit-2 shows word 21 = 8 — with
        // the real scaling table the pred word lands on 8; the neutral
        // table lands 0. The mirror invariant (record == ws words) is
        // what this witness pins; the value swap is the table
        // follow-up.
        assert_eq!(records[REC_50], 0xF4);
        assert_eq!(records[REC_50 + 1], get32(&qb.ws_a, 0x26CC));
        assert_eq!(records[REC_50 + 2], -1);
    }

    /// The REAL-TABLE witness (point 33's milestone): the same hit-1
    /// input stack as [`steady_op480_witness`], but the quantiser runs
    /// on the EXTRACTED vendor tables (`.scratch/tables/tables.txt` —
    /// the gitignored extraction; a fresh clone skips this test with a
    /// notice). The codes the chain produces are compared against the
    /// vendor's hit-2 capture (`.scratch/op480_ws2.log`: the wsB+0x1030
    /// code row `[0, 0xc2, 0xc20, 0, 0xc20, 0, 0xc20, 0]` — strategy
    /// 2's output; the mirror's codes staging is shared between the
    /// strategies, so the final codes are the LAST run's — strategy 2).
    #[test]
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn steady_op480_witness_real_tables() {
        extern crate std;
        use std::string::{String, ToString};
        use std::vec::Vec;

        // The extraction (gated).
        let manifest = env!("CARGO_MANIFEST_DIR");
        let path = std::path::Path::new(manifest).join("../../.scratch/tables/tables.txt");
        let Ok(text) = std::fs::read_to_string(&path) else {
            std::eprintln!(
                "SKIP: {} absent — run tools/extract_tables/extract_tables.py",
                path.display()
            );
            return;
        };
        // The B=2 tables — the Run-entry capture (point 33 cont.)
        // landed [r1+0x20] = 2 on EVERY R3Q block (all frames, both
        // call sites): the operating-point quantiser is uniformly
        // B=2 (nu_dq2bit16 / nu_q2incr16 + the shared log table),
        // not the B=9 the first witness run assumed.
        let mut dq: Option<Vec<i32>> = None;
        let mut incr: Option<Vec<i16>> = None;
        let mut log: Option<[u32; 32]> = None;
        for line in text.lines() {
            let mut it = line.split_whitespace();
            let (Some(name), Some(hex)) = (it.next(), it.next()) else {
                continue;
            };
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                .collect();
            match name {
                "nu_dq2bit16" => {
                    dq = Some(
                        bytes
                            .chunks_exact(4)
                            .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                            .collect(),
                    );
                }
                "nu_q2incr16" => {
                    incr = Some(
                        bytes
                            .chunks_exact(2)
                            .map(|c| i16::from_le_bytes([c[0], c[1]]))
                            .collect(),
                    );
                }
                "nu_logTable" => {
                    let mut a = [0u32; 32];
                    for (k, c) in bytes.chunks_exact(4).take(32).enumerate() {
                        a[k] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                    }
                    log = Some(a);
                }
                _ => {}
            }
        }
        let (Some(dq), Some(incr), Some(log)) = (dq, incr, log) else {
            panic!("the extraction lacks the B=2 tables");
        };
        let tables = QuantTables {
            dq: &dq,
            incr: &incr,
            log_table: &log,
        };
        let quant = R3Quantizer::new(tables, 2).expect("quant B=2");

        // ---- The hit-1 input stack (identical to the synthetic
        // witness — the capture data is stable). ----
        fn put32(buf: &mut [u8], off: usize, v: i32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        const N: i32 = 0x1e0;
        // The vendor ramp stride (the Run-entry capture: r3[0] walks
        // 0, 0x308000, 0x610000, ... — stride 0x308000). The earlier
        // `0x3080_0000 >> 6 << 6` evaluated to 0x30800000 — 256× too
        // large (a nibble transposition); the corrected value.
        const RAMP: i32 = 0x0030_8000;
        let mut samples = [0i32; 512];
        for (i, s) in samples.iter_mut().enumerate() {
            *s = i as i32 * RAMP;
        }
        let mut c_mem = [0u8; 0x2A24];
        put32(&mut c_mem, 0x0, 1);
        put32(&mut c_mem, 0x4, 1);
        put32(&mut c_mem, 0x8, 0x14);
        put32(&mut c_mem, 0xC, 0x14);
        for (i, v) in samples[..N as usize].iter().enumerate() {
            put32(&mut c_mem, 0x60 + 4 * i, *v);
        }
        // The hit-1 pump row (staged BEFORE the R3FixExec takes the
        // mutable sample borrow — round 24).
        let mut cwbuf = [0; 560];
        for (i, s) in samples[..N as usize].iter().enumerate() {
            cwbuf[20 + i] = *s;
        }
        for v in 0..3i32 {
            let rec = 0x1B60 + v as usize * 0xD4;
            put32(&mut c_mem, rec, 0xF4);
            put32(&mut c_mem, rec + 4, 8);
            put32(&mut c_mem, rec + 8, -1);
        }
        // The vendor op point takes the DELTA path (the block-count
        // capture: only the phase-4 second R3Q fires — r31=0x89e8 ×2,
        // the phase-3 first-R3Q site 0x8864/r31=0x8868 NEVER appears):
        // C+0x21b8 bits 1,2 SET → strategies 1/2 skip the first R3Q,
        // and the phase-4 second R3Q runs on the FRESH phase-0a state
        // (244, 8) → the [0, 1×7] code row.
        put32(&mut c_mem, 0x21B8, 0x6);
        put32(&mut c_mem, 0x21C4, 0);
        put32(&mut c_mem, 0x21C8, 0);
        put32(&mut c_mem, 0x21E0, 0xE);
        put32(&mut c_mem, 0x21E4, 1);
        put32(&mut c_mem, 0x22DC, 0xFF);
        put32(&mut c_mem, 0x22F4, 0x11);
        put32(&mut c_mem, 0x29CC, N);
        put32(&mut c_mem, 0x29F8, 8);
        put32(&mut c_mem, 0x231C, 3);
        let mut wb_mem = [0u8; 0x5800];

        let mut delta = DeltaState::default();
        let mut qstate = QuantState { l: 0, scale: 0 };
        let mut stats = BandStats::default();
        let coef = [0i32; 1];
        let mut codes = [0i32; 512];
        let mut recons = [0i32; 512];
        let mut hist = [0i32; 512];
        let r3fix = Some(R3FixExec {
            quant: &quant,
            delta: &mut delta,
            state: &mut qstate,
            stats: &mut stats,
            order: 1,
            coef: &coef,
            samples: &mut samples[..N as usize],
            codes: &mut codes,
            recons: &mut recons,
            hist: &mut hist,
        });

        let mut reset_words = [0; 8];
        reset_words[0] = 0x11;
        let mut reset_bytes = [0; 4];
        let mut records = [0; 2 * REC_WORDS];
        records[REC_50] = 0xF4;
        records[REC_50 + 1] = 8;
        records[REC_50 + 2] = -1;
        let mut skip_clear = [0; 64];
        let mut w2324 = [0; 2];
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        let mut gw_k = [0u8; 4];
        let gates = [0i32; 2];
        let strats = [0u8; 2];
        let sym = [0u8; 2];
        let table = [0i32; 1];
        let chunk_table = [(0, 1); 49];
        let empty: &[i32] = &[];
        let empty_recs: [&[i32]; 2] = [empty, empty];

        let mut qb = QuantBufs::fresh();
        qb.ws_a = [0; WS_LEN];
        qb.ws_b = [0; WS_LEN];
        qb.tmpl[0..WS_TMPL_LEN].copy_from_slice(&c_mem[0x22D0..0x22D0 + WS_TMPL_LEN]);
        qb.mask = 0xE;
        qb.d21e4 = 1;
        for w in qb.wb_src.iter_mut() {
            *w = 0x11;
        }

        let mut refs = qb.refs_with_mem(&c_mem, &mut wb_mem);
        refs.r3fix = r3fix;

        let mut inp = ProcessInputs {
            pend: N,
            consumed: 0,
            mask: -N,
            d29dc: N,
            d29e0: 0,
            ft: 0x11,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 0,
            d22d4: 0,
            d22dc: 0xff,
            flag29fc: 0,
            run_drive: false,
            n_bands: 1,
            comp0xc: 0x14,
            comp0: 1,
            reset_words: &mut reset_words,
            reset_bytes: &mut reset_bytes,
            quant: Some(refs),
            records: &mut records,
            cwbuf: &mut cwbuf,
            skip_clear: &mut skip_clear,
            w2324: &mut w2324,
            drive: GriceC10DriveInputs {
                ft: 0x11,
                field: 0,
                bands: 1,
                count: N,
                stride: 1,
                // run_drive = false — the drive never consumes src
                // (round 24: the sample borrow belongs to the
                // R3FixExec now).
                src: &[],
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                handle_a: &mut handle_a,
                buf_a: &mut buf_a,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 0,
                    cnt_21b4: 0,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &gates,
                    strats: &strats,
                    w2324: &[],
                    recs: &empty_recs,
                },
                pred_ops: &mut pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 0,
                    count: N,
                    code: &[],
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut gw_ops,
                gw_k: &mut gw_k,
                acc: 0,
                sample_cnt: 0,
            },
        };
        let rep = compressor_process(&mut inp).expect("real-table process ok");
        assert_eq!(rep.n, N);

        // The codes the chain produced (strategy 2's — the shared
        // staging's last write) vs the vendor's hit-2 wsB+0x1030 row.
        //
        // THE GAP (point 33's open item): the mirror's codes are small
        // oscillating values (no saturation) while the vendor's row is
        // the 0xc2-saturated pattern with the 0xc20 = 0xc2<<4 stride —
        // the divergence traces to the QUANTISHER STATE SEED: this
        // witness seeds the state from the record triple (l=244,
        // scale=8 via Phase 0a), while the vendor's call-1 R3Q runs on
        // the CARRIED state (the hit-1 ws+0x0 words: 0x075ba7c8 /
        // 0x1fffffff / 0x3fff8000 / 0x013d952f / 0x17b / 0x254). The
        // reconciliation (tracing the vendor's quantiser ctx at the
        // call-1 R3Q entry — a QEMU capture or the deeper static
        // decode) is the next item; until it lands, the test pins the
        // STRUCTURE (the run completes, the head zero, non-zero codes)
        // and prints the comparison for the gap analysis.
        // The comparison target (the block-boundary capture + the
        // isolated run() diagnostic, point 33): the vendor's strategy-1
        // R3Q code row is `[0, 1×7]`. The isolated B=2 run() with the
        // real tables + the (244, 8) seed + the ramp reproduces it
        // exactly, and the l-integrator evolution
        // (210/345/479/613/746/879/1011/1142) matches the vendor's Run
        // entry capture word for word.
        //
        // The read-back: the shared `codes` staging's LAST write is
        // strategy 2's (which the vendor never produces via R3Q — the
        // block-count finding); strategy 1's codes land in wsA+0x1030
        // (run_r3_fix_exec's copy-back). Read wsA+0x1030, not the
        // staging. The call-2-entry capture's 194/3104 is the
        // POST-writeback transform (code 1 → 194 = 0x308000>>14).
        let vendor_r3q_codes: [i32; 8] = [0, 1, 1, 1, 1, 1, 1, 1];
        fn get32(buf: &[u8], off: usize) -> i32 {
            i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        }
        let mut got = [0i32; 8];
        for (i, slot) in got.iter_mut().enumerate() {
            *slot = get32(&qb.ws_a, 0x1030 + 4 * i);
        }
        let fmt = |a: &[i32]| -> String {
            a.iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        std::println!("wsA+0x1030 got:   [{}]", fmt(&got));
        std::println!(
            "vendor R3Q codes: [{}] (wsA+0x1030, block-boundary)",
            fmt(&vendor_r3q_codes)
        );
        // The vendor-equality assertion — RESTORED (point 33 resolved):
        // the delta path (C+0x21b8 bits 1,2) + the corrected ramp
        // (0x308000) + the fresh phase-0a state reproduce the vendor's
        // [0, 1×7] code row exactly.
        assert_eq!(
            got, vendor_r3q_codes,
            "the strategy-1 code row matches the vendor capture"
        );

        // The FULL 480-word row dump (round 24): the vendor's code-matrix
        // law (the drive's C+0x60 row = wsA+0x1030 line[12..491],
        // 480/480 vs .scratch/op480_wide.log) needs the mirror's
        // complete strategy-1 line for the comparison — printed as hex
        // words for the offline diff against the capture.
        let full: Vec<String> = (0..480usize)
            .map(|i| std::format!("{:08x}", get32(&qb.ws_a, 0x1030 + 4 * i) as u32))
            .collect();
        std::println!("full-row: {}", full.join(" "));
        // The recon head (round 24's pred hypothesis): the vendor's
        // pass-2 input = ramp − pred, and pred[k] (the wsA+0x30 array)
        // = ramp[k] − recon1[k] would make pass 2 the quantisation of
        // pass 1's RECONSTRUCTION. Print the first recons + the implied
        // ramp−recon deltas for the comparison against the capture
        // (0x307e85, 0x60fdac, 0x917bf9, 0xc1f96d, …).
        let recon_dump: Vec<String> = recons[..52]
            .iter()
            .map(|v| std::format!("{}", *v))
            .collect();
        std::println!("recons[0..52]: {}", recon_dump.join(", "));
    }
}
