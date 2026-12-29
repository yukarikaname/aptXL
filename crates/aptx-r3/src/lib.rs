//! Independent reimplementation of the R3 (aptX Adaptive 3.0 / Lossless)
//! encoder building blocks, derived from instruction-level analysis of the
//! vendor library (see `docs/ARCHITECTURE.md` §5) and validated bit-exact
//! against it under QEMU.
//!
//! The crate is `no_std` and allocation-free. It deliberately contains no
//! numeric tables from the vendor library: the caller supplies the tables
//! decoded from a user-owned copy of the library (see
//! [`QuantTables`] and the table-extraction rules in
//! `docs/ARCHITECTURE.md` §4).
//!
//! Implemented so far:
//!
//! - MSB-first bit writer matching `AxBitWr_Write`, plus the inverse
//!   reader used for round-trip validation of the entropy primitives.
//! - Exp-Golomb writers: unsigned order 0 (`AxWriteUExGR`), unsigned
//!   order k (`AxWriteUExGRK`) and signed order k (`AxWriteExGRK`).
//! - Golomb-Rice: the signed order-k encoder and its decoder
//!   (`AxHist_GolombRiceEncode`) — the full vendor output struct
//!   including both large-quotient (`q > 18`) escapes, vendor-verified
//!   under qemu (see `rice`); the decoder side of the escapes is still
//!   a documented gap.
//! - R3 quantizer: setup (`AxR3Quantizer_Setup`), sample quantisation and
//!   DPCM feedback (`AxR3Quantizer_Run`), convergent rounding
//!   (`AxConvergentRoundS32`), and the band-initialisation helpers
//!   (`AxR3Quantizer_DeltaWarmup`, `AxR3Quantizer_DeltaUpdate`).
//! - GRice setup (`AxGRiceSetup`): the sign-folded code array and the
//!   per-16-row block sums feeding the entropy search — vendor-verified
//!   under qemu for counts 0..257 and strides 0..2 (`tools/validate_grice`).
//! - Chunk-size field (`AxComposerWriteChunkSize` + the Huff_TID0
//!   8-bit dispatch): vendor-verified 18/18 under qemu
//!   (`tools/validate_chunksize`); the jump table is caller-injected.
//! - Entropy search (`AxEntropySearch`): the per-64-code-block k
//!   selection with the budget ratchet, vendor-verified 50/50 under qemu
//!   (`tools/validate_entropy`, model pinned by a `-d cpu` trace).
//! - GRice payload writer (`AxEntropyComposerGRiceWrite`): the
//!   per-symbol length field + two parallel Rice encodes (k = the
//!   per-group byte, r3_in = 1), vendor-verified 12/12 under qemu
//!   (`tools/validate_gricewrite`).
//! - Predictor-info header writer (`AxComposerWritePredictorInfo`): the
//!   three-phase strategy header (gate/class masks, per-strategy writes,
//!   record walk), vendor-verified 11/11 under qemu
//!   (`tools/validate_predictorinfo`).
//! - Framing layer: `AxFramerWrOLAHdr` — the 8-bit framer-kind field
//!   read via the entry handle (same-packet old-value rule),
//!   vendor-verified 7/7 under qemu (`tools/validate_olaheader`); and
//!   `AxFramerWrPadding` — the run-length padding writer (short tail vs
//!   the 0x80 marker + magic-divided 0xff run + tail long form),
//!   vendor-verified under qemu for the short/long edges, the count
//!   edges and the early-exit paths (`tools/validate_framerwrpadding`).
//!   The larger stateful framers (`AxFramerBegain` …) are specced §5.3.
//! - GRice_C10 orchestration (`AxEntropyComposerGRice_C10`): the
//!   Lossless chunk-header glue — the sub-function call sequence and
//!   the frame-type branch (FT 0x11 → WriterBitAllocation, FT 0x10 →
//!   the width-3 field write via the same-packet `.new` rule),
//!   vendor-verified 4/4 under qemu (`tools/validate_gricec10`); the
//!   branch decision is mirrored, driving the sub-mirrors remains.
//! - `AxFramerWr2Pkt` (`0x6cec`): the packet-flush phase — the
//!   unconditional `BufMoveWithLimit`, the gated composer `Flush` +
//!   second move, and the composer handle read/wp pointer bookkeeping
//!   (two dead same-packet computations documented); vendor-verified
//!   6/6 under qemu (`tools/validate_framerwr2pkt`).
//! - `AxFramerBuildExtendedPacket` (`0x6aa0`): the extended-packet
//!   builder — an `AxFramerBegain` prologue + the `AxFramerWr2Pkt`
//!   body + the `AxFramerWrPadding`-identical inline padding, composed;
//!   vendor-verified 7/7 under qemu (`tools/validate_framerbuildextpacket`).
//!   Two cross-findings it pinned: `AxBufMoveWithLimit`'s clamp is
//!   `minu` (UNSIGNED minimum — a negative avail wraps huge and loses),
//!   and the `framer[0x18] = desc[3] − framer[4]` store is same-group
//!   with the `SetBuf` call, so it COMMITS BEFORE the callee reads
//!   (the handle's spare sees the adjusted x — `f4_nz`/`Rf4d32`).
//! - `AxBitBufferMove` (`0x7760`): the inter-buffer hand-off — mailbox
//!   bits (an inlined `BitWr_Write`; the third call argument is dead),
//!   the bit-stitched byte copy with the constant-`bitpos` merge, and
//!   the partial-acc merge + src reset; vendor-verified 10/10 under
//!   qemu, including a byte-exact replay of the `Rlong8d64` stitch
//!   (`tools/validate_bitbuffermove`).
//! - `AxBufMoveWithLimit` (`0xd144`): the framing buffer mover —
//!   source-descriptor pending bytes into the destination descriptor's
//!   free space; the limit guard (`-1` no-limit sentinel, `0x800a` on
//!   out-of-range), `limit <= 0` = no-limit, positive cap and both
//!   clamps, vendor-verified 9/9 under qemu
//!   (`tools/validate_bufmovewithlimit`).
//! - Vendor bit-buffer handle ops (`AxBitBuffer_SetBuf`, `AxBitWr_Write`,
//!   `AxBitBufferGetUnRead`, `AxBitWr8BS1_PointerUpdate`,
//!   `AxBitWr8BS1_Flush`): the MSB-first acc/bitpos/write-pointer model
//!   with the OR-merge and dirty-acc rules, vendor-verified under qemu for
//!   a 19-variant entry-state matrix (`tools/validate_bitwrwrite`).
//! - Frame opener (`AxFramerBegain`, short form): the byte reservation +
//!   handle snapshot, the path-selection predicate, the 3-bit/`0x60`
//!   header preamble (group-store-commits-with-taken-jump), the Lossless
//!   9-bit vs non-Lossless 1-bit+9-bit header writes, the carry-out to
//!   `composer[0x2288]`/`[0x228c]` and the never-draining exit `Flush`,
//!   vendor-verified under qemu with real bit-buffer functions + PLT
//!   logging trampolines (`tools/validate_framerbegain`). The long
//!   (buffer-management / overlap) paths are call-log-documented and
//!   classified, pending the `BufMoveWithLimit`/`BitBufferMove` mirrors.
//! - Per-band DPCM quantisation loop (`AxBlockR3Q`): the predictor MAC
//!   (Q27, descending fixed coefficient window), the residual/reconstruct
//!   round-trip through the R3 quantiser, the recon/code queues, the
//!   write-only scratch max-trackers and all five block statistics —
//!   vendor-verified under qemu for orders 0..4, the count edges and a
//!   patterned coefficient window (`tools/validate_blockr3q`).
//!
//! - GRice_C10 orchestration drive (`composer::grice_c10_drive`): the
//!   full `0xb390` call sequence over the sub-mirrors — the GRiceSetup/
//!   EntropySearch out-struct contract (src/count/stride committed by
//!   the call packet), the SINGLE-handle routing (every bit — FT field,
//!   UE(max_k) block marker, chunk field, predictor tail, Rice payload
//!   — lands in handleA = comp+0x2280; WriteChunkSize receives the
//!   composer and its internal handle is comp+0x2280 again), the
//!   empirical GRiceWrite length-field rule (width 1 in the drive
//!   flow), the `[comp+0x2a18] += count&~1` side effect, the
//!   `u1 − u4` accumulator and the PointerUpdate buffer-header write
//!   (`buf[8..12] = write − *buf`). Byte-exact against six vendor
//!   fixtures under qemu (`tools/validate_gricec10drive`). FT 0x11
//!   (WriterBitAllocation) deferred.
//! - Quantise strategy handlers for the target Lossless mask (`0x1c0` →
//!   strategies 6/7/8): `axBlock_TRUK`, `axBlock_TRUK_Fix` (+
//!   `find_best_predictor*`) and `axBlock_TRUK_LPC`, each QEMU-vector
//!   verified, and WIRED into the RQS dispatch — when the caller
//!   supplies the real composer/work-buffer memories
//!   (`QuantRefs::c_mem` / `wb_mem`) the handlers run in the vendor's
//!   order; without them the orchestration stays ledger-only
//!   (synthetic fixtures).
//! - Session layer (`session::LosslessSession`): the cross-frame
//!   chaining state of the Lossless route — the per-drive
//!   `[C+0x2a10] += u1−u4` / `[C+0x2a18] += count&~1` accumulator
//!   chain replayed against the round-16f watchpoint ledger and the
//!   c8p16c per-frame handle captures (f0: 1 drive → 0x40/0x8; f1:
//!   2 drives → 0xc0/0x18).
//!
//! Still open (tracked as gaps in `docs/ARCHITECTURE.md` §5): the
//! remaining band front-end strategies (`axBlock_R3_FIX` /
//! `axBlock_R3_LPC` / the LPC chain helpers — masks other than the
//! target `0x1c0`), the ENC_OUT payload roll (the per-frame
//! double `AxFramerWr2Pkt` move sequence — the Wr2Pkt-entry trace
//! `tools/qemu-oracle/wr2pkt_probe.py` has the move geometry; the
//! drive#2 data-rewrite writer is the open question), the Rice escape
//! *decoder* side, packet framing (the `AxFramerBegain` long paths and
//! the remaining packet framers; the run-length padding writer and the
//! short-form frame opener are mirrored), the `getQTableVal` shift-0
//! branch, and the unused exports `AxR3CalDeltaLog` / `AxR3CalDelta` /
//! `AxWritePadding`. (`AxHist_calK` / `AxHist_GolombRiceCalKCost` are
//! dead code — no callers; `AxWritePadding` is dead too —
//! `AxFramerWrPadding` inlines the padding.)

#![no_std]
#![forbid(unsafe_code)]

mod bitbuf;
mod bitreader;
mod bitwriter;
mod blockr3q;
mod chunksize;
mod composer;
mod compr_run;
mod encoder;
mod entropy;
mod expgolomb;
mod framing;
mod front;
mod grice;
mod gricec10;
mod gricewrite;
mod packetize;
mod pipeline;
mod predictorinfo;
mod process;
mod quant;
mod r3fix;
mod replay;
mod rice;
mod session;
mod truk;
mod trukfix;
mod truklpc;
mod wbitalloc;

pub use bitbuf::{BitBuffer, SrcDesc};
pub use bitreader::BitReader;
pub use bitwriter::BitWriter;
pub use blockr3q::{BandStats, run_block_r3q};
pub use chunksize::{chunk_size_field, chunk_size_huff};
pub use composer::{DriveError, GriceC10DriveInputs, GriceC10DriveReport, grice_c10_drive};
pub use compr_run::{
    PumpCopyError, PumpCounters, PumpPlan, is_grice_path, process_triggers, pump_copy,
    pump_counters, pump_plan, pump_word_count,
};
pub use encoder::{
    CHUNK_TABLE_LEN, DATA_CAP, ENC_CAP, FrameError, FrameInputs, FrameRun, SteadyFrameEncoder,
};
pub use entropy::{EntropyError, EntropySearchReport, entropy_search};
pub use expgolomb::{est_ue_bits, se_k_len, ue_len, write_se_k, write_ue, write_ue_k};
pub use framing::{
    BuildExtPacketOut, FramerBegainCarry, FramerBegainIn, FramerBegainOut, FramerBegainPath,
    Wr2PktOut, bit_buffer_move, buf_move_with_limit, framer_begain, framer_build_ext_packet,
    framer_wr_padding, framer_wr2pkt, ola_header,
};
pub use front::{
    FrontError, FrontProducts, Op480CodeMatrices, Op480Front, Op480Products, QuantFront,
};
pub use grice::{GriceError, GriceSetupReport, grice_setup};
pub use gricec10::{GriceC10Branch, grice_c10_branch};
pub use gricewrite::{GriceWriteError, GriceWriteInputs, RiceWrite, grice_write};
pub use packetize::{
    OP_CHUNK_TABLE_LEN, OP_DATA_CAP, OP_ENC_CAP, Op480FrameInputs, Op480FrameRun, Op480Packetizer,
    PacketizeError,
};
pub use pipeline::{FeedOp, FeedState, feed_frame, setup_input_audio_block_queued};
pub use predictorinfo::{PredInfoError, PredInfoInputs, PredInfoOp, predictor_info};
pub use process::{
    ChunkCompleteInputs, ProcessError, ProcessInputs, ProcessReport, QuantBufs, R3FixExec,
    REC_WORDS, compressor_process, on_chunk_complete,
};
pub use quant::{DeltaState, QuantError, QuantState, QuantTables, R3Quantizer};
pub use r3fix::{R3FixArgs, R3FixError, R3FixReport, R3FixWindows, ax_block_r3_fix};
pub use replay::{ChainOut, ComposerOut, FramerModel, run_framing_chain};
pub use rice::{
    RiceError, RiceWords, encode_words, read_signed_rice, signed_rice_len, signed_rice_split,
    write_rice, write_signed_rice,
};
pub use session::LosslessSession;
pub use truk::{TrukArgs, TrukError, TrukReport, ax_block_truk};
pub use trukfix::{
    TrukFixArgs, TrukFixError, TrukFixReport, ax_block_truk_fix, find_best_predictor,
    find_best_predictor_costs,
};
pub use truklpc::{TrukLpcArgs, TrukLpcError, TrukLpcReport, ax_block_truk_lpc};
pub use wbitalloc::{C_BANDS, C_FT0, WBA_K, WBA_R3_IN, WbaError, WbaReport, writer_bit_allocation};

/// Error returned by the bit writer and Exp-Golomb writers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitError {
    /// The output buffer has no room for the requested bits.
    NoSpace,
    /// A field width is outside the supported range.
    InvalidWidth,
}

impl core::fmt::Display for BitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSpace => f.write_str("bit output buffer is full"),
            Self::InvalidWidth => f.write_str("invalid bit field width"),
        }
    }
}

impl core::error::Error for BitError {}
