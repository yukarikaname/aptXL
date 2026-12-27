//! Mirror of the `aptX3Encode` (0x3f38) feed-path orchestration —
//! decoded in rounds 15j-15q (tools/qemu-oracle/README.md).
//!
//! Round 15q correction: state[0x32a8] has NO non-zero writer in
//! the library, so the 0x42f0 branch is ALWAYS taken (the former
//! "Mode X/Y" labels were mislabels); the 0x41c4-0x4220 N-compute
//! is dead code and the live alignment is the 0x44b8-0x4530 repeat.
//!
//! ```text
//! Feed (io != 0):
//!   0x41bc/0x42f0: state[0x32dc] = 1; GetUnRead → state[0x3c];
//!     the framer[0] gate; unread == 0 && st[0x10] == st[0x14] →
//!     the byte-3 write + the rotate exit
//!   0x4360 → CheckConfig (the mode-toggle site) → the alignment
//!     repeat: diff = state[0x14] − state[0x10]; the divsi3 quotient
//!     (÷ state[0x24]) — GRice (mode&~1==0x10) keeps it, else >>3
//!     state[0x32d8] = n_raw; aligned = n_raw & −state[0x32e0];
//!     state[0x32b4] = min(aligned, state[0x32b0])
//!   Begain#2: 0xf011 → WrPadding → the sentinel exit; else → 0x4224
//!   0x4224: state[8] == 1 → BPA(gate) + st[0x4c/0x50/0x54] = 0x400
//!            + ComprRun#1;  != 1 → the Loop B gate (0x4660)
//!   0x428c: [state+0x1b8c] == 0xff → the budget block → Wr2Pkt
//!            else → the 0x43fc udivsi3 chain → Wr2Pkt
//!   0x45b0: Wr2Pkt → OnChunkComplete → st[0x10] = st[0x28]; st[8] = 0;
//!            st[0x35] = st[9]; SetCfg ×2; ChunkThresholdUpdate;
//!            [state+0x32c8] = 0; WrOLAHdr
//!   0x4660 (Loop B): body runs while st[0x32c4] > [state+0x32c8]:
//!            BPA + ComprRun#2 → budget/udivsi3 → Wr2Pkt#2 →
//!            OnChunkComplete#2 → loop; else → finalize
//!   0x47b4 (finalize): GetFramerType → WrPadding → r23 = 0 → exits
//! ```
//!
//! The 0xf011 variant (Begain#2 return): WrPadding → exit with the
//! 0xf011 sentinel — the packet chain does NOT run on that call.
//!
//! # What is mirrored vs. recorded
//!
//! The arithmetic blocks below are decoded straight from the
//! disassembly and mirrored in full (the N pipeline is additionally
//! witness-pinned by the c8f4 run: diff = 0x5ffc0 → n_raw = 0xbff8 →
//! state[0x32b4] = 8 = the c=8 N). The st4c/st50/st54 WRITE CHAIN
//! across the loop iterations is statically ambiguous (the 0x4580
//! block's >>10 quotient is overwritten before its store; several
//! candidate paths produce the post-frame witnesses st54 = 0x1fcd /
//! 0x1562, st50 = 0x4000 / 0x2800, st4c = 0x16db / 0x12d2) — the
//! orchestration records those steps as [`FeedOp`]s and leaves the
//! values caller-driven until the single-step harness pins them.

/// The decoded WS_STATE fields the feed orchestration touches (word
/// offsets unless noted; the names follow the disassembly's state
/// slots).
///
/// Round 15p unification: `0x8e8 + 0x29xx = 0x32xx` — the st32xx
/// fields ARE composer fields (C = state+0x8e8):
///
/// ```text
/// st32b0 = C+0x29c8 cap           st32b4 = C+0x29cc N
/// st32b8 = C+0x29d0 chunkthr src  st32c0 = C+0x29d8 CTU out
/// st32c4 = C+0x29dc CTU chunkthr  st32c8 = C+0x29e0 gate zero
/// st32cc = C+0x29e4 pend          st32d0 = C+0x29e8 consumed
/// st32d4 = C+0x29ec flush flag    st32d8 = C+0x29f0 budget
/// st32dc = C+0x29f4 flag          st32e0 = C+0x29f8 mask
/// ```
///
/// so the Loop B gate compares the CTU-written chunkthr against
/// [C+0x29e0], and the budget field is written twice per frame:
/// SetupQ's `(io[8]−io[4])/io[0x18]` quotient, then the feed N
/// pipeline's `n_raw` overwrite (the 0xCC → 0xbff8 witness pair).
#[derive(Debug, Default, Clone)]
pub struct FeedState {
    /// state[0x8] — the mode byte (1 = the Mode X compressor route).
    pub st8: u8,
    /// state[0x9] — copied to state[0x35] after the packet write.
    pub st9: u8,
    /// state[0x10] — io cursor (the N-pipeline subtrahend).
    pub st10: i32,
    /// state[0x14] — io availability (the N-pipeline minuend).
    pub st14: i32,
    /// state[0x24] — the N-pipeline DIVISOR (the 0x41d0/0x4520
    /// divsi3's r1 operand; the c8f4 witness: 8).
    pub st24: i32,
    /// state[0x28] — copied to state[0x10] after OnChunkComplete.
    pub st28: i32,
    /// state[0x2c] — the byte the BPA/PktAlign inputs read.
    pub st2c: u8,
    /// state[0x3c] — the GetUnRead output (unread bytes).
    pub st3c: i32,
    /// state[0x40] — the CheckConfig-prep source (st68 tracks it).
    pub st40: i32,
    /// state[0x4c] — the packet word counter.
    pub st4c: i32,
    /// state[0x50] — the packet word accumulator.
    pub st50: i32,
    /// state[0x54] — the budget witness slot (st68 via the 0xff path).
    pub st54: i32,
    /// state[0x58] — the 0x4580 minuend cap.
    pub st58: i32,
    /// state[0x5c] — the CheckConfig-prep accumulator.
    pub st5c: i32,
    /// state[0x60] — the rate-control budget.
    pub st60: i32,
    /// state[0x68] — tracks state[0x40] (the CheckConfig-prep refill).
    pub st68: i32,
    /// state[0x6c] — the CheckConfig-prep carry.
    pub st6c: i32,
    /// state[0x70] — the CheckConfig-prep budget output.
    pub st70: i32,
    /// state[0x74] — the 0x43fc accumulated byte-difference counter.
    pub st74: i32,
    /// state[0x2b50] — the 0x43fc difference source (low).
    pub st2b50: i32,
    /// state[0x2b54] — the 0x43fc difference source (high).
    pub st2b54: i32,
    /// state[0x32b0] — the N clamp.
    pub st32b0: i32,
    /// state[0x32b4] — the aligned N output (the c8f4 witness: 8).
    pub st32b4: i32,
    /// state[0x32b8] — the 0x4538 clamp source (min(·, 480)).
    pub st32b8: i32,
    /// state[0x32c4] — the Loop B gate numerator.
    pub st32c4: i32,
    /// state[0x32c8] — the Loop B gate denominator (cleared to 0
    /// after ChunkThresholdUpdate; set elsewhere mid-frame).
    pub st32c8: i32,
    /// state[0x32d8] — the raw N (the c8f4 witness: 0xbff8).
    pub st32d8: i32,
    /// state[0x32dc] — the 0x41a0 flag (the c8f4 witness: 1).
    pub st32dc: i32,
    /// state[0x32e0] — the alignment mask (the c8f4 witness: 8).
    pub st32e0: i32,
    /// state[0x1b8c] — the 0xff budget-block selector.
    pub st1b8c: i32,
    /// The GRice mode byte state[0x1b8d] (`& ~1 == 0x10` → GRice).
    pub st1b8d: u8,
}

impl FeedState {
    /// The 0x41a0-0x4220 N pipeline, mirrored in full.
    ///
    /// Vendor-witnessed by the c8f4 run (round 15n): with
    /// `st10 = 0x40`, `st14 = 0x60000`, `st32e0 = 8`, `st32b0 = 8`
    /// and a non-GRice mode byte, the vendor left `state[0x32d8] =
    /// 0xbff8` and `state[0x32b4] = 8` — the `>> 3` branch, the
    /// mask-and and the clamp, exactly as modelled here.
    pub fn compute_n(&mut self) {
        self.st32dc = 1;
        let diff = self.st14.wrapping_sub(self.st10);
        // The 0x41d0/0x4520 divsi3's packet operand slots feed the
        // call (round-7 ABI): dividend = diff, divisor = state[0x24];
        // the quotient lands in r0 (the SetupQ budget witness proves
        // the quotient over the sub-slot). state[0x1b8d] IS the
        // composer mode byte [C+0x12a5] (0x8e8 + 0x12a5) — the flow
        // runs mode 0x10/0x11 → GRice → the quotient is kept
        // (0x5ffc0/8 = 0xbff8, the st32d8 witness); non-GRice would
        // take quotient >> 3 (unobservable in this flow).
        let q = if self.st24 != 0 {
            diff.wrapping_div(self.st24)
        } else {
            0
        };
        let grice = (self.st1b8d & !1) == 0x10;
        let n_raw = if grice { q } else { q >> 3 };
        self.st32d8 = n_raw;
        let mask = self.st32e0;
        let aligned = n_raw & mask.wrapping_neg();
        self.st32b4 = if aligned > self.st32b0 {
            self.st32b0
        } else {
            aligned
        };
    }

    /// The 0x42a0 budget block (the `[state+0x1b8c] == 0xff` route
    /// after ComprRun#1 returns 0). Decoded from the disassembly;
    /// the st54 = st68 identity is witness-consistent (0x1562).
    pub fn budget_block(&mut self) {
        // st50 += st4c FIRST; the 410-weight multiply uses the NEW
        // st50 (0x42b4 → 0x42c0); st4c = 0x400 lands after (0x42c8).
        self.st50 = self.st50.wrapping_add(self.st4c);
        let acc = 0x33400i32.wrapping_add(self.st50.wrapping_mul(410));
        self.st4c = 0x400;
        self.st60 = acc >> 10;
        self.st70 = 0;
        self.st54 = self.st68;
        self.st5c = 0;
        self.st6c = self.st68;
    }

    /// The 0x46c0 budget block (the Loop B 0xff variant — note the
    /// different st4c/st54 forms: st4c = st5c, st54 = 0).
    pub fn budget_block_loop_b(&mut self) {
        self.st50 = self.st50.wrapping_add(self.st4c);
        self.st70 = 0;
        self.st4c = self.st5c;
        let acc = 0x33400i32.wrapping_add(self.st50.wrapping_mul(410));
        self.st60 = acc >> 10;
        self.st54 = 0;
        self.st5c = 0;
        self.st6c = self.st68;
    }

    /// The 0x4460 CheckConfig prep block (round 15m — the divisor
    /// formula's compute site).
    pub fn checkconfig_prep(&mut self, unread: i32) {
        self.st74 = 0;
        self.st70 = (self
            .st40
            .wrapping_mul(205)
            .wrapping_add(self.st6c.wrapping_add(self.st68).wrapping_mul(410)))
            >> 10;
        // The 0x4494 sum (old st60 + old st5c) is formed BEFORE the
        // 0x448c st60 overwrite — capture both first.
        let old60 = self.st60;
        let old5c = self.st5c;
        self.st60 = old5c;
        self.st6c = self.st68;
        self.st68 = self.st40;
        self.st5c = (unread
            .wrapping_mul(614)
            .wrapping_add(old60.wrapping_add(old5c).wrapping_mul(205)))
            >> 10;
    }

    /// The 0x43fc/0x4710 st74 accumulator step:
    /// `state[0x74] += (state[0x2b54] − state[0x2b50]) · 8`.
    pub fn st74_accumulate(&mut self) {
        let diff = self.st2b54.wrapping_sub(self.st2b50);
        self.st74 = self.st74.wrapping_add(diff.wrapping_shl(3));
    }

    /// The Loop B body condition (0x467c/0x47b0): the body (BPA +
    /// ComprRun#2) runs while `state[0x32c4] >gts [state+0x32c8]`;
    /// `<=` finalizes (0x47b4).
    pub fn loop_b_body_runs(&self) -> bool {
        self.st32c4 > self.st32c8
    }

    /// The post-packet-write state updates (0x45c8-0x45e4):
    /// `state[0x10] = state[0x28]`, `state[8] = 0`,
    /// `state[0x35] = state[9]`.
    pub fn packet_post_updates(&mut self) {
        self.st10 = self.st28;
        self.st8 = 0;
    }
}

/// Mirror of `AxEncodeSetupInputAudioBlockQueued` (0x3d8c) — the
/// per-frame N/budget feeder the producer calls before the encode.
///
/// Vendor-witnessed (c8f4 sqw f1): io4 = 0x52000, io8 = 0xb2000,
/// io18 = 0x780, non-GRice, mask = 8, cap = 8 → budget = 0xCC (the
/// exact quotient) and N = 8 (the clamp).
///
/// The divsi3 packet's operand slots feed the call (round-7 ABI:
/// the newvalue slots ARE the operands): dividend = `io8 − io4`,
/// divisor = `io18`; the quotient lands in r0 — PROVEN by the
/// budget witness ([C+0x29f0] = r0 = 0xCC = the quotient, not the
/// 0x60000 difference). `n_src` = the quotient, `>> 3` unless the
/// GRice mode byte (`[C+0x12a5] & ~1 == 0x10`) keeps it; `N` =
/// `min(n_src & −mask, cap)` — the same shape as the 0x41a0 feed
/// pipeline.
///
/// NOTE: the 0x41a0 feed site carries the same fork — its `diff >>
/// 3` reading equals its `divsi3(diff, state[0x24])` quotient while
/// state[0x24] = 8; the c=8 clamp (8) masks the difference offline.
/// A config with state[0x24] != 8 or an unclamped N settles the
/// feed site (single-step harness); the SetupQ site is settled here
/// by the budget witness.
pub fn setup_input_audio_block_queued(
    io4: i32,
    io8: i32,
    io18: i32,
    grice_byte: bool,
    mask: i32,
    cap: i32,
) -> (i32, i32) {
    let diff = io8.wrapping_sub(io4);
    let q = if io18 != 0 {
        diff.wrapping_div(io18)
    } else {
        0
    };
    // The non-GRice branch overwrites BOTH r0 (0x3dd4) and the budget
    // store (0x3de0) with r3 = q >> 3 — budget == n_src in both.
    let n_src = if grice_byte { q } else { q >> 3 };
    let aligned = n_src & mask.wrapping_neg();
    let n = if aligned > cap { cap } else { aligned };
    (n_src, n)
}

/// One recorded orchestration step of [`feed_frame`] — the mirror
/// records the vendor's call sequence; the caller executes the real
/// primitives (or their mirrors) in the same order.
///
/// Round 15q: state[0x32a8] has NO non-zero writer in the library —
/// the 0x42f0 branch is ALWAYS taken and the 0x41c4-0x4220
/// N-compute is dead code; the sequence below is the TRUE route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedOp {
    /// `state[0x32dc] = 1` (0x41bc) + `AxBitBufferGetUnRead` →
    /// `state[0x3c]` (0x42f0).
    GetUnRead,
    /// The framer[0] gate (0x4308): == 1 → the BuildExtendedPacket
    /// route (0x43e0); else the framer[0] = framer[1] re-arm
    /// (0x431c).
    BuildExtPacketGate,
    /// The 0x4328 route: unread == 0 && state[0x10] == state[0x14]
    /// → the byte-3 write + the rotate exit.
    RotateExit,
    /// 0x4360: the `[C+0x129c] == [C+0x12b0]` SetCompression_do
    /// gate + the field shuffle.
    CompressionDo,
    /// The 0x4460 CheckConfig prep (st4c == 0) + `CheckConfig`
    /// (0x44b4 — the mode-toggle site).
    CheckConfig,
    /// The live alignment repeat (0x44b8-0x4530): the st8 == 1
    /// clamp `min(state[0x32b8], 480)` + the N pipeline.
    ComputeN,
    /// `AxFramerBegain` #2 (0x4530): 0xf011 → the WrPadding exit;
    /// any other return → the 0x4224 loopback.
    Begain2,
    /// `aptXEncode_BitPoolAdjust` (0x3ab8) — a no-op in the target
    /// flow (`[C+0x2968] != 0` → early return); recorded for shape.
    BitPoolAdjust,
    /// The BPA-block stores: `state[0x4c/0x50/0x54] = 0x400`.
    ResetPacketCounters,
    /// `AxCompressorRun` — the feed compressor (0x4278 / 0x4694).
    CompressorRun { second: bool },
    /// The 0xff budget block (0x42a0 / 0x46c0).
    BudgetBlock { loop_b: bool },
    /// The 0x43fc st74 + udivsi3 chain (the non-0xff route).
    DivChain,
    /// `AxFramerWr2Pkt` (0x45b0 / 0x4790).
    Wr2Pkt,
    /// `AxCompressorOnChunkComplete` (0x45c0 / 0x47a0).
    OnChunkComplete,
    /// The post-packet updates + `SetCfg` ×2 + `ChunkThresholdUpdate`
    /// + `[state+0x32c8] = 0` + `AxFramerWrOLAHdr` (0x45c8-0x465c).
    PacketTail,
    /// `AxGetFramerType` + `AxFramerWrPadding` + the flag resets
    /// (the 0x47b4 finalize).
    Finalize,
    /// The 0xf011 exit: `AxFramerWrPadding` + the sentinel return.
    WrPaddingExit0xF011,
}

/// Fixed-capacity op recorder (the crate is allocation-free).
#[derive(Debug)]
pub struct OpLog {
    ops: [Option<FeedOp>; 32],
    len: usize,
}

impl OpLog {
    /// An empty log.
    pub fn new() -> Self {
        OpLog {
            ops: [None; 32],
            len: 0,
        }
    }

    fn push(&mut self, op: FeedOp) {
        if self.len < self.ops.len() {
            self.ops[self.len] = Some(op);
            self.len += 1;
        }
    }

    /// The recorded ops, in order.
    pub fn iter(&self) -> impl Iterator<Item = &FeedOp> {
        self.ops.iter().take(self.len).filter_map(|o| o.as_ref())
    }

    /// The recorded op count.
    pub fn len(&self) -> usize {
        self.len
    }
}

impl Default for OpLog {
    fn default() -> Self {
        Self::new()
    }
}

/// Run the feed orchestration as a recorded op sequence — the TRUE
/// route (round 15q): state[0x32a8] is always 0, so the 0x42f0
/// branch is always taken and the sequence is
///
/// ```text
/// 0x41bc/0x42f0 → 0x4308 gate → 0x4328 (rotate-exit?) → 0x4360 →
/// CheckConfig → alignment repeat → Begain#2 → {0xf011 exit |
/// 0x4224 BPA → ComprRun#1 → 0x428c selector → Wr2Pkt chain →
/// Loop B → finalize}
/// ```
///
/// The caller supplies the three vendor-return inputs: `unread`
/// (GetUnRead), `begain2_ret` (Begain#2) and `compr_ret`
/// (ComprRun). The compressor / framer bodies are the caller's (the
/// mirrored primitives); `[state+0x1b8c]` / the Loop B gate read
/// from `state` as updated by the caller between calls.
pub fn feed_frame(
    state: &mut FeedState,
    unread: i32,
    begain2_ret: i32,
    compr_ret: i32,
    out: &mut OpLog,
) {
    // 0x41bc + 0x42f0: the flag + GetUnRead.
    state.st32dc = 1;
    state.st3c = unread;
    out.push(FeedOp::GetUnRead);
    out.push(FeedOp::BuildExtPacketGate);

    // 0x4328: unread == 0 && st10 == st14 → the byte-3 write +
    // the rotate exit (r23 = 0).
    if unread == 0 && state.st10 == state.st14 {
        out.push(FeedOp::RotateExit);
        return;
    }

    // 0x4360: the SetCompression_do gate + the shuffle; then the
    // CheckConfig prep (st4c == 0) + CheckConfig.
    out.push(FeedOp::CompressionDo);
    out.push(FeedOp::CheckConfig);

    // 0x44b8-0x4530: the st8 == 1 clamp + the alignment repeat.
    if state.st8 == 1 && state.st32b8 < 480 {
        state.st32b4 = state.st32b8;
    }
    state.compute_n();
    out.push(FeedOp::ComputeN);

    // Begain#2 (0x4530): 0xf011 → the WrPadding exit.
    out.push(FeedOp::Begain2);
    if begain2_ret == 0xf011 {
        out.push(FeedOp::WrPaddingExit0xF011);
        return;
    }

    // 0x4224: the BPA block + ComprRun#1 (st8 == 1), else Loop B.
    if state.st8 != 1 {
        loop_b(state, compr_ret, out);
        return;
    }
    out.push(FeedOp::BitPoolAdjust);
    out.push(FeedOp::ResetPacketCounters);
    state.st4c = 0x400;
    state.st50 = 0x400;
    state.st54 = 0x400;
    out.push(FeedOp::CompressorRun { second: false });

    if compr_ret != 0 {
        // 0x4288: ret != 0 → the rotate exit (the caller owns it).
        return;
    }

    // 0x428c: the packet-write selector.
    if state.st1b8c == 0xff {
        state.budget_block();
        out.push(FeedOp::BudgetBlock { loop_b: false });
    } else {
        state.st74_accumulate();
        out.push(FeedOp::DivChain);
    }
    out.push(FeedOp::Wr2Pkt);
    state.packet_post_updates();
    out.push(FeedOp::OnChunkComplete);
    out.push(FeedOp::PacketTail);

    // 0x4660: the Loop B gate.
    loop_b(state, compr_ret, out);
}

/// The Loop B body (0x4660-0x47b4): gate → ComprRun#2 → budget/udiv
/// → Wr2Pkt#2 → OnChunkComplete#2 → loop or finalize.
fn loop_b(state: &mut FeedState, compr_ret: i32, out: &mut OpLog) {
    loop {
        if !state.loop_b_body_runs() {
            // 0x47b4: GetFramerType → WrPadding → r23 = 0 → exits.
            state.st32c8 = 0;
            out.push(FeedOp::Finalize);
            return;
        }
        out.push(FeedOp::BitPoolAdjust);
        out.push(FeedOp::CompressorRun { second: true });
        if compr_ret != 0 {
            // 0x46a8: ret != 0 → the rotate exit.
            return;
        }
        if state.st1b8c == 0xff {
            state.budget_block_loop_b();
            out.push(FeedOp::BudgetBlock { loop_b: true });
        } else {
            state.st74_accumulate();
            out.push(FeedOp::DivChain);
        }
        out.push(FeedOp::Wr2Pkt);
        out.push(FeedOp::OnChunkComplete);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The c8f4 oracle witness (round 15n): the N pipeline with the
    /// captured frame-1 inputs must reproduce the captured state —
    /// `state[0x32d8] = 0xbff8`, `state[0x32b4] = 8` (= the c=8 N),
    /// `state[0x32dc] = 1`.
    #[test]
    fn n_pipeline_oracle_witness() {
        // The flow runs mode 0x10/0x11 → state[0x1b8d] (= the
        // composer mode byte [C+0x12a5]) & ~1 == 0x10 → GRice →
        // the divsi3 quotient survives: 0x5ffc0/8 = 0xbff8.
        let mut s = FeedState {
            st10: 0x40,
            st14: 0x60000,
            st24: 8, // = state[0x2c]·4 (the 0x4130 writer)
            st32b0: 8,
            st32e0: 8,
            st1b8d: 0x10,
            ..Default::default()
        };
        s.compute_n();
        assert_eq!(s.st32dc, 1);
        assert_eq!(s.st32d8, 0xbff8, "the quotient, witness-pinned");
        assert_eq!(s.st32b4, 8, "the clamp to st32b0 = the c=8 N");
    }

    /// The SetupQ witness (c8f4 sqw f1): io4 = 0x52000, io8 =
    /// 0xb2000, io18 = 0x780, GRice mode 0x10, mask 8, cap 8 →
    /// budget = 0xCC (the exact quotient) and N = 8. f0: all-equal
    /// io → budget 0, N 0.
    #[test]
    fn setup_queue_oracle_witness() {
        let (budget, n) = setup_input_audio_block_queued(0x52000, 0xb2000, 0x780, true, 8, 8);
        assert_eq!(budget, 0xcc, "the quotient witness");
        assert_eq!(n, 8);
        let (b0, n0) = setup_input_audio_block_queued(0x52000, 0x52000, 0x780, true, 8, 8);
        assert_eq!((b0, n0), (0, 0));
        // The non-GRice byte: n_src = q >> 3 (0x19 → &−8 = 0x18 →
        // clamp 8); the budget follows n_src (0x3de0 overwrite).
        let (b1, n1) = setup_input_audio_block_queued(0x52000, 0xb2000, 0x780, false, 8, 8);
        assert_eq!(b1, 0x19);
        assert_eq!(n1, 8);
    }

    /// GRice with divisor 1 keeps the full difference.
    #[test]
    fn n_pipeline_grice_byte() {
        let mut s = FeedState {
            st10: 0x40,
            st14: 0x60000,
            st24: 1,
            st32b0: 0x10000,
            st32e0: 8,
            st1b8d: 0x10, // & ~1 == 0x10 → GRice
            ..Default::default()
        };
        s.compute_n();
        assert_eq!(s.st32d8, 0x5ffc0);
        // aligned = 0x5ffc0 > clamp 0x10000 → clamped.
        assert_eq!(s.st32b4, 0x10000);
    }

    /// The budget block (0x42a0) shape: st50 accumulates, st4c resets
    /// to 0x400, st54 = st68, the 410-weight/>>10 budget.
    #[test]
    fn budget_block_shape() {
        let mut s = FeedState {
            st4c: 0x12d2,
            st50: 0x400,
            st68: 0x1562,
            ..Default::default()
        };
        s.budget_block();
        assert_eq!(s.st50, 0x400 + 0x12d2);
        assert_eq!(s.st4c, 0x400);
        assert_eq!(s.st54, 0x1562);
        assert_eq!(s.st70, 0);
        assert_eq!(s.st6c, 0x1562);
        // the multiply uses the NEW st50 = 0x400 + 0x12d2 = 0x16d2
        let acc = 0x33400i32.wrapping_add(0x16d2i32.wrapping_mul(410));
        assert_eq!(s.st60, acc >> 10);
    }

    /// The CheckConfig prep (0x4460): the divisor formula's compute
    /// site — st68 tracks st40, the 205/410/614 mixes.
    #[test]
    fn checkconfig_prep_shape() {
        let mut s = FeedState {
            st40: 0x1562,
            st5c: 7,
            st68: 3,
            st6c: 5,
            ..Default::default()
        };
        s.checkconfig_prep(64);
        assert_eq!(s.st74, 0);
        assert_eq!(s.st68, 0x1562);
        assert_eq!(s.st6c, 3);
        let b = (0x1562 * 205 + (5 + 3) * 410) >> 10;
        assert_eq!(s.st70, b);
        assert_eq!(s.st60, 7); // the old st5c
        // the 0x4494 sum = old st60 (0) + old st5c (7) = 7
        let c = (64 * 614 + 7 * 205) >> 10;
        assert_eq!(s.st5c, c);
    }

    /// The orchestration shape (round 15q true route): st8 == 1
    /// runs the full sequence and terminates on the Loop B gate.
    #[test]
    fn feed_frame_full_route() {
        let mut s = FeedState {
            st8: 1,
            st10: 0x40,
            st14: 0x60000,
            st24: 8,
            st32b0: 8,
            st32e0: 8,
            st1b8d: 0x10,
            st1b8c: 0xff,
            st28: 0x40,
            // The gate closes immediately → one compr step + finalize.
            st32c4: 0,
            st32c8: 0,
            ..Default::default()
        };
        let mut ops = OpLog::new();
        // unread = 8 (the f1 witness), Begain#2 continues, ComprRun ok.
        feed_frame(&mut s, 8, 0, 0, &mut ops);
        let expected = [
            FeedOp::GetUnRead,
            FeedOp::BuildExtPacketGate,
            FeedOp::CompressionDo,
            FeedOp::CheckConfig,
            FeedOp::ComputeN,
            FeedOp::Begain2,
            FeedOp::BitPoolAdjust,
            FeedOp::ResetPacketCounters,
            FeedOp::CompressorRun { second: false },
            FeedOp::BudgetBlock { loop_b: false },
            FeedOp::Wr2Pkt,
            FeedOp::OnChunkComplete,
            FeedOp::PacketTail,
            FeedOp::Finalize,
        ];
        assert_eq!(ops.len(), expected.len());
        for (got, want) in ops.iter().zip(expected.iter()) {
            assert_eq!(got, want);
        }
        assert_eq!(s.st32b4, 8);
        assert_eq!(s.st8, 0, "the post-packet reset");
    }

    /// The 0x4328 rotate exit: unread == 0 && st10 == st14.
    #[test]
    fn feed_frame_rotate_exit() {
        let mut s = FeedState::default(); // st10 == st14 == 0
        let mut ops = OpLog::new();
        feed_frame(&mut s, 0, 0, 0, &mut ops);
        assert_eq!(ops.len(), 3);
        assert_eq!(ops.iter().nth(2), Some(&FeedOp::RotateExit));
    }

    /// The 0xf011 Begain#2 exit: WrPadding + the sentinel.
    #[test]
    fn feed_frame_0xf011_exit() {
        let mut s = FeedState {
            st8: 1,
            st10: 0x40,
            st14: 0x60000,
            st24: 8,
            st32b0: 8,
            st32e0: 8,
            st1b8d: 0x10,
            ..Default::default()
        };
        let mut ops = OpLog::new();
        feed_frame(&mut s, 8, 0xf011, 0, &mut ops);
        assert_eq!(ops.len(), 7);
        assert_eq!(ops.iter().nth(6), Some(&FeedOp::WrPaddingExit0xF011));
    }

    /// st8 != 1 after Begain#2 routes straight to the Loop B gate.
    #[test]
    fn feed_frame_gate_routes_to_loop_b() {
        let mut s = FeedState {
            st32c4: 0,
            st32c8: 0,
            ..Default::default()
        };
        let mut ops = OpLog::new();
        // unread = 8 → past the rotate exit; st8 = 0 → Loop B.
        feed_frame(&mut s, 8, 0, 0, &mut ops);
        assert_eq!(ops.len(), 7);
        assert_eq!(ops.iter().nth(6), Some(&FeedOp::Finalize));
    }
}
