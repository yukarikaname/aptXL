//! The productized steady-state frame executor (round 18).
//!
//! [`SteadyFrameEncoder::run_frame`] chains the vendor-verified
//! primitives in the capture-exact order of the c=8 Lossless (FT
//! 0x10) single-band route — the [`session::tests::
//! session_full_frame_payload_to_enc`] fixture as a reusable API:
//!
//! ```text
//! Begain (short | overlap)  → carry {acc, bp} → the composer handle
//! drive#1  (GRice_C10)      → the payload drains at data[0..]
//! wo sync  (PointerUpdate)  → comp_desc.write_off = write − base
//! Wr2Pkt#1 (gate=1 → bookkeeping) → move data[0..6] → enc[3..9],
//!   the ro==wo zeroing parks the handle at read=write=base
//! park     (WrOLAHdr)       → BitWr_Write(handle, acc&0x7f, 8)
//!   drains the parked byte into data[0], write→+1
//! drive#2                   → the payload drains at data[1..]
//! wo sync  → Wr2Pkt#2       → move → enc[9..15], park
//! finalize  (0x47b4)        → enc[1] = 0x81 (WrPadding kind),
//!   enc[wo] = 0x80 (the marker) → the 16-byte packet
//! ```
//!
//! The cross-frame carry chain is REAL: the composer handle lives in
//! the encoder, so frame N+1's Begain sees frame N's drive#2 residue
//! (the capture: f2 exits {acc=0x40, bp=4} → f3's Begain flushes it
//! to a whole byte → GetUnRead = 8 → the overlap route → the same
//! carry {0x4, 2}) — no seeded state anywhere but the entry residual;
//! the quantize front is COMPUTED (round 19, see below).
//!
//! # The quantize front — COMPUTED (round 19)
//!
//! The PCM front (io ring → [`crate::compr_run::pump_copy`] → CWBuf →
//! C08Run quantize → the code write-back) is chained by
//! [`crate::front::QuantFront`]: one 0x780-byte ring slot in → the
//! code matrix out, through the witness-pinned pump + Process. The
//! executor's [`FrameInputs`] still takes the front's products as
//! inputs (the low-level API), but the product chain feeds them from
//! `QuantFront::run_frame` — see
//! [`tests::steady_encoder_pcm_front_to_packets`]: planted PCM →
//! front → frame chain → the vendor FINAL packet stream, no
//! caller-supplied code matrix anywhere. The producer-side pred
//! countdowns (`d1_cnt`/`d2_cnt`) stay capture inputs (their
//! decrement points are not yet pinned per drive), and the f0
//! transient (Loop B only, the 9-byte packet) is likewise out of
//! scope — the replay fixtures pin it.
//!
//! Every constant below is capture-verified (the 294-flip image,
//! `.scratch/*.log`); the vendor FINAL of the steady route is
//! `04008100 24498020 10040092 80922409`.

use crate::bitbuf::{BitBuffer, SrcDesc};
use crate::composer::{DriveError, GriceC10DriveInputs, GriceC10DriveReport, grice_c10_drive};
use crate::framing::{
    FramerBegainCarry, FramerBegainIn, FramerBegainOut, framer_begain, framer_wr2pkt, ola_header,
};
use crate::gricewrite::{GriceWriteInputs, RiceWrite};
use crate::predictorinfo::{PredInfoInputs, PredInfoOp};
use crate::session::LosslessSession;

/// The frame buffer capacity (the steady packet is 16 bytes; the
/// vendor region is 0x800 — the mirror only needs the packet window).
pub const ENC_CAP: usize = 32;
/// The composer data region capacity (6 payload bytes + slack).
pub const DATA_CAP: usize = 64;
/// The chunk table's entry count (the capture's staging).
pub const CHUNK_TABLE_LEN: usize = 49;

/// A `run_frame` failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The Begain long path (buffer management / the `0x7150`
    /// zero-fill) — classified, not mirrored.
    BegainLong,
    /// The GRice_C10 drive failed.
    Drive(DriveError),
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BegainLong => f.write_str("the Begain long path is not mirrored"),
            Self::Drive(e) => write!(f, "drive failed: {e:?}"),
        }
    }
}

impl core::error::Error for FrameError {}

/// One frame's inputs — the quantize front's products + the Begain
/// header values (all capture-verified for the steady route; see the
/// module docs for the caller-driven-front gap).
#[allow(clippy::too_many_arguments)]
#[derive(Debug, Clone, Copy)]
pub struct FrameInputs<'a> {
    /// The Begain arg3 descriptor (the framer source; the capture:
    /// `{ENC_BASE, 0, 0, 0x800, ...}` — `desc[2] = 0` selects the
    /// overlap route over the buffer-management one).
    pub begain_desc: SrcDesc,
    /// `*composer[0x229c]` — the bookkeeping park target (the data
    /// base in the capture).
    pub sdesc_base: i32,
    /// `framer[0x2]` — the header/packet gate (capture: 1).
    pub gate: u8,
    /// `c29fc` [C+0x29fc] (capture: 1 from f1 on).
    pub c29fc: u8,
    /// `composer[0x12a5]` — the FT byte (capture: 0x10).
    pub ft: u8,
    /// `composer[0x12b4]` — the type byte (capture: 0).
    pub type_byte: u8,
    /// `composer[0x29c8]` — the header value field (capture: 8 →
    /// the 9-bit header V = 1).
    pub h29c8: i32,
    /// The drive's `field` = gates[0] (capture: 0x10).
    pub field: i32,
    /// The drive's count (capture: 8).
    pub count: i32,
    /// The drive's stride (capture: 1).
    pub stride: i32,
    /// The code matrix (C+0x60; capture: `[0x10, 0×7]`).
    pub code: &'a [i32],
    /// The pred gate table (capture: `[0x10, 0]`).
    pub gates: &'a [i32],
    /// The strategy bytes (capture: `[6, 0]` — TRUK).
    pub strats: &'a [u8],
    /// The symbol bytes (capture: `[0, 0]`).
    pub sym: &'a [u8],
    /// The Rice table (capture: `[0x10]`).
    pub table: &'a [i32],
    /// The band records (capture: zeroed).
    pub recs: &'a [&'a [i32]],
    /// The chunk table (capture: `(0, 1)×49`).
    pub chunk_table: &'a [(i32, i32)],
    /// The pred m22d4/m22d8 (capture: 0/0 on the current image).
    pub m22d4: u32,
    pub m22d8: u32,
    /// drive#1's pred cnt_21b4 + w22dc (the capture countdown:
    /// f2 → 7/0; f3 → 5/0).
    pub d1_cnt: i32,
    pub d1_w22dc: i32,
    /// drive#2's (f2 → 6/0; f3 → 4/0).
    pub d2_cnt: i32,
    pub d2_w22dc: i32,
}

/// One executed frame's outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRun {
    /// The Begain carry handed to the drives.
    pub carry: FramerBegainCarry,
    /// drive#1's report.
    pub d1: GriceC10DriveReport,
    /// drive#2's report.
    pub d2: GriceC10DriveReport,
    /// The FINAL 16-byte packet (enc[..16] after finalize).
    pub packet: [u8; 16],
}

/// The steady-state Lossless (FT 0x10, c=8, single-band) frame
/// executor. Owns the frame/data buffers, the handles, the descriptors
/// and the cross-frame accumulator ledger; [`Self::run_frame`] executes
/// one capture-exact frame.
pub struct SteadyFrameEncoder {
    /// The frame buffer (the ENC_OUT region mirror).
    pub enc: [u8; ENC_CAP],
    /// The composer data region mirror.
    pub data: [u8; DATA_CAP],
    /// The composer descriptor (C+0x2264).
    pub comp_desc: SrcDesc,
    /// The composer bit-buffer handle (C+0x2280) — the drive handle;
    /// it carries the Begain residue across frames.
    pub composer: BitBuffer,
    /// The framer descriptor (the framer+0xc copy) — re-initialised
    /// by each frame's Begain.
    pub framer_desc: SrcDesc,
    /// The cross-frame accumulator ledger.
    pub session: LosslessSession,
}

impl SteadyFrameEncoder {
    /// A fresh encoder: the buffers zeroed, the composer handle parked
    /// at the data base (the pre-f0 state), the session ledger zeroed.
    pub fn new(enc_base: i32, data_base: i32, data_x: i32) -> Self {
        Self {
            enc: [0u8; ENC_CAP],
            data: [0u8; DATA_CAP],
            comp_desc: SrcDesc {
                base: data_base,
                read_off: 0,
                write_off: 0,
                x: data_x,
            },
            composer: BitBuffer::set_buf(&SrcDesc {
                base: data_base,
                read_off: 0,
                write_off: 0,
                x: data_x,
            }),
            framer_desc: SrcDesc {
                base: enc_base,
                read_off: 0,
                write_off: 0,
                x: 0,
            },
            session: LosslessSession::new(),
        }
    }

    /// Execute one steady-state frame (the capture-exact sequence).
    pub fn run_frame(&mut self, inp: &FrameInputs) -> Result<FrameRun, FrameError> {
        // --- 1. The Begain front (short | overlap; the park applies
        // inside the mirror: the composer lands at {carry→next, +0,
        // +0}). ---
        let begain = framer_begain(
            &FramerBegainIn {
                gate: inp.gate,
                framer4: 0,
                desc: inp.begain_desc,
                ft: inp.ft,
                type_byte: inp.type_byte,
                h29c8: inp.h29c8,
                composer_sdesc_base: inp.sdesc_base,
            },
            &mut self.enc,
            &mut self.composer,
            &mut self.data,
        );
        let (carry, framer_handle) = match begain {
            FramerBegainOut::Short { carry, handle, .. }
            | FramerBegainOut::Overlap { carry, handle, .. } => (carry, handle),
            FramerBegainOut::Long { .. } => return Err(FrameError::BegainLong),
        };
        self.framer_desc = framer_handle.desc;
        // The carry → the composer handle (the vendor copies
        // framer[0x30]/[0x34] to composer[0x2288]/[0x228c]).
        self.composer.acc = carry.acc;
        self.composer.bitpos = carry.bitpos as u8;

        // --- 2. drive#1 ---
        let d1 = self.drive(inp, inp.d1_cnt, inp.d1_w22dc)?;
        self.session.sync_drive(&d1, inp.count);

        // --- 3. The wo sync (the real-run PointerUpdate target: the
        // composer desc). ---
        self.composer.pointer_update_desc();
        self.comp_desc.write_off = self.composer.desc.write_off;

        // --- 4. Wr2Pkt#1 (the main chain; gate=1 → the bookkeeping
        // path: the move + the ro==wo zeroing) + the park. ---
        let out1 = framer_wr2pkt(
            inp.gate,
            inp.c29fc,
            &mut self.framer_desc,
            &mut self.comp_desc,
            &mut self.composer,
            &mut self.enc,
            &mut self.data,
        );
        self.composer.read = out1.c2290;
        self.composer.write = out1.c2294;

        // --- 5. The park: the WrOLAHdr 8-bit write — the kind byte is
        // handleA[3] & 0x7f (the mailbox word0's byte 3; capture: 0 —
        // round 26e: the old `acc & 0x7f` fed the parked acc into the
        // stream, the drive#2 header 52 80 vs the vendor's 50 00). ---
        let ola = ola_header(((self.composer.word0 >> 24) & 0xff) as u8);
        self.composer
            .bitwr_write(&mut self.data, ola.value as u32, ola.width as u32);

        // --- 6. drive#2 (the Loop B run; the drains land AFTER the
        // parked byte). ---
        let d2 = self.drive(inp, inp.d2_cnt, inp.d2_w22dc)?;
        self.session.sync_drive(&d2, inp.count);

        // --- 7. The wo sync + Wr2Pkt#2 + the park. ---
        self.composer.pointer_update_desc();
        self.comp_desc.write_off = self.composer.desc.write_off;
        let out2 = framer_wr2pkt(
            inp.gate,
            inp.c29fc,
            &mut self.framer_desc,
            &mut self.comp_desc,
            &mut self.composer,
            &mut self.enc,
            &mut self.data,
        );
        self.composer.read = out2.c2290;
        self.composer.write = out2.c2294;

        // --- 8. The finalize (0x47b4): the WrPadding kind byte + the
        // marker at the cursor. The WrPadding parameterisation for
        // this route is capture-hardcoded (enc[1] = 0x81, enc[wo] =
        // 0x80) — the same bytes the full-frame fixture pins. ---
        self.enc[1] = 0x81;
        self.enc[self.framer_desc.write_off as usize] = 0x80;

        let mut packet = [0u8; 16];
        packet.copy_from_slice(&self.enc[..16]);
        self.session.end_frame();

        Ok(FrameRun {
            carry,
            d1,
            d2,
            packet,
        })
    }

    /// One GRice_C10 drive with the shared inputs + the per-drive pred
    /// overrides; the session ledger feeds the in/out accumulators.
    fn drive(
        &mut self,
        inp: &FrameInputs,
        cnt_21b4: i32,
        w22dc: i32,
    ) -> Result<GriceC10DriveReport, FrameError> {
        // The per-drive scratch (fresh per drive — the fixtures'
        // semantics).
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        let mut gw_k = [0u8; 4];
        let acc = self.session.acc2a10();
        let sample_cnt = self.session.smp2a18();
        let mut inputs = GriceC10DriveInputs {
            ft: inp.ft,
            field: inp.field,
            count: inp.count,
            stride: inp.stride,
            src: inp.code,
            folded: &mut folded,
            sums: &mut sums,
            k_bytes: &mut k_bytes,
            handle_a: &mut self.composer,
            buf_a: &mut self.data,
            chunk_table: inp.chunk_table,
            pred: PredInfoInputs {
                n_bands: 1,
                cnt_21b4,
                m22d4: inp.m22d4,
                m22d8: inp.m22d8,
                w22dc,
                gates: inp.gates,
                strats: inp.strats,
                w2324: &[],
                recs: inp.recs,
            },
            pred_ops: &mut pred_ops,
            gw: GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: inp.count,
                code: inp.code,
                symbol_bytes: inp.sym,
                table: inp.table,
                len_width: 0,
                k_bytes: &[],
            },
            gw_ops: &mut gw_ops,
            gw_k: &mut gw_k,
            acc,
            sample_cnt,
            bands: 1,
        };
        grice_c10_drive(&mut inputs).map_err(FrameError::Drive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::REC_WORDS;

    /// The vendor FINAL of the steady route (the 294-flip capture:
    /// `04008100 24498020 10040092 80922409`).
    const WANT: [u8; 16] = [
        0x00, 0x81, 0x00, 0x04, 0x20, 0x80, 0x49, 0x24, 0x92, 0x00, 0x04, 0x10, 0x09, 0x24, 0x92,
        0x80,
    ];

    /// The f2→f3 cross-frame chain: the encoder reproduces the vendor
    /// capture stream — f2's Begain overlap carry {0x4,2} + the FINAL
    /// packet, and f3's Begain runs on f2's drive#2 residue
    /// {acc=0x40, bp=4} AUTOMATICALLY (no seeded carry anywhere but
    /// the entry residual).
    #[test]
    fn steady_encoder_f2_to_f3_capture_stream() {
        const ENC_BASE: i32 = 0x5E000;
        const DATA_BASE: i32 = 0x473C0;

        let mut enc = SteadyFrameEncoder::new(ENC_BASE, DATA_BASE, 0xA38);
        // The f2 entry capture (begain_entry.log hit#3): the composer
        // residue {acc=0, bitpos=6} — the quantize front's product.
        enc.composer.acc = 0x0;
        enc.composer.bitpos = 6;

        // The shared capture inputs (the steady route).
        let src = [0x10i32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gates = [0x10i32, 0];
        let strats = [6u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let rec0 = [0i32; REC_WORDS];
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let chunk_table = [(0i32, 1i32); CHUNK_TABLE_LEN];
        let inp2 = FrameInputs {
            begain_desc: SrcDesc {
                base: ENC_BASE,
                read_off: 0,
                write_off: 0,
                x: 0x800,
            },
            sdesc_base: DATA_BASE,
            gate: 1,
            c29fc: 1,
            ft: 0x10,
            type_byte: 0,
            h29c8: 8,
            field: 0x10,
            count: 8,
            stride: 1,
            code: &src,
            gates: &gates,
            strats: &strats,
            sym: &sym,
            table: &table,
            recs: &recs,
            chunk_table: &chunk_table,
            m22d4: 0,
            m22d8: 0,
            d1_cnt: 7,
            d1_w22dc: 0,
            d2_cnt: 6,
            d2_w22dc: 0,
        };

        // Frame f2: the drive countdown 7/6.
        let run = enc.run_frame(&inp2).expect("frame f2");
        assert_eq!((run.carry.acc, run.carry.bitpos), (0x4, 2), "the f2 carry");
        assert_eq!(run.d1.u1.wrapping_sub(run.d1.u4), 43, "drive#1 bits");
        assert_eq!(run.d2.u1.wrapping_sub(run.d2.u4), 43, "drive#2 bits");
        assert_eq!(run.packet, WANT, "the f2 FINAL");

        // Frame f3: the countdown 5/4 — the Begain residue chains
        // automatically (f2's drive#2 exit {acc=0x40, bp=4} + the
        // Wr2Pkt#2 park at the data base).
        let inp3 = FrameInputs {
            d1_cnt: 5,
            d2_cnt: 4,
            ..inp2
        };
        let run3 = enc.run_frame(&inp3).expect("frame f3");
        assert_eq!(
            (run3.carry.acc, run3.carry.bitpos),
            (0x4, 2),
            "the f3 carry"
        );
        assert_eq!(run3.packet, WANT, "the f3 FINAL");

        // The ledger: 4 drives, 2 frames; the composer parks at the
        // data base carrying the f3 residue.
        assert_eq!((enc.session.drives(), enc.session.frames()), (4, 2));
        assert_eq!(
            (enc.composer.read, enc.composer.write),
            (DATA_BASE, DATA_BASE)
        );
        assert_eq!(
            (enc.composer.acc, enc.composer.bitpos),
            (0x40, 4),
            "the f3 residue"
        );
    }

    /// The FULL PCM→A2DP chain (round 19): the planted ramp ring →
    /// the computed quantize front ([`crate::front::QuantFront`] —
    /// pump → Process → the code write-back) → the frame chain → the
    /// vendor's FINAL packet stream. No caller-supplied code matrix
    /// anywhere: the drive consumes what the front computed.
    #[test]
    fn steady_encoder_pcm_front_to_packets() {
        use crate::front::QuantFront;

        const RING_BASE: i32 = 0x52000;
        const ENC_BASE: i32 = 0x5E000;
        const DATA_BASE: i32 = 0x473C0;

        // The oracle driver's planted PCM (the ramp restarts per
        // 0x780-byte slot = 480 words).
        let mut ring = [0i32; 4 * 480];
        for (j, slot) in ring.iter_mut().enumerate() {
            let w = j % 480;
            let lo = (2 * w * 0x61) & 0xFFFF;
            let hi = ((2 * w + 1) * 0x61) & 0xFFFF;
            *slot = ((lo | (hi << 16)) as u32) as i32;
        }
        let mut front = QuantFront::new();

        // The shared capture inputs (the steady route — invariant
        // across frames; only the code matrix + the countdown move).
        let gates = [0x10i32, 0];
        let strats = [6u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let rec0 = [0i32; REC_WORDS];
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let chunk_table = [(0i32, 1i32); CHUNK_TABLE_LEN];

        let mut enc = SteadyFrameEncoder::new(ENC_BASE, DATA_BASE, 0xA38);
        // The f2 entry capture: the composer residue {acc=0, bitpos=6}.
        enc.composer.acc = 0x0;
        enc.composer.bitpos = 6;

        // Frame f2: ring slot 2, the drive countdown 7/6.
        let p2 = front
            .run_frame(&ring, RING_BASE, RING_BASE + 2 * 0x780)
            .expect("front f2");
        assert_eq!(p2.code[..8], [0x10, 0, 0, 0, 0, 0, 0, 0], "the f2 matrix");
        let inp2 = FrameInputs {
            begain_desc: SrcDesc {
                base: ENC_BASE,
                read_off: 0,
                write_off: 0,
                x: 0x800,
            },
            sdesc_base: DATA_BASE,
            gate: 1,
            c29fc: 1,
            ft: 0x10,
            type_byte: 0,
            h29c8: 8,
            field: 0x10,
            count: 8,
            stride: 1,
            code: &p2.code,
            gates: &gates,
            strats: &strats,
            sym: &sym,
            table: &table,
            recs: &recs,
            chunk_table: &chunk_table,
            m22d4: 0,
            m22d8: 0,
            d1_cnt: 7,
            d1_w22dc: 0,
            d2_cnt: 6,
            d2_w22dc: 0,
        };
        let run = enc.run_frame(&inp2).expect("frame f2");
        assert_eq!(run.d1.u1.wrapping_sub(run.d1.u4), 43, "drive#1 bits");
        assert_eq!(run.packet, WANT, "the f2 FINAL");

        // Frame f3: ring slot 3, the countdown 5/4 — the front + the
        // Begain residue both chain automatically.
        let p3 = front
            .run_frame(&ring, RING_BASE, RING_BASE + 3 * 0x780)
            .expect("front f3");
        assert_eq!(p3.code[..8], [0x10, 0, 0, 0, 0, 0, 0, 0], "the f3 matrix");
        let inp3 = FrameInputs {
            d1_cnt: 5,
            d2_cnt: 4,
            code: &p3.code,
            ..inp2
        };
        let run3 = enc.run_frame(&inp3).expect("frame f3");
        assert_eq!(run3.packet, WANT, "the f3 FINAL");

        assert_eq!(front.frames(), 2);
        assert_eq!((enc.session.drives(), enc.session.frames()), (4, 2));
    }
}
