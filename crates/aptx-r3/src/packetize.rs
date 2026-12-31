//! The operating-point packetization stage (COMP=480 — round 21).
//!
//! [`Op480Packetizer`] chains the vendor-verified framing primitives
//! ([`framer_begain`] / [`grice_c10_drive`] / [`framer_wr2pkt`] /
//! [`ola_header`]) at the OPERATING-POINT geometry, where the
//! degenerate [`crate::encoder::SteadyFrameEncoder`] (32/64-byte
//! windows, 16-byte packet) does not reach:
//!
//! ```text
//! Begain (short | overlap)  → carry {acc, bp} → the composer handle
//! drive#1  (GRice_C10, the call-1 code matrix, count=480)
//! wo sync  (PointerUpdate)  → comp_desc.write_off = write − base
//! Wr2Pkt#1 (gate/c29fc per the route) → the payload drains data→enc
//! park     (WrOLAHdr 8-bit write)
//! drive#2  (GRice_C10, the call-2 code matrix)
//! wo sync  → Wr2Pkt#2
//! finalize (the WrPadding marker — provisional parameterisation)
//! ```
//!
//! The frame's two code matrices come from [`crate::front::
//! Op480Front::code_matrices`] — each Process call's write-back feeds
//! one drive, matching the vendor's 0x404c per-call sequence
//! (Begain → Process loop → Wr2Pkt).
//!
//! # Provisional until re-capture (flagged)
//!
//! The Begain/Wr2Pkt parameterisation for the operating point (gate,
//! c29fc, the h29c8 header value, the pred countdowns) is NOT yet
//! captured on this route — the degenerate route's values are the
//! placeholder defaults, and the finalize marker keeps the degenerate
//! rule (`enc[1] = 0x81`, `enc[wo] = 0x80`) until the WrPadding
//! capture lands. The structure (buffer geometry, the two-drive
//! chain, the drain bookkeeping) is the mirror's vendor-verified
//! contract; the byte-exact packet needs (a) the real nu_dq tables
//! (the codes), (b) the commit-block staging (the wb_src flow) and
//! (c) the op-route Begain/Wr2Pkt capture.

use crate::bitbuf::{BitBuffer, SrcDesc};
use crate::composer::{DriveError, GriceC10DriveInputs, GriceC10DriveReport, grice_c10_drive};
use crate::framing::{
    FramerBegainCarry, FramerBegainIn, FramerBegainOut, FramerBegainPath, framer_begain,
    framer_wr2pkt, ola_header,
};
use crate::gricewrite::{GriceWriteInputs, RiceWrite};
use crate::predictorinfo::{PredInfoInputs, PredInfoOp};

/// The composer data region capacity (the operating point's frame
/// bytes — `ENC_FRAME_BYTES`).
pub const OP_DATA_CAP: usize = 0x780;
/// The enc slot capacity (the vendor's 0x800-stride output slots).
pub const OP_ENC_CAP: usize = 0x800;
/// The chunk table's entry count (the capture's staging).
pub const OP_CHUNK_TABLE_LEN: usize = 49;

/// An `Op480Packetizer` frame's inputs — the same shape as the
/// degenerate [`crate::encoder::FrameInputs`] at the operating point.
#[allow(clippy::too_many_arguments)]
pub struct Op480FrameInputs<'a> {
    /// The Begain arg3 descriptor (the framer source).
    pub begain_desc: SrcDesc,
    /// `*composer[0x229c]` — the bookkeeping park target.
    pub sdesc_base: i32,
    /// `framer[0x2]` — the header/packet gate. PROVISIONAL: the
    /// degenerate route's 1.
    pub gate: u8,
    /// `c29fc` [C+0x29fc]. PROVISIONAL: the degenerate route's 1.
    pub c29fc: u8,
    /// `composer[0x12a5]` — the FT byte per drive (the operating
    /// point: call 1 = 0x11 → the WBA branch, call 2 = 0x10 → the
    /// field write; the frame's FT flips 0x11→0x10).
    pub fts: [u8; 2],
    /// `composer[0x12b4]` — the type byte.
    pub type_byte: u8,
    /// `composer[0x29c8]` — the header value field. PROVISIONAL: the
    /// operating point's 0x1e0.
    pub h29c8: i32,
    /// The drive's `field` = [C+0x22f4] per drive (the FT[0] word the
    /// WBA path A encodes / the field write consumes).
    pub fields: [i32; 2],
    /// `C[0x4]` — the band count (the WBA path selector; the
    /// operating point collapses to 1).
    pub bands: i32,
    /// The drive's count (the code words per drive — 480).
    pub count: i32,
    /// The drive's stride.
    pub stride: i32,
    /// The code matrices (the two halves; each ≥ count words).
    pub codes: [&'a [i32]; 2],
    /// The pred gate tables, PER DRIVE (the vendor's C+0x22f4 words at
    /// each drive's GRice_C10 — the round-26c 0xb210 captures:
    /// drive#1 = [2,0], drive#2 = [0x10,0]).
    pub gates: [&'a [i32]; 2],
    /// The strategy bytes, PER DRIVE (C+0x231c: drive#1 = 2,
    /// drive#2 = 7).
    pub strats: [&'a [u8]; 2],
    /// The per-band words, PER DRIVE (C+0x2324: drive#1 = [1,2],
    /// drive#2 = [1,9]).
    pub w2324s: [&'a [i32]; 2],
    /// The symbol bytes.
    pub sym: &'a [u8],
    /// The Rice table.
    pub table: &'a [i32],
    /// The band records.
    pub recs: &'a [&'a [i32]],
    /// The chunk table.
    pub chunk_table: &'a [(i32, i32)],
    /// The pred m22d4/m22d8.
    pub m22d4: u32,
    pub m22d8: u32,
    /// The pred cnt_21b4 / w22dc per drive (PROVISIONAL: the capture
    /// countdowns are the degenerate route's).
    pub cnts: [(i32, i32); 2],
}

/// One executed operating-point frame.
#[derive(Debug, Clone, Copy)]
pub struct Op480FrameRun {
    /// The Begain carry handed to the drives.
    pub carry: FramerBegainCarry,
    /// Which Begain path fired.
    pub path: FramerBegainPath,
    /// drive#1's report.
    pub d1: GriceC10DriveReport,
    /// drive#2's report.
    pub d2: GriceC10DriveReport,
    /// The packet length (the framer write cursor + the marker).
    pub packet_len: usize,
}

/// An `Op480Packetizer` failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketizeError {
    /// The Begain long path (buffer management / the `0x7150`
    /// zero-fill) — classified, not mirrored.
    BegainLong,
    /// The GRice_C10 drive failed.
    Drive(DriveError),
}

impl core::fmt::Display for PacketizeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BegainLong => f.write_str("the Begain long path is not mirrored"),
            Self::Drive(e) => write!(f, "drive failed: {e:?}"),
        }
    }
}

impl core::error::Error for PacketizeError {}

/// The operating-point frame executor: the framing chain at the
/// 0x780/0x800 geometry with the cross-frame accumulator carry. The
/// structure mirrors [`crate::encoder::SteadyFrameEncoder::run_frame`]
/// (the same primitive order); the windows and the two-drive sources
/// are the operating point's.
pub struct Op480Packetizer {
    /// The frame buffer (the ENC_OUT slot mirror).
    pub enc: [u8; OP_ENC_CAP],
    /// The composer data region mirror.
    pub data: [u8; OP_DATA_CAP],
    /// The composer descriptor (C+0x2264).
    pub comp_desc: SrcDesc,
    /// The composer bit-buffer handle (C+0x2280) — the drive handle;
    /// it carries the Begain residue across frames.
    pub composer: BitBuffer,
    /// The framer descriptor (the framer+0xc copy).
    pub framer_desc: SrcDesc,
    /// The drive#1 payload accumulator ledger (the 0x2a10/0x2a18 pair).
    acc2a10: i64,
    smp2a18: i64,
    /// Frames run.
    frames: u32,
    /// Round 26c forensics: the data buffer + composer handle state
    /// snapshotted right after drive#1 (BEFORE Wr2Pkt#1) — the packed
    /// preamble+Rice stream as the drive wrote it.
    pub dbg_d1_data: [u8; 32],
    pub dbg_d1_acc: u8,
    pub dbg_d1_bitpos: u8,
    pub dbg_d1_write: i32,
    /// Round 26c forensics: the enc head right after Wr2Pkt#1 — what
    /// the move actually copied.
    pub dbg_w1_enc: [u8; 16],
    pub dbg_w1_write_off: i32,
}

impl Op480Packetizer {
    /// A fresh packetizer: the buffers zeroed, the composer handle
    /// parked at the data base.
    pub fn new(enc_base: i32, data_base: i32, data_x: i32) -> Self {
        Self {
            enc: [0u8; OP_ENC_CAP],
            data: [0u8; OP_DATA_CAP],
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
            acc2a10: 0,
            smp2a18: 0,
            frames: 0,
            dbg_d1_data: [0; 32],
            dbg_d1_acc: 0,
            dbg_d1_bitpos: 0,
            dbg_d1_write: 0,
            dbg_w1_enc: [0; 16],
            dbg_w1_write_off: 0,
        }
    }

    /// Frames run so far.
    pub fn frames(&self) -> u32 {
        self.frames
    }

    /// The frame-boundary park (point 32's capture-corrected shape):
    /// the offsets/read/write reset to the clean entry (the
    /// bookkeeping path's ro==wo zeroing — the vendor's state at the
    /// f1/f2 Begain entries), while the **acc/bitpos residue carries**
    /// (the capture's steady {acc=0x54, bitpos=1} 7-bit tail — the
    /// next frame's Begain takes the overlap route on it, NOT the
    /// buffer-management path; the zeroed-residue park would drop the
    /// stitch byte). The f3-style fresh reset (acc=0/bitpos=8) is the
    /// vendor's periodic re-sync — the session's ledger can force it
    /// when the capture pins the period.
    pub fn park_between_frames(&mut self) {
        self.comp_desc.read_off = 0;
        self.comp_desc.write_off = 0;
        self.composer.desc.read_off = 0;
        self.composer.desc.write_off = 0;
        self.composer.read = self.comp_desc.base;
        self.composer.write = self.comp_desc.base;
        self.composer.word0 = 0;
        self.composer.bitoff = 0;
        // acc/bitpos deliberately NOT reset — the carry is the
        // capture's steady-state residue (point 32).
    }

    /// Force the fresh-residue park (the f3-style re-sync: acc/bitpos
    /// zeroed too).
    pub fn park_resync(&mut self) {
        self.park_between_frames();
        self.composer.acc = 0;
        self.composer.bitpos = 8;
    }

    /// The packet bytes (`enc[0..packet_len]` after the run).
    pub fn packet(&self, len: usize) -> &[u8] {
        &self.enc[..len.min(OP_ENC_CAP)]
    }

    /// Execute one operating-point frame (the two-drive chain).
    pub fn run_frame(
        &mut self,
        inp: &Op480FrameInputs<'_>,
    ) -> Result<Op480FrameRun, PacketizeError> {
        // --- 1. The Begain front (short | overlap). ---
        let begain = framer_begain(
            &FramerBegainIn {
                gate: inp.gate,
                framer4: 0,
                desc: inp.begain_desc,
                // The Begain header carries the frame's entry FT
                // (the call-1 byte — the flip lands inside the frame).
                ft: inp.fts[0],
                type_byte: inp.type_byte,
                h29c8: inp.h29c8,
                composer_sdesc_base: inp.sdesc_base,
            },
            &mut self.enc,
            &mut self.composer,
            &mut self.data,
        );
        let (carry, framer_handle, path) = match begain {
            FramerBegainOut::Short { carry, handle, .. } => {
                (carry, handle, FramerBegainPath::Short)
            }
            FramerBegainOut::Overlap { carry, handle, .. } => {
                (carry, handle, FramerBegainPath::Overlap)
            }
            FramerBegainOut::Long { .. } => return Err(PacketizeError::BegainLong),
        };
        self.framer_desc = framer_handle.desc;
        self.composer.acc = carry.acc;
        self.composer.bitpos = carry.bitpos as u8;

        // --- 2. drive#1 + wo sync + Wr2Pkt#1 + park. ---
        let d1 = self.drive(inp, 0)?;
        self.sync_ledger(&d1);
        self.wo_sync();
        // Round 26c forensics: the data + composer state right after
        // drive#1 (before the move).
        {
            let n = 32.min(self.data.len());
            self.dbg_d1_data[..n].copy_from_slice(&self.data[..n]);
            self.dbg_d1_acc = self.composer.acc;
            self.dbg_d1_bitpos = self.composer.bitpos;
            self.dbg_d1_write = self.composer.write;
        }
        let out1 = framer_wr2pkt(
            inp.gate,
            inp.c29fc,
            &mut self.framer_desc,
            &mut self.comp_desc,
            &mut self.composer,
            &mut self.enc,
            &mut self.data,
        );
        // Round 26c forensics: the enc head after the move.
        {
            let n = 16.min(self.enc.len());
            self.dbg_w1_enc[..n].copy_from_slice(&self.enc[..n]);
            self.dbg_w1_write_off = self.framer_desc.write_off;
        }
        self.composer.read = out1.c2290;
        self.composer.write = out1.c2294;
        // The park (round 26e): AxFramerWrOLAHdr (0x7280) =
        // BitWr_Write(handleA, memub(handleA+3) & 0x7f, 8) — the kind
        // byte is handle word0's byte 3 (the mailbox, structurally
        // ZERO), NOT the acc (the old `acc & 0x7f` fed the parked
        // drive#1 acc 0x50 into the stream — the drive#2 header
        // 52 80 vs the vendor's 50 00).
        let ola = ola_header(((self.composer.word0 >> 24) & 0xff) as u8);
        self.composer
            .bitwr_write(&mut self.data, ola.value as u32, ola.width as u32);

        // --- 3. drive#2 + wo sync + Wr2Pkt#2. ---
        let d2 = self.drive(inp, 1)?;
        self.sync_ledger(&d2);
        self.wo_sync();
        let out2 = framer_wr2pkt(
            inp.gate,
            inp.c29fc,
            &mut self.framer_desc,
            &mut self.comp_desc,
            &mut self.composer,
            &mut self.enc,
            &mut self.data,
        );
        // The handle sync (the degenerate encoder's contract — the
        // cross-frame Begain reads these; dropping them strands the
        // residue and trips the buffer-management gate next frame).
        self.composer.read = out2.c2290;
        self.composer.write = out2.c2294;

        // --- 4. The finalize (the WrPadding marker — PROVISIONAL:
        // the degenerate route's rule until the op capture lands). ---
        self.enc[1] = 0x81;
        let wo = self.framer_desc.write_off;
        if wo >= 0 && (wo as usize) < OP_ENC_CAP {
            self.enc[wo as usize] = 0x80;
        }
        let packet_len = (wo as usize) + 1;
        self.frames += 1;

        Ok(Op480FrameRun {
            carry,
            path,
            d1,
            d2,
            packet_len,
        })
    }

    /// The wo sync (the PointerUpdate target: the composer desc).
    fn wo_sync(&mut self) {
        self.composer.pointer_update_desc();
        self.comp_desc.write_off = self.composer.desc.write_off;
    }

    /// The accumulator ledger step (the 0x2a10/0x2a18 pair the drive
    /// consumes — the degenerate route's session semantics).
    fn sync_ledger(&mut self, d: &GriceC10DriveReport) {
        self.acc2a10 = self.acc2a10.wrapping_add(d.u3 as i64 - d.u4 as i64);
        self.smp2a18 = self.smp2a18.wrapping_add(d.u1 as i64);
    }

    /// One GRice_C10 drive with the shared inputs + the per-drive pred
    /// overrides.
    fn drive(
        &mut self,
        inp: &Op480FrameInputs<'_>,
        idx: usize,
    ) -> Result<GriceC10DriveReport, PacketizeError> {
        // The per-drive scratch (fresh per drive — the fixtures'
        // semantics; the folded array sized for the operating
        // point's count, the sums fixed at the vendor's 64 slots).
        let mut folded = [0i32; 512];
        let mut sums = [0u64; 64];
        // One k per 64-code block (count 480 → 8 blocks; 16 for
        // slack).
        let mut k_bytes = [0u8; 16];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 512];
        // ≈ 4 writes per symbol-active iteration + one length field
        // per 32 iterations (240 iterations at count=480 → ~970).
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 2048];
        let mut gw_k = [0u8; 16];
        let (cnt_21b4, w22dc) = inp.cnts[idx];
        let code = inp.codes[idx];
        let mut inputs = GriceC10DriveInputs {
            ft: inp.fts[idx],
            field: inp.fields[idx],
            bands: inp.bands,
            count: inp.count,
            stride: inp.stride,
            src: code,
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
                gates: inp.gates[idx],
                strats: inp.strats[idx],
                w2324: inp.w2324s[idx],
                recs: inp.recs,
            },
            pred_ops: &mut pred_ops,
            gw: GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: inp.count,
                code,
                symbol_bytes: inp.sym,
                table: inp.table,
                len_width: 0,
                k_bytes: &[],
            },
            gw_ops: &mut gw_ops,
            gw_k: &mut gw_k,
            acc: self.acc2a10,
            sample_cnt: self.smp2a18,
        };
        grice_c10_drive(&mut inputs).map_err(PacketizeError::Drive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitbuf::SrcDesc;

    const ENC_BASE: i32 = 0x5E000;
    const DATA_BASE: i32 = 0x473C0;
    const DATA_X: i32 = 0x47DF8;
    const RING_BASE: i32 = 0x52000;

    /// The shared input shape for the structural tests.
    #[allow(clippy::too_many_arguments)]
    fn inputs<'a>(
        codes: [&'a [i32]; 2],
        begain_desc: SrcDesc,
        chunk_table: &'a [(i32, i32)],
        gates: &'a [i32],
        strats: &'a [u8],
        sym: &'a [u8],
        table: &'a [i32],
        recs: &'a [&'a [i32]],
    ) -> Op480FrameInputs<'a> {
        Op480FrameInputs {
            begain_desc,
            sdesc_base: DATA_BASE,
            gate: 1,
            // The capture's rule (point 32): c29fc = 1 ALWAYS at
            // the Wr2Pkt points (Process sets flag29fc before them;
            // the Begain-time f0=0 is the pre-Process initial state).
            c29fc: 1,
            // The operating-point frame: call 1 = FT 0x11 (the WBA
            // branch, point 30) → call 2 = FT 0x10 (the field write).
            fts: [0x11, 0x10],
            type_byte: 0,
            h29c8: 0x1E0,
            fields: [0x11, 0x10],
            bands: 1,
            count: 480,
            stride: 1,
            codes,
            // The structural fixtures share one gate/strategy set
            // across both drives (the per-drive vendor values live
            // in the crossval).
            gates: [gates, gates],
            strats: [strats, strats],
            w2324s: [&[], &[]],
            sym,
            table,
            recs,
            chunk_table,
            m22d4: 0,
            m22d8: 0,
            cnts: [(0, 0), (0, 0)],
        }
    }

    /// The operating-point chain runs at n=480: the payload drains
    /// through the 0x780 data region into the enc slot, the packet
    /// carries the 0x81 marker, and consecutive frames are
    /// deterministic (the same inputs → the same packet).
    #[test]
    fn op480_packetize_structural() {
        let mut code_a = [0x1234_5678i32; 480];
        let mut code_b = [0x9abc_def0u32 as i32; 480];
        // Entropy shape: alternating magnitudes (the Rice write sees
        // varied code words → a non-degenerate payload).
        for i in 0..480 {
            code_a[i] = (i as i32 % 7) * 3 - 9;
            code_b[i] = -((i as i32 % 11) * 5) + 25;
        }
        let chunk_table = [(0, 1); OP_CHUNK_TABLE_LEN];
        let gates = [0x10i32, 0];
        let strats = [1u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let recs: [&[i32]; 2] = [&[], &[]];
        let begain_desc = SrcDesc {
            base: ENC_BASE,
            read_off: 0,
            write_off: 0,
            x: 0x800,
        };
        let mut pz = Op480Packetizer::new(ENC_BASE, DATA_BASE, DATA_X);

        let inp = inputs(
            [&code_a, &code_b],
            begain_desc,
            &chunk_table,
            &gates,
            &strats,
            &sym,
            &table,
            &recs,
        );
        let run = pz.run_frame(&inp).expect("op480 frame ok");
        // The packet is non-degenerate (the degenerate route's 16B
        // floor is behind us) and marker-terminated.
        assert!(
            run.packet_len > 16,
            "packet {} B > the degenerate floor",
            run.packet_len
        );
        assert_eq!(pz.packet(run.packet_len)[1], 0x81, "the WrPadding marker");
        assert_eq!(
            pz.packet(run.packet_len)[run.packet_len - 1],
            0x80,
            "the cursor marker"
        );

        // Determinism: a fresh packetizer with the same inputs
        // reproduces the packet byte-for-byte.
        let mut pz2 = Op480Packetizer::new(ENC_BASE, DATA_BASE, DATA_X);
        let inp2 = inputs(
            [&code_a, &code_b],
            begain_desc,
            &chunk_table,
            &gates,
            &strats,
            &sym,
            &table,
            &recs,
        );
        let run2 = pz2.run_frame(&inp2).expect("op480 frame 2 ok");
        assert_eq!(run2.packet_len, run.packet_len);
        assert_eq!(pz.packet(run.packet_len), pz2.packet(run2.packet_len));
        assert_eq!(pz.frames(), 1);
    }

    /// The zero-code floor: an all-zero code matrix still runs (the
    /// payload collapses toward the header) without buffer errors —
    /// the 0x780 window's lower bound.
    #[test]
    fn op480_packetize_zero_floor() {
        let code = [0i32; 480];
        let chunk_table = [(0, 1); OP_CHUNK_TABLE_LEN];
        let gates = [0x10i32, 0];
        let strats = [1u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let recs: [&[i32]; 2] = [&[], &[]];
        let begain_desc = SrcDesc {
            base: ENC_BASE,
            read_off: 0,
            write_off: 0,
            x: 0x800,
        };
        let mut pz = Op480Packetizer::new(ENC_BASE, DATA_BASE, DATA_X);
        let inp = inputs(
            [&code, &code],
            begain_desc,
            &chunk_table,
            &gates,
            &strats,
            &sym,
            &table,
            &recs,
        );
        let run = pz.run_frame(&inp).expect("zero-code frame ok");
        assert!(run.packet_len >= 2, "the header floor");
        let _ = RING_BASE;
    }
}

#[cfg(test)]
mod dbg_tests {
    use super::*;
    use crate::bitbuf::SrcDesc;

    /// Two consecutive frames through one packetizer (the session's
    /// shape) — the cross-frame carry check.
    #[test]
    fn op480_two_frames_carry() {
        let mut code_a = [0i32; 480];
        let mut code_b = [0i32; 480];
        for i in 0..480 {
            code_a[i] = (i as i32 % 7) * 3 - 9;
            code_b[i] = -((i as i32 % 11) * 5) + 25;
        }
        let chunk_table = [(0, 1); OP_CHUNK_TABLE_LEN];
        let gates = [0x10i32, 0];
        let strats = [1u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let recs: [&[i32]; 2] = [&[], &[]];
        let begain_desc = SrcDesc {
            base: 0x5E000,
            read_off: 0,
            write_off: 0,
            x: 0x800,
        };
        let mut pz = Op480Packetizer::new(0x5E000, 0x473C0, 0xA38);
        for f in 0..2 {
            let inp = Op480FrameInputs {
                begain_desc,
                sdesc_base: 0x473C0,
                gate: 1,
                // The capture's rule (point 32): c29fc = 1 always
                // at the Wr2Pkt points.
                c29fc: 1,
                fts: [0x11, 0x10],
                type_byte: 0,
                h29c8: 0x1E0,
                fields: [0x11, 0x10],
                bands: 1,
                count: 480,
                stride: 1,
                codes: [&code_a, &code_b],
                gates: [&gates, &gates],
                strats: [&strats, &strats],
                w2324s: [&[], &[]],
                sym: &sym,
                table: &table,
                recs: &recs,
                chunk_table: &chunk_table,
                m22d4: 0,
                m22d8: 0,
                cnts: [(0, 0), (0, 0)],
            };
            let run = pz.run_frame(&inp).expect("frame");
            assert!(run.packet_len > 16, "frame {f} non-degenerate");
            // The provisional frame-boundary park (see the method).
            pz.park_between_frames();
        }
    }
}
