//! Session layer — the cross-frame/cross-drive chaining state of the
//! Lossless (FT 0x10) encode route.
//!
//! # What the vendor pins (rounds 16c/16f + the c8p16c 2-frame capture)
//!
//! Every `AxEntropyComposerGRice_C10` drive updates TWO composer
//! accumulators:
//!
//! * `[C+0x2a10]` (`acc2a10`) — `+= u1 − u4` (the drive's written-bit
//!   count) at the 0xb4bc block;
//! * `[C+0x2a18]` (`smp2a18`) — `+= count & ~1` via GRiceWrite's
//!   b368-b374 side effect.
//!
//! The round-16f Z2 watchpoint on `[comp+0x2a10]` over the healthy
//! 2-frame run (`.scratch/wp16f.log`) recorded the exact ledger:
//!
//! ```text
//! stop #9:  acc2a10 0x00→0x40   (f0's sole drive)
//! stop #10: acc2a10 0x40→0x80   (f1 drive#10 — the caseG3 fixture)
//! stop #11: acc2a10 0x80→0xc0   (f1 drive#11 — the Loop B second run)
//! ```
//!
//! and `smp2a18` ran `0x8→0x10→0x18` (+0x8 per drive — the SAME adder
//! called twice; the round-16d "second sample-counter adder" mystery
//! is retired by this). The c8p16c capture's per-frame handle dumps
//! corroborate: f0-post `acc2a10=0x40 smp2a18=0x8`, f1-post
//! `acc2a10=0xc0 smp2a18=0x18`.
//!
//! Frame 1 runs the drive TWICE (the feed orchestration's Loop B —
//! round 16f); frame 0 runs it once. The two f1 drives receive
//! DIFFERENT register states (the watchpoint's r22/r23 differ), so
//! drive#11's inputs are not fixture-ified yet — the session therefore
//! accepts both the real drive report (mirror-fed) and capture-level
//! deltas for drives whose inputs are not yet pinned.
//!
//! The f1 payload is 9 bytes at the composer data buffer
//! (`0x473c0..0x473c9` = drive#10's 8 bytes + drive#11's 1 byte —
//! round 16f), i.e. the 16b "9 effective bytes" `90 00 21 c2 10 84 02
//! 49 24` with 3 zero pad in the 12-byte data window.
//!
//! # Scope
//!
//! This module owns the accumulator chain and the drive/frame ledger
//! ONLY. The handle carry chain (the per-frame `AxFramerBegain`
//! transfer of the framer in-flight carry `{acc, bitpos}` onto the
//! composer handle) is now COMPUTED — the short + overlap routes are
//! mirrored (`framing::framer_begain`, the `Rf2` fixtures) and the
//! full-frame test chains them; the ENC_OUT double-buffer roll
//! (round 15z) is mirrored; see `docs/ARCHITECTURE.md` §5.7/§5.8.

use crate::composer::GriceC10DriveReport;

/// The Lossless session's cross-frame chaining state.
///
/// Feed the accumulators into [`GriceC10DriveInputs::acc`] /
/// [`GriceC10DriveInputs::sample_cnt`] before each drive and sync them
/// back with [`LosslessSession::apply_drive`] (or
/// [`LosslessSession::sync_drive`]) after — the drive's own in/out
/// fields then agree with the session ledger by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LosslessSession {
    /// `[C+0x2a10]` — the drive-bit accumulator (`u1 − u4` per drive).
    acc2a10: i64,
    /// `[C+0x2a18]` — the sample counter (`count & ~1` per drive).
    smp2a18: i64,
    /// Total GRice_C10 drives executed.
    drives: u32,
    /// Drives executed in the current frame (f0: 1; f1: 2 — Loop B).
    frame_drives: u32,
    /// Completed frames.
    frames: u32,
}

impl LosslessSession {
    /// A fresh session (all-zero accumulators — the pre-f0 state).
    pub fn new() -> Self {
        Self {
            acc2a10: 0,
            smp2a18: 0,
            drives: 0,
            frame_drives: 0,
            frames: 0,
        }
    }

    /// `[C+0x2a10]` — the drive-bit accumulator.
    pub fn acc2a10(&self) -> i64 {
        self.acc2a10
    }

    /// `[C+0x2a18]` — the sample counter.
    pub fn smp2a18(&self) -> i64 {
        self.smp2a18
    }

    /// Total drives executed.
    pub fn drives(&self) -> u32 {
        self.drives
    }

    /// Drives executed in the current frame.
    pub fn frame_drives(&self) -> u32 {
        self.frame_drives
    }

    /// Completed frames.
    pub fn frames(&self) -> u32 {
        self.frames
    }

    /// Seed the accumulators from a capture (e.g. the c8p16c f0-post
    /// handle dump `acc2a10=0x40 smp2a18=0x8`).
    pub fn seed(&mut self, acc2a10: i64, smp2a18: i64) {
        self.acc2a10 = acc2a10;
        self.smp2a18 = smp2a18;
    }

    /// One drive's bookkeeping: `acc2a10 += bits` (the report's
    /// `u1 − u4`), `smp2a18 += count & ~1`. `bits` comes from a real
    /// drive report; the capture-level path ([`Self::apply_watchpoint`])
    /// passes the watchpoint delta directly.
    pub fn apply_drive(&mut self, bits: i32, count: i32) {
        self.acc2a10 = self.acc2a10.wrapping_add(i64::from(bits));
        self.smp2a18 = self.smp2a18.wrapping_add(i64::from(count & !1));
        self.drives += 1;
        self.frame_drives += 1;
    }

    /// Sync from a real drive report: the bit delta is the report's
    /// `u1 − u4`; the sample delta is cross-checked against the
    /// drive's own `sample_cnt` accumulation when the caller fed the
    /// session seed into the drive inputs (the test pins the
    /// agreement).
    pub fn sync_drive(&mut self, rep: &GriceC10DriveReport, count: i32) {
        self.apply_drive(rep.u1.wrapping_sub(rep.u4), count);
    }

    /// A capture-level drive step: the round-16f watchpoint delta for
    /// a drive whose inputs are not fixture-ified yet (f1 drive#11).
    pub fn apply_watchpoint(&mut self, bits: i32, count: i32) {
        self.apply_drive(bits, count);
    }

    /// The frame boundary (the feed orchestration's finalize): the
    /// per-frame drive ledger resets, the frame count advances.
    pub fn end_frame(&mut self) {
        self.frame_drives = 0;
        self.frames += 1;
    }
}

impl Default for LosslessSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitbuf::{BitBuffer, SrcDesc};
    use crate::composer::{GriceC10DriveInputs, GriceC10DriveReport, grice_c10_drive};
    use crate::framing::{
        FramerBegainIn, FramerBegainOut, framer_begain, framer_wr2pkt, ola_header,
    };
    use crate::gricewrite::{GriceWriteInputs, RiceWrite};
    use crate::predictorinfo::{PredInfoInputs, PredInfoOp};
    use crate::process::REC_WORDS;

    /// The shared current-image fixture builder: the steady-state drive
    /// inputs from the round-18 re-capture (code matrix [0x10, 0×7],
    /// gates [0x10, 0], strats [6], the zero record, the zero sym
    /// window, table [0x10]) with the per-drive fields (`cnt_21b4`,
    /// `w22dc`) and the handle/buffer as parameters.
    fn run_current_image_drive(
        cnt_21b4: i32,
        w22dc: i32,
        handle_a: &mut BitBuffer,
        buf_a: &mut [u8],
    ) -> GriceC10DriveReport {
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut gw_k = [0u8; 4];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        let src = [0x10i32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gates = [0x10i32, 0];
        let strats = [6u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let rec0 = [0i32; REC_WORDS];
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let chunk_table = [(0i32, 1i32); 49];
        let mut inp = GriceC10DriveInputs {
            ft: 0x10,
            field: 0x10,
            bands: 1,
            count: 8,
            stride: 1,
            src: &src,
            folded: &mut folded,
            sums: &mut sums,
            k_bytes: &mut k_bytes,
            handle_a,
            buf_a,
            chunk_table: &chunk_table,
            pred: PredInfoInputs {
                n_bands: 1,
                cnt_21b4,
                m22d4: 0,
                m22d8: 0,
                w22dc,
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
                code: &src,
                symbol_bytes: &sym,
                table: &table,
                len_width: 0,
                k_bytes: &[],
            },
            gw_ops: &mut gw_ops,
            gw_k: &mut gw_k,
            acc: 0,
            sample_cnt: 0,
        };
        grice_c10_drive(&mut inp).expect("current-image drive ok")
    }

    /// The caseG3 fixture base (round 16w: the vendor validator's
    /// BUFA = 0x1F000, so the PointerUpdate delta matches
    /// bit-for-bit).
    const BASE_A: i32 = 0x1F000;

    /// The pure round-16f watchpoint ledger: three drives (f0's sole
    /// drive + f1's two), each +0x40 bits / +0x8 samples, ending on
    /// the c8p16c f1-post capture (`acc2a10=0xc0 smp2a18=0x18`).
    #[test]
    fn session_watchpoint_ledger() {
        let mut s = LosslessSession::new();
        // stop #9: f0's sole drive.
        s.apply_watchpoint(0x40, 8);
        assert_eq!((s.acc2a10(), s.smp2a18()), (0x40, 0x8), "f0-post");
        s.end_frame();
        // stops #10/#11: f1's two drives.
        s.apply_watchpoint(0x40, 8);
        assert_eq!((s.acc2a10(), s.smp2a18()), (0x80, 0x10), "f1 drive#10");
        s.apply_watchpoint(0x40, 8);
        assert_eq!(
            (s.acc2a10(), s.smp2a18()),
            (0xC0, 0x18),
            "f1-post — the c8p16c handle f1 capture"
        );
        s.end_frame();
        assert_eq!((s.drives(), s.frames()), (3, 2));
        assert_eq!(s.frame_drives(), 0);
    }

    /// The chained session over the REAL mirror drive: f0 seeded from
    /// the capture, f1 drive#10 run through `grice_c10_drive` on the
    /// caseG3 inputs (round 16w full parity), f1 drive#11 at the
    /// capture-level delta. The drive's own `acc`/`sample_cnt`
    /// accumulation must agree with the session ledger at every step
    /// (the two independent paths — the drive's in/out fields and the
    /// session's apply — land on the same values).
    #[test]
    fn session_caseg3_chain() {
        // f0: the capture-level drive (its inputs are not
        // fixture-ified; the 16f stop #9 delta + the c8p16c f0-post
        // handle dump pin the state).
        let mut s = LosslessSession::new();
        s.apply_watchpoint(0x40, 8);
        s.end_frame();
        assert_eq!((s.acc2a10(), s.smp2a18()), (0x40, 0x8));

        // f1 drive#10: the caseG3 fixture through the real mirror.
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        let src = [0x10i32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gates = [0x10i32, 0];
        let strats = [0u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let mut rec0 = [0i32; REC_WORDS];
        rec0[36] = 1;
        rec0[40] = 0x12;
        rec0[41] = 0x12;
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let chunk_table = [(0i32, 1i32); 49];
        // The handle seed: the f1 Begain transfer (round 16j/16g —
        // framer {acc=0x4, bp=0x2} copied onto the composer handle;
        // write 1 byte in after the flush drain; spare headroom 0xA40).
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 1,
            write_off: 1,
            x: 0xA40,
        });
        handle_a.acc = 0x4;
        handle_a.bitpos = 2;
        let mut inp = GriceC10DriveInputs {
            ft: 0x10,
            field: 0x10,
            bands: 1,
            count: 8,
            stride: 1,
            src: &src,
            folded: &mut folded,
            sums: &mut sums,
            k_bytes: &mut k_bytes,
            handle_a: &mut handle_a,
            buf_a: &mut buf_a,
            chunk_table: &chunk_table,
            pred: PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 8,
                m22d4: 5,
                m22d8: 5,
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
                code: &src,
                symbol_bytes: &sym,
                table: &table,
                len_width: 0,
                k_bytes: &[],
            },
            gw_ops: &mut gw_ops,
            gw_k: &mut [0u8; 4],
            // The session seeds: the f0-post capture.
            acc: s.acc2a10(),
            sample_cnt: s.smp2a18(),
        };
        let rep = grice_c10_drive(&mut inp).expect("caseG3 drive ok");
        // The round-16w pins: the 64-bit drive budget, the post-drive
        // handle state.
        assert_eq!(rep.u1.wrapping_sub(rep.u4), 0x40, "drive bits");
        assert_eq!(handle_a.acc, 0x90, "post-drive acc (vendor)");
        assert_eq!(handle_a.bitpos, 2, "post-drive bitpos (vendor)");
        // The drive's own accumulation agrees with the seed+delta.
        assert_eq!(rep.acc, 0x80, "drive acc2a10 (16f stop #10)");
        assert_eq!(rep.sample_cnt, 0x10, "drive smp2a18 (16f)");
        // The session ledger syncs to the SAME values.
        s.sync_drive(&rep, 8);
        assert_eq!(s.acc2a10(), rep.acc, "session ↔ drive agreement");
        assert_eq!(s.smp2a18(), rep.sample_cnt);
        assert_eq!((s.acc2a10(), s.smp2a18()), (0x80, 0x10));
        assert_eq!(s.frame_drives(), 1);

        // f1 drive#11 (the Loop B second run): the capture-level delta
        // (16f stop #11; its inputs are not fixture-ified yet — the
        // watchpoint's r22/r23 differ from drive#10's).
        s.apply_watchpoint(0x40, 8);
        assert_eq!(
            (s.acc2a10(), s.smp2a18()),
            (0xC0, 0x18),
            "f1-post — the c8p16c handle f1 capture"
        );
        s.end_frame();
        // Three drives total: f0's sole drive + f1's two.
        assert_eq!((s.drives(), s.frames()), (3, 2));
        assert_eq!(s.frame_drives(), 0);
    }

    /// Round 18 — the current-image drive fixture: the re-captured
    /// 294-flip inputs (`.scratch/drive_entry2.log` hit#4, f2 drive#1)
    /// through the mirror drive must reproduce the vendor's 43-bit
    /// payload. The old-image caseG3 (64 bits) does NOT carry over —
    /// the pred fields changed with the 0x9ad0 unflip (m22d4/m22d8
    /// 5→0, the record block 3 nonzero→zero, cnt_21b4 8→7):
    ///
    /// ```text
    /// entry (capture):  handle {acc=0x4, bp=2, write=+0} — the f2/f3
    ///                   Begain carry {0x4, 2}; desc {base, 0, 0, 0xa38};
    ///                   code matrix [0x10, 0×7]; pred: n_bands=1,
    ///                   cnt_21b4=7, m22d4=0, m22d8=0, w22dc=0,
    ///                   gates=[0x10, 0], strats=[6], record zeros
    /// exit (Wr2Pkt#1 entry capture): u1−u4 = 43; data[0..6] =
    ///                   04 20 80 49 24 92; handle {acc=0, bp=7,
    ///                   write=+6}
    /// ```
    ///
    /// The PointerUpdate delta word (buf[8..12]) is NOT asserted — and
    /// round 18 resolved why: the vendor's formula is
    /// `delta = write − *handle[0x1c]; *(handle[0x1c]+8) = delta`, and
    /// the REAL runs' desc pointer targets the composer desc struct, so
    /// the store lands at desc+8 = wo (the wo sync) and buf[8..12]
    /// stays zero — not a discrepancy. The fixture's delta word was the
    /// aliasing-layout artifact (there handle[0x1c] = BUFA, so the same
    /// formula reads buf[0..4] and writes buf[8..12]). The mirror keeps
    /// both targets: [`BitBuffer::pointer_update`] (fixture) and
    /// `pointer_update_desc` (real run). Neither flows into ENC_OUT
    /// (the moves take data[0..6]).
    #[test]
    fn session_current_image_f2d1() {
        const DATA_BASE: i32 = 0x473C0;

        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        // The code matrix at C+0x60 (capture: [0x10, 0×7]).
        let src = [0x10i32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gates = [0x10i32, 0];
        let strats = [6u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        // The band record: all-zero (capture: rec nz=[]).
        let rec0 = [0i32; REC_WORDS];
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let chunk_table = [(0i32, 1i32); 49];
        // The handle seed: the f2/f3 Begain carry {acc=0x4, bp=2},
        // write=+0, spare headroom 0xa38 (capture).
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 0,
            x: 0xA38,
        });
        handle_a.acc = 0x4;
        handle_a.bitpos = 2;
        let mut inp = GriceC10DriveInputs {
            ft: 0x10,
            field: 0x10,
            bands: 1,
            count: 8,
            stride: 1,
            src: &src,
            folded: &mut folded,
            sums: &mut sums,
            k_bytes: &mut k_bytes,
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
                code: &src,
                symbol_bytes: &sym,
                table: &table,
                len_width: 0,
                k_bytes: &[],
            },
            gw_ops: &mut gw_ops,
            gw_k: &mut [0u8; 4],
            acc: 0,
            sample_cnt: 0,
        };
        let rep = grice_c10_drive(&mut inp).expect("current-image drive ok");
        // The capture pins: 43 drive bits, the 6 drained payload bytes,
        // the exit handle state.
        assert_eq!(rep.u1.wrapping_sub(rep.u4), 43, "drive bits (capture)");
        let want_payload = [0x04u8, 0x20, 0x80, 0x49, 0x24, 0x92];
        assert_eq!(&buf_a[..6], &want_payload[..], "payload bytes (capture)");
        assert_eq!(handle_a.acc, 0x00, "exit acc (capture)");
        assert_eq!(handle_a.bitpos, 7, "exit bitpos (capture)");
        assert_eq!(handle_a.write, DATA_BASE + 6, "exit write (capture)");
    }

    /// Round 18 — the f2 drive#2 fixture (the Loop B run): the
    /// post-park handle seed (`.scratch/drive_entry2.log` hit#5) with
    /// cnt_21b4=6. The drains land AFTER the parked byte (write=+1), so
    /// the payload occupies buf[1..6]; the exit handle matches the
    /// Wr2Pkt#2-entry capture.
    #[test]
    fn session_current_image_f2d2() {
        const DATA_BASE: i32 = 0x473C0;

        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        let src = [0x10i32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gates = [0x10i32, 0];
        let strats = [6u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let rec0 = [0i32; REC_WORDS];
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let chunk_table = [(0i32, 1i32); 49];
        // The post-park handle seed (capture hit#5): {acc=0, bp=7,
        // write=+1} — the drains start after the parked byte.
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 1,
            x: 0xA38,
        });
        handle_a.acc = 0x00;
        handle_a.bitpos = 7;
        let mut inp = GriceC10DriveInputs {
            ft: 0x10,
            field: 0x10,
            bands: 1,
            count: 8,
            stride: 1,
            src: &src,
            folded: &mut folded,
            sums: &mut sums,
            k_bytes: &mut k_bytes,
            handle_a: &mut handle_a,
            buf_a: &mut buf_a,
            chunk_table: &chunk_table,
            pred: PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 6,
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
                code: &src,
                symbol_bytes: &sym,
                table: &table,
                len_width: 0,
                k_bytes: &[],
            },
            gw_ops: &mut gw_ops,
            gw_k: &mut [0u8; 4],
            acc: 0,
            sample_cnt: 0,
        };
        let rep = grice_c10_drive(&mut inp).expect("f2d2 drive ok");
        assert_eq!(rep.u1.wrapping_sub(rep.u4), 43, "drive bits (capture)");
        // The drains land at buf[1..6] (write starts at +1): the
        // Wr2Pkt#2-entry capture data[1..6].
        let want_payload = [0x04u8, 0x10, 0x09, 0x24, 0x92];
        assert_eq!(&buf_a[1..6], &want_payload[..], "payload bytes (capture)");
        assert_eq!(handle_a.acc, 0x40, "exit acc (capture)");
        assert_eq!(handle_a.bitpos, 4, "exit bitpos (capture)");
        assert_eq!(handle_a.write, DATA_BASE + 6, "exit write (capture)");
    }

    /// Round 18 — the f0 drive#1 fixture (`.scratch/drive_entry2.log`
    /// hit#1): the first frame's drive. The seed is the f0 Begain carry
    /// {acc=0x10, bp=4}; the frame-0 init left w22dc=0xff, which arms
    /// the pred value-1 writes — 44 bits (the steady frames' 43 + the
    /// extra bit), 6 drains; the exit handle + payload are the
    /// Wr2Pkt#1-entry capture (f0's single move).
    #[test]
    fn session_current_image_f0d1() {
        const DATA_BASE: i32 = 0x473C0;
        let mut buf_a = [0u8; 64];
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 0,
            x: 0xA38,
        });
        handle_a.acc = 0x10;
        handle_a.bitpos = 4;
        let rep = run_current_image_drive(9, 0xff, &mut handle_a, &mut buf_a);
        assert_eq!(rep.u1.wrapping_sub(rep.u4), 44, "drive bits (capture)");
        let want_payload = [0x10u8, 0x85, 0x00, 0x92, 0x49, 0x24];
        assert_eq!(&buf_a[..6], &want_payload[..], "payload bytes (capture)");
        assert_eq!(handle_a.acc, 0x00, "exit acc (capture)");
        assert_eq!(handle_a.bitpos, 8, "exit bitpos (capture)");
        assert_eq!(handle_a.write, DATA_BASE + 6, "exit write (capture)");
    }

    /// Round 18 — the f1 drive#1 fixture (hit#2): the transient frame's
    /// first drive — the f1 Begain carry {acc=0x10, bp=4}, cnt_21b4=9,
    /// w22dc=0 (the init flag consumed by f0 → no tail write). 43 bits,
    /// 5 drains; the exit handle {acc=0x48, bp=1, write=+5} is the
    /// Wr2Pkt#2-entry capture — and the exit acc 0x48 is the byte the
    /// park later commits at data[0] (the f1 drive#2 seed).
    #[test]
    fn session_current_image_f1d1() {
        const DATA_BASE: i32 = 0x473C0;
        let mut buf_a = [0u8; 64];
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 0,
            x: 0xA38,
        });
        handle_a.acc = 0x10;
        handle_a.bitpos = 4;
        let rep = run_current_image_drive(9, 0, &mut handle_a, &mut buf_a);
        assert_eq!(rep.u1.wrapping_sub(rep.u4), 43, "drive bits (capture)");
        // 5 drains (write +0→+5): the drive's payload is data[0..5].
        // The capture's data[5] = 0x24 is f0's STALE leftover (f0's
        // drive#1 drained 6 bytes, its 6th = 0x24) — the Wr2Pkt#2 move
        // consumes only comp[0..5], so the stale byte never reaches
        // ENC_OUT (f1's OUT0 = 0x82108100 → enc[2..4] = 10 82 ✓).
        let want_payload = [0x10u8, 0x82, 0x01, 0x24, 0x92];
        assert_eq!(&buf_a[..5], &want_payload[..], "payload bytes (capture)");
        assert_eq!(handle_a.acc, 0x48, "exit acc (capture)");
        assert_eq!(handle_a.bitpos, 1, "exit bitpos (capture)");
        assert_eq!(handle_a.write, DATA_BASE + 5, "exit write (capture)");
    }

    /// Round 18 — the f1 drive#2 fixture (hit#3): the post-park seed
    /// {acc=0, bp=1, write=+1} (the parked 0x48 sits at buf[0],
    /// untouched), cnt_21b4=8. 43 bits, 6 drains at buf[1..7]; the exit
    /// handle {acc=0, bp=6, write=+7} is the Wr2Pkt#3-entry capture.
    #[test]
    fn session_current_image_f1d2() {
        const DATA_BASE: i32 = 0x473C0;
        let mut buf_a = [0u8; 64];
        let mut buf_pre = [0u8; 64];
        let mut handle_a = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 1,
            x: 0xA38,
        });
        handle_a.acc = 0x00;
        handle_a.bitpos = 1;
        // The parked byte at buf[0] (the f1d1 exit acc, committed by
        // the WrOLAHdr write) — the drive must not touch it.
        buf_pre[0] = 0x48;
        buf_a[..1].copy_from_slice(&buf_pre[..1]);
        let rep = run_current_image_drive(8, 0, &mut handle_a, &mut buf_a);
        assert_eq!(rep.u1.wrapping_sub(rep.u4), 43, "drive bits (capture)");
        let want_payload = [0x00u8, 0x10, 0x40, 0x24, 0x92, 0x49];
        assert_eq!(&buf_a[1..7], &want_payload[..], "payload bytes (capture)");
        assert_eq!(buf_a[0], 0x48, "the parked byte untouched");
        assert_eq!(handle_a.acc, 0x00, "exit acc (capture)");
        assert_eq!(handle_a.bitpos, 6, "exit bitpos (capture)");
        assert_eq!(handle_a.write, DATA_BASE + 7, "exit write (capture)");
    }

    /// Round 18 — the FULL-FRAME integration: a steady-state (f2/f3)
    /// frame from the Begain ENTRY state to the FINAL ENC_OUT, entirely
    /// through the mirrored primitives: Begain (overlap route) →
    /// drive#1 (f2d1) → Wr2Pkt#1 →
    /// park (bookkeeping zeroing + the WrOLAHdr 8-bit write) → drive#2
    /// (f2d2) → Wr2Pkt#2 → finalize. The FINAL enc must equal the
    /// vendor capture byte-exact: `04008100 24498020 10040092
    /// 80922409`.
    ///
    /// The Begain front is COMPUTED (round 18: the overlap-continuation
    /// route — `FramerBegainOut::Overlap`): the f2 entry capture seeds
    /// the composer residue {acc=0, bitpos=6} + the arg3 desc
    /// {ENC_BASE, 0, 0, 0x800}, and the mirror produces the carry
    /// {0x4, 2}, the framer wo=3 + the enc[1..3] bytes, and the
    /// bookkeeping-parked composer handle — no seeded carry anywhere.
    /// The wo sync rides the drive's PointerUpdate (round 18: the
    /// real-run target is the composer desc —
    /// `BitBuffer::pointer_update_desc` stores write−base at desc+8 =
    /// wo, which IS the invariant), fed to the framer's desc copy
    /// before each move.
    #[test]
    fn session_full_frame_payload_to_enc() {
        const ENC_BASE: i32 = 0x5E000;
        const DATA_BASE: i32 = 0x473C0;

        let mut enc = [0u8; 32];
        // The stale enc[3] from the previous frame (the capture shows
        // it; move #1 overwrites it).
        enc[3] = 0x04;
        let mut comp_desc = SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 0,
            x: 0xA38,
        };
        let mut data = [0u8; 64];

        // --- The Begain front (the f2 entry capture: begain_entry.log
        // hit#3 + begain_desc.log — composer residue {acc=0, bitpos=6}
        // = 2 used bits, value 00). ---
        let mut comp_handle = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 0,
            x: 0xA38,
        });
        comp_handle.acc = 0x0;
        comp_handle.bitpos = 6;
        let begain = framer_begain(
            &FramerBegainIn {
                gate: 1,
                framer4: 0,
                desc: SrcDesc {
                    base: ENC_BASE,
                    read_off: 0,
                    write_off: 0,
                    x: 0x800,
                },
                ft: 0x10,
                type_byte: 0,
                h29c8: 8,
                composer_sdesc_base: DATA_BASE,
            },
            &mut enc,
            &mut comp_handle,
            &mut data,
        );
        let (carry, framer_handle) = match begain {
            FramerBegainOut::Overlap { carry, handle, .. } => (carry, handle),
            other => panic!("expected Overlap, got {other:?}"),
        };
        // The carry: {acc=0x4, bp=2} (the drive#1-entry capture seed).
        assert_eq!((carry.acc, carry.bitpos), (0x4, 2), "the f2 carry");
        // The Begain frame-buffer bytes: the stitch-merged prefix
        // (enc[1] = 0x10 | the flushed residue's top 3 bits — f2's
        // residue 00 → 0x10; f3's 0x40 → 0x12, the roll replay's
        // capture) + the header drain (enc[2] = 0x00); the flush byte
        // itself landed at data[0].
        assert_eq!(enc[1], 0x10, "the stitch-merged prefix byte");
        assert_eq!(enc[2], 0x00, "the header drain byte");
        assert_eq!(data[0], 0x00, "the flushed residue byte");
        assert_eq!(framer_handle.write, ENC_BASE + 3, "the framer wp");
        let mut framer_desc = framer_handle.desc;
        assert_eq!(framer_desc.write_off, 3, "the framer wo");
        // The drive handle: the composer with the carry — the exit
        // bookkeeping (0x7248/0x7250) parked read/write at the sdesc
        // base, over the flush's wp++ / the stitch's read++.
        let mut handle = comp_handle;
        handle.acc = carry.acc;
        handle.bitpos = carry.bitpos as u8;
        assert_eq!(
            (handle.acc, handle.bitpos, handle.read, handle.write),
            (0x4u8, 2, DATA_BASE, DATA_BASE),
            "the drive#1-entry capture seed"
        );

        // The shared fixture values (the f2/f3 steady-state capture).
        let src = [0x10i32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gates = [0x10i32, 0];
        let strats = [6u8, 0];
        let sym = [0u8, 0];
        let table = [0x10i32];
        let rec0 = [0i32; REC_WORDS];
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&rec0[..], empty];
        let chunk_table = [(0i32, 1i32); 49];

        // --- drive#1 (f2d1: cnt_21b4=7) ---
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 64];
        let rep1 = {
            let mut inp = GriceC10DriveInputs {
                ft: 0x10,
                field: 0x10,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                handle_a: &mut handle,
                buf_a: &mut data,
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
                    code: &src,
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut gw_ops,
                gw_k: &mut [0u8; 4],
                acc: 0,
                sample_cnt: 0,
            };
            grice_c10_drive(&mut inp).expect("drive#1")
        };
        assert_eq!(rep1.u1.wrapping_sub(rep1.u4), 43, "drive#1 bits");
        assert_eq!(
            &data[..6],
            &[0x04u8, 0x20, 0x80, 0x49, 0x24, 0x92][..],
            "drive#1 payload"
        );

        // The wo sync (round 18 resolved): the real-run PointerUpdate
        // (handle[0x1c] → the composer desc) stores write−base at
        // desc+8 = wo — modelled by pointer_update_desc and fed to the
        // framer's desc copy.
        handle.pointer_update_desc();
        comp_desc.write_off = handle.desc.write_off;
        assert_eq!(comp_desc.write_off, 6);

        // --- Wr2Pkt#1 (main chain; gate=1 → bookkeeping) ---
        let out1 = framer_wr2pkt(
            1,
            1,
            &mut framer_desc,
            &mut comp_desc,
            &mut handle,
            &mut enc,
            &mut data,
        );
        assert_eq!(framer_desc.write_off, 9, "move#1 advanced the cursor");
        assert_eq!(
            &enc[3..9],
            &[0x04u8, 0x20, 0x80, 0x49, 0x24, 0x92][..],
            "move#1 landed the payload"
        );
        // The bookkeeping zeroing (ro==wo) parks the handle at base.
        handle.read = out1.c2290;
        handle.write = out1.c2294;
        assert_eq!((handle.read, handle.write), (DATA_BASE, DATA_BASE));

        // --- The park: the WrOLAHdr 8-bit write (kind=0) ---
        let ola = ola_header(0);
        handle.bitwr_write(&mut data, ola.value as u32, ola.width as u32);
        assert_eq!(data[0], 0x00, "the parked acc byte");
        assert_eq!((handle.acc, handle.bitpos), (0x00, 7));
        assert_eq!(handle.write, DATA_BASE + 1);

        // --- drive#2 (f2d2: cnt_21b4=6, the post-park seed) ---
        let mut pred_ops2 = [PredInfoOp::BitWr { value: 0, width: 0 }; 64];
        let mut gw_ops2 = [RiceWrite { value: 0, width: 0 }; 64];
        let rep2 = {
            let mut inp = GriceC10DriveInputs {
                ft: 0x10,
                field: 0x10,
                bands: 1,
                count: 8,
                stride: 1,
                src: &src,
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                handle_a: &mut handle,
                buf_a: &mut data,
                chunk_table: &chunk_table,
                pred: PredInfoInputs {
                    n_bands: 1,
                    cnt_21b4: 6,
                    m22d4: 0,
                    m22d8: 0,
                    w22dc: 0,
                    gates: &gates,
                    strats: &strats,
                    w2324: &[],
                    recs: &recs,
                },
                pred_ops: &mut pred_ops2,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 1,
                    count: 8,
                    code: &src,
                    symbol_bytes: &sym,
                    table: &table,
                    len_width: 0,
                    k_bytes: &[],
                },
                gw_ops: &mut gw_ops2,
                gw_k: &mut [0u8; 4],
                acc: 0,
                sample_cnt: 0,
            };
            grice_c10_drive(&mut inp).expect("drive#2")
        };
        assert_eq!(rep2.u1.wrapping_sub(rep2.u4), 43, "drive#2 bits");
        assert_eq!(
            &data[1..6],
            &[0x04u8, 0x10, 0x09, 0x24, 0x92][..],
            "drive#2 payload (after the parked byte)"
        );

        // The wo sync after drive#2 (the same PointerUpdate mechanism).
        handle.pointer_update_desc();
        comp_desc.write_off = handle.desc.write_off;
        assert_eq!(comp_desc.write_off, 6);

        // --- Wr2Pkt#2 (Loop B; gate=1 → bookkeeping) ---
        let out2 = framer_wr2pkt(
            1,
            1,
            &mut framer_desc,
            &mut comp_desc,
            &mut handle,
            &mut enc,
            &mut data,
        );
        assert_eq!(framer_desc.write_off, 15, "move#2 advanced the cursor");
        assert_eq!(
            &enc[9..15],
            &[0x00u8, 0x04, 0x10, 0x09, 0x24, 0x92][..],
            "move#2 landed the parked+new payload"
        );
        assert_eq!((out2.c2290, out2.c2294), (DATA_BASE, DATA_BASE));

        // --- The finalize: the WrPadding 0x81 + the marker ---
        enc[1] = 0x81;
        enc[framer_desc.write_off as usize] = 0x80;

        // The vendor FINAL ENC_OUT — byte-exact.
        let want: [u8; 16] = [
            0x00, 0x81, 0x00, 0x04, 0x20, 0x80, 0x49, 0x24, 0x92, 0x00, 0x04, 0x10, 0x09, 0x24,
            0x92, 0x80,
        ];
        assert_eq!(enc[..16], want);
    }
}
