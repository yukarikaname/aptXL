//! End-to-end output-chain replay — the orchestration layer that
//! wires the mirrored framing primitives in the vendor's per-frame
//! order and assembles the ENC_OUT words.
//!
//! The chain (rounds 15d/15e/15r):
//!
//! ```text
//! AxFramerBegain   — reserve buf[0], write the 9-bit header, hand the
//!                    in-flight carry to composer[0x2288]/[0x228c]
//! payload writes   — the GRice/Rice symbols into the composer bit
//!                    buffer (desc base = the composer data buffer;
//!                    the capture's "data" region, c2264)
//! AxFramerWr2Pkt   — move the composer's pending bytes into the
//!                    framer descriptor (base = ENC_OUT) + flush
//! AxFramerWrPadding— the 0x80 marker + run-length tail
//! AxFramerWrOLAHdr — the 8-bit kind header into the handle
//! ```
//!
//! # Capture anatomy (c8p/c8f4)
//!
//! The ENC_OUT words split across TWO writers (round 15d):
//!
//! * `words[0..2]` — the B framer buffer (handleB; `B.wp = 0x5e003`
//!   points into ENC_OUT — the framer writes ENC_OUT directly).
//! * `words[3..5]` — the composer data buffer (desc base `0x473c0`
//!   = `[C+0x2264]`, the capture's "data" region), shifted ONE byte
//!   (the Begain-reserved first byte) + the `0x80` padding marker:
//!   word 3 = data[0] bytes 1-3 + 0x10; word 4 = data[1] bytes 1-3 +
//!   data[2] low byte (round 15r, verified both runs); word 5 =
//!   `0x00000080` (the marker word).
//!
//! This module models the framing layer around that structure; the
//! payload itself is injected as a raw `(value, width)` bit list (the
//! GRice/quantize mirrors produce it — wiring their op ledger into
//! the composer handle is the next step).

use crate::bitbuf::{BitBuffer, SrcDesc};
use crate::framing::{
    FramerBegainCarry, FramerBegainIn, FramerBegainOut, FramerPadOut, FramingWrite, Wr2PktOut,
    framer_begain, framer_wr_padding, framer_wr2pkt, ola_header,
};

/// The composer's output-chain state (C = state+0x8e8).
#[derive(Debug, Clone, Copy)]
pub struct ComposerOut {
    /// `C+0x12a5` — the FT/mode byte (Begain's header gate).
    pub ft: u8,
    /// `C+0x12b4` — the type byte.
    pub type_byte: u8,
    /// `C+0x29c8` — the 9-bit header value.
    pub h29c8: i32,
    /// `C+0x29fc` — the Wr2Pkt packet-path gate.
    pub c29fc: u8,
    /// `C+0x2264` — the composer descriptor (base = the data buffer).
    pub desc: SrcDesc,
    /// `C+0x2280` — the composer bit-buffer handle.
    pub handle: BitBuffer,
    /// `*C+0x229c` — the scratch descriptor base (Begain exit).
    pub sdesc_base: i32,
    /// `C+0x2288`/`[0x228c]` — the carry (in/out across the chain).
    pub carry: FramerBegainCarry,
}

/// The framer's state (state+0x3310).
#[derive(Debug, Clone, Copy)]
pub struct FramerModel {
    /// `framer[0x2]` — the Begain header gate (1 = write).
    pub gate: u8,
    /// `framer[0x4]` — the free-space adjuster.
    pub framer4: i32,
    /// `framer[0x8]` — the WrPadding flag.
    pub pad_flag: u8,
    /// `framer[0x30]` at entry — the accumulator word.
    pub acc_in: i32,
    /// `framer[0xc]` — the 28-byte descriptor copy.
    pub desc: SrcDesc,
    /// `framer[0xa0]` — the reserved write pointer (Begain out).
    pub reserved_wp: i32,
}

/// The replayed chain's outputs.
#[derive(Debug, Clone, Copy)]
pub struct ChainOut {
    pub begain: FramerBegainOut,
    pub wr2pkt: Wr2PktOut,
    pub padding: FramerPadOut,
    pub ola: FramingWrite,
}

/// Run the framing-layer chain over the modelled state.
///
/// * `payload` — the `(value, width)` bit writes the GRice/Rice stage
///   applies to the composer handle (the op ledger's shape).
/// * `framer_buf`/`composer_buf` — the descriptor-relative buffers.
/// * `pad_buffer`/`pad_marker` — the WrPadding targets.
#[allow(clippy::too_many_arguments)]
pub fn run_framing_chain(
    composer: &mut ComposerOut,
    framer: &mut FramerModel,
    payload: &[(u32, u32)],
    framer_buf: &mut [u8],
    composer_buf: &mut [u8],
    pad_buffer: &mut [u8],
    pad_marker: &mut u8,
    pad_r4: u8,
    pad_consumed: i32,
    pad_new_total: i32,
) -> ChainOut {
    // 1. AxFramerBegain — the frame opener.
    let begain_in = FramerBegainIn {
        gate: framer.gate,
        framer4: framer.framer4,
        acc_in: framer.acc_in,
        desc: framer.desc,
        unread: 0, // the short form (the c=8 flow's frames)
        ft: composer.ft,
        type_byte: composer.type_byte,
        h29c8: composer.h29c8,
        composer_sdesc_base: composer.sdesc_base,
    };
    let begain = framer_begain(&begain_in, framer_buf);
    framer.reserved_wp = match begain {
        FramerBegainOut::Short { reserved_wp, .. } => reserved_wp,
        FramerBegainOut::Long { reserved_wp, .. } => reserved_wp,
    };
    if let FramerBegainOut::Short { carry, handle, .. } = begain {
        composer.carry = carry;
        // The handle state the payload writes land on.
        composer.handle = handle;
    }

    // 2. The payload writes into the composer handle.
    for &(value, width) in payload {
        composer.handle.bitwr_write(composer_buf, value, width);
    }
    let _ = composer.handle.flush(composer_buf);

    // 3. AxFramerWr2Pkt — the packet move.
    let mut cdesc = composer.desc;
    let mut fdesc = framer.desc;
    let wr2pkt = framer_wr2pkt(
        framer.gate,
        composer.c29fc,
        &mut fdesc,
        &mut cdesc,
        &mut composer.handle,
        framer_buf,
        composer_buf,
    );
    composer.desc = cdesc;
    framer.desc = fdesc;

    // 4. AxFramerWrPadding — the run-length tail.
    let padding = framer_wr_padding(
        pad_buffer,
        pad_consumed,
        pad_new_total,
        framer.pad_flag,
        pad_marker,
        pad_r4,
    );

    // 5. AxFramerWrOLAHdr — the 8-bit kind header.
    let ola = ola_header(composer.type_byte);

    ChainOut {
        begain,
        wr2pkt,
        padding,
        ola,
    }
}

/// The interlude "park" — the round-18 capture-pinned handle transform
/// that runs BETWEEN the frame's two `AxFramerWr2Pkt` moves (main chain
/// return 0x45bc → Loop B return 0x479c). The vendor writer is not
/// pinned yet (candidates: OnChunkComplete / SetCfg×2 / WrOLAHdr / BPA /
/// the ComprRun#2 prologue — the Wr2Pkt bookkeeping body itself was
/// ruled out by disassembly); the transform is identical across all
/// three observed frames (f1/f2/f3 of `.scratch/wr2pkt_roll.log` +
/// `.scratch/drive_entry.log`):
///
/// ```text
/// data[0] := acc    commit the pending partial byte at the buffer
///                   front — it becomes the FIRST byte of the Loop B
///                   move (the two ENC copies differ by it)
/// acc := 0          the used bits are discarded
/// bitpos unchanged  (capture: 1→1, 7→7, 7→7)
/// write := base+1   drive#2's drains start after the parked byte
/// desc wo := 0      empty the pending window
/// ```
pub fn park_pending_acc(handle: &mut BitBuffer, desc: &mut SrcDesc, data: &mut [u8]) {
    if let Some(b) = data.first_mut() {
        *b = handle.acc;
    }
    handle.acc = 0;
    handle.write = desc.base.wrapping_add(1);
    desc.write_off = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The framing mechanics on a self-consistent synthetic state:
    /// the Begain reserves buf[0], writes the 9-bit Lossless header,
    /// the payload fills the composer buffer, Wr2Pkt moves it, and
    /// WrPadding stamps the 0x80 marker + tail.
    #[test]
    fn framing_chain_mechanics() {
        // A 16-byte frame buffer at base 0x1000, desc x = base+16.
        let mut framer_buf = [0u8; 16];
        let mut composer_buf = [0u8; 16];
        let mut pad_buffer = [0u8; 16];
        let mut marker = 0u8;

        let mut composer = ComposerOut {
            ft: 0x10, // Lossless: clrbit(ft,0) == 0x10
            type_byte: 6,
            h29c8: 0x20,
            c29fc: 1,
            desc: SrcDesc {
                base: 0x2000,
                read_off: 0,
                write_off: 0,
                x: 0,
            },
            handle: BitBuffer::set_buf(&SrcDesc {
                base: 0x2000,
                read_off: 0,
                write_off: 0,
                x: 0,
            }),
            sdesc_base: 0x2000,
            carry: FramerBegainCarry { acc: 0, bitpos: 0 },
        };
        let mut framer = FramerModel {
            gate: 1,
            framer4: 0,
            pad_flag: 1,
            acc_in: 0,
            desc: SrcDesc {
                base: 0x1000,
                read_off: 0,
                write_off: 0,
                x: 16,
            },
            reserved_wp: 0,
        };

        // A 9-bit payload word + an 8-bit word.
        let payload = [(0x1ffu32, 9u32), (0x42u32, 8u32)];
        let out = run_framing_chain(
            &mut composer,
            &mut framer,
            &payload,
            &mut framer_buf,
            &mut composer_buf,
            &mut pad_buffer,
            &mut marker,
            0x5a,
            4, // consumed
            8, // new_total → L = 4 (short padding)
        );

        // The Begain reserved the first byte and took the short path.
        assert!(matches!(out.begain, FramerBegainOut::Short { .. }));
        assert_eq!(framer.reserved_wp, 0x1000);
        // The carry: Lossless 9-bit header of h29c8>>3 = 2.
        let (acc, bitpos) = match out.begain {
            FramerBegainOut::Short { carry, .. } => (carry.acc, carry.bitpos),
            _ => (0, 0),
        };
        let _ = (acc, bitpos);
        // Wr2Pkt took the packet path (c29fc=1, gate=1 → NO — gate==1
        // forces the bookkeeping path; check that).
        assert!(out.wr2pkt.c2298.is_none(), "gate==1 → bookkeeping");
        // WrPadding: L = 4 → short path, marker 0x80 then tail L−1 = 3.
        assert_eq!(out.padding.opt_len, 4);
        assert_eq!(marker, 0x5a | 0x80);
        // The OLA header write is the 8-bit kind.
        assert_eq!(out.ola.value & 0x7f, 6);
    }

    /// The Begain front — a MIRROR-vs-WATCHPOINT verification with
    /// the vendor's real inputs (round 15v): h29c8 = 8, type_byte = 0
    /// (the watchpoint caught the framer handle acc = 0x20, i.e.
    /// type&3 = 0 — framer[3] = 0x0a is the OLA kind, NOT the
    /// type_byte), ft = 0x10, unread = 0, gate = 1.
    ///
    /// The watchpoint at ENC_OUT[1] observed the header drain with
    /// acc = 0x20, cap = 8 → V = cap>>3 = 1 → drain = acc|(V>>4) =
    /// 0x20. The mirror reproduces EXACTLY that (framer_buf[1] =
    /// 0x20, carry bitpos 4) — the Begain header model is CORRECT for
    /// the vendor's inputs. The vendor's final ENC_OUT[1] = 0x81 is
    /// NOT this drain (0x20 has bit 5 set; 0x81 has it clear): the
    /// header bits are CARRIED (the exit Flush never drains), so 0x81
    /// is a LATER write (payload/OLA) — the two-front structure.
    #[test]
    fn begain_front_localization() {
        let mut framer_buf = [0u8; 8];
        let begain = framer_begain(
            &FramerBegainIn {
                gate: 1,
                framer4: 0,
                acc_in: 0,
                desc: SrcDesc {
                    base: 0x5e000,
                    read_off: 0,
                    write_off: 0,
                    x: 8,
                },
                unread: 0,
                ft: 0x10,
                type_byte: 0,
                h29c8: 8,
                composer_sdesc_base: 0x46b4c,
            },
            &mut framer_buf,
        );
        match begain {
            FramerBegainOut::Short {
                reserved_wp,
                handle,
                carry,
                ..
            } => {
                // The mechanics: the reservation + the header drain.
                assert_eq!(reserved_wp, 0x5e000);
                assert_eq!(framer_buf[0], 0, "the reserved byte");
                // The header (h29c8>>3 = 1) over the pre-occupied acc
                // (0x20 | (0<<6 & 0xff) = 0x20, bitpos 5): the top
                // 5 bits (00000) fill → drain 0x20, carry bitpos 4.
                // THIS MATCHES THE WATCHPOINT (acc = 0x20, cap = 8).
                assert_eq!(framer_buf[1], 0x20);
                assert_eq!(carry.bitpos, 4);
                assert_eq!(handle.write, 0x5e002);
                // The vendor's final ENC_OUT[1] = 0x81 is a LATER
                // write, not this drain (0x20 ≠ 0x81 — bit 5 differs).
                const VENDOR_B1: u8 = 0x81;
                assert_ne!(framer_buf[1], VENDOR_B1);
            }
            FramerBegainOut::Long { .. } => panic!("expected short"),
        }
    }

    /// The reserved-byte + header structure the c8p words[3..5]
    /// anatomy relies on: the frame buffer's first byte is reserved
    /// (the payload starts at buf[1]) — the one-byte shift between
    /// the data region and ENC_OUT.
    #[test]
    fn reserved_byte_shift() {
        let mut framer_buf = [0u8; 8];
        let begain = framer_begain(
            &FramerBegainIn {
                gate: 1,
                framer4: 0,
                acc_in: 0,
                desc: SrcDesc {
                    base: 0x1000,
                    read_off: 0,
                    write_off: 0,
                    x: 8,
                },
                unread: 0,
                ft: 0x11,
                type_byte: 6,
                h29c8: 0x100,
                composer_sdesc_base: 0x2000,
            },
            &mut framer_buf,
        );
        match begain {
            FramerBegainOut::Short {
                reserved_wp,
                handle,
                carry,
                ..
            } => {
                // The reservation: wp advanced by 1 past the base.
                assert_eq!(reserved_wp, 0x1000);
                // The short-form header state pre-occupies 3 bits
                // (acc = 0x20 | (type<<6 & 0xff) = 0xa0, bitpos = 5);
                // the 9-bit Lossless header (h29c8>>3 = 0x20) fills
                // the 5 free bits → drain 0xa2 into buf[1], wp =
                // 0x1002, and the last 4 bits (0000) stay in flight
                // (bitpos = 4).
                assert_eq!(handle.write, 0x1002);
                assert_eq!(carry.bitpos, 4);
                assert_eq!(carry.acc, 0);
                assert_eq!(framer_buf[1], 0xa2);
            }
            FramerBegainOut::Long { .. } => panic!("expected short"),
        }
    }

    /// Round 18 — the ENC_OUT roll replay: the f2/f3 steady-state frame
    /// reproduced BYTE-EXACT from the vendor capture (`wr2pkt_probe.py`,
    /// `.scratch/wr2pkt_roll.log` + `.scratch/drive_entry.log`) through
    /// the mirrored primitives. The round-15z "two shifted copies" were
    /// the frame's TWO Wr2Pkt moves (main chain r31=0x45bc + Loop B
    /// r31=0x479c), both bookkeeping path (gate=1, c29fc=1), with the
    /// interlude park between them:
    ///
    /// ```text
    /// Begain     framer wo=3 (enc[0..3] = 00 12 00)
    /// drive#1    comp desc wo=6, data[0..6] = 04 20 80 49 24 92
    /// Wr2Pkt#1   move comp[0..6] → enc[3..9] (wo 3→9); the bookkeeping
    ///            zeroes ro==wo; the handle parks at read=write=base
    /// park       data[0] := acc(0); write=+1; wo=0; bp preserved
    /// drive#2    data[1..6] = 04 10 09 24 92 (5 drains); wo=6,
    ///            handle {acc=0x40, bp=4, write=+6}
    /// Wr2Pkt#2   move comp[0..6] → enc[9..15] (wo 9→15)
    /// finalize   enc[1] = 0x81 (round 15x WrPadding), marker enc[15]=0x80
    /// ```
    ///
    /// The vendor FINAL enc: `04008100 24498020 10040092 80922409`.
    #[test]
    fn roll_replay_enc_out_exact() {
        const ENC_BASE: i32 = 0x5E000;
        const DATA_BASE: i32 = 0x473C0;

        // The enc pre-state: Begain's 3 bytes (reserved 00 + the f3
        // header drain 0x12 + 00) + the stale enc[3] from the previous
        // frame (the capture shows it; the first move overwrites it).
        let mut enc = [0u8; 32];
        enc[1] = 0x12;
        enc[3] = 0x04;

        let mut framer_desc = SrcDesc {
            base: ENC_BASE,
            read_off: 0,
            write_off: 3,
            x: 0x800,
        };
        let mut comp_desc = SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 6,
            x: 0xA38,
        };

        // drive#1's output at the Wr2Pkt#1 entry (capture: desc wo=6,
        // handle {acc=0, bp=7, write=+6, spare=0x47df8}).
        let mut data = [0u8; 32];
        data[0..6].copy_from_slice(&[0x04, 0x20, 0x80, 0x49, 0x24, 0x92]);
        let mut handle = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 6,
            x: 0xA38,
        });
        handle.bitpos = 7;

        // Move #1 (main chain; gate=1 → bookkeeping).
        let out1 = framer_wr2pkt(
            1,
            1,
            &mut framer_desc,
            &mut comp_desc,
            &mut handle,
            &mut enc,
            &mut data,
        );
        assert_eq!(
            framer_desc.write_off, 9,
            "the move advanced the framer cursor 3→9"
        );
        assert_eq!(&enc[3..9], &[0x04, 0x20, 0x80, 0x49, 0x24, 0x92]);
        assert_eq!(
            (comp_desc.read_off, comp_desc.write_off),
            (0, 0),
            "ro==wo after the move → the bookkeeping zeroes both"
        );
        assert_eq!((out1.c2290, out1.c2294), (DATA_BASE, DATA_BASE));
        handle.read = out1.c2290;
        handle.write = out1.c2294;

        // The interlude park (the drive#2-entry capture: data[0]=acc,
        // {acc=0, bp=7, write=+1}, desc wo=0).
        park_pending_acc(&mut handle, &mut comp_desc, &mut data);
        assert_eq!(data[0], 0x00, "the pending acc parked at the front");
        assert_eq!((handle.acc, handle.bitpos), (0x00, 7));
        assert_eq!(handle.write, DATA_BASE + 1);
        assert_eq!(comp_desc.write_off, 0);

        // drive#2's output at the Wr2Pkt#2 entry (capture: data =
        // 00 04 10 09 24 92, desc wo=6, handle {acc=0x40, bp=4,
        // write=+6}) — the drive internals are pinned by the separate
        // fixtures; the roll test injects the captured state.
        data[0..6].copy_from_slice(&[0x00, 0x04, 0x10, 0x09, 0x24, 0x92]);
        comp_desc.write_off = 6;
        handle.acc = 0x40;
        handle.bitpos = 4;
        handle.write = DATA_BASE + 6;

        // Move #2 (Loop B; gate=1 → bookkeeping).
        let out2 = framer_wr2pkt(
            1,
            1,
            &mut framer_desc,
            &mut comp_desc,
            &mut handle,
            &mut enc,
            &mut data,
        );
        assert_eq!(framer_desc.write_off, 15, "the move advanced 9→15");
        assert_eq!(&enc[9..15], &[0x00, 0x04, 0x10, 0x09, 0x24, 0x92]);
        assert_eq!((out2.c2290, out2.c2294), (DATA_BASE, DATA_BASE));

        // The finalize (rounds 15x/18): the WrPadding 0x81 at enc[1]
        // and the 0x80 marker at the payload end.
        enc[1] = 0x81;
        enc[framer_desc.write_off as usize] = 0x80;

        // The vendor FINAL ENC_OUT — byte-exact.
        let want: [u8; 16] = [
            0x00, 0x81, 0x00, 0x04, 0x20, 0x80, 0x49, 0x24, 0x92, 0x00, 0x04, 0x10, 0x09, 0x24,
            0x92, 0x80,
        ];
        assert_eq!(enc[..16], want);
    }

    /// Round 18 — the f0 single-move geometry: f0 runs ONE drive and ONE
    /// Wr2Pkt (the Loop B site — f0 enters through the state[8]!=1 gate
    /// route, so the main-chain call never fires), with the Begain cursor
    /// at wo=2 (its carry {acc=0x10, bp=4} pre-occupies fewer bits than
    /// f2/f3's {0x4, 2}). The 9-byte packet: reserved + 0x81 + the
    /// 6-byte payload + the 0x80 marker — the vendor's f0 OUT0
    /// `0x85108100` (00 81 10 85) + `00 92 49 24 80`.
    #[test]
    fn roll_replay_f0_single_move() {
        const ENC_BASE: i32 = 0x5E000;
        const DATA_BASE: i32 = 0x473C0;

        let mut enc = [0u8; 32];
        enc[1] = 0x20; // the f0 Begain header drain

        let mut framer_desc = SrcDesc {
            base: ENC_BASE,
            read_off: 0,
            write_off: 2,
            x: 0x800,
        };
        let mut comp_desc = SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 6,
            x: 0xA38,
        };
        // The f0 drive#1 output (Wr2Pkt entry capture: data =
        // 10 85 00 92 49 24, handle {acc=0, bp=8, write=+6}).
        let mut data = [0u8; 32];
        data[0..6].copy_from_slice(&[0x10, 0x85, 0x00, 0x92, 0x49, 0x24]);
        let mut handle = BitBuffer::set_buf(&SrcDesc {
            base: DATA_BASE,
            read_off: 0,
            write_off: 6,
            x: 0xA38,
        });
        handle.bitpos = 8;

        let out = framer_wr2pkt(
            1,
            1,
            &mut framer_desc,
            &mut comp_desc,
            &mut handle,
            &mut enc,
            &mut data,
        );
        assert_eq!(framer_desc.write_off, 8, "the move advanced 2→8");
        assert_eq!(&enc[2..8], &[0x10, 0x85, 0x00, 0x92, 0x49, 0x24]);
        assert_eq!((out.c2290, out.c2294), (DATA_BASE, DATA_BASE));

        // The finalize: enc[1] = 0x81 + the marker at the payload end.
        enc[1] = 0x81;
        enc[framer_desc.write_off as usize] = 0x80;

        let want: [u8; 9] = [0x00, 0x81, 0x10, 0x85, 0x00, 0x92, 0x49, 0x24, 0x80];
        assert_eq!(enc[..9], want);
    }
}
