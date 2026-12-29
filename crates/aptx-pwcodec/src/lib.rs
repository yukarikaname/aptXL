//! The aptX Adaptive/Lossless (R3) codec session for the Linux
//! PipeWire/BlueZ path — the product-facing API over `aptx-r3`.
//!
//! [`CodecSession`] owns the whole steady-route chain and turns a
//! stream of PCM s16 (stereo-interleaved, 48 kHz) into A2DP media
//! packets:
//!
//! ```text
//! push(pcm)  → the ring slot staging (960 s16 = 480 words per slot)
//!            → front::QuantFront::run_frame   (pump → Process → the
//!                                              code write-back)
//!            → encoder::SteadyFrameEncoder::run_frame
//!            → the 16-byte A2DP packet out
//! ```
//!
//! # The steady-window attach (documented boundary)
//!
//! The f0/f1 transients (Loop B only, the 9-byte packets) are not
//! mirrored — the replay fixtures pin them. [`CodecSession::new`]
//! therefore ATTACHES at the steady window's entry state: the f2
//! Begain residue {acc=0, bp=6} and the drive countdown 7 (the
//! capture's f2 values). From there the chain runs seedless and
//! cross-frame exact (the f2→f3 capture stream, round 18/19).
//!
//! The countdown ledger (`d1 = cnt`, `d2 = cnt−1`, `cnt −= 2` per
//! packet) extrapolates the capture's 7/6 → 5/4 pair; the producer
//! countdown's decrement points are not pinned per drive yet (the
//! round-19 entry bracket shows the values, not the writers).
//!
//! # Ring geometry
//!
//! The slot mirror is the oracle's 4-slot linear window (0x780 bytes
//! per slot); the pump reads each slot's head (witness-pinned
//! addressing, `compr_run`), so slot reuse on the cycle is exact for
//! the pumped words. The consumed-words-per-slot accounting (the
//! oracle's 16 pumped vs 480 advanced per frame) stays the next
//! oracle round's item — the session emits one packet per completed
//! slot regardless.
//!
//! # The PipeWire boundary
//!
//! This crate is the encoder contract the PipeWire plugin consumes;
//! the plugin shim itself (the spa module ABI — a C ABI boundary by
//! PipeWire's design, NOT encoder FFI) is the remaining Linux-side
//! build item, verified on the owner's Fedora box (see
//! `linux/pipewire/README.md`).

use aptx_r3::{
    CHUNK_TABLE_LEN, FrameError, FrameInputs, FrontError, QuantFront, REC_WORDS, SrcDesc,
    SteadyFrameEncoder,
};

pub mod body_seam;
pub mod session480;

pub use session480::{CodecSession480, Session480Error, placeholder_tables};

/// The capture's ring base (the ENC_RING address — the mirror's slot
/// addressing anchor; all pump offsets are relative).
pub const RING_BASE: i32 = 0x52000;
/// The capture's ENC_OUT base.
pub const ENC_BASE: i32 = 0x5E000;
/// The capture's composer data base.
pub const DATA_BASE: i32 = 0x473C0;
/// The ring slot size (bytes) — 0x780.
pub const SLOT_BYTES: usize = 0x780;
/// The ring slot size (words).
pub const SLOT_WORDS: usize = SLOT_BYTES / 4;
/// The samples per slot (s16, stereo-interleaved: 480 frames).
pub const SLOT_SAMPLES: usize = SLOT_WORDS * 2;
/// The steady A2DP media packet size.
pub const PACKET_BYTES: usize = 16;
/// The ring window (slots) — the oracle's verified span.
pub const WINDOW_SLOTS: usize = 4;
/// The sample rate the route is captured at.
pub const SAMPLE_RATE: u32 = 48000;

/// A [`CodecSession`] failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// The output buffer is too small for the pending packets.
    OutTooSmall,
    /// The quantize front failed.
    Front(FrontError),
    /// The frame chain failed.
    Frame(FrameError),
}

impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OutTooSmall => write!(f, "the output buffer is too small"),
            Self::Front(e) => write!(f, "front: {e}"),
            Self::Frame(e) => write!(f, "frame: {e}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// The steady-route codec session: PCM in → A2DP packets out.
pub struct CodecSession {
    front: QuantFront,
    enc: SteadyFrameEncoder,
    /// The ring window mirror (WINDOW_SLOTS slots).
    ring: [i32; WINDOW_SLOTS * SLOT_WORDS],
    /// The next slot to fill (cycles 0..WINDOW_SLOTS).
    slot: usize,
    /// The write cursor within the current slot (s16 samples).
    fill: usize,
    /// The pred countdown ledger (the capture: 7 at the first steady
    /// packet, −2 per packet).
    cnt: i32,
    /// Packets emitted so far.
    packets: u64,
    // The route-invariant capture inputs (the steady route).
    gates: [i32; 2],
    strats: [u8; 2],
    sym: [u8; 2],
    table: [i32; 1],
    rec0: [i32; REC_WORDS],
    chunk_table: [(i32, i32); CHUNK_TABLE_LEN],
}

impl CodecSession {
    /// A fresh session, attached at the steady window's entry state
    /// (the f2 capture: the composer residue {acc=0, bp=6} + the
    /// countdown 7 — see the module docs).
    pub fn new() -> Self {
        let mut enc = SteadyFrameEncoder::new(ENC_BASE, DATA_BASE, 0xA38);
        enc.composer.acc = 0x0;
        enc.composer.bitpos = 6;
        Self {
            front: QuantFront::new(),
            enc,
            ring: [0i32; WINDOW_SLOTS * SLOT_WORDS],
            slot: 0,
            fill: 0,
            cnt: 7,
            packets: 0,
            gates: [0x10, 0],
            strats: [6, 0],
            sym: [0, 0],
            table: [0x10],
            rec0: [0; REC_WORDS],
            chunk_table: [(0, 1); CHUNK_TABLE_LEN],
        }
    }

    /// Feed PCM (stereo-interleaved s16); each completed slot emits
    /// one 16-byte packet into `out` (PACKET_BYTES per packet).
    /// Returns the number of packets written.
    pub fn push(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, SessionError> {
        if out.len() < pcm.len().div_ceil(SLOT_SAMPLES) * PACKET_BYTES {
            return Err(SessionError::OutTooSmall);
        }
        let mut written = 0;
        let mut chunks = pcm;
        while !chunks.is_empty() {
            let take = chunks.len().min(SLOT_SAMPLES - self.fill);
            for (i, s) in chunks[..take].iter().enumerate() {
                let word = self.slot * SLOT_WORDS + (self.fill + i) / 2;
                let half = if (self.fill + i) % 2 == 0 {
                    (*s as u16) as u32
                } else {
                    ((*s as u16) as u32) << 16
                };
                // OR into the staged word (the slot starts zeroed on
                // its first pass; re-fill cycles rewrite both halves
                // before the slot runs).
                self.ring[word] |= half as i32;
            }
            self.fill += take;
            chunks = &chunks[take..];
            if self.fill == SLOT_SAMPLES {
                written += self.run_slot(out, written * PACKET_BYTES)?;
                self.fill = 0;
                self.slot = (self.slot + 1) % WINDOW_SLOTS;
                // The cycle wrap clears the slot for re-fill (the
                // pump reads the slot head only — the words outside
                // are staging, not state).
                for w in self.ring[self.slot * SLOT_WORDS..(self.slot + 1) * SLOT_WORDS].iter_mut()
                {
                    *w = 0;
                }
            }
        }
        Ok(written)
    }

    /// Run one completed slot: front → frame chain → the packet.
    fn run_slot(&mut self, out: &mut [u8], at: usize) -> Result<usize, SessionError> {
        let io_src = RING_BASE + (self.slot as i32) * SLOT_BYTES as i32;
        let prods = self
            .front
            .run_frame(&self.ring, RING_BASE, io_src)
            .map_err(SessionError::Front)?;
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&self.rec0[..], empty];
        let inp = FrameInputs {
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
            code: &prods.code,
            gates: &self.gates,
            strats: &self.strats,
            sym: &self.sym,
            table: &self.table,
            recs: &recs,
            chunk_table: &self.chunk_table,
            m22d4: 0,
            m22d8: 0,
            d1_cnt: self.cnt,
            d1_w22dc: 0,
            d2_cnt: self.cnt - 1,
            d2_w22dc: 0,
        };
        let run = self.enc.run_frame(&inp).map_err(SessionError::Frame)?;
        out[at..at + PACKET_BYTES].copy_from_slice(&run.packet);
        self.cnt -= 2;
        self.packets += 1;
        Ok(1)
    }

    /// Packets emitted so far.
    pub fn packets(&self) -> u64 {
        self.packets
    }

    /// Frames run through the front (the ring-slot ledger).
    pub fn frames(&self) -> u32 {
        self.front.frames()
    }
}

impl Default for CodecSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vendor FINAL of the steady route (the 294-flip capture).
    const WANT: [u8; 16] = [
        0x00, 0x81, 0x00, 0x04, 0x20, 0x80, 0x49, 0x24, 0x92, 0x00, 0x04, 0x10, 0x09, 0x24, 0x92,
        0x80,
    ];

    /// The oracle driver's planted PCM for one slot: `hw[k] =
    /// (k·0x61) & 0xFFFF` per halfword (the ramp restarts per slot).
    fn slot_pcm(out: &mut [i16]) {
        for w in 0..SLOT_WORDS {
            let lo = ((2 * w * 0x61) & 0xFFFF) as u16;
            let hi = (((2 * w + 1) * 0x61) & 0xFFFF) as u16;
            out[2 * w] = lo as i16;
            out[2 * w + 1] = hi as i16;
        }
    }

    /// The steady window: each completed slot emits the capture's
    /// 16-byte packet — three consecutive packets (the countdown
    /// ledger 7 → 5 → 3 chains the drive inputs).
    #[test]
    fn session_steady_window_packets() {
        let mut session = CodecSession::new();
        let mut pcm = [0i16; SLOT_SAMPLES];
        slot_pcm(&mut pcm);
        let mut out = [0u8; 3 * PACKET_BYTES];

        let n = session.push(&pcm, &mut out).expect("push");
        assert_eq!(n, 1);
        assert_eq!(out[..PACKET_BYTES], WANT, "packet 0");
        let n = session.push(&pcm, &mut out[PACKET_BYTES..]).expect("push");
        assert_eq!(n, 1);
        assert_eq!(out[PACKET_BYTES..2 * PACKET_BYTES], WANT, "packet 1");
        let n = session
            .push(&pcm, &mut out[2 * PACKET_BYTES..])
            .expect("push");
        assert_eq!(n, 1);
        assert_eq!(out[2 * PACKET_BYTES..], WANT, "packet 2");

        assert_eq!((session.packets(), session.frames()), (3, 3));
    }

    /// Partial pushes stage into the slot; the packet emits only at
    /// the slot boundary; a straddling push emits the completed slot
    /// and stages the remainder.
    #[test]
    fn session_partial_push_staging() {
        let mut session = CodecSession::new();
        let mut pcm = [0i16; SLOT_SAMPLES];
        slot_pcm(&mut pcm);
        let (a, b) = pcm.split_at(500);
        let (c, _d) = b.split_at(460);
        let mut out = [0u8; PACKET_BYTES];

        assert_eq!(session.push(a, &mut out).expect("push a"), 0);
        // The second half completes the slot → one packet.
        assert_eq!(session.push(c, &mut out).expect("push c"), 1);
        assert_eq!(out[..PACKET_BYTES], WANT);

        // The straddle: a full slot + 100 stray samples → one packet
        // (the completed slot), the remainder staged for the next.
        let mut pcm2 = [0i16; SLOT_SAMPLES + 100];
        pcm2[..SLOT_SAMPLES].copy_from_slice(&pcm);
        let mut out2 = [0u8; 2 * PACKET_BYTES];
        let n = session.push(&pcm2, &mut out2).expect("push straddle");
        assert_eq!(n, 1, "the straddle emits the completed slot only");
        assert_eq!(out2[..PACKET_BYTES], WANT);
        assert_eq!(session.packets(), 2);
    }

    /// An undersized output buffer is rejected (no panic).
    #[test]
    fn session_rejects_small_out() {
        let mut session = CodecSession::new();
        let pcm = [0i16; SLOT_SAMPLES];
        let mut out = [0u8; PACKET_BYTES - 1];
        assert!(session.push(&pcm, &mut out).is_err());
    }
}
