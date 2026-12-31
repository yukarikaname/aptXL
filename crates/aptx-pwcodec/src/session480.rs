//! The operating-point (COMP=480) codec session — the real-audio
//! product path over `aptx-r3`.
//!
//! [`CodecSession480`] chains the round-20/21 operating-point mirrors
//! into the product shape:
//!
//! ```text
//! push(pcm s16 stereo)  → the ring staging (1920 s16 = 960 stereo
//!                         frames = 20 ms per frame; the ring words
//!                         are the S24-in-32 containers, L at even
//!                         indices — the stride-2 pump source)
//!                       → front::Op480Front::run_frame  (two calls:
//!                         the FT 0x11 → 0x10 flip, the strategies
//!                         1/2 mirror, the N=480 write-backs)
//!                       → packetize::Op480Packetizer::run_frame
//!                         (Begain → drive#1 (WBA) → Wr2Pkt → park →
//!                          drive#2 (field write) → Wr2Pkt)
//!                       → the variable-length A2DP packet queue
//! ```
//!
//! # The caller-injected tables (the repo rule)
//!
//! The quantiser's `dq`/`incr`/`nu_logTable` arrays are caller-
//! injected — [`CodecSession480::new`] takes them; the vendor-exact
//! arrays are never committed. [`placeholder_tables`] provides the
//! algorithmic stand-in that exercises the chain end to end (the
//! byte-exact vendor alignment lands with the table extraction).
//!
//! # The wire shape (provisional)
//!
//! The packetizer's packets are the vendor-shaped payloads (the
//! header + the Rice/Golomb payload + the WrPadding markers) at the
//! operating point's lengths — NOT the degenerate 16-byte steady
//! packet. The A2DP transport framing (RTP headers, seqnums) stays
//! the C shim's boundary (the v1 header-less contract); the queue
//! emits each packet's bytes back to back.

use aptx_r3::{
    OP_CHUNK_TABLE_LEN, Op480FrameInputs, Op480Front, Op480Packetizer, QuantTables, SrcDesc,
};

/// The capture's ring base (the ENC_RING address).
pub const RING_BASE: i32 = 0x52000;
/// The capture's ENC_OUT base.
pub const ENC_BASE: i32 = 0x5E000;
/// The capture's composer data base.
pub const DATA_BASE: i32 = 0x473C0;
/// The composer handle's spare cell (the capture's 0xa38).
pub const DATA_X: i32 = 0xA38;
/// The stereo frames per operating-point frame (2 calls × 480).
pub const FRAMES_PER_FRAME: usize = 960;
/// The s16 samples (stereo-interleaved) per frame.
pub const SAMPLES_PER_FRAME: usize = FRAMES_PER_FRAME * 2;
/// The ring window's words (the staging span; 2 frames of slack).
pub const RING_WORDS: usize = SAMPLES_PER_FRAME * 2;
/// The largest packet the packetizer's enc slot can hold (the vendor
/// slot stride) — the queue's upper bound per packet.
pub const MAX_PACKET_BYTES: usize = 0x800;

/// A [`CodecSession480`] failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Session480Error {
    /// The output buffer is too small for the pending packets.
    OutTooSmall,
    /// The quantiser construction failed.
    Quant,
    /// The front failed.
    Front,
    /// The packetizer failed.
    Packetize,
}

impl core::fmt::Display for Session480Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OutTooSmall => write!(f, "the output buffer is too small"),
            Self::Quant => write!(f, "the quantiser construction failed"),
            Self::Front => write!(f, "the front failed"),
            Self::Packetize => write!(f, "the packetizer failed"),
        }
    }
}

impl std::error::Error for Session480Error {}

/// The operating-point codec session: PCM s16 in → real multi-band
/// A2DP packets out.
pub struct CodecSession480 {
    front: Op480Front<'static>,
    pz: Op480Packetizer,
    /// The ring staging (the S24-in-32 containers; L at even words).
    ring: Vec<i32>,
    /// The fill cursor (s16 samples) within the current frame.
    fill: usize,
    /// The emitted-packet queue (back-to-back packet bytes).
    queue: Vec<u8>,
    /// Packets emitted so far.
    packets: u64,
    // The route-invariant inputs (the operating point's captures).
    // Round 26c/26d: the PredictorInfo words are PER DRIVE (the
    // vendor's 0xb210 captures: drive#1 gates=[2,0] strats=2
    // w2324=[1,2]; drive#2 gates=[0x10,0] strats=7 w2324=[1,9]).
    gates: [[i32; 2]; 2],
    strats: [[u8; 2]; 2],
    w2324s: [[i32; 2]; 2],
    cnts: [(i32, i32); 2],
    sym: [u8; 2],
    table: [i32; 1],
    chunk_table: [(i32, i32); OP_CHUNK_TABLE_LEN],
    rec0: [i32; 53],
}

impl CodecSession480 {
    /// A fresh session with the caller-injected quantiser tables.
    ///
    /// The construction transient runs a ~1 MB stack frame (the
    /// Op480Front aggregate) — the session itself is heap-resident
    /// (the plugin backend boxes it), and the transient fits the
    /// PipeWire host's thread stacks; the heap-first refactor of the
    /// front's construction is a follow-up item.
    #[allow(clippy::large_unopt_stack_frames)]
    pub fn new(tables: QuantTables<'static>) -> Result<Self, Session480Error> {
        let front = Op480Front::new(tables).map_err(|_| Session480Error::Quant)?;
        Ok(Self {
            front,
            pz: Op480Packetizer::new(ENC_BASE, DATA_BASE, DATA_X),
            ring: vec![0i32; RING_WORDS],
            fill: 0,
            queue: Vec::new(),
            packets: 0,
            gates: [[2, 0], [0x10, 0]],
            strats: [[2, 0], [7, 0]],
            w2324s: [[1, 2], [1, 9]],
            cnts: [(9, 255), (9, 0)],
            sym: [0, 0],
            table: [0x10],
            chunk_table: [(0, 1); OP_CHUNK_TABLE_LEN],
            rec0: [0; 53],
        })
    }

    /// Feed PCM (stereo-interleaved s16); each completed frame (960
    /// stereo frames = 20 ms) runs the two-call chain and queues one
    /// packet. Returns the number of packets queued.
    pub fn push(&mut self, pcm: &[i16], _out: &mut [u8]) -> Result<usize, Session480Error> {
        let mut written = 0;
        let mut chunks = pcm;
        while !chunks.is_empty() {
            let take = chunks.len().min(SAMPLES_PER_FRAME - self.fill);
            for (i, s) in chunks[..take].iter().enumerate() {
                // The staging: s16 → the container word (the pump's
                // <<6 lands the S24 scale). The pcm is already
                // stereo-interleaved, so the ring mirror is direct:
                // L at even indices, R at odd (the stride-2 pump).
                let idx = self.fill + i;
                self.ring[idx] = *s as i32;
            }
            self.fill += take;
            chunks = &chunks[take..];
            if self.fill == SAMPLES_PER_FRAME {
                self.run_frame()?;
                written += 1;
                self.fill = 0;
                for w in self.ring.iter_mut() {
                    *w = 0;
                }
            }
        }
        Ok(written)
    }

    /// Run one completed frame: front → packetizer → the queue.
    fn run_frame(&mut self) -> Result<(), Session480Error> {
        // The session re-stages one frame window per frame (the ring
        // clears after each run), so the front's cursor restarts.
        self.front.reset_cursor();
        self.front
            .run_frame(&self.ring, RING_BASE)
            .map_err(|_| Session480Error::Front)?;
        let mats = self.front.code_matrices();
        let empty: &[i32] = &[];
        let recs: [&[i32]; 2] = [&self.rec0[..], empty];
        let inp = Op480FrameInputs {
            begain_desc: SrcDesc {
                base: ENC_BASE,
                read_off: 0,
                write_off: 0,
                x: 0x800,
            },
            sdesc_base: DATA_BASE,
            // The capture's values (point 32): gate=1 (the
            // bookkeeping path — the move is unconditional, the
            // payload lands in the enc slot either way) and c29fc=1
            // ALWAYS at the Wr2Pkt points (Process sets flag29fc
            // before them; the Begain-time f0=0 is the pre-Process
            // initial state, not a Wr2Pkt input).
            gate: 1,
            c29fc: 1,
            fts: [0x11, 0x10],
            type_byte: 0,
            h29c8: 0x1E0,
            // Round 26d: drive#1's WBA input = 0 (the oracle's split
            // packet at 0x73f4 makes the 0x73fc memw read the fresh
            // r0 = the stack — stack+0x22f4 reads zero on all six
            // captured WBA calls); drive#2's field-write input =
            // gates[0] = 0x10.
            fields: [0, 0x10],
            bands: 1,
            count: 480,
            stride: 1,
            codes: [mats.call1, mats.call2],
            gates: [&self.gates[0], &self.gates[1]],
            strats: [&self.strats[0], &self.strats[1]],
            w2324s: [&self.w2324s[0], &self.w2324s[1]],
            sym: &self.sym,
            table: &self.table,
            recs: &recs,
            chunk_table: &self.chunk_table,
            m22d4: 0,
            m22d8: 0,
            cnts: self.cnts,
        };
        let run = self
            .pz
            .run_frame(&inp)
            .map_err(|_| Session480Error::Packetize)?;
        self.queue.extend_from_slice(self.pz.packet(run.packet_len));
        // The provisional frame-boundary park — the vendor's
        // cross-frame rotation (the buffer-management/zero-fill path,
        // 0x7150) is not mirrored; the op-route Begain capture is the
        // follow-up (see Op480Packetizer::park_between_frames).
        self.pz.park_between_frames();
        self.packets += 1;
        Ok(())
    }

    /// The queued packet bytes (drains into `out`; returns the copied
    /// count). Packets emit back-to-back (the v1 header-less wire).
    pub fn drain(&mut self, out: &mut [u8]) -> usize {
        let take = out.len().min(self.queue.len());
        out[..take].copy_from_slice(&self.queue[..take]);
        self.queue.drain(..take);
        take
    }

    /// The queued bytes waiting.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Packets emitted so far.
    pub fn packets(&self) -> u64 {
        self.packets
    }

    /// Frames run through the front.
    pub fn frames(&self) -> u32 {
        self.front.frames()
    }
}

/// The algorithmic placeholder tables (the repo rule: the vendor-exact
/// arrays are caller-injected, never committed). The odd-level `dq`
/// ramp + the unit increments + the flat log table exercise the chain
/// end to end; the byte-exact vendor alignment lands with the table
/// extraction.
pub fn placeholder_tables() -> QuantTables<'static> {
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
    QuantTables {
        dq: &DQ,
        incr: &INCR,
        log_table: &LOG,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ramp PCM (the operating point's S24 ramp shape at the s16
    /// staging scale).
    fn frame_pcm(out: &mut [i16]) {
        for (i, s) in out.iter_mut().enumerate() {
            *s = ((i as i32 % 97) * 331) as i16;
        }
    }

    /// The full product chain: PCM → two-call front → packetizer →
    /// a real multi-band packet (non-degenerate, marker-terminated),
    /// deterministic across sessions.
    #[test]
    fn session480_emits_real_packets() {
        let mut session = CodecSession480::new(placeholder_tables()).expect("session");
        let mut pcm = [0i16; SAMPLES_PER_FRAME];
        frame_pcm(&mut pcm);
        let mut out = [0u8; MAX_PACKET_BYTES];

        let n = session.push(&pcm, &mut out).expect("push");
        assert_eq!(n, 1);
        assert_eq!(session.packets(), 1);
        assert!(session.queued() > 16, "the packet is non-degenerate");
        let len = session.drain(&mut out);
        assert_eq!(len, session.queued() + len);
        assert!(len > 16);
        assert_eq!(out[1], 0x81, "the WrPadding marker");
        assert_eq!(out[len - 1], 0x80, "the cursor marker");

        // Determinism: a fresh session reproduces the packet.
        let mut s2 = CodecSession480::new(placeholder_tables()).expect("session 2");
        let mut pcm2 = [0i16; SAMPLES_PER_FRAME];
        frame_pcm(&mut pcm2);
        let mut out2 = [0u8; MAX_PACKET_BYTES];
        s2.push(&pcm2, &mut out2).expect("push 2");
        let len2 = s2.drain(&mut out2);
        assert_eq!(len2, len);
        assert_eq!(&out2[..len2], &out[..len]);
    }

    /// Partial pushes stage; the packet emits only at the frame
    /// boundary (960 stereo frames).
    #[test]
    fn session480_partial_staging() {
        let mut session = CodecSession480::new(placeholder_tables()).expect("session");
        let mut pcm = [0i16; SAMPLES_PER_FRAME + 100];
        frame_pcm(&mut pcm);
        let (a, b) = pcm.split_at(1000);
        let (c, _d) = b.split_at(1000);
        let mut out = [0u8; MAX_PACKET_BYTES];

        assert_eq!(session.push(a, &mut out).expect("a"), 0);
        assert_eq!(session.push(c, &mut out).expect("c"), 1);
        assert!(session.queued() > 16);
        assert_eq!(session.packets(), 1);
    }

    /// Two consecutive frames emit two packets back-to-back.
    #[test]
    fn session480_two_frames() {
        let mut session = CodecSession480::new(placeholder_tables()).expect("session");
        let mut pcm = [0i16; SAMPLES_PER_FRAME * 2];
        frame_pcm(&mut pcm);
        let mut out = [0u8; 2 * MAX_PACKET_BYTES];
        let n = session.push(&pcm, &mut out).expect("push");
        assert_eq!(n, 2);
        assert_eq!(session.frames(), 2);
        let len = session.drain(&mut out);
        assert!(len > 32, "two packets queued: {len}");
    }
}
