//! The operating-point cross-validation harness (the byte-exact
//! frontier's measurement vehicle).
//!
//! The front now runs the VERIFIED operating point (B=2 + the delta
//! path, point 33's phase-4 resolution). This harness drives the full
//! product chain — [`Op480Front`] → [`Op480Packetizer`] — over the
//! QEMU oracle's exact input shape with the EXTRACTED real B=2 tables
//! (`.scratch/tables/tables.txt`, gitignored; a fresh clone skips with
//! a notice), and reports where the emitted packet stream stands
//! against the vendor's COMP=480 OUT capture.
//!
//! # The input shape
//!
//! The QEMU oracle plants `word[j] = j · 0x6100` (S24-in-32) into the
//! ring; the pump (`ring[2i] << 6`, the stride-2 L channel) lands the
//! sample row `i · 0x308000` — exactly the ramp the R3Q-level witness
//! (`steady_op480_witness_real_tables`) feeds directly. So this harness
//! feeds `ring[k] = k · 0x6100` and the front's pump reproduces the
//! witness's input without any hand-tuning.
//!
//! # What it proves (and what remains)
//!
//! * The real B=2 tables flow through the PRODUCT chain end to end
//!   (the front builds the B=2 quantiser, the chain emits a
//!   non-degenerate, marker-terminated, deterministic packet).
//! * The code-matrix head is reported against the witness's vendor-
//!   verified `[0, 1×7]` code row.
//! * The packet is reported against the vendor OUT prefix
//!   (`90c88100 244992a4 …`, `.scratch/e2_5_comp480.log`). The FULL
//!   byte-exact payload remains gated on the commit-block `wb_src`
//!   staging (the front's write-back source is still the provisional
//!   fixed pattern) and the cross-frame carry — the focused-RE items
//!   tracked in the oracle ledger.
//!
//! # The pinned divergence (round 24's localisation)
//!
//! The packetiser encodes the code matrix at `C+0x60` (the pump dst,
//! OVERWRITTEN in place by the write-back). The vendor's `wr2pkt`
//! capture reads that row (`.scratch/op480_wr2pkt.log`'s `cm=`): the
//! operating point's code matrix is `[0x1 × 8]` for most drives (the
//! ramp input saturates the B=2 quantiser to a uniform code) and
//! `[0xc2 × 8]` for the `c21b4 = 9` drive (the code-to-symbol step,
//! `0xc2 = 0x308000 >> 14`). The mirror's write-back copies the
//! PROVISIONAL `wb_src` stand-in, so its code-matrix head is
//! `[0x11 × 8]` — the divergence is the `wb_src` staging, two distinct
//! gaps:
//!
//! * **(A) the commit-block staging**: the vendor stages the write-back
//!   source through the `0x2790`-stride slot pair (workbuf+0x10 /
//!   workbuf+0x27a0 — the cwbuf-head pairs); the mirror's
//!   `resolve_slot` does NOT model those regions ("no fixture
//!   exercises them"), so `wb_src` stays the stand-in.
//! * **(B) the quantiser state seed**: the vendor's code matrix
//!   (`[1 × 8]`) is the quantiser on the CARRIED state, while the R3Q
//!   witness's `[0, 1×7]` is on the fresh `(244, 8)` record seed
//!   (process.rs's own gap note). Aligning the carried state is the
//!   sibling item.
//!
//! Both are QEMU-capture RE items (the oracle runs on itx); neither
//! changes the structural contract this harness asserts.

#![allow(clippy::chunks_exact_to_as_chunks)]

use aptx_r3::{
    OP_CHUNK_TABLE_LEN, Op480FrameInputs, Op480Front, Op480Packetizer, QuantTables, SrcDesc,
};
use std::path::Path;

/// The capture's addresses (session480's mirrors).
const RING_BASE: i32 = 0x52000;
const ENC_BASE: i32 = 0x5E000;
const DATA_BASE: i32 = 0x473C0;
const DATA_X: i32 = 0xA38;
/// The QEMU ramp's ring-word stride (`word[j] = j · 0x6100`).
const RAMP: i32 = 0x6100;
/// 2 calls × 960 ring words per frame (the front's slot advance).
const RING_WORDS: usize = 3840;

/// The extraction's flat file (`name hexbytes` per line).
fn load_tables() -> Option<Vec<(String, Vec<u8>)>> {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let path = Path::new(manifest).join("../../.scratch/tables/tables.txt");
    let text = std::fs::read_to_string(path).ok()?;
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let name = it.next()?.to_string();
        let hex = it.next()?;
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        out.push((name, bytes));
    }
    Some(out)
}

fn find<'a>(tables: &'a [(String, Vec<u8>)], name: &str) -> &'a [u8] {
    tables
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, b)| b.as_slice())
        .unwrap_or_else(|| panic!("table {name} missing"))
}

/// The real B=2 tables (the operating point's uniform width).
fn b2_tables(tables: &[(String, Vec<u8>)]) -> (Vec<i32>, Vec<i16>, [u32; 32]) {
    let dq_raw = find(tables, "nu_dq2bit16");
    let dq: Vec<i32> = dq_raw
        .chunks_exact(4)
        .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let incr_raw = find(tables, "nu_q2incr16");
    let incr: Vec<i16> = incr_raw
        .chunks_exact(2)
        .map(|c| i16::from_le_bytes([c[0], c[1]]))
        .collect();
    let log_raw = find(tables, "nu_logTable");
    let log: [u32; 32] = log_raw
        .chunks_exact(4)
        .take(32)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect::<Vec<u32>>()
        .try_into()
        .unwrap();
    (dq, incr, log)
}

/// Run one frame of the product chain over the QEMU input; return the
/// packet bytes + the two code-matrix halves' heads.
fn run_one_frame(dq: &[i32], incr: &[i16], log: &[u32; 32]) -> (Vec<u8>, Vec<i32>, Vec<i32>) {
    let tables = QuantTables {
        dq,
        incr,
        log_table: log,
    };
    let mut front = Op480Front::new(tables).expect("the B=2 front builds");
    let mut pz = Op480Packetizer::new(ENC_BASE, DATA_BASE, DATA_X);

    let ring: Vec<i32> = (0..RING_WORDS as i32)
        .map(|k| k.wrapping_mul(RAMP))
        .collect();
    front.reset_cursor();
    front.run_frame(&ring, RING_BASE).expect("front frame");
    let mats = front.code_matrices();
    // Round 24: the full head window (48 words) — the vendor's row
    // (= codes2) diverges from codes1 at word 35; the pred-staged
    // second pass must flip it there too.
    let call1: Vec<i32> = mats.call1.iter().copied().take(48).collect();
    let call2: Vec<i32> = mats.call2.iter().copied().take(48).collect();

    let gates = [0x10i32, 0];
    let strats = [1u8, 0];
    let sym = [0u8, 0];
    let table = [0x10i32];
    let chunk_table = [(0i32, 1i32); OP_CHUNK_TABLE_LEN];
    let rec0 = [0i32; 53];
    let empty: &[i32] = &[];
    let recs: [&[i32]; 2] = [&rec0[..], empty];
    let inp = Op480FrameInputs {
        begain_desc: SrcDesc {
            base: ENC_BASE,
            read_off: 0,
            write_off: 0,
            x: 0x800,
        },
        sdesc_base: DATA_BASE,
        gate: 1,
        c29fc: 1,
        fts: [0x11, 0x10],
        type_byte: 0,
        h29c8: 0x1E0,
        fields: [0x11, 0x10],
        bands: 1,
        count: 480,
        stride: 1,
        codes: [mats.call1, mats.call2],
        gates: &gates,
        strats: &strats,
        sym: &sym,
        table: &table,
        recs: &recs,
        chunk_table: &chunk_table,
        m22d4: 0,
        m22d8: 0,
        cnts: [(0, 0), (0, 0)],
    };
    let run = pz.run_frame(&inp).expect("packetizer frame");
    let packet = pz.packet(run.packet_len).to_vec();
    (packet, call1, call2)
}

#[test]
fn op480_real_tables_crossval() {
    let Some(tables) = load_tables() else {
        eprintln!(
            "SKIP: .scratch/tables/tables.txt absent — run \
             tools/extract_tables/extract_tables.py <libaptXAdaptiveEnc3.so>"
        );
        return;
    };
    let (dq, incr, log) = b2_tables(&tables);

    // The front builds the B=2 quantiser from the real tables (the
    // operating point's uniform width) and the chain emits a packet.
    let (packet, call1, call2) = run_one_frame(&dq, &incr, &log);

    eprintln!("== op480 crossval (real B=2 tables, QEMU ramp input) ==");
    eprintln!("dq[0..3]      = {:?}", &dq[..dq.len().min(3)]);
    eprintln!("incr[0..3]    = {:?}", &incr[..incr.len().min(3)]);
    eprintln!("code call1 = {:?}", &call1[..call1.len().min(48)]);
    eprintln!("code call2 = {:?}", &call2[..call2.len().min(48)]);
    eprintln!("packet len    = {} bytes", packet.len());
    let head: String = packet.iter().take(32).map(|b| format!("{b:02x}")).collect();
    eprintln!("packet head   = {head}");
    eprintln!("vendor OUT    = 90c88100 244992a4 92244992 aaae2e49 (frame 3)");
    // Round 24: the code matrix IS codes2 now (the pred-staged second
    // pass). The match against the vendor's row (= codes2) runs through
    // word 35; the divergence at 36 traces to the vendor's pass-1
    // INTERNAL prediction (recon1_v[35] = the LO-level recon at
    // scale1[35] — the vendor's pass-1 residual is ~87-102M below the
    // raw ramp there; the mirror's coef=[0] predictor is a no-op).
    eprintln!("vendor codes2 = [0, 1x34, 0x2, -1, 0x9, ...] (row[0..48])");
    eprintln!("match window  = words [0..36); divergence: pass-1 internal pred");

    // The structural contract (the byte-exact payload is the gated
    // follow-up — the wb_src staging / cross-frame carry).
    assert!(packet.len() > 16, "the packet is non-degenerate");
    assert_eq!(packet[1], 0x81, "the WrPadding marker");
    assert_eq!(*packet.last().unwrap(), 0x80, "the cursor marker");

    // Determinism: a fresh chain reproduces the packet.
    let (packet2, _, _) = run_one_frame(&dq, &incr, &log);
    assert_eq!(packet, packet2, "deterministic across sessions");
}
