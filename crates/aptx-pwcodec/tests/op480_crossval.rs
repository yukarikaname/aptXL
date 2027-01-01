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
fn run_one_frame(
    dq: &[i32],
    incr: &[i16],
    log: &[u32; 32],
) -> (Vec<u8>, Vec<i32>, Vec<i32>, Vec<i32>) {
    let tables = QuantTables {
        dq,
        incr,
        log_table: log,
    };
    let mut front = Op480Front::new(tables).expect("the B=2 front builds");
    let mut pz = Op480Packetizer::new(ENC_BASE, DATA_BASE, DATA_X);

    // The probe's ring fixture (round 25, decoded from c4_probe's
    // pcm_q generation): each frame's slot is 480 ramp words
    // (word[j] = j·0x6100, r6 reset per slot) and the cursor advances
    // 480 words per frame — while the pump reads 960 words (the
    // stride-2 S24 L-channel read). At frame-0 encode time the NEXT
    // slot is not yet written, so the pump's samples 240..479 read
    // ZEROS: the vendor's captured row = fb(ramp[0..240) ++ 0×240),
    // 480/480 verified against the capture. A continuous ramp ring
    // diverges at word 240 (the old fixture's artifact).
    let ring: Vec<i32> = (0..RING_WORDS as i32)
        .map(|k| if k < 480 { k.wrapping_mul(RAMP) } else { 0 })
        .collect();
    front.reset_cursor();
    front.run_frame(&ring, RING_BASE).expect("front frame");
    let mats = front.code_matrices();
    // Round 26: call1 = the shifted cm (drive#1 source), call2 = the
    // TRUK fill (drive#2 source); `raw` = the codes2 window (the row
    // semantics — the FULL-ROW target).
    let call1: Vec<i32> = mats.call1.to_vec();
    let call2: Vec<i32> = mats.call2.to_vec();
    let raw: Vec<i32> = front.code_window().to_vec();

    // Round 26c/26d: the per-drive PredictorInfo + WBA/field inputs
    // from the vendor captures at 0xb210 (drive#1: gates=[2,0]
    // strats=2 w2324=[1,2] cnt=9 w22dc=0xff; drive#2: gates=[0x10,0]
    // strats=7 w2324=[1,9] cnt=9 w22dc=0). predictor_info then emits
    // the vendor's 7-bit "0100010" (drive#1) / 6-bit "010000"
    // (drive#2) pred header.
    let gates = [[2i32, 0], [0x10, 0]];
    let strats = [[2u8, 0], [7, 0]];
    let w2324s = [[1i32, 2], [1, 9]];
    // The WBA encode input (drive#1) / the field-write input
    // (drive#2) — the vendor's [C+0x22f4] word AT THE CONSUMING
    // MOMENT: drive#2 reads gates[0] = 0x10 directly (b420), but
    // drive#1's WBA reads the input through the 0x73fc packet the
    // oracle's bit-15 flip at 0x73f4 split — the memw lands on the
    // FRESH r0 = r29 (the stack), and stack+0x22f4 reads ZERO (the
    // 0x7400 capture: r1=0 on all six WBA calls). encode(0,2,1) =
    // (1,1)+(0,3) = "1000" — the four WBA bits the frame-0 stream
    // carries (data[0] = c8 = carry 1100 + "1000", the 0xb458 acc
    // fresh-state confirms the 4-bit width).
    let fields = [0i32, 0x10];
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
        fields,
        bands: 1,
        count: 480,
        stride: 1,
        codes: [mats.call1, mats.call2],
        gates: [&gates[0], &gates[1]],
        strats: [&strats[0], &strats[1]],
        w2324s: [&w2324s[0], &w2324s[1]],
        sym: &sym,
        table: &table,
        recs: &recs,
        chunk_table: &chunk_table,
        m22d4: 0,
        m22d8: 0,
        cnts: [(9, 255), (9, 0)],
    };
    let run = pz.run_frame(&inp).expect("packetizer frame");
    // Round 26: the mirror's per-block Rice k — compared against the
    // vendor's EntropySearch buffer (the QEMU kbuf capture at the
    // GRiceWrite entry) to resolve the Rice window [10-13].
    eprintln!(
        "drive#1 k: max_k={} out8={} out4={} blocks={} k_bytes={:?}",
        run.d1.search.max_k,
        run.d1.search.out8,
        run.d1.search.out4,
        run.d1.search.blocks,
        run.d1.k_bytes
    );
    // The vendor's kbuf capture: drive#1 out8=1061, drive#2 out8=3064
    // (`.scratch/op480_kbuf.log` hits #1/#2).
    eprintln!(
        "drive#2 k: max_k={} out8={} out4={} blocks={} k_bytes={:?}",
        run.d2.search.max_k,
        run.d2.search.out8,
        run.d2.search.out4,
        run.d2.search.blocks,
        run.d2.k_bytes
    );
    // Round 26: the vendor's kbuf capture (hit #2, ft=0x10 = the
    // drive#2 feed, `.scratch/op480_kbuf.log`): k = [8,8,8,7,0×4] —
    // the TRUK fill's blocks (194×228 → k=8; the 0xffff4ae2 word
    // folds to 46365 → block 3 k=7). Wiring the drive#2 source to the
    // fill MUST reproduce it — the verification of the feed.
    let vendor_k2 = [8u8, 8, 8, 7, 0, 0, 0, 0];
    assert_eq!(
        run.d2.k_bytes[..8],
        vendor_k2,
        "drive#2 k vs the vendor kbuf capture (TRUK fill feed)"
    );
    // Round 26c forensics: the preamble write counts + the data buffer
    // (the bitstream the drives write) — mapping the window [10-13].
    eprintln!(
        "pred_writes: d1={} d2={}  chunk: d1={:?} d2={:?}",
        run.d1.pred_writes, run.d2.pred_writes, run.d1.chunk, run.d2.chunk
    );
    eprintln!("data[0:24] = {:02x?}", &pz.data[..24]);
    eprintln!("d1 pred_ops = {:?}", run.d1.pred_ops_dbg);
    eprintln!("d1 gw_ops   = {:?}", &run.d1.gw_ops_dbg[..128]);
    eprintln!("d2 pred_ops = {:?}", run.d2.pred_ops_dbg);
    // Round 26c: the mid-frame snapshots — the packed stream as drive#1
    // wrote it + what Wr2Pkt#1 moved.
    eprintln!("begain carry = {:?}", run.carry);
    eprintln!("dbg d1 data[0:16]  = {:02x?}", &pz.dbg_d1_data[..16]);
    eprintln!(
        "dbg d1 composer: acc={:#04x} bitpos={} write={}",
        pz.dbg_d1_acc, pz.dbg_d1_bitpos, pz.dbg_d1_write
    );
    eprintln!("dbg w1 enc[0:16]   = {:02x?}", &pz.dbg_w1_enc[..16]);
    eprintln!("dbg w1 write_off   = {}", pz.dbg_w1_write_off);
    let packet = pz.packet(run.packet_len).to_vec();
    (packet, call1, call2, raw)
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
    let (packet, call1, call2, raw) = run_one_frame(&dq, &incr, &log);

    eprintln!("== op480 crossval (real B=2 tables, QEMU ramp input) ==");
    eprintln!("dq[0..3]      = {:?}", &dq[..dq.len().min(3)]);
    eprintln!("incr[0..3]    = {:?}", &incr[..incr.len().min(3)]);
    eprintln!("cm (drive#1 src) = {:?}", &call1[..call1.len().min(48)]);
    eprintln!(
        "truk fill (drive#2 src) = {:?}",
        &call2[..call2.len().min(12)]
    );
    eprintln!("codes2 (row) = {:?}", &raw[..raw.len().min(48)]);
    eprintln!("packet len    = {} bytes", packet.len());
    let head: String = packet.iter().take(32).map(|b| format!("{b:02x}")).collect();
    eprintln!("packet head   = {head}");
    // Round 26: the FULL packet (the vendor's frame-0 payload = 136
    // bytes — .scratch/f0_encout_wide.log hit #2 — the length gap is
    // the drive-source/padding frontier).
    let full: String = packet.iter().map(|b| format!("{b:02x}")).collect();
    eprintln!("packet full   = {full}");
    eprintln!("vendor OUT    = 90c88100 244992a4 92244992 aaae2e49 (frame 3)");

    // Round 25: the integrator staging (the decoded pred feedback
    // loop) — the FULL codes2 vs the vendor's row capture
    // (.scratch/op480_wide.log hit #1, wsA+0x1030 = 500 words), plus
    // the cm 12-shift cross-check (the capture's drive line: the
    // vendor's cm = row[12..491], 480/480 vs the capture itself).
    let manifest = env!("CARGO_MANIFEST_DIR");
    if let Ok(wide) =
        std::fs::read_to_string(Path::new(manifest).join("../../.scratch/op480_wide.log"))
    {
        let hit = wide.split("== hit #").nth(1).unwrap_or("");
        let parse_row = |line: &str, prefix: &str| -> Vec<i32> {
            line.lines()
                .find(|l| l.trim().starts_with(prefix))
                .map(|l| {
                    l.trim()
                        .split_once(':')
                        .map(|(_, h)| {
                            h.split_whitespace()
                                .filter_map(|w| u32::from_str_radix(w, 16).ok())
                                .take(480)
                                .map(|w| w as i32)
                                .collect()
                        })
                        .unwrap_or_default()
                })
                .unwrap_or_default()
        };
        let vrow = parse_row(hit, "wsA+0x1030:");
        if vrow.len() == 480 {
            let mism: Vec<usize> = (0..480).filter(|&i| raw[i] != vrow[i]).collect();
            eprintln!(
                "FULL-ROW codes2 vs vendor row: {} mismatches{}",
                mism.len(),
                if mism.is_empty() {
                    " (480/480)".to_string()
                } else {
                    format!(" first at {mism:?}")
                }
            );
        }
        // The cm 12-shift: the vendor's drive source = codes2[12..491]
        // ++ 12 zeros — cross-checked against the capture's own cm.
        if let Some(dl) = hit.lines().find(|l| l.contains("cm=")) {
            let vcm: Vec<i32> = dl
                .split_once("cm=")
                .map(|(_, h)| {
                    h.split_whitespace()
                        .filter_map(|w| u32::from_str_radix(w, 16).ok())
                        .take(480)
                        .map(|w| w as i32)
                        .collect()
                })
                .unwrap_or_default();
            if vcm.len() == 480 {
                // Round 26: call1 IS the shifted matrix now — the
                // vendor's cm compares against it directly.
                let smism: Vec<usize> = (0..480).filter(|&j| vcm[j] != call1[j]).collect();
                eprintln!(
                    "FULL-CM  cm vs drive#1 source (shifted): {} mismatches{}",
                    smism.len(),
                    if smism.is_empty() {
                        " (480/480)".to_string()
                    } else {
                        format!(" first at {smism:?}")
                    }
                );
            }
        }
    }

    // The structural contract (the byte-exact payload is the gated
    // follow-up — the wb_src staging / cross-frame carry).
    assert!(packet.len() > 16, "the packet is non-degenerate");
    assert_eq!(packet[1], 0x81, "the WrPadding marker");
    assert_eq!(*packet.last().unwrap(), 0x80, "the cursor marker");

    // Determinism: a fresh chain reproduces the packet.
    let (packet2, _, _, _) = run_one_frame(&dq, &incr, &log);
    assert_eq!(packet, packet2, "deterministic across sessions");
}

/// Round 26f: the cross-frame harness — FOUR frames over one
/// persistent front+packetizer (the frame-0-only `run_one_frame`
/// resets the front per call). The per-frame vendor inputs come from
/// the 0x6f30/0xb458/0xb210 capture (`.scratch/op480_frames.log`):
///
/// * d1 begain carry: f0/f3 = 4 bits "1100" (data[0] = c8), f1/f2 =
///   6 bits "111100" (data[0] = f2) — the mirror's framer_begain
///   computes the carry from the evolving framer state; the harness
///   REPORTS it for comparison.
/// * w22dc: d1 = [255, 0, 0, 0] (the pred tail T1/T3 — f0 d1 emits
///   the 7-bit "0100010", the rest the 6-bit "010000"); d2 = all 0.
///   c21b4 walks 9→4 across the run but never reaches the op stream
///   (strats 2/7 skip the record loop).
/// * gates/strats/w2324s per drive (the 26c captures).
#[test]
fn op480_multiframe_0_3() {
    let Some(tables) = load_tables() else {
        eprintln!("SKIP: .scratch/tables/tables.txt missing");
        return;
    };
    let (dq, incr, log) = b2_tables(&tables);
    let mut front = Op480Front::new(QuantTables {
        dq: &dq,
        incr: &incr,
        log_table: &log,
    })
    .expect("front");
    let mut pz = Op480Packetizer::new(ENC_BASE, DATA_BASE, DATA_X);

    // The cursor advances 2×960 = 1920 words per frame — four frames
    // need 7680 ring words (the frame-0 fixture's 3840 covers two).
    // EXPERIMENT-26h (ledger cont.2/7): the vendor-faithful slot1920
    // fixture — the oracle plants a 480-word ramp in EACH frame's slot
    // (c4_probe pcm_q), and the R3Q captures show the vendor's f1-f3
    // sample rows are RAMP-based (the cm= C+0x60 head is the ramp at
    // every frame). The stride-2 pump reads 240 ramp + 240 zeros per
    // call-0. The old fixture (ramp only in words 0..480) fed f1+ ZERO
    // samples — the wrong input; the alternating-family f1 row was
    // this artifact, not the carried-state effect.
    const MF_RING: usize = 7680;
    let ring: Vec<i32> = (0..MF_RING as i32)
        .map(|k| {
            let slot = k.rem_euclid(1920);
            if slot < 480 {
                slot.wrapping_mul(RAMP)
            } else {
                0
            }
        })
        .collect();
    front.reset_cursor();

    let w22dc_d1 = [255i32, 0, 0, 0];
    let gates1 = [2i32, 0];
    let gates2 = [0x10i32, 0];
    let strats1 = [2u8];
    let strats2 = [7u8];
    let w2324_1 = [1i32, 2];
    let w2324_2 = [1i32, 9];
    let chunk_table = [(0i32, 1i32); OP_CHUNK_TABLE_LEN];
    let sym = [0u8, 0];
    let table = [0x10i32];
    let rec0 = [0i32; 53];
    let empty: &[i32] = &[];
    let recs: [&[i32]; 2] = [&rec0[..], empty];

    for (f, w22dc) in (0..4usize).zip(w22dc_d1) {
        front.run_frame(&ring, RING_BASE).expect("front frame");
        let mats = front.code_matrices();
        let raw = front.code_window().to_vec();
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
            fields: [0, 0x10],
            bands: 1,
            count: 480,
            stride: 1,
            codes: [mats.call1, mats.call2],
            gates: [&gates1, &gates2],
            strats: [&strats1, &strats2],
            w2324s: [&w2324_1, &w2324_2],
            sym: &sym,
            table: &table,
            recs: &recs,
            chunk_table: &chunk_table,
            m22d4: 0,
            m22d8: 0,
            cnts: [(9, w22dc), (9, 0)],
        };
        let run = pz.run_frame(&inp).expect("packetizer frame");
        eprintln!("== frame {f}");
        eprintln!("   begain carry = {:?}", run.carry);
        eprintln!("   d1 data[0:16] = {:02x?}", &pz.dbg_d1_data[..16]);
        eprintln!(
            "   d1 composer: acc={:#04x} bitpos={}",
            pz.dbg_d1_acc, pz.dbg_d1_bitpos
        );
        eprintln!("   codes2[0:48]  = {:?}", &raw[..48.min(raw.len())]);
        eprintln!(
            "   call1[0:40]   = {:?}",
            &mats.call1[..40.min(mats.call1.len())]
        );
        eprintln!("   w1 enc[0:16]  = {:02x?}", &pz.dbg_w1_enc[..16]);
        eprintln!("   post data[0:16] = {:02x?}", &pz.data[..16]);
        eprintln!(
            "   pred_writes: d1={} d2={}  k: d1 max_k={} d2 max_k={}",
            run.d1.pred_writes, run.d2.pred_writes, run.d1.search.max_k, run.d2.search.max_k
        );
        let packet = pz.packet(run.packet_len).to_vec();
        eprintln!(
            "   packet len={} head={:02x?} tail={:02x?}",
            packet.len(),
            &packet[..16.min(packet.len())],
            &packet[packet.len().saturating_sub(8)..]
        );
        pz.park_between_frames();
    }
}
