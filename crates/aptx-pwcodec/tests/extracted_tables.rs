//! The gated validation of the extracted vendor tables (point 33).
//!
//! `tools/extract_tables/extract_tables.py` pulls the R3 quantiser's
//! tables out of the vendor `.so` (the `.rodata` symbols
//! `nu_dq{B}bit16` / `nu_q{B}incr16` / `nu_logTable`) into the
//! gitignored `.scratch/tables/tables.txt`. The repo rule keeps the
//! tables out of the commit; this test is GATED on the extraction's
//! presence — a fresh clone skips it with a notice.
//!
//! What it proves (the milestone's contract, re-asserted on the Rust
//! side):
//!
//! * `nu_dq{B}bit16` reinterpreted as i32-LE pairs is the quantiser's
//!   decision-level array — monotone, `dq[0] == -dq[1]`,
//!   `2^(B-1)+1` entries (B=2..9);
//! * `nu_q{B}incr16` are the signed-i16 delta-log increments
//!   (leading 0, matching entry count);
//! * `nu_logTable` is 32 u32 Q22 entries (seeded `1 << 22`);
//! * the assembled [`QuantTables`] builds the B=9 quantiser and its
//!   `run` consumes residuals without panic (the byte-exact code
//!   alignment is the witness upgrade's item — the tables land there).

// The constant-size `chunks_exact` pattern (the byte→i32/i16 views)
// is the deliberate shape here; `as_chunks` needs a newer std than
// the workspace targets.
#![allow(clippy::chunks_exact_to_as_chunks)]

use aptx_r3::{QuantState, QuantTables, R3Quantizer};
use std::path::Path;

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

#[test]
fn extracted_tables_build_the_b9_quantiser() {
    let Some(tables) = load_tables() else {
        eprintln!(
            "SKIP: .scratch/tables/tables.txt absent — run \
             tools/extract_tables/extract_tables.py <libaptXAdaptiveEnc3.so>"
        );
        return;
    };

    // The format contract, re-asserted on the Rust side (B=2..9).
    for b in 2..=9u32 {
        let dq_name = format!("nu_dq{b}bit16");
        let dq_raw = find(&tables, &dq_name);
        let n = dq_raw.len() / 4;
        let dq: Vec<i32> = dq_raw
            .chunks_exact(4)
            .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(n as u32, 2u32.pow(b - 1) + 1, "{dq_name} count");
        assert_eq!(dq[0], -dq[1], "{dq_name} dq[0] == -dq[1]");
        assert!(
            dq.windows(2).all(|w| w[0] <= w[1]),
            "{dq_name} monotone (i32 pair view)"
        );

        let incr_name = format!("nu_q{b}incr16");
        let incr_raw = find(&tables, &incr_name);
        let incr: Vec<i16> = incr_raw
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(incr.len() as u32, 2u32.pow(b - 1) + 1, "{incr_name} count");
        assert_eq!(incr[0], 0, "{incr_name} leading zero");
    }

    // The log table: 32 u32, Q22-seeded.
    let log_raw = find(&tables, "nu_logTable");
    let log: [u32; 32] = log_raw
        .chunks_exact(4)
        .take(32)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect::<Vec<u32>>()
        .try_into()
        .unwrap();
    assert_eq!(log[0], 1 << 22, "nu_logTable Q22 seed");

    // The B=9 assembly (the operating point's bit width) + the smoke.
    let dq_raw = find(&tables, "nu_dq9bit16");
    let dq: Vec<i32> = dq_raw
        .chunks_exact(4)
        .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let incr_raw = find(&tables, "nu_q9incr16");
    let incr: Vec<i16> = incr_raw
        .chunks_exact(2)
        .map(|c| i16::from_le_bytes([c[0], c[1]]))
        .collect();
    let quant = R3Quantizer::new(
        QuantTables {
            dq: &dq,
            incr: &incr,
            log_table: &log,
        },
        9,
    )
    .expect("the B=9 quantiser builds from the extracted tables");
    assert_eq!(quant.bits(), 9);

    // The run smoke: residuals sweep the decision range; the quantiser
    // consumes them and returns codes without panic (the byte-exact
    // alignment against the vendor witness is the follow-up).
    let mut state = QuantState { l: 0, scale: 0 };
    for k in -8i32..8 {
        let mut residual = k * 4096;
        let _code = quant.run(&mut state, &mut residual);
    }
}
