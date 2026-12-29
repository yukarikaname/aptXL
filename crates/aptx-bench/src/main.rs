//! aptx-r3 encoder benchmark harness (dev tool — not shipped).
//!
//! Measures the true-seed drive path (the vendor-verified caseG3 shape):
//!   build      — per-iteration input assembly cost (buffers + QuantBufs)
//!   process    — compressor_process alone (minimal reset, stability-checked)
//!   total      — build + process together
//!   gw         — grice_c10_drive alone (GW stage share)
//!   scale      — the same at growing N (quantize/pipeline scaling)
//!
//! Usage: cargo run --release -p aptx-bench [mode]
use std::hint::black_box;
use std::time::{Duration, Instant};

use aptx_r3::{
    BitBuffer, GriceC10DriveInputs, GriceWriteInputs, PredInfoInputs, PredInfoOp, ProcessInputs,
    QuantBufs, REC_WORDS, RiceWrite, SrcDesc, compressor_process,
};

const BASE: i32 = 0x1F000;
const PREFILL: i32 = 0x5a5a_5a5a;

/// The true-seed predictor record (read-only input; static so the
/// `recs` array inside mk_inputs! outlives the ProcessInputs borrow).
const fn mk_rec0() -> [i32; REC_WORDS] {
    let mut a = [0i32; REC_WORDS];
    a[36] = 1;
    a[40] = 0x12;
    a[41] = 0x12;
    a
}
static REC0: [i32; REC_WORDS] = mk_rec0();
const fn rec0_ref() -> &'static [i32; REC_WORDS] {
    &REC0
}
/// `recs` as a static — ProcessInputs holds `&recs`, so the array itself
/// must outlive the macro block.
static RECS: [&[i32]; 2] = [rec0_ref(), &[]];

struct Bufs {
    folded: [i32; 512],
    sums: [u64; 64],
    k_bytes: [u8; 16],
    buf_a: [u8; 1024],
    pred_ops: [PredInfoOp; 512],
    gw_ops: [RiceWrite; 512],
    gw_k: [u8; 16],
    strats: [u8; 2],
    reset_words: [i32; 8],
    reset_bytes: [u8; 4],
    records: [i32; 2 * REC_WORDS],
    cwbuf: [i32; 40],
    skip_clear: [i32; 24],
    w2324: [i32; 2],
    chunk_table: [(i32, i32); 49],
}

impl Bufs {
    fn fresh() -> Self {
        Bufs {
            folded: [0; 512],
            sums: [0; 64],
            k_bytes: [0; 16],
            buf_a: [0; 1024],
            pred_ops: [PredInfoOp::BitWr { value: 0, width: 0 }; 512],
            gw_ops: [RiceWrite { value: 0, width: 0 }; 512],
            gw_k: [0; 16],
            strats: [0; 2],
            reset_words: [PREFILL; 8],
            reset_bytes: [0x5a; 4],
            records: [PREFILL; 2 * REC_WORDS],
            cwbuf: [0; 40],
            skip_clear: [PREFILL; 24],
            w2324: [PREFILL; 2],
            chunk_table: [(0, 1); 49],
        }
    }
}

/// Everything compressor_process needs, assembled the way the
/// vendor-verified true-seed test does (process.rs threading_true_seed_payload).
struct Ctx {
    b: Bufs,
    qb: QuantBufs,
    handle_a: BitBuffer,
    src: [i32; 256],
    codew: [i32; 256],
    gates: [i32; 2],
    table: [i32; 1],
    sym: [u8; 2],
    kb: [u8; 4],
    n: i32,
}

impl Ctx {
    fn fresh(n: i32) -> Self {
        let mut ctx = Ctx {
            b: Bufs::fresh(),
            qb: QuantBufs::fresh(),
            handle_a: BitBuffer::set_buf(&SrcDesc {
                base: BASE,
                read_off: 1,
                write_off: 1,
                x: 0xA40,
            }),
            src: [0; 256],
            codew: [0; 256],
            gates: [0x10, 0],
            table: [0x10],
            sym: [0, 0],
            kb: [2, 0, 0, 0],
            n,
        };
        ctx.handle_a.acc = 0x4;
        ctx.handle_a.bitpos = 2;
        ctx.b.reset_words[0] = 0x10;
        for x in ctx.b.reset_bytes.iter_mut() {
            *x = 0;
        }
        ctx.src[0] = 0x10;
        ctx.codew[0] = 0x10;
        ctx.qb.tmpl[0x24..0x28].copy_from_slice(&0x10i32.to_le_bytes());
        ctx
    }

    /// Minimal per-iteration reset for the process-only loop: the fields
    /// compressor_process + drive mutate between calls.
    fn reset_min(&mut self) {
        self.handle_a.acc = 0x4;
        self.handle_a.bitpos = 2;
        self.handle_a.write = BASE + 1;
        self.qb.op_count = 0;
        self.qb.wb_toggle = 0;
    }
}

/// Assemble ProcessInputs inline (the `recs` array borrows `rec0`, so the
/// struct must be built at the call site, not returned from a method).
macro_rules! mk_inputs {
    ($ctx:expr) => {{
        let ctx: &mut Ctx = $ctx;
        let n = ctx.n;
        ProcessInputs {
            pend: n,
            consumed: 0,
            mask: -n,
            d29dc: 0,
            d29e0: 0,
            ft: 0x10,
            huff_gate: 0,
            d21cc: 0,
            d21dc: 0,
            d21d0: 0,
            d21b0: 0,
            d22d8: 5,
            d22d4: 5,
            d22dc: 0,
            flag29fc: 0,
            run_drive: true,
            n_bands: 1,
            comp0xc: 0x40,
            comp0: 1,
            reset_words: &mut ctx.b.reset_words,
            reset_bytes: &mut ctx.b.reset_bytes,
            quant: Some(ctx.qb.refs()),
            records: &mut ctx.b.records,
            cwbuf: &mut ctx.b.cwbuf,
            skip_clear: &mut ctx.b.skip_clear,
            w2324: &mut ctx.b.w2324,
            drive: GriceC10DriveInputs {
                ft: 0x10,
                field: 0x10,
                bands: 1,
                count: n,
                stride: 1,
                src: &ctx.src,
                folded: &mut ctx.b.folded,
                sums: &mut ctx.b.sums,
                k_bytes: &mut ctx.b.k_bytes,
                handle_a: &mut ctx.handle_a,
                buf_a: &mut ctx.b.buf_a,
                chunk_table: &ctx.b.chunk_table,
                pred: PredInfoInputs {
                    n_bands: 1,
                    cnt_21b4: n,
                    m22d4: 5,
                    m22d8: 5,
                    w22dc: 0,
                    gates: &ctx.gates,
                    strats: &ctx.b.strats,
                    w2324: &[],
                    recs: &RECS,
                },
                pred_ops: &mut ctx.b.pred_ops,
                gw: GriceWriteInputs {
                    comp0: 1,
                    nsym: 1,
                    count: n,
                    code: &ctx.codew,
                    symbol_bytes: &ctx.sym,
                    table: &ctx.table,
                    len_width: 2,
                    k_bytes: &ctx.kb,
                },
                gw_ops: &mut ctx.b.gw_ops,
                gw_k: &mut ctx.b.gw_k,
                acc: 0x40,
                sample_cnt: 0x8,
            },
        }
    }};
}

fn run_process(ctx: &mut Ctx) -> aptx_r3::ProcessReport {
    let mut inp = mk_inputs!(ctx);
    compressor_process(&mut inp).expect("process ok")
}

fn timeit(name: &str, mut f: impl FnMut()) {
    let t0 = Instant::now();
    let mut i = 0u64;
    while t0.elapsed() < Duration::from_millis(700) || i < 1000 {
        f();
        i += 1;
        if i > 50_000_000 {
            break;
        }
    }
    let el = t0.elapsed().as_nanos() as f64 / i as f64;
    println!("{name:<12} {el:>10.1} ns/op   ({i} iters)");
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    println!("aptx-r3 bench (true-seed caseG3 shape, n=8)");

    if mode == "all" || mode == "build" {
        timeit("build", || {
            let ctx = Ctx::fresh(8);
            black_box(&ctx);
        });
    }
    if mode == "all" || mode == "process" {
        let mut ctx = Ctx::fresh(8);
        // stability check: the minimal reset must keep the drive identical
        let rep0 = run_process(&mut ctx);
        let b0 = ctx.b.buf_a[..12].to_vec();
        ctx.reset_min();
        let rep1 = run_process(&mut ctx);
        assert_eq!(ctx.b.buf_a[..12], b0[..], "reset_min drifted!");
        assert_eq!(rep0.drive.u4, rep1.drive.u4, "drive drifted!");
        timeit("process", || {
            ctx.reset_min();
            let r = run_process(&mut ctx);
            black_box(&r);
        });
    }
    if mode == "all" || mode == "total" {
        timeit("total", || {
            let mut ctx = Ctx::fresh(8);
            let r = run_process(&mut ctx);
            black_box(&r);
        });
    }
    if mode == "all" || mode == "gw" {
        let mut ctx = Ctx::fresh(8);
        timeit("gw-only", || {
            let mut inp = mk_inputs!(&mut ctx);
            let r = aptx_r3::grice_c10_drive(&mut inp.drive).expect("gw ok");
            black_box(&r);
        });
    }
    if mode == "all" || mode == "simd" {
        // The aptx-simd kernels at the vendor's 64-block maximum (1024
        // codes) — the grice front-end shape they target.
        use aptx_simd::{block_sums_u64, block_sums_u64_scalar, fold_i32, fold_i32_scalar};
        let codes: Vec<i32> = (0..1024i32)
            .map(|i| (i.wrapping_mul(1103515245) ^ (i * 7)) % 4096 - 2048)
            .collect();
        let mut fold_buf = codes.clone();
        let mut fold_ref = codes.clone();
        fold_i32(&mut fold_buf);
        fold_i32_scalar(&mut fold_ref);
        assert_eq!(fold_buf, fold_ref, "simd fold drifted");
        timeit("fold-1024", || {
            fold_i32(&mut fold_buf);
            black_box(&fold_buf);
        });
        timeit("fold-scalar", || {
            fold_i32_scalar(&mut fold_ref);
            black_box(&fold_ref);
        });
        let wide: Vec<u32> = fold_buf.iter().map(|&v| v as u32).collect();
        let mut sums = [0u64; 64];
        let mut sums_ref = [0u64; 64];
        assert_eq!(block_sums_u64(&wide, &mut sums), 64);
        assert_eq!(block_sums_u64_scalar(&wide, &mut sums_ref), 64);
        assert_eq!(sums, sums_ref, "simd sums drifted");
        timeit("bsums-1024", || {
            block_sums_u64(&wide, &mut sums);
            black_box(&sums);
        });
        timeit("bsums-scalar", || {
            block_sums_u64_scalar(&wide, &mut sums_ref);
            black_box(&sums_ref);
        });
    }
    if mode == "all" || mode == "scale" {
        for &n in &[8i32, 16, 32, 64] {
            let mut ctx = Ctx::fresh(n);
            let ok =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_process(&mut ctx).n));
            match ok {
                Ok(nn) => {
                    timeit(&format!("n={nn}"), || {
                        ctx.reset_min();
                        let r = run_process(&mut ctx);
                        black_box(&r);
                    });
                }
                Err(_) => println!("n={n:<4} unsupported/failed"),
            }
        }
    }
}
