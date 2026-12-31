//! Mirror of the GRice_C10 orchestration drive
//! (`AxEntropyComposerGRice_C10`, `0xb390`) — the Lossless chunk-header
//! glue that drives the already-mirrored sub-functions in the vendor's
//! exact order.
//!
//! # Vendor call sequence (disassembly-verified, then fixture-verified)
//!
//! ```text
//! b3a4  memset(out2 = r29+0x10, 0, 0x50)        ; entropy-search out struct
//! b3d4  GRiceSetup(workbuf, out1 = r29+4)       ; the call packet commits
//!       ;   out1[0] = src = comp+0x10+comp[8]*4  (b3c4 newvalue)
//!       ;   out1[4] = N = comp[0x29cc]           (b3dc delay slot)
//!       ;   out1[8] = stride = memb(comp+0)      (b3d0)
//!       ; The callee sees the packet-committed state (post-call packet
//!       ; slots commit BEFORE the callee runs — the rule that also
//!       ; gives EntropySearch/PredictorInfo/GRiceWrite their args).
//! b3e0  EntropySearch(workbuf, out2)            ; count = workbuf[0];
//!       ;   folded = workbuf+0x44; writes out2[4]=2, out2[8], and
//!       ;   out2[0xc] = the MAX-K byte (0xcc2c — the earlier "always
//!       ;   zero" claim was WRONG: caseA max_k=3, caseB max_k=9)
//! b3f0  u1 = GetUnWrote(handleA)                ; handleA = comp+0x2280
//! b408  FT = memb(comp+0x12a5)
//! b40c    FT == 0x11 -> WriterBitAllocation     ; NOT mirrored (defer)
//! b410    FT == 0x10 -> BitWr_Write(handleA,
//!       ;     value = (field>0x16 ? -1 : 0) + field - 0x10, width 3)
//! b458  u2 = GetUnWrote(handleA)
//! b460  WriteUExGR(handleA, out2[0xc])          ; = UE(max_k), the
//!       ;   vendor's standard Exp-Golomb (0x7c30: r1==0 -> BitWr_Write
//!       ;   (1,1); else BitWr_Write(v+1, 2*bitlen(v+1)+1))
//! b470  u3 = GetUnWrote(handleA)
//! b480  WriteChunkSize(COMPOSER, max_k)         ; b488 commits r0 = r16
//!       ;   = composer BEFORE the callee (packet rule!) — the body
//!       ;   reads FT/N from composer offsets and its handle is
//!       ;   r0+0x2280 = comp+0x2280 = handleA ITSELF. r1 (max_k) is
//!       ;   never read. THE CHUNK FIELD GOES TO handleA — there is no
//!       ;   handleB in this drive (the earlier "comp+0x4500" theory
//!       ;   came from assuming r0 = handleA; refuted by all six
//!       ;   fixtures: comp+0x4500 stays untouched, the chunk bit lands
//!       ;   in handleA's ledger).
//! b490  PredictorInfo(composer, handleA, 0)     ; b494 commits r1 = r17
//!       ;   = handleA; the delta slot (r29+0x10) = r19−r0_old =
//!       ;   handleA−handleA = 0 ( PredictorInfo ignores r2 anyway —
//!       ;   the old "−0x2280 vendor constant" was wrong)
//! b498  GRiceWrite(composer, handleA)           ; payload -> handleA;
//!       ;   side effect [comp+0x2a18] += count&~1 (b368-b374)
//! b4a0  u4 = GetUnWrote(handleA)
//! b4b4  acc += (r3:r2) = (residual : u1−u4)     ; residual = GRiceWrite's
//!       ;   return-leftover r3 — 0 in all five gw-bearing fixtures
//!       ;   (acc == u1−u4 exactly), modelled as a plain wrapping i64 add
//! b4bc  PointerUpdate(handleA)                  ; buf[8..12] = write −
//!       ;   *buf (the buffer's own header — see BitBuffer::pointer_update)
//! b4c4  [comp+0x2a10] += acc_delta              ; 64-bit accumulator
//! ```
//!
//! # The GRiceWrite k/length rule (round 16w, Z1-verified)
//!
//! `AxEntropyComposerGRiceWrite(composer, arg1)` reads its Rice order
//! `r19 = byte[arg1 + 64g + 0xd]` and emits the group-boundary length
//! field `BitWr_Write(handle, 1, byte[arg1+0xc] + 1 − r19)`; the
//! Golomb-Rice encodes take `k = r19`. **arg1 is NOT the handle**: the
//! 16w Z1 breakpoint at the 0xb210 entry shows r1 = GRice_C10's
//! `r29+0x10` stack local — the **EntropySearch output buffer** (the
//! b49c delay slot `r0 = r16; r1 = add(r29,#0x10)` overrides the b494
//! combine). The search report maps onto it one-for-one:
//! `local[0xc] = max_k`, `local[0xd+g] = per-block k` (16t's workbuf
//! and 16s's handle watchpoints both read 0 at [0xd] — neither was the
//! source; the stack local was never probed until now).
//!
//! So the k/len feed is: `len_width = search.max_k`,
//! `k_bytes = search per-block k`. caseG3 (count=8, folded=[16,0×7]):
//! budget 32, cost(1)=31 ≤ 32 → k=1, out8=36 — the vendor's local dump
//! (`03 00 00 00 | 02 | 24 | 01 01`) matches the mirror's report fields
//! exactly (out4=2, out8=0x24, max_k=1). The first symbol then encodes
//! 16@k=1 as (1,9)+(0,2) — the vendor trace's G17/G18 — and the full
//! 8-byte payload plus the final handle state (acc=0x90, bp=2, wp=+9)
//! reproduce bit-exactly. caseG3z (all-zero matrix) is unaffected:
//! or_val=0 → k=0, max_k=0 → len width 1, same 17-bit GW as measured.
//!
//! History: the 16l doctrine ("r19 = handle[0xd+g] = the bitpos word's
//! HIGH byte = 0 always") had the right length-field OUTCOME (width 1)
//! but the wrong source; it fed k=0 into the encodes, leaving every
//! Rice suffix one bit short — the BUFA[6..8] divergence, closed here.
//!
//! # Open vendor details
//!
//! * `WriteUExGR`'s `bitlen > 15` branch (0x7c68: a different width) is
//!   not modelled — max_k ≤ 15 in every observed flow.
//! * FT 0x11 (WriterBitAllocation) is not mirrored; the drive returns
//!   [`DriveError::WriterBitAllocationUnsupported`].
//! * The GRiceWrite `[comp+0x2a18]` side effect is modelled as
//!   `+= count&~1` when positive, `+= 0` on the early-exit path
//!   (b354: r22 = 0).

use crate::bitbuf::BitBuffer;
use crate::chunksize::chunk_size_field;
use crate::entropy::{EntropyError, EntropySearchReport, entropy_search};
use crate::grice::{GriceError, GriceSetupReport, grice_setup};
use crate::gricec10::{GriceC10Branch, grice_c10_branch};
use crate::gricewrite::{GriceWriteError, GriceWriteInputs, RiceWrite, grice_write};
use crate::predictorinfo::{PredInfoError, PredInfoInputs, PredInfoOp, predictor_info};

/// Drive errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveError {
    /// `AxGRiceSetup` rejected the inputs.
    Grice(GriceError),
    /// `AxEntropySearch` rejected the inputs.
    Entropy(EntropyError),
    /// `AxEntropyComposerGRiceWrite` rejected the inputs.
    GriceWrite(GriceWriteError),
    /// `AxComposerWritePredictorInfo` rejected the inputs.
    PredInfo(PredInfoError),
    /// A bit-write did not fit / an Exp-Golomb order exceeded 31.
    BitError,
    /// FT 0x11 routes to `AxPackerCfg04_WriterBitAllocation` — not
    /// mirrored yet.
    WriterBitAllocationUnsupported,
    /// The op list overflowed its caller-sized slice.
    OpsOverflow,
}

impl From<GriceError> for DriveError {
    fn from(e: GriceError) -> Self {
        DriveError::Grice(e)
    }
}
impl From<EntropyError> for DriveError {
    fn from(e: EntropyError) -> Self {
        DriveError::Entropy(e)
    }
}
impl From<GriceWriteError> for DriveError {
    fn from(e: GriceWriteError) -> Self {
        DriveError::GriceWrite(e)
    }
}
impl From<PredInfoError> for DriveError {
    fn from(e: PredInfoError) -> Self {
        DriveError::PredInfo(e)
    }
}

/// Logical inputs of the drive (composer fields abstracted, mirroring
/// the house style of the sub-mirrors).
///
/// `src` is the CWBuf region the vendor points `out1[0]` at
/// (`comp+0x10 + comp[8]*4` — the same array GRiceWrite's code matrix
/// resolves to); `folded`/`sums` are the vendor workbuf's `+0x44`
/// folded-code array and `+0x1048` 64 u64 block sums.
pub struct GriceC10DriveInputs<'a> {
    /// Frame-type byte `comp[0x12a5]`.
    pub ft: u8,
    /// Field word `comp[0x22f4]` (the FT-0x10 3-bit write input).
    pub field: i32,
    /// Sample count `comp[0x29cc]` — the word GRiceSetup (out1[4]),
    /// EntropySearch (via workbuf[0]), WriteChunkSize and GRiceWrite
    /// all read; the drive enforces it across the sub-mirrors.
    pub count: i32,
    /// Band-mask byte `memb(comp+0)` — GRiceSetup's out1[8] row stride
    /// AND GRiceWrite's `comp0` (the same byte).
    pub stride: i32,
    /// The code matrix (`out1[0]` region), word-indexed.
    pub src: &'a [i32],
    /// The workbuf folded array (`workbuf+0x44`).
    pub folded: &'a mut [i32],
    /// The workbuf block sums (`workbuf+0x1048`, 64 u64 slots).
    pub sums: &'a mut [u64; 64],
    /// Entropy-search k bytes (`out2+0xd..`, one per 64-code block).
    pub k_bytes: &'a mut [u8],
    /// handleA (`comp+0x2280`) — receives EVERY bit of the drive.
    pub handle_a: &'a mut BitBuffer,
    /// handleA's byte buffer (spans `[desc.base, …)`).
    pub buf_a: &'a mut [u8],
    /// Chunk-size jump table (caller-injected vendor rodata; entries
    /// resolve `adj = r2 − 36 ∈ [0, 48]` to `(value, width)`). Only
    /// consulted for `ft & ~1 == 0` with `count − 36 ∈ [0, 48]` (or the
    /// 96/108/120 specials); every other combination is the `(0, 1)`
    /// fallback — so small-count fixtures never touch it.
    pub chunk_table: &'a [(i32, i32)],
    /// Predictor-info inputs (composer fields). `n_bands` = `comp[4]`
    /// — the same word GRiceWrite's `nsym` reads; the drive enforces it.
    pub pred: PredInfoInputs<'a>,
    /// Predictor-info op list (caller-sized; the vendor's writes).
    pub pred_ops: &'a mut [PredInfoOp],
    /// GRice-write inputs (composer fields + the folded code array).
    /// `comp0`/`nsym`/`count` are overridden by the drive from the
    /// shared composer fields (the vendor re-reads the same words).
    pub gw: GriceWriteInputs<'a>,
    /// GRice-write op list (caller-sized: ≈ `nsym*4` per symbol-active
    /// iteration plus one length field per 32 iterations).
    pub gw_ops: &'a mut [RiceWrite],
    /// GRice-write k-byte scratch (the drive fills it with 0 — the
    /// vendor's `r19 = handle[0xd+g]` is the HIGH byte of the bitpos
    /// word, 0 for bitpos ≤ 8; round 16l measurement. One byte per
    /// 64-code group.)
    pub gw_k: &'a mut [u8],
    /// The `[comp+0x2a10]` 64-bit accumulator (in/out).
    pub acc: i64,
    /// The `[comp+0x2a18]` 64-bit sample counter (in/out) — GRiceWrite's
    /// `+= count&~1` side effect.
    pub sample_cnt: i64,
    /// `C[0x4]` — the band count (the ledger's "composer[4]"): the
    /// FT=0x11 branch's [`crate::wbitalloc`] path selector (bands=1
    /// at the operating point; SetCfg collapses modes 0x10/0x11).
    pub bands: i32,
}

/// Drive outputs: the four `GetUnWrote` readings, the sub-reports and
/// the updated composer accumulators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GriceC10DriveReport {
    /// `u1` — GetUnWrote before the FT branch (b3f0).
    pub u1: i32,
    /// `u2` — GetUnWrote before the UE marker (b458).
    pub u2: i32,
    /// `u3` — GetUnWrote before the chunk field (b470).
    pub u3: i32,
    /// `u4` — GetUnWrote before PointerUpdate (b4a0).
    pub u4: i32,
    /// The FT-branch decision that fired.
    pub branch: GriceC10Branch,
    /// GRiceSetup report (block count).
    pub setup: GriceSetupReport,
    /// EntropySearch report (incl. `max_k` — the UE marker value).
    pub search: EntropySearchReport,
    /// Round 26 diagnostic: the per-block Rice k EntropySearch picked
    /// (64-code blocks; `search.blocks` = the valid length). The
    /// vendor's stack-local buffer carries the same values — the QEMU
    /// capture at the GRiceWrite entry (0xb210, r1 = the buffer)
    /// compares them directly to resolve the Rice window at the op
    /// point. Fixed-size (no_std — the report stays allocation-free).
    pub k_bytes: [u8; 16],
    /// Round 26c forensics: the first 8 PredictorInfo ops (value,
    /// width) — the pred bit sequence feeding the stream.
    pub pred_ops_dbg: [(i32, i32); 8],
    /// Round 26c forensics: the first 12 GRiceWrite ops (value,
    /// width) — the length field + the leading Rice writes.
    pub gw_ops_dbg: [(i32, i32); 128],
    /// The chunk-size field `(value, width)` written to handleA.
    pub chunk: (i32, i32),
    /// PredictorInfo writes emitted.
    pub pred_writes: usize,
    /// GRiceWrite payload writes emitted (incl. the length field).
    pub gw_writes: usize,
    /// The updated `[comp+0x2a10]` accumulator (`u1 − u4` added).
    pub acc: i64,
    /// The updated `[comp+0x2a18]` sample counter.
    pub sample_cnt: i64,
}

/// One `(value, width)` pair → `AxBitWr_Write(handle, value, width)`.
fn apply_write(
    bb: &mut BitBuffer,
    buf: &mut [u8],
    value: i32,
    width: i32,
) -> Result<(), DriveError> {
    if width < 0 {
        return Err(DriveError::BitError);
    }
    if width == 0 {
        // BitWr_Write with width 0: the vendor's no-op-ish path (see
        // the bitbuf module docs).
        return Ok(());
    }
    bb.bitwr_write(buf, value as u32, width as u32);
    Ok(())
}

/// The Exp-Golomb writers via the handle model: the same decompositions
/// as [`crate::write_ue`] / [`crate::write_ue_k`] /
/// [`crate::write_se_k`], but each primitive bit-run becomes one
/// `AxBitWr_Write` on the vendor handle (the vendor's UExGRK body is
/// exactly such a sequence of BitWr_Write calls — e.g. 0x7d08/0x7d10/
/// 0x7d20), keeping the handle's acc/bitpos state authoritative.
struct HandleBits<'a, 'b> {
    bb: &'a mut BitBuffer,
    buf: &'b mut [u8],
}

impl<'a, 'b> HandleBits<'a, 'b> {
    fn write_bits(&mut self, value: u32, nbits: u32) -> Result<(), DriveError> {
        apply_write(self.bb, self.buf, value as i32, nbits as i32)
    }
    fn write_zeros(&mut self, n: u32) -> Result<(), DriveError> {
        if n > 0 {
            apply_write(self.bb, self.buf, 0, n as i32)?;
        }
        Ok(())
    }
}

fn low_mask(k: u32) -> u32 {
    if k >= 32 { u32::MAX } else { (1u32 << k) - 1 }
}

/// Mirror of [`crate::write_ue`] through the handle model — and of the
/// vendor's `AxWriteUExGR` (0x7c30): `r1 == 0` → `BitWr_Write(1, 1)`
/// (0x7c84); else `BitWr_Write(v+1, 2·bitlen(v+1)+1)` via the q-split
/// loop (0x7c50-0x7c60) + the 0x7c98 tail. The `bitlen > 15` branch
/// (0x7c68) is not modelled (max_k ≤ 15 in every observed flow).
fn drive_ue(hb: &mut HandleBits<'_, '_>, value: u32) -> Result<(), DriveError> {
    let q = u64::from(value) + 1;
    let l = 63 - q.leading_zeros();
    if l > 15 {
        hb.write_zeros(l)?;
        // the q→u32 truncation is the vendor's (write_bits takes the low
        // word; the l>15 branch is unmodelled — max_k ≤ 15 in practice)
        hb.write_bits(q as u32, l + 1)
    } else {
        hb.write_bits(q as u32, 2 * l + 1)
    }
}

/// Mirror of [`crate::write_ue_k`] through the handle model.
fn drive_ue_k(hb: &mut HandleBits<'_, '_>, value: u32, k: u32) -> Result<(), DriveError> {
    if k > 31 {
        return Err(DriveError::BitError);
    }
    drive_ue(hb, value >> k)?;
    if k > 0 {
        hb.write_bits(value & low_mask(k), k)?;
    }
    Ok(())
}

/// Mirror of [`crate::write_se_k`] through the handle model.
fn drive_se_k(hb: &mut HandleBits<'_, '_>, value: i32, k: u32) -> Result<(), DriveError> {
    if k > 31 {
        return Err(DriveError::BitError);
    }
    let sign = (value >> 31) & 1;
    let folded = (value ^ (value >> 31)) as u32;
    drive_ue(hb, folded >> k)?;
    let suffix = ((folded & low_mask(k)) << 1) | (sign as u32);
    hb.write_bits(suffix, k + 1)
}

/// Apply the PredictorInfo ops (BitWr / UExGrK / ExGrK) to handleA.
fn apply_pred_ops(hb: &mut HandleBits<'_, '_>, ops: &[PredInfoOp]) -> Result<(), DriveError> {
    for op in ops {
        match *op {
            PredInfoOp::BitWr { value, width } => {
                apply_write(hb.bb, hb.buf, value, width)?;
            }
            PredInfoOp::UExGrK { value, k } => {
                drive_ue_k(hb, value as u32, k as u32)?;
            }
            PredInfoOp::ExGrK { value, k } => {
                drive_se_k(hb, value, k as u32)?;
            }
        }
    }
    Ok(())
}

/// Apply the GRiceWrite payload ops to handleA.
fn apply_gw_ops(bb: &mut BitBuffer, buf: &mut [u8], ops: &[RiceWrite]) -> Result<(), DriveError> {
    for op in ops {
        apply_write(bb, buf, op.value, op.width)?;
    }
    Ok(())
}

/// Mirror of `AxEntropyComposerGRice_C10`'s drive (see the module docs
/// for the step-by-step vendor mapping and the six-fixture evidence).
pub fn grice_c10_drive(
    inp: &mut GriceC10DriveInputs<'_>,
) -> Result<GriceC10DriveReport, DriveError> {
    // b3d4: GRiceSetup(workbuf, {src, count, stride}).
    let setup = grice_setup(inp.folded, inp.sums, inp.src, inp.count, inp.stride)?;

    // b3e0: EntropySearch — count = the GRiceSetup write-back
    // (workbuf[0] = count), folded from workbuf+0x44. out2[0xc] = the
    // max-K byte → the UE marker value.
    let search = entropy_search(inp.k_bytes, inp.folded, inp.count)?;

    // b3f0: u1 = GetUnWrote(handleA).
    let u1 = inp.handle_a.get_unwrote();

    // b408-b434: the FT branch.
    let branch = grice_c10_branch(inp.ft, inp.field);
    match branch {
        GriceC10Branch::WriterBitAllocation => {
            // The FT=0x11 packer (point 30): the WBA mirror's path A
            // (bands=1) emits the two GolombRiceEncode pairs through
            // the same BitWr_Write chain; the odd multi-band path B
            // stays unsupported (never reached at the operating
            // point — SetCfg collapses modes 0x10/0x11 to bands=1).
            let rep = crate::wbitalloc::writer_bit_allocation(inp.bands, inp.field)
                .map_err(|_| DriveError::WriterBitAllocationUnsupported)?;
            if let Some(w) = rep.words {
                apply_write(inp.handle_a, inp.buf_a, w.word0, w.width0)?;
                apply_write(inp.handle_a, inp.buf_a, w.word1, w.width1)?;
            }
        }
        GriceC10Branch::FieldWrite { value, width } => {
            apply_write(inp.handle_a, inp.buf_a, value, width)?;
        }
        GriceC10Branch::None => {}
    }

    // b458: u2 = GetUnWrote(handleA).
    let u2 = inp.handle_a.get_unwrote();

    // b460: WriteUExGR(handleA, max_k) = UE(max_k).
    {
        let mut hb = HandleBits {
            bb: inp.handle_a,
            buf: inp.buf_a,
        };
        drive_ue(&mut hb, search.max_k.max(0) as u32)?;
    }

    // b470: u3 = GetUnWrote(handleA).
    let u3 = inp.handle_a.get_unwrote();

    // b480: WriteChunkSize(composer, max_k) — the packet commits
    // r0 = composer before the callee; its handle is comp+0x2280 =
    // handleA. r1 (max_k) is never read by the body.
    let chunk = chunk_size_field(inp.ft, inp.count, inp.chunk_table);
    apply_write(inp.handle_a, inp.buf_a, chunk.0, chunk.1)?;

    // b490: PredictorInfo(composer, handleA, 0) — ops → handleA.
    let pred_writes = predictor_info(&inp.pred, inp.pred_ops)?;
    {
        let mut hb = HandleBits {
            bb: inp.handle_a,
            buf: inp.buf_a,
        };
        apply_pred_ops(&mut hb, &inp.pred_ops[..pred_writes])?;
    }

    // b498: GRiceWrite(composer, search-result buffer) — payload ops →
    // handleA. The shared composer words: comp0 = memb(comp+0) = stride,
    // nsym = comp[4] = pred.n_bands, count = comp[0x29cc] = count.
    //
    // The k/len source (round 16w, Z1-verified at the 0xb210 entry):
    // GRiceWrite's arg1 is GRice_C10's r29+0x10 stack buffer — the
    // EntropySearch output struct, NOT handleA (the b49c delay slot
    // `r0 = r16; r1 = add(r29,#0x10)` overrides the b494 combine). The
    // search report maps onto it one-for-one:
    //   local[0xc] = max_k          → len_width source
    //   local[0xd+g] = per-block k  → the Rice order r19
    // so len width = max_k + 1 − k_g (caseG3: 1+1−1 = 1; caseG3z:
    // 0+1−0 = 1 — both measure the vendor's 1-bit length write), and
    // caseG3's symbols encode with k=1 (the search picks 1: cost(1)=31
    // ≤ budget 32, cost(2)=34 ratchets out). The old 16l rule (k from
    // handleA[0xd], always 0) fed every Rice suffix one bit short and
    // is what diverged BUFA[6..8].
    let count_eff = inp.gw.count & !1;
    let groups = if count_eff > 0 {
        ((count_eff - 1) >> 6) as usize + 1
    } else {
        1
    };
    let gw_inp = GriceWriteInputs {
        comp0: inp.stride as u8,
        nsym: inp.pred.n_bands,
        count: inp.count,
        code: inp.gw.code,
        symbol_bytes: inp.gw.symbol_bytes,
        table: inp.gw.table,
        len_width: search.max_k as u8,
        k_bytes: &inp.k_bytes[..groups],
    };
    let gw_writes = grice_write(&gw_inp, inp.gw_ops)?;
    apply_gw_ops(inp.handle_a, inp.buf_a, &inp.gw_ops[..gw_writes])?;

    // GRiceWrite side effect: [comp+0x2a18] += count&~1 (positive only;
    // the early-exit path adds 0).
    let sample_cnt = inp
        .sample_cnt
        .wrapping_add(if count_eff > 0 { count_eff as i64 } else { 0 });
    inp.sample_cnt = sample_cnt;

    // b4a0: u4 = GetUnWrote(handleA); b4b4/b4c4: acc += u1 − u4
    // (residual r3 = 0, verified on all five gw-bearing fixtures).
    let u4 = inp.handle_a.get_unwrote();
    let acc = inp.acc.wrapping_add(u1.wrapping_sub(u4) as i64);
    inp.acc = acc;

    // b4bc: PointerUpdate(handleA). In the REAL runs `handle[0x1c]` is
    // the composer's desc struct (C+0x2264), so the vendor's
    // `*(handle[0x1c]+8) = write − *handle[0x1c]` store lands at
    // `desc.write_off` — the data buffer is never touched (the raw
    // `pointer_update(buf)` variant, valid only for the validator
    // fixtures where the buf head doubles as the header, stomped
    // `data[8..12]` with `write − buf[0..4]` — the Rice-window
    // [10-13] corruption: 86 cb b1 b6 = the LE delta, byte-exact).
    inp.handle_a.pointer_update_desc();

    Ok(GriceC10DriveReport {
        u1,
        u2,
        u3,
        u4,
        branch,
        setup,
        search,
        k_bytes: {
            let mut kb = [0u8; 16];
            let n = groups.min(16);
            kb[..n].copy_from_slice(&inp.k_bytes[..n]);
            kb
        },
        pred_ops_dbg: {
            let mut d = [(0i32, 0i32); 8];
            for (slot, op) in d.iter_mut().zip(inp.pred_ops[..pred_writes.min(8)].iter()) {
                *slot = match *op {
                    crate::predictorinfo::PredInfoOp::BitWr { value, width } => (value, width),
                    _ => (0x10000, 0),
                };
            }
            d
        },
        gw_ops_dbg: {
            let mut d = [(0i32, 0i32); 128];
            for (slot, op) in d.iter_mut().zip(inp.gw_ops[..gw_writes.min(128)].iter()) {
                *slot = (op.value, op.width);
            }
            d
        },
        chunk,
        pred_writes,
        gw_writes,
        acc,
        sample_cnt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitbuf::SrcDesc;
    use crate::gricewrite::GriceWriteInputs;
    use crate::predictorinfo::PredInfoInputs;

    const BASE_A: i32 = 0x1000;

    struct Ctx<'a> {
        folded: &'a mut [i32],
        sums: &'a mut [u64; 64],
        k_bytes: &'a mut [u8],
        buf_a: &'a mut [u8],
        pred_ops: &'a mut [PredInfoOp],
        gw_ops: &'a mut [RiceWrite],
        gw_k: &'a mut [u8],
    }

    /// Run the drive on a fixture and return the report + the pieces the
    /// assertions need (the buffers are borrowed by the inputs, so the
    /// checks happen inside each test via the returned report + a
    /// snapshot closure — here we simply hand back raw pointers'
    /// contents through a small struct).
    // The vendor's register-passing shape needs the full context bundle;
    // splitting it would obscure the one-to-one mirror mapping.
    #[allow(clippy::too_many_arguments)]
    fn run(
        ctx: &mut Ctx<'_>,
        handle_a: &mut BitBuffer,
        ft: u8,
        field: i32,
        count: i32,
        stride: i32,
        src: &[i32],
        w22dc: i32,
        acc0: i64,
        cnt0: i64,
        table: &[(i32, i32)],
        gw_code: &[i32],
        gw_sym: &[u8],
        gw_table: &[i32],
    ) -> (GriceC10DriveReport, u8, i32, i32, i64, i64, [u8; 16]) {
        let empty_g: [i32; 0] = [];
        let empty_s: [u8; 0] = [];
        // All six fixtures run the n_bands = 0 (T1) predictor path.
        let pred = PredInfoInputs {
            n_bands: 0,
            cnt_21b4: 0,
            m22d4: 0,
            m22d8: 0,
            w22dc,
            gates: &empty_g,
            strats: &empty_s,
            w2324: &empty_g,
            recs: &[],
        };
        let gw = GriceWriteInputs {
            comp0: stride as u8,
            nsym: 0,
            count,
            code: gw_code,
            symbol_bytes: gw_sym,
            table: gw_table,
            len_width: 0,
            k_bytes: &empty_s,
        };
        let (rep, acc, bp, woff, acc_d, cnt) = {
            // Explicit reborrows (`&mut *ctx.field`) keep the Ctx
            // fields intact so the buffer snapshot below can read
            // buf_a after `inp` drops.
            let mut inp = GriceC10DriveInputs {
                ft,
                field,
                count,
                stride,
                src,
                folded: &mut *ctx.folded,
                sums: &mut *ctx.sums,
                k_bytes: &mut *ctx.k_bytes,
                handle_a,
                buf_a: &mut *ctx.buf_a,
                chunk_table: table,
                pred,
                pred_ops: &mut *ctx.pred_ops,
                gw,
                gw_ops: &mut *ctx.gw_ops,
                gw_k: &mut *ctx.gw_k,
                acc: acc0,
                sample_cnt: cnt0,
                bands: 1,
            };
            let rep = grice_c10_drive(&mut inp).expect("drive ok");
            let h = inp.handle_a;
            (
                rep,
                h.acc,
                h.bitpos as i32,
                h.write - BASE_A,
                inp.acc,
                inp.sample_cnt,
            )
            // inp drops here, releasing the ctx borrows.
        };
        let mut snap = [0u8; 16];
        snap.copy_from_slice(&ctx.buf_a[..16]);
        (rep, acc, bp, woff, acc_d, cnt, snap)
    }

    fn fresh_handle() -> BitBuffer {
        BitBuffer::set_buf(&SrcDesc {
            base: BASE_A,
            read_off: 0,
            write_off: 0,
            x: 0,
        })
    }

    // The six vendor fixtures (tools/validate_gricec10drive, run under
    // qemu against the REAL sub-functions). Shared expectations:
    // handleA base 0x1000 ↔ vendor BUFA. The validator's PointerUpdate
    // stored its delta at buf[8..12] (the buf head doubling as the
    // header); the REAL runs store it at desc.write_off — the drive
    // models the real-run semantics (round 26d: the raw-buf stomp was
    // the Rice-window [10-13] corruption).

    #[test]
    fn vendor_case_a() {
        // ft=0x10 field=0x10 count=2 src=[4,-8] w22dc=0
        // vendor: acc=0x20 bitpos=5 write=+1 BUFA[0]=4 acc=11 cnt=2
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 8];
        let mut gw_k = [0u8; 4];
        let mut handle_a = fresh_handle();
        let table = [(0i32, 1i32); 49];
        let (rep, acc, bp, woff, acc_d, cnt, buf) = run(
            &mut Ctx {
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                buf_a: &mut buf_a,
                pred_ops: &mut pred_ops,
                gw_ops: &mut gw_ops,
                gw_k: &mut gw_k,
            },
            &mut handle_a,
            0x10,
            0x10,
            2,
            1,
            &[4, -8],
            0,
            0,
            0,
            &table,
            &[],
            &[],
            &[],
        );
        assert_eq!(rep.search.max_k, 3, "caseA max_k (UE = 00100)");
        assert_eq!(
            rep.branch,
            GriceC10Branch::FieldWrite { value: 0, width: 3 }
        );
        assert_eq!(rep.chunk, (0, 1));
        assert_eq!(rep.pred_writes, 1);
        assert_eq!(rep.gw_writes, 1, "the single (1,1) length field");
        // u-ledger: 8 → 5 (field) → 0 (UE drain) → ... → −3.
        assert_eq!((rep.u1, rep.u2, rep.u3, rep.u4), (8, 5, 0, -3));
        assert_eq!((acc, bp, woff), (0x20, 5, 1));
        assert_eq!(buf[0], 4);
        assert_eq!(acc_d, 11);
        assert_eq!(cnt, 2);
        // b4bc PointerUpdate (REAL-run semantics): handle[0x1c] = the
        // desc → the store lands at desc.write_off = write − desc.base
        // (= woff); the data buffer is never touched. (The old raw-buf
        // model wrote the validator's delta at buf[8..12] — that stomp
        // was the Rice-window [10-13] corruption in the real runs.)
        assert_eq!(handle_a.desc.write_off, woff);
        assert_eq!(i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]), 0);
    }

    #[test]
    fn vendor_case_b() {
        // ft=0x10 field=0x10 count=16 src=±(160..1280) w22dc=0
        // vendor: acc=0x88 bitpos=3 write=+1 BUFA[0]=2 acc=13 cnt=16
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 8];
        let mut gw_k = [0u8; 4];
        let mut handle_a = fresh_handle();
        let table = [(0i32, 1i32); 49];
        let src = [
            160, -160, 320, -320, 480, -480, 640, -640, 800, -800, 960, -960, 1120, -1120, 1280,
            -1280,
        ];
        let (rep, acc, bp, woff, acc_d, cnt, buf) = run(
            &mut Ctx {
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                buf_a: &mut buf_a,
                pred_ops: &mut pred_ops,
                gw_ops: &mut gw_ops,
                gw_k: &mut gw_k,
            },
            &mut handle_a,
            0x10,
            0x10,
            16,
            1,
            &src,
            0,
            0,
            0,
            &table,
            &[],
            &[],
            &[],
        );
        assert_eq!(rep.search.max_k, 9, "caseB max_k (UE(9) = 0001010)");
        assert_eq!((rep.u1, rep.u4), (8, -5));
        assert_eq!((acc, bp, woff), (0x88, 3, 1));
        assert_eq!(buf[0], 2);
        assert_eq!(acc_d, 13);
        assert_eq!(cnt, 16);
        // b4bc PointerUpdate: desc.write_off = write − desc.base; buf
        // untouched (see vendor_case_a).
        assert_eq!(handle_a.desc.write_off, woff);
        assert_eq!(i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]), 0);
    }

    #[test]
    fn vendor_case_c() {
        // ft=0x10 field=0x10 count=0 — no blocks, no gw.
        // vendor: acc=0x10 bitpos=2 write=+0 acc=6 cnt=0
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 8];
        let mut gw_k = [0u8; 4];
        let mut handle_a = fresh_handle();
        let table = [(0i32, 1i32); 49];
        let (rep, acc, bp, woff, acc_d, cnt, buf) = run(
            &mut Ctx {
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                buf_a: &mut buf_a,
                pred_ops: &mut pred_ops,
                gw_ops: &mut gw_ops,
                gw_k: &mut gw_k,
            },
            &mut handle_a,
            0x10,
            0x10,
            0,
            1,
            &[4, -8],
            0,
            0,
            0,
            &table,
            &[],
            &[],
            &[],
        );
        assert_eq!(rep.search.max_k, 0);
        assert_eq!(rep.gw_writes, 0);
        assert_eq!(rep.chunk, (0, 1));
        assert_eq!((rep.u1, rep.u4), (8, 2));
        assert_eq!((acc, bp, woff), (0x10, 2, 0));
        assert_eq!(buf[0], 0);
        assert_eq!(acc_d, 6);
        assert_eq!(cnt, 0);
        // b4bc PointerUpdate: desc.write_off = write − desc.base; buf
        // untouched (see vendor_case_a).
        assert_eq!(handle_a.desc.write_off, woff);
        assert_eq!(i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]), 0);
    }

    #[test]
    fn vendor_case_d() {
        // caseA with w22dc=1 — the pred tail write is (1,1).
        // vendor: acc=0x60 bitpos=5 write=+1 BUFA[0]=4 acc=11 cnt=2
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 8];
        let mut gw_k = [0u8; 4];
        let mut handle_a = fresh_handle();
        let table = [(0i32, 1i32); 49];
        let (rep, acc, bp, woff, acc_d, cnt, buf) = run(
            &mut Ctx {
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                buf_a: &mut buf_a,
                pred_ops: &mut pred_ops,
                gw_ops: &mut gw_ops,
                gw_k: &mut gw_k,
            },
            &mut handle_a,
            0x10,
            0x10,
            2,
            1,
            &[4, -8],
            1,
            0,
            0,
            &table,
            &[],
            &[],
            &[],
        );
        assert_eq!(rep.pred_writes, 1);
        assert_eq!((acc, bp, woff), (0x60, 5, 1));
        assert_eq!(buf[0], 4);
        assert_eq!(acc_d, 11);
        assert_eq!(cnt, 2);
    }

    #[test]
    fn vendor_case_e() {
        // ft=0x00 — no field write; WriteChunkSize takes the FT&~1==0
        // path (r3 = N = 2 → adj = −34 → still the (0,1) fallback).
        // vendor: acc=0 bitpos=8 write=+1 BUFA[0]=0x21 acc=8 cnt=2
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 8];
        let mut gw_k = [0u8; 4];
        let mut handle_a = fresh_handle();
        let table = [(0i32, 1i32); 49];
        let (rep, acc, bp, woff, acc_d, cnt, buf) = run(
            &mut Ctx {
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                buf_a: &mut buf_a,
                pred_ops: &mut pred_ops,
                gw_ops: &mut gw_ops,
                gw_k: &mut gw_k,
            },
            &mut handle_a,
            0x00,
            0x10,
            2,
            1,
            &[4, -8],
            0,
            0,
            0,
            &table,
            &[],
            &[],
            &[],
        );
        assert_eq!(rep.branch, GriceC10Branch::None);
        assert_eq!(rep.chunk, (0, 1));
        assert_eq!((rep.u1, rep.u4), (8, 0));
        assert_eq!((acc, bp, woff), (0, 8, 1));
        assert_eq!(buf[0], 0x21);
        assert_eq!(acc_d, 8);
        assert_eq!(cnt, 2);
        // b4bc PointerUpdate: desc.write_off = write − desc.base; buf
        // untouched (see vendor_case_a).
        assert_eq!(handle_a.desc.write_off, woff);
        assert_eq!(i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]), 0);
    }

    #[test]
    fn vendor_case_f() {
        // ft=0x00 count=0 — the chunk-write discriminator: the chunk
        // bit lands in handleA (3 bits: UE "1", chunk "0", pred "0").
        // vendor: acc=0x80 bitpos=5 write=+0 acc=3 cnt=0
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 8];
        let mut gw_k = [0u8; 4];
        let mut handle_a = fresh_handle();
        let table = [(0i32, 1i32); 49];
        let (rep, acc, bp, woff, acc_d, cnt, buf) = run(
            &mut Ctx {
                folded: &mut folded,
                sums: &mut sums,
                k_bytes: &mut k_bytes,
                buf_a: &mut buf_a,
                pred_ops: &mut pred_ops,
                gw_ops: &mut gw_ops,
                gw_k: &mut gw_k,
            },
            &mut handle_a,
            0x00,
            0x10,
            0,
            1,
            &[4, -8],
            0,
            0,
            0,
            &table,
            &[],
            &[],
            &[],
        );
        assert_eq!(rep.search.max_k, 0);
        assert_eq!((rep.u1, rep.u4), (8, 5));
        assert_eq!((acc, bp, woff), (0x80, 5, 0));
        assert_eq!(acc_d, 3);
        assert_eq!(cnt, 0);
        // b4bc PointerUpdate: desc.write_off = write − desc.base; buf
        // untouched (see vendor_case_a).
        assert_eq!(handle_a.desc.write_off, woff);
        assert_eq!(i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]), 0);
    }

    #[test]
    fn drive_ft11_unsupported() {
        let mut folded = [0i32; 64];
        let mut sums = [0u64; 64];
        let mut k_bytes = [0u8; 4];
        let mut buf_a = [0u8; 64];
        let mut pred_ops = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
        let mut gw_ops = [RiceWrite { value: 0, width: 0 }; 8];
        let mut gw_k = [0u8; 4];
        let mut handle_a = fresh_handle();
        let table = [(0i32, 1i32); 49];
        let empty_g: [i32; 0] = [];
        let empty_s: [u8; 0] = [];
        let pred = PredInfoInputs {
            n_bands: 0,
            cnt_21b4: 0,
            m22d4: 0,
            m22d8: 0,
            w22dc: 0,
            gates: &empty_g,
            strats: &empty_s,
            w2324: &empty_g,
            recs: &[],
        };
        let gw = GriceWriteInputs {
            comp0: 1,
            nsym: 0,
            count: 1,
            code: &[],
            symbol_bytes: &[],
            table: &[],
            len_width: 0,
            k_bytes: &[],
        };
        let mut inp = GriceC10DriveInputs {
            ft: 0x11,
            field: 0,
            count: 1,
            stride: 1,
            src: &[1],
            folded: &mut folded,
            sums: &mut sums,
            k_bytes: &mut k_bytes,
            handle_a: &mut handle_a,
            buf_a: &mut buf_a,
            chunk_table: &table,
            pred,
            pred_ops: &mut pred_ops,
            gw,
            gw_ops: &mut gw_ops,
            gw_k: &mut gw_k,
            acc: 0,
            sample_cnt: 0,
            bands: 1,
        };
        // The FT=0x11 branch now runs the WBA mirror (point 30):
        // bands=1 → the two GolombRiceEncode pairs hit the handle
        // (field 0 → q=0, r=0 → (1,1)+(0,3) = 4 bits); the odd
        // multi-band path B stays the unsupported error.
        let rep = grice_c10_drive(&mut inp).expect("FT 0x11 bands=1");
        assert_eq!(rep.branch, GriceC10Branch::WriterBitAllocation);
        inp.bands = 3;
        let err = grice_c10_drive(&mut inp).expect_err("path B deferred");
        assert_eq!(err, DriveError::WriterBitAllocationUnsupported);
    }
}
