# validate_gricec10drive — vendor GRice_C10 vs mirror drive

Status: **BUILT — six fixtures byte-exact** (session 7 round 9) +
**quantize mode** (round 13): `Q_DIRECT=1` calls C08Run (0x9fc0)
straight, `Q_INIT=1` arms the first-call init. The direct-C08Run
fixture (bands=1, N=8 via pend/mask, TYPE[0]=1, strategy mask
[C+0x21e0]=0x10 → strategy 4, comp0xc=0x40 dead-zone skip-clear) runs
the FULL quantize path: gate → memset(wsA, 0x4f24) → cascade →
RunQuantStrategy(strategy=4) → epilogue. Observed: [C+0x231c] = 4
(the strategy byte write-back), ws[0x2038] = 3 (strategy−1),
ws[0x207c] = 4, ws[0x2054] = 0x10 (the template: ws+0x2030+k mirrors
C+0x22d0+k — the 0x698-byte memcpy), and [C+0x22d4] = 0x2ff50 =
ws[0x2034] — a STACK descriptor pointer: the vendor ORs the pointer
into m22d4 (garbage-in-value, real behavior).

**RESOLVED (round 14) — the gate reads FT[0+band] = [C+0x22f4+4·band],
not [C+0x231c].** Single-step ground truth (step_caseq.py): the
preamble's same-packet double-store (a104/a108) puts the packet-start
R0 = R18+0x24 = C+0x22f4 into r29+0x20 — the gate address (M8b
old-value semantics, hardware-faith). C+0x231c = FT[10] = BandW = the
epilogue's OUTPUT strategy-byte slot; the round-13 fixture had placed
the gate value in the output slot. The Process-route "skip" was
legitimate: Process's P0 path (mode 0x10) zero-clears FT[0..7] when
[C+0x2968] ≠ 0 — the gate then reads 0. With [C+0x2968] = 0 the P0
path diverts to c520 (`r0 = composer; r2 = [C+0x2a08]; callr r2`) —
C08Run WITHOUT the zero-clear → quantize. `Q_DISPATCH=1` (gate word 0,
[C+0x2a08] = 0x9fc0) reproduces the oracle c=8 round-12 quantize
witnesses EXACTLY (wsA strategy 6 {5,5,0x10,6}, wsB {1,7}, BandW 6,
mask 0x1c0 — the mask is Process's tail output, c578 r2=#0x1c0 →
c5d4 store; Process's dispatch path calls C08Run twice → consumed=16).
Full write-up: tools/qemu-oracle/README.md round 14.

Also pinned: the skip-clear self-overlap hazard fired a SECOND time
with comp0xc=0 (the clear range C−0x40..C+0x10 zeroed comp[0]/comp[4]/
comp[8]/comp[0xc] live — comp[4]=0 killed band 1, comp[8]=0 collapsed
GRiceSetup's src to the cleared CWBuf → max_k=0 → UE(0)). The fixture
uses comp0xc=0x40.

Results and the three refuted round-8 claims:
`tools/qemu-oracle/README.md` rounds 9/12/13.

Key fixture layout (as built): C = 0x18000 (handleB theory dropped —
the drive is single-handle), WORKBUF = 0x1d000, BUFA = 0x1f000,
BUFB = 0x1f040, SRC = 0x1f200, MARKER = 0x20000; comp[8] =
(SRC−C−0x10)/4 = 0x1c7c so GRiceSetup's src and GRiceWrite's code
matrix both resolve to SRC.

## Goal

Pin `crates/aptx-r3/src/composer.rs::grice_c10_drive` against the
vendor `AxEntropyComposerGRice_C10` (0xb390) running with its **real**
sub-functions (no PLT stubs — unlike validate_gricec10, which stubbed
all 11 for the op-sequence check). One shared fixture; the vendor runs
under qemu-system-hexagon; the mirror runs in a Rust test; the bit
ledgers must match exactly.

## Why

The current oracle stream (c=8 config) IS GRice_C10 output — proven by
the handleA acc watchpoint catching BitWr_Write(handleA, width 3), the
FT-0x10 field-write signature (tools/qemu-oracle/README.md round 8).
The drive is the payload generator; validating it validates the stream
content path end-to-end for the current config.

## Probe design (gricec10drive_probe.py)

Base: `oracle_probe.build_image(SO)` (full library + relocations +
import stubs + driver slot). Driver body at 0x14000-style contract;
fixture regions in free memory ≥ 0x70000:

| region | size | contents |
|---|---|---|
| COMPOSER (C) | 0x4560 | see field list below |
| WORKBUF | 0x1300 | [C+0x2a20] → here; GRiceSetup writes folded@+0x44, sums@+0x1048 |
| BUFA | 0x40 | handleA desc.base target |
| BUFB | 0x40 | handleB desc.base target |
| SRC | 0x100 | CWBuf code matrix (out[0] target) |

Composer fixture fields (minimal consistent set):

- `C+0x00` mask byte = 1 (GRiceSetup stride = out[8] = mask; also
  GRiceWrite comp0)
- `C+0x04` comp[4] = 0 (nsym → WPI n_bands=0 T1 path; GRiceWrite
  symbol loop empty)
- `C+0x08` comp[8] = chosen so `C+0x10 + comp[8]*4` = SRC
- `C+0x12a5` FT = 0x10
- `C+0x22f4` field = 0x10 (→ field write value 0, width 3)
- `C+0x29cc` N = 2 (count; GRiceSetup out[4]; chunk field count)
- `C+0x2a10` acc = 0 (8 bytes)
- `C+0x2a20` → WORKBUF
- `C+0x2280` handleA (28 bytes, SetBuf-fresh over BUFA: word0=0,
  bitoff=0, acc=0, bitpos=8, read=write=spare=BUFA, desc={BUFA,0,0,0})
- `C+0x4500` handleB (same over BUFB)
- WPI fields: `C+0x21b4`, `C+0x22d4`, `C+0x22d8`, `C+0x22dc` = 0
- GRiceWrite fields: `C+0x22c8` symbol bytes = 0; len_width source
  (verify vendor offset during build — check `gricewrite` mirror doc)
- SRC words: code matrix rows (e.g. [4, −8] for count=2/stride=1)

Driver: set up regions (store words), then `r0 = C; r8 = 0xb390;
callr r8`. Readback via monitor: handleA struct (0x46b68-style: 7
words + desc), BUFA bytes, handleB struct, BUFB bytes, acc word pair.

## Comparison protocol

1. Probe run → vendor ledger: (handleA.acc, handleA.bitpos,
   handleA.write−base, handleA.desc.write_off, BUFA bytes,
   handleB.*, BUFB bytes, acc delta).
2. Rust test (`composer.rs` tests or tests/drive_fixture.rs) replays
   the same fixture through `grice_c10_drive` with:
   - mirror inputs = the fixture values (src=SRC words, count=2,
     stride=1, ft=0x10, field=0x10, pred n_bands=0/w22dc=0 → T1
     BitWr{0,1}, gw count=2&!1=2 with nsym=0 → the group-boundary
     length field only — verify against vendor, k_bytes from the
     vendor's own entropy search if needed,
     chunk_table = the vendor-resolved (value,width) for
     ft=0x10/count=2 — read from the probe's handleB write).
3. Assert byte-exact ledger equality. Known open details to pin here:
   the b4b4 accumulator carry (r3 residual), the GRiceWrite
   group-boundary length field width for nsym=0, WPI T1 value with
   w22dc=0.

## Iteration helpers

- QEMU flakiness: fresh process retry (Z2 arm timeouts happen).
- Trap stubs log unique codes at TRAP_LOG — check after every run.
- If a sub-function faults: fall back to the validate_gricec10 stub
  recorder for the exact (op, r1, r2) at the faulting call.
