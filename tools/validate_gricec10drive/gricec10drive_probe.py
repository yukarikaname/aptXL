#!/usr/bin/env python3
"""Vendor GRice_C10 drive validator — real sub-functions under qemu.

Runs `AxEntropyComposerGRice_C10` (0xb390) with its REAL sub-functions
(no PLT stubs — unlike tools/validate_gricec10, which stubbed all 11 for
the op-sequence check) on a synthetic composer fixture, and reads back
the full bit ledger:

* handleA struct (composer+0x2280): word0/bitoff/acc/bitpos/read/
  write/spare/desc — 11 words;
* BUFA bytes (handleA's buffer, 64 B as 16 words, little-endian);
* handleB struct (composer+0x4500 — WriteChunkSize's internal
  r0+0x2280) + BUFB bytes;
* the [composer+0x2a10] 64-bit accumulator (the u1−u4 drive delta,
  including whatever residual the r3 high word carries);
* the [composer+0x2a18] sample counter (GRiceWrite's side effect:
  += count & ~1 — pinned from the b360-b374 disassembly);
* workbuf[0] (GRiceSetup's count write-back).

This settles the three open details the composer.rs drive documents:
1. the UE marker value — WriteUExGR(handleA, out2[0xc]) where out2[0xc]
   is the entropy search's MAX-K byte (the "always 0" claim in the
   drive docs is suspect: 0xcc2c writes it);
2. GRiceWrite's len_width = handleA[0xc] = the CURRENT bitpos byte
   (dynamic — not the constant 8 of the isolated probe), and the k
   bytes = handleA[0xd+g] (overlapping the bitpos word's high bytes —
   zero for a fresh handle);
3. the b4b4 accumulator carry — the r3 residual of GRiceWrite's return.

Fixture layout (all below STACK=0x30000, gaps zero-fill):

    COMPOSER C   0x18000   size 0x4560 (handleB at +0x4500)
    WORKBUF      0x1d000   [C+0x2a20] -> here
    BUFA         0x1f000   handleA buffer (64 B)
    BUFB         0x1f040   handleB buffer (64 B)
    SRC          0x1f200   code matrix (C+0x10 + comp[8]*4)
    MARKER       0x20000   0xDEAD when the drive returned

comp[8] = (SRC - C - 0x10) / 4 so both GRiceSetup's src and GRiceWrite's
code matrix point at SRC.

Usage:
    gricec10drive_probe.py <libaptXAdaptiveEnc3.so> [caseA|caseB|all]

Env: LLVM_BIN, QEMU_HEXAGON (as for the other probes).
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "qemu-oracle"))

import oracle_probe as op  # noqa: E402  (path set above)

# ---- fixture addresses ---------------------------------------------------
COMPOSER = 0x18000
WORKBUF = 0x1d000
BUFA = 0x1f000
BUFB = 0x1f040
SRC = 0x1f200
MARKER = 0x20000

# comp[8]: C+0x10 + comp8*4 == SRC.
COMP8 = (SRC - COMPOSER - 0x10) // 4
assert COMP8 * 4 + COMPOSER + 0x10 == SRC

GRICE_C10 = 0xB390

# Composer field offsets (validated against the sub-probe layouts:
# validate_gricewrite / validate_predictorinfo / validate_entropy).
OFF_MASK = 0x0        # byte: GRiceSetup stride / comp0
OFF_N = 0x4           # word: nsym (GRiceWrite) / n_bands (PredictorInfo)
OFF_COMP8 = 0x8       # word: code-matrix scale
OFF_FT = 0x12A5       # byte: frame type
OFF_HANDLE_A = 0x2280  # bit-buffer handle (11 words)
OFF_21B4 = 0x21B4     # PredictorInfo record-loop count
OFF_22D4 = 0x22D4     # PredictorInfo phase-3 mask
OFF_22D8 = 0x22D8     # PredictorInfo phase-1 source
OFF_22DC = 0x22DC     # PredictorInfo tail-write word (w22dc)
OFF_FIELD = 0x22F4    # word: GRice_C10 FT-0x10 field (also gate/table base)
OFF_COUNT = 0x29CC    # word: N (sample count)
OFF_ACC = 0x2A10      # 64-bit accumulator
OFF_CNT = 0x2A18      # 64-bit sample counter (GRiceWrite side effect)
OFF_WB = 0x2A20       # word: workbuf pointer
OFF_HANDLE_B = 0x4500  # second handle (WriteChunkSize internal)


def _handle_words(buf):
    """A fresh SetBuf'd handle struct over `buf` (11 words)."""
    return [0, 0, 0, 8, buf, buf, buf, buf, 0, 0, 0]


def build_body(case):
    """The driver body + fixture data (monotonic .org after START).

    `case["extra"]` (optional dict) overrides the fixture with captured
    values (round 16e caseG): n_bands, cnt21b4, m22d4, m22d8, strat0,
    recs ([(word_index, value)] in the 0x2344 block), h_acc/h_bp (the
    handleA seed), seed_acc/seed_cnt (the [0x2a10]/[0x2a18] seeds).
    """
    ft, field, count, src, w22dc = case["ft"], case["field"], case["count"], case["src"], case["w22dc"]
    extra = case.get("extra", {})
    n_bands = extra.get("n_bands", 0)
    cnt21b4 = extra.get("cnt21b4", 0)
    m22d4 = extra.get("m22d4", 0)
    m22d8 = extra.get("m22d8", 0)
    strat0 = extra.get("strat0", 0)
    recs = extra.get("recs", [])
    seed_acc = extra.get("seed_acc", 0)
    seed_cnt = extra.get("seed_cnt", 0)
    src_words = "\n".join(f"    .word {v}" for v in src)
    ha = _handle_words(BUFA)
    # The handleA seed: caseG/caseG2 = the 16c f0-post state; caseG3 =
    # the TRUE drive#10 input (16j: the f1 Begain transfer — framer
    # {acc=0x4, bp=0x2} copied onto the composer handle, write 1 byte
    # into the buffer after the flush drain).
    ha[2] = extra.get("h_acc", 0)
    ha[3] = extra.get("h_bp", 8)
    h_woff = extra.get("h_woff", 0)
    if h_woff:
        ha[4] = BUFA + h_woff
        ha[5] = BUFA + h_woff
        # Real headroom (spare−write ≈ 0xa37): keep GetUnWrote positive.
        ha[6] = BUFA + 0xA40
    hb = _handle_words(BUFB)

    def hw(base, words):
        return "\n".join(f"    .word {v}" for v in words)

    # The captured strat/rec injections (ascending: 0x231C < 0x2344 <
    # 0x29CC — they slot between FIELD and COUNT).
    extra_orgs = ""
    if strat0:
        extra_orgs += (f".org {COMPOSER + 0x231C:#x}\n"
                       f"    .byte {strat0}\n")
    for idx, val in recs:
        extra_orgs += (f".org {COMPOSER + 0x2344 + 4 * idx:#x}\n"
                       f"    .word {val}\n")
    # Round 16i: workbuf pre-seed — the captured f0 residue in the
    # fold-region tail (workbuf+0x70..0x88, the PCM-like words the 16b
    # wide scan saw). Tests whether the vendor's EntropySearch/GRiceWrite
    # read BEYOND the mirror's count-bounded range (fold[0..count]).
    wb_pre = extra.get("wb_pre", [])
    wb_orgs = ""
    for off, val in wb_pre:
        wb_orgs += f".org {WORKBUF + off:#x}\n    .word {val}\n"

    return f"""    // GRice_C10(composer) — the REAL sub-functions run via the baked
    // PLT/GOT (internal symbols -> library vaddr; imports -> stubs).
    r0 = #{COMPOSER:#x}
    r3 = #{GRICE_C10:#x}
    callr r3
    r3 = #{MARKER:#x}
    memw(r3) = #0xDEAD
drv_spin:
    jump drv_spin

// ---- fixture data (.org ASCENDING; gaps zero-fill) ----
.org {COMPOSER + OFF_MASK:#x}
    .byte 1
.org {COMPOSER + OFF_N:#x}
    .word {n_bands}
.org {COMPOSER + OFF_COMP8:#x}
    .word {COMP8}
.org {COMPOSER + OFF_FT:#x}
    .byte {ft}
.org {COMPOSER + OFF_21B4:#x}
    .word {cnt21b4}
.org {COMPOSER + OFF_HANDLE_A:#x}
{hw(0, ha)}
.org {COMPOSER + OFF_22D4:#x}
    .word {m22d4}
.org {COMPOSER + OFF_22D8:#x}
    .word {m22d8}
.org {COMPOSER + OFF_22DC:#x}
    .word {w22dc}
.org {COMPOSER + OFF_FIELD:#x}
    .word {field}
{extra_orgs}.org {COMPOSER + OFF_COUNT:#x}
    .word {count}
.org {COMPOSER + OFF_ACC:#x}
    .word {seed_acc & 0xFFFFFFFF}
    .word {(seed_acc >> 32) & 0xFFFFFFFF}
.org {COMPOSER + OFF_CNT:#x}
    .word {seed_cnt & 0xFFFFFFFF}
    .word {(seed_cnt >> 32) & 0xFFFFFFFF}
.org {COMPOSER + OFF_WB:#x}
    .word {WORKBUF}
.org {COMPOSER + OFF_HANDLE_B:#x}
{hw(0, hb)}
{wb_orgs}.org {SRC:#x}
{src_words}
.org {MARKER:#x}
    .word 0
"""


# Cases: (label, ft, field, count, src, w22dc).
# caseA: minimal — count=2, small codes (max_k likely 0).
# caseB: max_k exposure — count=16, alternating +/-160 codes so the
#        entropy search picks a non-zero k (the UE marker value and the
#        dynamic len_width become observable).
CASES = [
    ("caseA", 0x10, 0x10, 2, [4, -8], 0),
    ("caseB", 0x10, 0x10, 16, [160, -160, 320, -320, 480, -480, 640, -640,
                               800, -800, 960, -960, 1120, -1120, 1280, -1280], 0),
    # caseC: count=0 — GRiceSetup no blocks (workbuf[0]=0), EntropySearch
    # max_k=0 (UE(0)="1"), GRiceWrite early-exit (no length field).
    # Isolates: the chunk-size write's handleB effect + the UE/pred bits.
    ("caseC", 0x10, 0x10, 0, [4, -8], 0),
    # caseD: caseA with w22dc=1 — the pred T1 tail write becomes (1,1).
    ("caseD", 0x10, 0x10, 2, [4, -8], 1),
    # caseE: ft=0x00 — no field write (branch None); WriteChunkSize takes
    # the FT&~1==0 path (r3=N). Isolates the gw length-field width from
    # the field write.
    ("caseE", 0x00, 0x10, 2, [4, -8], 0),
    # caseF: ft=0x00 + count=0 — the discriminator for the chunk-write
    # target: H1 (chunk -> handleA) predicts acc=0x20/bitpos=5; H2
    # (UE(0)=2bits, chunk -> handleB no-op) predicts acc=0x40/bitpos=5.
    ("caseF", 0x00, 0x10, 0, [4, -8], 0),
    # caseG (round 16e): the CAPTURED frame-1 drive input (c8p16b/
    # c8p16c logs) — adjudicates the 16d 40-bit acc2a10 gap. The real
    # code matrix [0x10, 0×15], the captured pred fields (cnt21b4=8,
    # m22d4=5, m22d8=5, strat0=6, rec block), the 16c handle seed
    # (acc=0x40, bitpos=4) and the accumulator seeds (0x40/0x8). Note
    # m22d4=5 also places byte 0x05 at 0x22d4 — the symbol-window
    # overlap is fixture-consistent with the capture.
    ("caseG", 0x10, 0x10, 8, [0x10] + [0] * 15, 0, {
        "n_bands": 1, "cnt21b4": 8, "m22d4": 5, "m22d8": 5,
        "strat0": 6, "recs": [(36, 1), (40, 0x12), (41, 0x12)],
        "h_acc": 0x40, "h_bp": 4, "seed_acc": 0x40, "seed_cnt": 0x8,
    }),
    # caseG2 (round 16i): caseG + the captured workbuf fold-tail
    # residue (workbuf+0x70..0x88, the PCM-like words from the 16b wide
    # scan) — tests whether the vendor's EntropySearch/GRiceWrite read
    # beyond the mirror's count-bounded fold range.
    ("caseG2", 0x10, 0x10, 8, [0x10] + [0] * 15, 0, {
        "n_bands": 1, "cnt21b4": 8, "m22d4": 5, "m22d8": 5,
        "strat0": 6, "recs": [(36, 1), (40, 0x12), (41, 0x12)],
        "h_acc": 0x40, "h_bp": 4, "seed_acc": 0x40, "seed_cnt": 0x8,
        "wb_pre": [
            (0x70, 0x18400000), (0x74, 0x79404000), (0x78, 0xda40c000),
            (0x7C, 0x3b410000), (0x80, 0x9c418000), (0x84, 0xfd41c000),
            (0x88, 0x5e424000),
        ],
    }),
    # caseG3 (round 16j): the TRUE drive#10 input seed — the f1 Begain
    # transfer (16g stop #57 dump: framer {acc=0x4, bp=0x2} copied onto
    # the composer handle; write 1 byte in after the flush drain;
    # spare headroom 0xa40). caseG/caseG2's {acc=0x40, bp=4, write=0}
    # was the raw f0-post state — wrong on all three fields.
    ("caseG3", 0x10, 0x10, 8, [0x10] + [0] * 15, 0, {
        "n_bands": 1, "cnt21b4": 8, "m22d4": 5, "m22d8": 5,
        "strat0": 6, "recs": [(36, 1), (40, 0x12), (41, 0x12)],
        "h_acc": 0x4, "h_bp": 2, "h_woff": 1,
        "seed_acc": 0x40, "seed_cnt": 0x8,
    }),
    # caseG3z (round 16l): caseG3 with the ALL-ZERO code matrix —
    # isolates the vendor's GW zero-code writes (len + 4×[enc(0,k)×2]):
    # the BUFA non-zero length reads off k directly (k=0 → ~6 bytes,
    # k=3 → ~9 bytes). EntropySearch max_k also drops to 0 (UE 1 bit).
    ("caseG3z", 0x10, 0x10, 8, [0] * 16, 0, {
        "n_bands": 1, "cnt21b4": 8, "m22d4": 5, "m22d8": 5,
        "strat0": 6, "recs": [(36, 1), (40, 0x12), (41, 0x12)],
        "h_acc": 0x4, "h_bp": 2, "h_woff": 1,
        "seed_acc": 0x40, "seed_cnt": 0x8,
    }),
]


def s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


def s64(hi, lo):
    v = (hi << 32) | (lo & 0xFFFFFFFF)
    return v - (1 << 64) if v >= (1 << 63) else v


def words_to_bytes(ws, n):
    out = bytearray()
    for w in ws:
        out += (w & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out[:n])


op_so = ""  # set in __main__ (the library path)

# ---- process mode (round 11): vendor AxCompressorProcess (0xc1e0) ----
PROCESS = 0xC1E0

# Process-fixture composer fields (relative to COMPOSER):
P_OFF_N = 0x4          # comp[4] = bands = 2
P_OFF_COMP8 = 0x8      # comp[8] → SRC
P_OFF_COMP0C = 0xC     # comp[0xc] = 0x40: the skip-clear range
#                     # C+0x10+0x40*4-0x50 = C+0xc0 .. C+0x150 stays
#                     # clear of the composer header (comp0xc=0 made
#                     # the range run through comp[0..0xc] itself —
#                     # k=17 zeroed comp[4], killing band 1; k=18
#                     # zeroed comp[8], collapsing GRiceSetup's src)
P_OFF_GATE = 0x2968    # Huff gate = 0x100
P_OFF_PEND = 0x29E4    # pend = 2
P_OFF_CONSUMED = 0x29E8
P_OFF_MASK = 0x29F8    # mask = -2 → N = (2-0) & 2 = 2
P_OFF_D29DC = 0x29DC
P_OFF_D29E0 = 0x29E0
P_OFF_D21CC = 0x21CC   # first-call init flag (caseP1: 0, caseP2: 0xff)


def build_process_body(d21cc):
    """The driver body + fixture for a vendor Process call."""
    ha = _handle_words(BUFA)
    hb = _handle_words(BUFB)

    def hw(words):
        return "\n".join(f"    .word {v}" for v in words)

    return f"""    // AxCompressorProcess(composer) — the REAL chain: Process →
    // C08Run (skip path) → mode tail-dispatch → GRice_C10.
    r0 = #{COMPOSER:#x}
    r3 = #{PROCESS:#x}
    callr r3
    r3 = #{MARKER:#x}
    memw(r3) = #0xDEAD
drv_spin:
    jump drv_spin

// ---- fixture data (.org ASCENDING; gaps zero-fill) ----
.org {COMPOSER + 0x0:#x}
    .byte 1
.org {COMPOSER + P_OFF_N:#x}
    .word 2
.org {COMPOSER + P_OFF_COMP8:#x}
    .word {COMP8}
.org {COMPOSER + P_OFF_COMP0C:#x}
    .word 0x40
.org {COMPOSER + 0xC0:#x}
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
.org {COMPOSER + 0x12A5:#x}
    .byte 0x10
.org {COMPOSER + P_OFF_D21CC:#x}
    .word {d21cc}
.org {COMPOSER + OFF_HANDLE_A:#x}
{hw(ha)}
.org {COMPOSER + 0x22D0:#x}
    .byte 4
.org {COMPOSER + OFF_22D4:#x}
    .word 0
.org {COMPOSER + OFF_22D8:#x}
    .word 0
.org {COMPOSER + OFF_22DC:#x}
    .word 0
.org {COMPOSER + 0x22E0:#x}
    .word 0x1000
.org {COMPOSER + 0x22F0:#x}
    .word 0x2000
.org {COMPOSER + OFF_FIELD:#x}
    .word 0x10
.org {COMPOSER + 0x2300:#x}
    .word 0x3000
.org {COMPOSER + 0x2310:#x}
    .word 0x4000
.org {COMPOSER + P_OFF_GATE:#x}
    .word 0x100
.org {COMPOSER + OFF_COUNT:#x}
    .word {q_n}
.org {COMPOSER + P_OFF_D29DC:#x}
    .word 0
.org {COMPOSER + P_OFF_D29E0:#x}
    .word 0
.org {COMPOSER + P_OFF_PEND:#x}
    .word 2
.org {COMPOSER + P_OFF_CONSUMED:#x}
    .word 0
.org {COMPOSER + P_OFF_MASK:#x}
    .word -2
.org {COMPOSER + OFF_ACC:#x}
    .word 0
    .word 0
.org {COMPOSER + OFF_CNT:#x}
    .word 0
    .word 0
.org {COMPOSER + OFF_WB:#x}
    .word {WORKBUF}
.org {COMPOSER + OFF_HANDLE_B:#x}
{hw(hb)}
.org {SRC:#x}
    .word 4
    .word -8
.org {MARKER:#x}
    .word 0
"""


# Process readback layout: (label, addr, count) — the ledger the Rust
# replay asserts.
P_READS = [
    ("marker", MARKER, 1),
    ("handleA", COMPOSER + OFF_HANDLE_A, 11),
    ("BUFA", BUFA, 16),
    ("acc", COMPOSER + OFF_ACC, 2),
    ("cnt", COMPOSER + OFF_CNT, 2),
    ("wb0", WORKBUF, 1),
    ("N", COMPOSER + OFF_COUNT, 1),
    ("consumed", COMPOSER + P_OFF_CONSUMED, 1),
    ("flagword", COMPOSER + 0x29FC, 1),
    ("d21cc", COMPOSER + P_OFF_D21CC, 1),
    ("d22dc", COMPOSER + OFF_22DC, 1),
    ("d21d0", COMPOSER + 0x21D0, 1),
    ("d21b0", COMPOSER + 0x21B0, 1),
    ("d22d4", COMPOSER + OFF_22D4, 1),
    ("d21dc", COMPOSER + 0x21DC, 1),
    ("resetW", COMPOSER + OFF_FIELD, 8),
    ("resetB_lo", COMPOSER + 0x12A0, 1),  # bytes 0x12a1/0x12a2 = b1/b2
    ("resetB_hi", COMPOSER + 0x12B4, 1),  # bytes 0x12b5/0x12b6 = b1/b2
    ("rec0", COMPOSER + 0x1B10, 53),
    ("rec1", COMPOSER + 0x1BE4, 53),
    ("w2324", COMPOSER + 0x2324, 2),
    ("skipreg", COMPOSER + 0xC0, 24),
    ("cwbuf", COMPOSER + 0x10, 10),
]


def run_pcase(label, d21cc):
    body = build_process_body(d21cc)
    read_cmds = [(addr, count) for (_, addr, count) in P_READS]
    words, trap = op.run_driver(op_so, body, read_cmds, sleep=2.5)
    out = {}
    i = 0
    for (name, _, count) in P_READS:
        out[name] = words[i:i + count]
        i += count
    out["trap"] = trap
    out["label"] = label
    return out


def pcase_expect(label, d21cc):
    """The mirror's prediction (process.rs tests vendor_case_p1/p2)."""
    init = d21cc != 0
    pred_val = 1 if init else 0
    ha_acc = 0x60 if pred_val else 0x20
    rec_init = {}
    if init:
        for k in range(7):
            rec_init.update({20 + 3 * k: 0xF4,
                             21 + 3 * k: 8, 22 + 3 * k: -1})
    rec = {20: 0xF4, 21: 8, 22: -1}
    return {
        "done": True,
        "N": 2,
        "consumed": 2,
        "flag": 1,
        "d21cc": 0,
        "d22dc": 0xFF if init else 0,
        "d21d0": 0xA,
        "d21b0": 8,
        "d22d4": 0,
        "d21dc": 0,
        "resetW": [0] * 8,
        "ha_acc": ha_acc,
        "ha_bp": 5,
        "ha_woff": 1,
        "BUFA0": 4,
        "acc": 11,
        "cnt": 2,
        "wb0": 2,
        "rec": rec,
        "rec_init": rec_init,
    }


def check_pcase(r):
    """Compare the vendor readback against the mirror prediction."""
    want = pcase_expect(r["label"], 0xFF if r.get("init") else 0)
    errs = []
    if r["marker"][0] != 0xDEAD:
        errs.append("marker")
    if r["trap"] != 0:
        errs.append(f"trap={r['trap']:#x}")

    def w(name, i=0):
        return s32(r[name][i])

    if w("N") != want["N"]:
        errs.append(f"N={w('N')} want {want['N']}")
    if w("consumed") != want["consumed"]:
        errs.append(f"consumed={w('consumed')}")
    if r["flagword"][0] & 0xFF != want["flag"]:
        errs.append(f"flag={r['flagword'][0] & 0xFF}")
    if w("d21cc") != want["d21cc"]:
        errs.append(f"d21cc={w('d21cc')}")
    if w("d22dc") != want["d22dc"]:
        errs.append(f"d22dc={w('d22dc')} want {want['d22dc']:#x}")
    if w("d21d0") != want["d21d0"]:
        errs.append(f"d21d0={w('d21d0'):#x}")
    if w("d21b0") != want["d21b0"]:
        errs.append(f"d21b0={w('d21b0')}")
    if w("d22d4") != want["d22d4"]:
        errs.append(f"d22d4={w('d22d4')}")
    if w("d21dc") != want["d21dc"]:
        errs.append(f"d21dc={w('d21dc')}")
    if [s32(x) for x in r["resetW"]] != want["resetW"]:
        errs.append(f"resetW={r['resetW']}")
    lo, hi = r["resetB_lo"][0], r["resetB_hi"][0]
    rb = [(lo >> 8) & 0xFF, (lo >> 16) & 0xFF,
          (hi >> 8) & 0xFF, (hi >> 16) & 0xFF]
    if rb != [0, 0, 0, 0]:
        errs.append(f"resetB={[hex(x) for x in rb]}")
    ha = r["handleA"]
    if (ha[2] & 0xFF, ha[3] & 0xFF, ha[5] - BUFA) != (
            want["ha_acc"], want["ha_bp"], want["ha_woff"]):
        errs.append(
            f"handleA acc={ha[2] & 0xFF:#x} bp={ha[3] & 0xFF} "
            f"woff={ha[5] - BUFA}")
    if r["BUFA"][0] & 0xFF != want["BUFA0"]:
        errs.append(f"BUFA0={r['BUFA'][0] & 0xFF:#x}")
    aw = r["acc"]
    if s64(aw[1], aw[0]) != want["acc"]:
        errs.append(f"acc={s64(aw[1], aw[0])}")
    cw = r["cnt"]
    if s64(cw[1], cw[0]) != want["cnt"]:
        errs.append(f"cnt={s64(cw[1], cw[0])}")
    if w("wb0") != want["wb0"]:
        errs.append(f"wb0={w('wb0')}")
    for tag, rec in (("rec0", r["rec0"]), ("rec1", r["rec1"])):
        got = {i: s32(v) for i, v in enumerate(rec)}
        for idx, val in list(want["rec"].items()) + \
                list(want["rec_init"].items()):
            if got[idx] != val:
                errs.append(f"{tag}[{idx:#x}]={got[idx]:#x} want {val:#x}")
    # the skip clear (comp0xc=0x40, k=0..19 per band — the packet
    # stores through the PRE-increment r2): band 0 → 0..19, band 1 →
    # 1..20; union 0..20 zeroed, 21..23 keep the 0x5A prefill.
    sk = [s32(x) for x in r["skipreg"]]
    for idx in range(0, 21):
        if sk[idx] != 0:
            errs.append(f"skip[{idx}]={sk[idx]:#x} want 0")
            break
    for idx in (21, 22, 23):
        if sk[idx] != s32(0x5A5A5A5A):
            errs.append(f"skip[{idx}]={sk[idx]:#x} want prefill")
    if [s32(x) for x in r["w2324"]] != [0, 0]:
        errs.append(f"w2324={r['w2324']}")
    return errs


# ---- quantize mode (round 13): the C08Run quantize path with the
# SIMPLEST handler — strategy 4 (table[3] → 0x9d10: ws[4] = 1 + return,
# post-slot pattern). No LPC chain, no block internals, no 0xa500
# region: a clean empirical readout of the cascade + RunQuantStrategy
# skeleton + epilogue + code write-back.
#
# Fixture: bands=1, N=8 (pend=8, mask=-8), TYPE[0]=1 > 0, strategy mask
# [C+0x21e0] = 0x10 (bit 4 only), [C+0x21bc] = 0 (band bit CLEAR → the
# a18c p0-true branch SKIPS the mask update — the mask survives; the
# oracle's 0x1c0 preservation proves its band bit is 0 too), w22dc=0
# (d21cc=0), cnt21b4=0, FT=0x10, gate=0x100.
Q_WORKBUF = 0x21000          # wsA = +0x40 = 0x21040, wsB = +0x27a0
Q_SRC = 0x27000              # comp8 = (Q_SRC - C - 0x10)/4 = 0x3bc0
Q_COMP8 = (Q_SRC - COMPOSER - 0x10) // 4
Q_WSA = Q_WORKBUF + 0x40
Q_WSB = Q_WORKBUF + 0x27A0


def build_quant_body():
    # Q_DIRECT=1: call C08Run (0x9fc0) straight, bypassing Process.
    q_call = 0x9FC0 if os.environ.get("Q_DIRECT") else PROCESS
    q_d21cc = 0xFF if os.environ.get("Q_INIT") else 0
    # Q_DISPATCH=1: the c520 dispatch route — [C+0x2968] = 0 makes the
    # Process P0 path jump to c520 (callr [C+0x2a08], r0 = composer)
    # INSTEAD of the zero-clear block (c4e0-c51c, which wipes FT[0..7]
    # = C+0x22f4..0x2310). With [C+0x2a08] = C08Run the call reaches
    # the quantize gate with FT[0] = the field word intact — the route
    # the round-14 gate analysis says the oracle c=8 flow used (its
    # ws+0x2054 template witness = 0x10 = FT[0] at RunQuantStrategy
    # time, impossible after a zero-clear).
    q_dispatch = bool(os.environ.get("Q_DISPATCH"))
    q_gate = 0 if q_dispatch else 0x100
    # Round 15 (handler internals): Q_MASK selects the strategy the
    # cascade scan matches (first-match wins; default 0x10 = strategy
    # 4); Q_N arms [C+0x29cc] so the DIRECT run executes the TRUK
    # sample loop + the code write-back (Process computes N; the
    # direct call reads the fixture word).
    q_mask = int(os.environ.get("Q_MASK", "0x10"), 0)
    q_n = int(os.environ.get("Q_N", "0"), 0)
    q_disp_block = (f"""
.org {COMPOSER + 0x2a08:#x}
    .word 0x9fc0""" if q_dispatch else "")
    ha = _handle_words(BUFA)
    hb = _handle_words(BUFB)

    def hw(words):
        return "\n".join(f"    .word {v}" for v in words)

    src_words = "\n".join(
        ["    .word 4"] + ["    .word 0"] * 15
    )
    return f"""    // pre-call captures: the fixture values as loaded (debug slots at
    // MARKER+0x10.. — settles whether the gate sees TYPE=1)
    r4 = #{MARKER + 0x10:#x}
    r5 = #{COMPOSER + 0x231C:#x}
    r6 = memw(r5)
    memw(r4+#0x0) = r6
    r5 = #{COMPOSER + 0x21CC:#x}
    r6 = memw(r5)
    memw(r4+#0x4) = r6
    r5 = #{COMPOSER + 0x4:#x}
    r6 = memw(r5)
    memw(r4+#0x8) = r6
    r5 = #{COMPOSER + 0x21E0:#x}
    r6 = memw(r5)
    memw(r4+#0xc) = r6
    r4 = #{MARKER + 0x40:#x}
    r5 = #{COMPOSER + 0x22F4:#x}
    r6 = memw(r5)
    memw(r4+#0x0) = r6
    r5 = #{COMPOSER + 0x21BC:#x}
    r6 = memw(r5)
    memw(r4+#0x4) = r6
    r5 = #{COMPOSER + 0x2310:#x}
    r6 = memw(r5)
    memw(r4+#0x8) = r6
    r5 = #{COMPOSER + 0x29CC:#x}
    r6 = memw(r5)
    memw(r4+#0xc) = r6
    // AxCompressorProcess(composer) — the quantize path runs:
    // band 0 TYPE=1 > 0 → cascade → strategy 4 (ws[4]=1) → epilogue →
    // code write-back → GRice_C10 (N=8).
    r0 = #{COMPOSER:#x}
    r3 = #{q_call:#x}
    callr r3

    // post-call captures
    r4 = #{MARKER + 0x20:#x}
    r5 = #{COMPOSER + 0x231C:#x}
    r6 = memw(r5)
    memw(r4+#0x0) = r6
    r5 = #{COMPOSER + 0x4:#x}
    r6 = memw(r5)
    memw(r4+#0x4) = r6
    r5 = #{COMPOSER + 0x8:#x}
    r6 = memw(r5)
    memw(r4+#0x8) = r6
    r5 = #{COMPOSER + 0x21E0:#x}
    r6 = memw(r5)
    memw(r4+#0xc) = r6
    r4 = #{MARKER + 0x30:#x}
    r5 = #{COMPOSER + 0x21B0:#x}
    r6 = memw(r5)
    memw(r4+#0x0) = r6
    r5 = #{COMPOSER + 0x21D0:#x}
    r6 = memw(r5)
    memw(r4+#0x4) = r6
    r5 = #{COMPOSER + 0x0:#x}
    r6 = memw(r5)
    memw(r4+#0x8) = r6
    r5 = #{COMPOSER + 0x29E8:#x}
    r6 = memw(r5)
    memw(r4+#0xc) = r6
    r4 = #{MARKER + 0x50:#x}
    r5 = #{COMPOSER + 0x2310:#x}
    r6 = memw(r5)
    memw(r4+#0x0) = r6
    r5 = #{COMPOSER + 0x2314:#x}
    r6 = memw(r5)
    memw(r4+#0x4) = r6
    r5 = #{COMPOSER + 0x2318:#x}
    r6 = memw(r5)
    memw(r4+#0x8) = r6
    r3 = #{MARKER:#x}
    memw(r3) = #0xDEAD
drv_spin:
    jump drv_spin

// ---- fixture data (.org ASCENDING; gaps zero-fill) ----
.org {COMPOSER + 0x0:#x}
    .byte 1
.org {COMPOSER + P_OFF_N:#x}
    .word 1
.org {COMPOSER + P_OFF_COMP8:#x}
    .word 0x3bfc
.org {COMPOSER + P_OFF_COMP0C:#x}
    .word 0x40
.org {COMPOSER + 0x12A5:#x}
    .byte 0x10
.org {COMPOSER + 0x21B0:#x}
    .word 0
.org {COMPOSER + 0x21BC:#x}
    .word 0
.org {COMPOSER + P_OFF_D21CC:#x}
    .word {q_d21cc}
.org {COMPOSER + 0x21E0:#x}
    .word {q_mask}
.org {COMPOSER + OFF_HANDLE_A:#x}
{hw(ha)}
.org {COMPOSER + 0x22D0:#x}
    .byte 4
.org {COMPOSER + OFF_22D4:#x}
    .word 0
.org {COMPOSER + OFF_22D8:#x}
    .word 0
.org {COMPOSER + OFF_22DC:#x}
    .word 0
.org {COMPOSER + 0x22E0:#x}
    .word 0x1000
.org {COMPOSER + 0x22F0:#x}
    .word 0x2000
.org {COMPOSER + OFF_FIELD:#x}
    .word 0x10
.org {COMPOSER + 0x2300:#x}
    .word 0x3000
.org {COMPOSER + 0x2310:#x}
    .word 0x4000
.org {COMPOSER + 0x2314:#x}
    .word 0xbb
    .word 0xcc
.org {COMPOSER + 0x231C:#x}
    .word 1
.org {COMPOSER + 0x2320:#x}
    .word 0x5000
.org {COMPOSER + 0x2330:#x}
    .word 0x6000
.org {COMPOSER + 0x2340:#x}
    .word 0x7000
.org {COMPOSER + 0x2350:#x}
    .word 0x8000
.org {COMPOSER + P_OFF_GATE:#x}
    .word {q_gate}
.org {COMPOSER + OFF_COUNT:#x}
    .word {q_n}
.org {COMPOSER + P_OFF_D29DC:#x}
    .word 0
.org {COMPOSER + P_OFF_D29E0:#x}
    .word 0
.org {COMPOSER + P_OFF_PEND:#x}
    .word 8
.org {COMPOSER + P_OFF_CONSUMED:#x}
    .word 0
.org {COMPOSER + P_OFF_MASK:#x}
    .word -8
{q_disp_block}
.org {COMPOSER + OFF_ACC:#x}
    .word 0
    .word 0
.org {COMPOSER + OFF_CNT:#x}
    .word 0
    .word 0
.org {COMPOSER + OFF_WB:#x}
    .word {Q_WORKBUF}
.org {COMPOSER + OFF_HANDLE_B:#x}
{hw(hb)}
.org {MARKER:#x}
    .word 0
.org {Q_WSA:#x}
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
    .word 0x5a5a5a5a
.org {Q_SRC:#x}
{src_words}
"""


Q_READS = [
    ("marker", MARKER, 1),
    ("dbgpre", MARKER + 0x10, 4),
    ("dbgpre2", MARKER + 0x40, 4),
    ("dbgpost3", MARKER + 0x50, 3),
    ("dbgpost", MARKER + 0x20, 4),
    ("dbgpost2", MARKER + 0x30, 4),
    ("handleA", COMPOSER + OFF_HANDLE_A, 11),
    ("BUFA", BUFA, 16),
    ("acc", COMPOSER + OFF_ACC, 2),
    ("cnt", COMPOSER + OFF_CNT, 2),
    ("N", COMPOSER + OFF_COUNT, 1),
    ("consumed", COMPOSER + P_OFF_CONSUMED, 1),
    ("flagword", COMPOSER + 0x29FC, 1),
    ("c2924", COMPOSER + 0x2924, 1),
    ("c2324", COMPOSER + 0x2324, 16),
    ("c231c", COMPOSER + 0x231C, 3),
    ("c22d4", COMPOSER + OFF_22D4, 1),
    ("c21b8", COMPOSER + 0x21B8, 2),   # 0x21b8 + 0x21bc
    ("c21c0", COMPOSER + 0x21C0, 1),
    ("c21c8", COMPOSER + 0x21C8, 1),
    ("c21dc", COMPOSER + 0x21DC, 1),
    ("c22dc", COMPOSER + OFF_22DC, 1),
    ("wsA2030", Q_WSA + 0x2030, 32),
    ("wsA0", Q_WSA, 10),
    ("wsA2684", Q_WSA + 0x2684, 8),
    ("wsA26e4", Q_WSA + 0x26E4, 8),
    ("wsA2734", Q_WSA + 0x2734, 8),
    ("wsB2030", Q_WSB + 0x2030, 8),
    ("wsB0", Q_WSB, 10),
    ("wsA30", Q_WSA + 0x30, 16),
    ("wsA1030", Q_WSA + 0x1030, 12),
    ("wsB30", Q_WSB + 0x30, 8),
    ("wsB1030", Q_WSB + 0x1030, 8),
    ("wsA26c8", Q_WSA + 0x26C8, 8),
    ("toggle", Q_WORKBUF + 0x4F30, 1),
    ("wbptrs", Q_WORKBUF, 4),
    ("SRC", Q_SRC, 16),
    ("rec0", COMPOSER + 0x1B10, 53),
    ("c21b0", COMPOSER + 0x21B0, 1),
    ("c21b4", COMPOSER + 0x21B4, 1),
]


def run_qcase():
    body = build_quant_body()
    read_cmds = [(addr, count) for (_, addr, count) in Q_READS]
    words, trap = op.run_driver(op_so, body, read_cmds, sleep=2.5)
    out = {}
    i = 0
    for (name, _, count) in Q_READS:
        out[name] = words[i:i + count]
        i += count
    out["trap"] = trap
    return out


def run_case(case):
    label, ft, field, count, src, w22dc = case[:6]
    case_d = {"ft": ft, "field": field, "count": count, "src": src,
              "w22dc": w22dc}
    if len(case) > 6:
        case_d["extra"] = case[6]
    body = build_body(case_d)
    read_cmds = [
        (MARKER, 1),
        (COMPOSER + OFF_HANDLE_A, 11),
        (BUFA, 16),
        (COMPOSER + OFF_HANDLE_B, 11),
        (BUFB, 16),
        (COMPOSER + OFF_ACC, 2),
        (COMPOSER + OFF_CNT, 2),
        (WORKBUF, 1),
    ]
    words, trap = op.run_driver(op_so, body, read_cmds, sleep=2.5)
    i = 0

    def take(n):
        nonlocal i
        out = words[i:i + n]
        i += n
        return out

    marker = take(1)[0]
    ha = take(11)
    bufa_w = take(16)
    hb = take(11)
    bufb_w = take(16)
    aw = take(2)
    acc = s64(aw[1], aw[0])  # memory: [0x2a10]=low, [0x2a14]=high
    cw = take(2)
    cnt = s64(cw[1], cw[0])
    wb0 = s32(take(1)[0])
    return {
        "label": label,
        "done": marker == 0xDEAD,
        "trap": trap,
        "handle_a": ha,
        "buf_a": words_to_bytes(bufa_w, 64),
        "handle_b": hb,
        "buf_b": words_to_bytes(bufb_w, 64),
        "acc": acc,
        "cnt": cnt,
        "wb0": wb0,
    }


def emit_rust(r):
    """A Rust test fragment replaying the fixture through the mirror."""
    label, = (r["label"],)
    ha = r["handle_a"]
    hb = r["handle_b"]
    L = []
    L.append(f"        // vendor {label}:")
    L.append(f"        // handleA = {ha}")
    L.append(f"        // BUFA    = {list(r['buf_a'][:16])}")
    L.append(f"        // handleB = {hb}")
    L.append(f"        // BUFB    = {list(r['buf_b'][:16])}")
    L.append(f"        // acc = {r['acc']}, cnt = {r['cnt']}, wb0 = {r['wb0']}")
    return "\n".join(L)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    op_so = sys.argv[1]
    which = sys.argv[2] if len(sys.argv) > 2 else "all"
    bad = 0
    if which in ("all", "grice") or any(c[0] == which for c in CASES):
        for case in CASES:
            if which != "all" and which != "grice" and case[0] != which:
                continue
            r = run_case(case)
            ok = r["done"] and r["trap"] == 0
            bad += not ok
            status = "OK  " if ok else "FAIL"
            print(f"{status} {r['label']}: done={r['done']} "
                  f"trap={r['trap']:#x}")
            print(f"      handleA = {r['handle_a']}")
            print(f"      BUFA[0:16] = {list(r['buf_a'][:16])}")
            print(f"      handleB = {r['handle_b']}")
            print(f"      BUFB[0:16] = {list(r['buf_b'][:16])}")
            print(
                f"      acc = {r['acc']}  cnt = {r['cnt']}  wb0 = {r['wb0']}"
            )
            print(emit_rust(r))
    if which in ("all", "process"):
        for label, d21cc in (("caseP1", 0), ("caseP2", 0xFF)):
            r = run_pcase(label, d21cc)
            r["init"] = d21cc != 0
            errs = check_pcase(r)
            ok = not errs
            bad += not ok
            status = "OK  " if ok else "FAIL"
            print(f"{status} {label}: vendor Process ledger vs mirror")
            print(
                f"      N={s32(r['N'][0])} consumed={s32(r['consumed'][0])} "
                f"flag={r['flagword'][0] & 0xFF} "
                f"d22dc={s32(r['d22dc'][0]):#x} "
                f"d21d0={s32(r['d21d0'][0]):#x} "
                f"d21b0={s32(r['d21b0'][0])}"
            )
            print(
                f"      handleA acc={r['handleA'][2] & 0xFF:#x} "
                f"bp={r['handleA'][3] & 0xFF} "
                f"woff={r['handleA'][5] - BUFA} "
                f"BUFA0={r['BUFA'][0] & 0xFF:#x} "
                f"acc={s64(r['acc'][1], r['acc'][0])} "
                f"cnt={s64(r['cnt'][1], r['cnt'][0])}"
            )
            print(
                f"      rec0[0x50..0x68]="
                f"{[hex(s32(x)) for x in r['rec0'][0x50 // 4:0x68 // 4]]} "
                f"rec0[0xbc]={s32(r['rec0'][47]):#x}"
            )
            if errs:
                for e in errs:
                    print(f"      DIFF: {e}")
    if which in ("all", "quant"):
        r = run_qcase()
        done = r["marker"][0] == 0xDEAD
        bad += not (done and r["trap"] == 0)
        print(f"{'OK  ' if done and r['trap'] == 0 else 'FAIL'} caseQ: "
              f"vendor quantize path (strategy 4 cascade)")
        print(f"      done={done} trap={r['trap']:#x}")
        print(f"      N={s32(r['N'][0])} consumed={s32(r['consumed'][0])}"
              f" flag={r['flagword'][0] & 0xFF}")
        print(f"      dbg pre  (TYPE,d21cc,comp4,mask): "
              + " ".join(f"{s32(v):#x}" for v in r["dbgpre"]))
        print(f"      dbg pre2 (field,d21bc,d2310,Nslot): "
              + " ".join(f"{s32(v):#x}" for v in r["dbgpre2"]))
        print(f"      dbg post (TYPE,comp4,comp8,mask): "
              + " ".join(f"{s32(v):#x}" for v in r["dbgpost"]))
        print(f"      dbg post2 (d21b0,d21d0,comp0w,consumed): "
              + " ".join(f"{s32(v):#x}" for v in r["dbgpost2"]))
        print(f"      dbg post3 (d2310,d2314,d2318): "
              + " ".join(f"{s32(v):#x}" for v in r["dbgpost3"]))
        print(f"      wsA[0..4] (0x5a.. = quantize memset did NOT run): "
              + " ".join(f"{s32(v):#x}" for v in r["wsA0"][:4]))
        print(f"      handleA acc={r['handleA'][2] & 0xFF:#x}"
              f" bp={r['handleA'][3] & 0xFF}"
              f" woff={r['handleA'][5] - BUFA}"
              f" BUFA0={r['BUFA'][0] & 0xFF:#x}"
              f" acc={s64(r['acc'][1], r['acc'][0])}"
              f" cnt={s64(r['cnt'][1], r['cnt'][0])}")
        print(f"      c2924={s32(r['c2924'][0]):#x}"
              f" c22d4={s32(r['c22d4'][0]):#x}"
              f" c21b8={s32(r['c21b8'][0]):#x}/{s32(r['c21b8'][1]):#x}"
              f" c21c0={s32(r['c21c0'][0]):#x}"
              f" c21c8={s32(r['c21c8'][0]):#x}"
              f" c21dc={s32(r['c21dc'][0]):#x}"
              f" c22dc={s32(r['c22dc'][0]):#x}")
        print(f"      type/strat/w2324: "
              + " ".join(f"{s32(v):#x}" for v in r["c231c"]))
        print(f"      wsA[0x2030..]: "
              + " ".join(f"{s32(v):#x}" for v in r["wsA2030"][:12]))
        print(f"      wsA[0x2034]={s32(r['wsA2030'][1]):#x}"
              f" [0x2038]={s32(r['wsA2030'][2]):#x}"
              f" [0x207c]={s32(r['wsA2030'][19]):#x}"
              f" [0x2054]={s32(r['wsA2030'][9]):#x}")
        print(f"      wsA[0..9]: "
              + " ".join(f"{s32(v):#x}" for v in r["wsA0"]))
        print(f"      wsA[0x2684..]: "
              + " ".join(f"{s32(v):#x}" for v in r["wsA2684"][:6]))
        print(f"      wsA[0x26e4..]: "
              + " ".join(f"{s32(v):#x}" for v in r["wsA26e4"][:6]))
        print(f"      wsA[0x2734..]: "
              + " ".join(f"{s32(v):#x}" for v in r["wsA2734"][:6]))
        nz_b = [(i, hex(s32(v))) for i, v in enumerate(r["wsB2030"])
                if s32(v) != 0]
        print(f"      wsB[0x2030..] nonzero: {nz_b}")
        print(f"      wsA[0x30..] recon: "
              + " ".join(f"{s32(v):#x}" for v in r["wsA30"][:8]))
        print(f"      wsA[0x1030..] code: "
              + " ".join(f"{s32(v):#x}" for v in r["wsA1030"][:12]))
        print(f"      wsB[0x30..]/[0x1030..]: "
              + " ".join(f"{s32(v):#x}" for v in r["wsB30"][:4]) + " | "
              + " ".join(f"{s32(v):#x}" for v in r["wsB1030"][:4]))
        print(f"      wsB[0..9]: "
              + " ".join(f"{s32(v):#x}" for v in r.get("wsB0", [0] * 10)))
        print(f"      wsA[0x26c8..]: "
              + " ".join(f"{s32(v):#x}" for v in r["wsA26c8"][:8]))
        print(f"      toggle={s32(r['toggle'][0]):#x}"
              f" wbptrs="
              + " ".join(f"{s32(v):#x}" for v in r["wbptrs"]))
        nz_s = [(i, hex(s32(v))) for i, v in enumerate(r["SRC"])
                if s32(v) != 0]
        print(f"      SRC nonzero: {nz_s}")
        nz_r = [(hex(i), hex(s32(v))) for i, v in enumerate(r["rec0"])
                if s32(v) != 0]
        print(f"      rec0 nonzero: {nz_r[:14]}")
        nz_24 = [(hex(0x2324 + 4 * i), hex(s32(v)))
                 for i, v in enumerate(r["c2324"]) if s32(v) != 0]
        print(f"      c2324 nonzero: {nz_24[:10]}")
        print(f"      c21b0={s32(r['c21b0'][0]):#x}"
              f" c21b4={s32(r['c21b4'][0]):#x}")
    sys.exit(1 if bad else 0)
