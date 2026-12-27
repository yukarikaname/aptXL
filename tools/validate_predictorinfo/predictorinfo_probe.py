#!/usr/bin/env python3
"""Vendor AxComposerWritePredictorInfo validation probe.

Runs the *user-supplied* library's AxComposerWritePredictorInfo under
qemu-system-hexagon for a matrix of synthetic composer states and records
the logical operation sequence it emits:

  * op 0 — AxBitWr_Write(handle, value=r1, width=r2)   (a direct bit write)
  * op 1 — AxWriteUExGRK(handle, value=r1, k=r2)       (unsigned order-k)
  * op 2 — AxWriteExGRK(handle, value=r1, k=r2)        (signed order-k)

The two Exp-Golomb helpers are intercepted with op-tagged recorder stubs
(they are already mirrored as write_ue_k / write_se_k in crates/aptx-r3),
so the probe pins PredictorInfo's own logic — including the packet-level
argument bindings of its residual-register call sites — without needing
the writers' internal bit patterns. Nothing proprietary is stored here:
the vendor code bytes and the strategy jump table are extracted at run
time from the library the user points at.

Usage:
    predictorinfo_probe.py <libaptXAdaptiveEnc3.so> [--record]

Requires: qemu-system-hexagon and llvm-nm / llvm-mc / llvm-objcopy.
"""
import os
import subprocess
import socket
import sys
import tempfile
import time

LLVM = os.environ.get("LLVM_BIN", "")
QEMU = os.environ.get("QEMU_HEXAGON", "qemu-system-hexagon")

COMPOSER = 0x20000
REC_BUF = 0x30000          # count at +0, records (op, a1, a2) at +4
REC_PAIRS = REC_BUF + 4
MARKER = 0x2FF00
STACK = 0x40000
IN_R1 = 0x13579            # distinctive incoming r1 (tail residual probe)
WR_CAP = 256

# PredictorInfo composer field offsets (relative to the composer base).
OFF_N = 0x4                # band count composer[4]
OFF_21B4 = 0x21B4          # record-loop count
OFF_22D4 = 0x22D4          # phase-3 per-band mask word
OFF_22D8 = 0x22D8          # phase-1 bit-0 source / phase-3 guard word
OFF_22DC = 0x22DC          # tail write word
OFF_GATE = 0x22F4          # per-band gate table (words)
OFF_STRAT = 0x231C         # per-band strategy bytes
OFF_W2324 = 0x2324         # per-band words
OFF_REC = 0x2344           # band records (stride 0xbc)
REC_STRIDE = 0xBC

PRED_ADDR = 0xAAD0
PRED_SIZE = 0x360
TABLE_ADDR = 0xF248        # strategy jump table (8 words), pc-relative
TABLE_WORDS = 8
PLT_BITWR = 0x3280
PLT_UEK = 0x32E0
PLT_SEK = 0x32F0
REC0_BODY = 0x3400
REC1_BODY = 0x3500
REC2_BODY = 0x3600


def _tool(name):
    return os.path.join(LLVM, name) if LLVM else name


def sh(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


def nm_func(so, name):
    out = sh([_tool("llvm-nm"), "-S", so]).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] == "T" and parts[3] == name:
            return int(parts[0], 16), int(parts[1], 16)
    raise SystemExit(f"symbol {name} not found in {so}")


def by(b, per=8):
    return "\n".join(
        "    .byte " + ",".join(f"0x{x:02x}" for x in b[i : i + per])
        for i in range(0, len(b), per)
    )


def words_as_bytes(ws):
    out = bytearray()
    for w in ws:
        out += (w & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


# ---------------------------------------------------------------------------
# Recorder stub: records (op, r1, r2) per call. Clobbers r4-r9 only (the
# gricewrite-probe convention); PredictorInfo keeps its live state in
# r0-r3 and r16-r27, which are preserved across the call.
# ---------------------------------------------------------------------------
REC_WORD_STRIDE = 4  # (op, r1, r2, r31-return-addr) per record


def recorder_body(label, op):
    # Records (op, r1, r2, r31). r31 (the call's return address) pins which
    # call site emitted each record. Clobbers r4-r9 only.
    return f"""
.org {label:#x}
REC{op}_BODY:
    r4 = #{REC_BUF:#x}
    r5 = memw(r4)
    p0 = cmp.gtu(r5,#{WR_CAP})
    if (p0) jump rec{op}_done
    r6 = add(r5,#0x1)
    memw(r4) = r6
    r7 = asl(r5,#{REC_WORD_STRIDE:#x})
    r8 = add(r7,#{REC_PAIRS:#x})
    memw(r8) = #{op}
    r9 = add(r8,#0x4)
    memw(r9) = r1
    r9 = add(r8,#0x8)
    memw(r9) = r2
    r9 = add(r8,#0xc)
    memw(r9) = r31
rec{op}_done:
    jumpr r31
"""


# ---------------------------------------------------------------------------
# Model of the vendor routine (the spec for the crates/aptx-r3 mirror).
#
# Empirically pinned facts (see docs/ARCHITECTURE.md §5.3):
#   * call semantics are POST-PACKET: a call sees the register state after
#     its packet's writes commit (same-packet reads still see old values);
#   * the phase-1 gate mask r1 gets a bit only for strategies {3,4,5,8,9}
#     ({2,7} and everything else keep the old mask — `ab54`/`ab68` overwrite
#     the tentative setbit with the old r1);
#   * r23 = {4,5,9} class mask, r24 = {2,7} class mask (gated ordinals);
#   * P3B14 writes (rec[0xb0] >> 1) & 0x3FFF at width 14.
# ops: (op, value, arg2) with op 0 = BitWr(value, width=arg2),
#      1 = WriteUExGRK(value, k=arg2), 2 = WriteExGRK(value, k=arg2).
# ---------------------------------------------------------------------------
def _s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


def _asr(a, s):
    sa = _s32(a & 0xFFFFFFFF)
    return _s32(sa >> (s & 31))


def model_predictorinfo(n, cnt21b4, m22d4, m22d8, w22dc, gates, strats, w2324, recs):
    ops = []

    def bitwr(v, w):
        ops.append((0, v & 0xFFFFFFFF, w & 0xFFFFFFFF))

    def uek(v, k):
        ops.append((1, v & 0xFFFFFFFF, k & 0xFFFFFFFF))

    def sek(v, k):
        ops.append((2, v & 0xFFFFFFFF, k & 0xFFFFFFFF))

    def recw(b, off):
        return recs.get((b, off), 0)

    def gate(b):
        return gates[b] if b < len(gates) else 0

    def strat(b):
        return strats[b] if b < len(strats) else 0

    def w2324_at(b):
        return w2324[b] if b < len(w2324) else 0

    # --- entry: n = composer[4]
    if n <= 0:
        bitwr(1 if w22dc != 0 else 0, 1)  # T1
        return ops

    # --- phase 1: mask build
    r1 = 0     # gate mask (bits for strategies {3,4,5,8,9})
    r23 = 0    # {4,5,9} class mask
    r24 = 0    # {2,7} class mask
    r19m = 0   # m22d8-derived mask
    r18 = 0    # gated ordinal
    m22d8s = m22d8
    for band in range(n):
        if gate(band) != 0:
            st = strat(band)
            r8 = r1 | (1 << r18)          # tentative setbit
            if st > 9:
                r8 = r1
            elif st in (4, 5, 9):
                r23 |= 1 << r18           # keeps the setbit
            elif st in (2, 7):
                r24 |= 1 << r18
                r8 = r1                   # ab54: old mask
            elif st in (3, 8):
                pass                      # keeps the setbit
            else:
                r8 = r1                   # ab68: old mask
            r1 = r8
            r19m |= (m22d8s & 1) << r18
            r18 += 1
        m22d8s >>= 1

    if r18 == 0:
        if r19m != 0:
            bitwr(1, 1)                   # T2 (flag unwritten -> False)
            return ops
        bitwr(1 if w22dc != 0 else 0, 1)  # T1
        return ops

    bitwr(r1, r18)                        # WA
    bitwr((r23 | r24) & 0xFFFFFFFF, r18)  # WB

    # --- phase 2: strategy dispatch
    for band in range(n):
        st = strat(band)
        if st < 2 or st > 9:
            continue
        if st in (2, 7):
            bitwr((w2324_at(band) - 1) & 0xFFFFFFFF, 3)  # P2s2
        elif st in (4, 5, 9):
            for j in range(cnt21b4):
                num = recw(band, 0x10 + 4 * j)
                den = recw(band, 0x60 + 4 * j)
                bitwr(_asr(num, den) & 0xFF, 8)          # P2BW
                uek((den - 10) & 0xFFFFFFFF, 2)          # P2UEK

    # --- tail
    if r19m != 0:
        bitwr(1, 1)                   # T2
        bitwr(r19m, r18)              # T3 (flag is True here) -> phase 3
    else:
        bitwr(1 if w22dc != 0 else 0, 1)  # T1
        # flag True; r19 -> 0; w22dc != 0 -> T3(0, r18) -> phase 3
        if w22dc != 0:
            bitwr(0, r18)

    # --- phase 3: record walk (reached only via T3)
    reached_p3 = (r19m != 0) or (w22dc != 0)
    if not reached_p3:
        return ops
    m22d8m1 = (m22d8 - 1) & 0xFFFFFFFF
    for band in range(n):
        guard = (m22d8m1 >> band) & 1 if band < 32 else 0
        if guard:
            continue
        st = strat(band)
        if st <= 9:
            if st in (1, 2, 4, 5):
                bitwr((recw(band, 0xB0) >> 1) & 0x3FFF, 14)  # P3B14
            elif st in (7, 9):
                sek(recw(band, 0xB0), 3)                    # P3SE
        cnt = cnt21b4 if ((m22d4 >> band) & 1 if band < 32 else 0) else w2324_at(band)
        if cnt > 0:
            for j in range(min(cnt, 4)):
                sek(recw(band, 4 * j), 3)                   # P3LP
    return ops


# ---------------------------------------------------------------------------
# Case matrix (exploratory). Each case sets the synthetic composer fields.
#   n, cnt21b4, m22d4, m22d8, w22dc,
#   gates (list of per-band gate words), strats (per-band strategy bytes),
#   w2324 (per-band words), recs (dict {(band, word_offset): value})
# Record word offsets are relative to the band record base (0x2344+0xbc*b);
# -0x50 / 0x0 / 0xb0 are the fields PredictorInfo reads.
# ---------------------------------------------------------------------------
CASES = [
    # label, n, cnt21b4, m22d4, m22d8, w22dc, gates, strats, w2324, recs
    ("n0",            0, 0, 0, 0, 0,        [],      [],     [],     {}),
    ("nogate",        2, 0, 0, 0, 0,        [0, 0],  [0, 0], [],     {}),
    ("gate1 strat3",  1, 0, 0, 0, 0,        [1],     [3],    [],     {}),
    ("gate1 strat2",  1, 0, 0, 0, 0,        [1],     [2],    [0x21], {}),
    ("gate1 strat4",  1, 2, 0, 0, 0,        [1],     [4],    [],
     {(0, 0x10): 0x111, (0, 0x60): 3, (0, 0x14): 0x222, (0, 0x64): 5}),
    ("gate2 mix",     2, 0, 0, 0, 0,        [1, 1],  [2, 4], [0x31, 0x32],
     {(1, 0x10): 0x444, (1, 0x60): 7}),
    ("m22d8 odd p3",  1, 0, 1, 1, 0,        [1],     [3],    [],
     {(0, 0x0): 0x55, (0, 0xb0): 0x66}),
    ("m22d8 even p3", 1, 0, 1, 2, 0,        [1],     [3],    [],
     {(0, 0x0): 0x55, (0, 0xb0): 0x66}),
    # Phase-3 body probes: w22dc != 0 reaches ad48 (T3) -> phase 3.
    ("p3 b14",        1, 0, 1, 1, 1,        [1],     [4],    [],
     {(0, 0xb0): 0x8000}),
    ("p3 se",         1, 0, 1, 1, 1,        [1],     [9],    [],
     {(0, 0xb0): 0x1234}),
    ("p3 loop",       1, 2, 1, 1, 1,        [1],     [3],    [],
     {(0, 0x0): 0xAA, (0, 0x4): 0xBB}),
]


def build_composer_bytes(case):
    label, n, cnt21b4, m22d4, m22d8, w22dc, gates, strats, w2324, recs = case
    buf = bytearray(COMPOSER_SIZE)
    def setw(off, val):
        buf[off : off + 4] = (val & 0xFFFFFFFF).to_bytes(4, "little")
    def setb(off, val):
        buf[off] = val & 0xFF
    setw(OFF_N, n)
    setw(OFF_21B4, cnt21b4)
    setw(OFF_22D4, m22d4)
    setw(OFF_22D8, m22d8)
    setw(OFF_22DC, w22dc)
    for i, g in enumerate(gates):
        setw(OFF_GATE + 4 * i, g)
    for i, s in enumerate(strats):
        setb(OFF_STRAT + i, s)
    for i, w in enumerate(w2324):
        setw(OFF_W2324 + 4 * i, w)
    for (b, off), val in recs.items():
        setw(OFF_REC + REC_STRIDE * b + off, val)
    return buf


COMPOSER_SIZE = 0x2800


def emit_sparse(base, buf):
    """Emit a bytearray as sparse .org + .byte runs (zero gaps fill with 0)."""
    out = []
    i = 0
    n = len(buf)
    while i < n:
        if buf[i] == 0:
            i += 1
            continue
        j = i
        while j < n and buf[j] != 0:
            j += 1
        out.append(f".org {base + i:#x}")
        out.append(by(bytes(buf[i:j])))
        i = j
    return "\n".join(out)


def build_image(so, case):
    pa, ps = nm_func(so, "AxComposerWritePredictorInfo")
    assert (pa, ps) == (PRED_ADDR, PRED_SIZE), f"PredictorInfo layout {pa:#x} {ps:#x}"
    with open(so, "rb") as f:
        f.seek(PRED_ADDR)
        pred = f.read(PRED_SIZE)
        f.seek(TABLE_ADDR)
        table = f.read(4 * TABLE_WORDS)

    composer = build_composer_bytes(case)

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    r0 = #{COMPOSER:#x}
    r1 = #{IN_R1:#x}
    call PREDINFO
    r3 = #{MARKER:#x}
    memw(r3+#0x0) = #0xDEAD
spin:
    jump spin

.org {PLT_BITWR:#x}
    jump REC0_BODY

.org {PLT_UEK:#x}
    jump REC1_BODY

.org {PLT_SEK:#x}
    jump REC2_BODY
{recorder_body(REC0_BODY, 0)}{recorder_body(REC1_BODY, 1)}{recorder_body(REC2_BODY, 2)}
.org {PRED_ADDR:#x}
PREDINFO:
{by(pred)}

.org {TABLE_ADDR:#x}
{by(table)}

.org {COMPOSER:#x}
{emit_sparse(COMPOSER, composer)}

.org {MARKER:#x}
    .word 0

.org {REC_BUF:#x}
    .word 0
"""


def monitor_cmd(sock, cmd, timeout=3.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    s.settimeout(timeout)
    time.sleep(0.2)
    try:
        s.recv(65536)
    except OSError:
        pass
    s.sendall((cmd + "\n").encode())
    time.sleep(0.3)
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
            if b"(qemu)" in out:
                break
    except OSError:
        pass
    s.close()
    return out.decode(errors="replace")


def parse_words(txt):
    out = []
    for line in txt.splitlines():
        if ":" in line:
            head, _, rest = line.partition(":")
            if head.strip() and all(c in "0123456789abcdefABCDEF" for c in head.strip()):
                for v in rest.split():
                    if v.startswith("0x"):
                        out.append(int(v, 16))
    return out


def s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


def run_case(so, case):
    asm = build_image(so, case)
    with tempfile.TemporaryDirectory() as td:
        sp, op, bp = (os.path.join(td, x) for x in ("case.s", "case.o", "case.bin"))
        sock = os.path.join(td, "case.sock")
        open(sp, "w").write(asm)
        sh([_tool("llvm-mc"), "-triple=hexagon", "-filetype=obj", sp, "-o", op])
        sh([_tool("llvm-objcopy"), "-O", "binary", op, bp])
        proc = subprocess.Popen(
            [QEMU, "-machine", "virt",
             "-device", f"loader,file={bp},addr=0x0",
             "-display", "none",
             "-monitor", f"unix:{sock},server,nowait"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)
        try:
            mark = monitor_cmd(sock, f"xp/1xw {MARKER:#x}")
            cnt = monitor_cmd(sock, f"xp/1xw {REC_BUF:#x}")
            n = parse_words(cnt)
            n = n[0] if n else 0
            recs = []
            if n:
                pt = monitor_cmd(sock, f"xp/{4 * n}xw {REC_PAIRS:#x}")
                pw = parse_words(pt)
                recs = [
                    (s32(pw[4 * i]), s32(pw[4 * i + 1]), s32(pw[4 * i + 2]), s32(pw[4 * i + 3]))
                    for i in range(min(n, len(pw) // 4))
                ]
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    completed = parse_words(mark)[:1] == [0xDEAD]
    return {"completed": completed, "n": n, "recs": recs}


# Call-site map: return address (r31 = packet after the call packet) -> tag.
CALL_SITES = {
    0xABB0: "WA",      # aba8: phase-1 gate write
    0xABBC: "WB",      # abb0: phase-1 class-mask write
    0xAC04: "P2s2",    # abfc: phase-2 strat 2/7 single write
    0xAC38: "P2BW",    # ac30: phase-2 record-loop BitWr (strat 4/9)
    0xAC48: "P2UEK",   # ac3c: phase-2 record-loop WriteUExGRK (strat 4/9)
    0xAC84: "P5BW",    # ac7c: phase-2 record-loop BitWr (strat 5)
    0xAC94: "P5UEK",   # ac88: phase-2 record-loop WriteUExGRK (strat 5)
    0xADB0: "P3B14",   # ada8: phase-3 strat {1,2,4,5} bit-14 write
    0xADCC: "P3SE",    # adc4: phase-3 strat {7,9} WriteExGRK
    0xAE00: "P3LP",    # adec: phase-3 count-loop WriteExGRK
    0xACE8: "T1",      # acdc: tail write (acd0)
    0xAD3C: "T2",      # ad30: tail write
    0xAD54: "T3",      # ad48: tail write + phase-3 entry
}


def fmt_recs(recs):
    return [
        (op, a1, a2, CALL_SITES.get(ra, hex(ra)))
        for (op, a1, a2, ra) in recs
    ]


def emit_rust(rows):
    L = []
    L.append("    #[test]")
    L.append("    fn vendor_predictor_info_matches() {")
    L.append("        // Generated by `tools/validate_predictorinfo/predictorinfo_probe.py`:")
    L.append("        // the operation sequence the vendor emits, per case.")
    for (label, n, cnt21b4, m22d4, m22d8, w22dc, gates, strats, w2324, recs_dict), vendor_recs in rows:
        L.append(f"            // {label}")
        L.append("            {")
        by_band = {}
        for (b, off), val in recs_dict.items():
            by_band.setdefault(b, {})[off // 4] = val
        for b in sorted(by_band):
            offs = by_band[b]
            length = max(offs) + 1
            # Hoist the array to the case-block scope so the reference
            # outlives the `PredInfoInputs` borrow (E0597 otherwise).
            L.append(f"                let mut rec{b}_buf = [0i32; {length}];")
            for wi in sorted(offs):
                L.append(f"                rec{b}_buf[{wi}] = {offs[wi]}i32;")
            L.append(f"                let rec{b}: &[i32] = &rec{b}_buf;")
        rec_entries = [f"rec{b}" if b in by_band else "&[]" for b in range(max(n, 0))]
        recs_field = ", ".join(rec_entries)
        gates_lit = ", ".join(f"{g}i32" for g in gates)
        strats_lit = ", ".join(f"{s}u8" for s in strats)
        w2324_lit = ", ".join(f"{w}i32" for w in w2324)
        L.append("                let inp = PredInfoInputs {")
        L.append(f"                    n_bands: {n}, cnt_21b4: {cnt21b4},")
        L.append(f"                    m22d4: {m22d4}, m22d8: {m22d8}, w22dc: {w22dc},")
        L.append(f"                    gates: &[{gates_lit}],")
        L.append(f"                    strats: &[{strats_lit}],")
        L.append(f"                    w2324: &[{w2324_lit}],")
        L.append(f"                    recs: &[{recs_field}],")
        L.append("                };")
        L.append("                let want = [")
        for (op, v, a, _ra) in vendor_recs:
            if op == 0:
                L.append(f"                    PredInfoOp::BitWr {{ value: {v}i32, width: {a}i32 }},")
            elif op == 1:
                L.append(f"                    PredInfoOp::UExGrK {{ value: {v}i32, k: {a}i32 }},")
            else:
                L.append(f"                    PredInfoOp::ExGrK {{ value: {v}i32, k: {a}i32 }},")
        L.append("                ];")
        nbuf = max(len(vendor_recs), 1)
        L.append(f"                let mut buf = [PredInfoOp::BitWr {{ value: 0, width: 0 }}; {nbuf}];")
        L.append("                let got = predictor_info(&inp, &mut buf).unwrap();")
        L.append(f"                assert_eq!(got, want.len(), \"{label} count\");")
        L.append("                for (i, wv) in want.iter().enumerate() {")
        L.append(f"                    assert_eq!(buf[i], *wv, \"{label} op {{i}}\");")
        L.append("                }")
        L.append("            }")
    L.append("    }")
    return "\n".join(L)


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        raise SystemExit(__doc__)
    so = args[0]
    bad = 0
    rows = []
    for case in CASES:
        label, n, cnt21b4, m22d4, m22d8, w22dc, gates, strats, w2324, recs = case
        r = run_case(so, case)
        # Normalise to u32 bit patterns: the probe reports s32, the model
        # masks to u32; -7 and 0xFFFFFFF9 are the same register value.
        got = [(op, v & 0xFFFFFFFF, a & 0xFFFFFFFF) for (op, v, a, _ra) in r["recs"]]
        want = model_predictorinfo(n, cnt21b4, m22d4, m22d8, w22dc, gates, strats, w2324, recs)
        ok = r["completed"] and got == want
        bad += not ok
        rows.append((case, r["recs"]))  # s32 recs for the emitted test
        status = "OK  " if ok else "DIFF"
        print(f"{status} {label:16s} n={r['n']:3d}  ops={len(got)}")
        if not ok:
            print(f"      got ={got}")
            print(f"      want={want}")
    print(f"\n{len(CASES) - bad}/{len(CASES)} cases match the model")
    if not bad:
        print("\n// ---- paste into crates/aptx-r3/src/predictorinfo.rs (mod vendor_cmp) ----\n")
        print(emit_rust(rows))
    return 1 if bad else 0


if __name__ == "__main__":
    main(sys.argv)
