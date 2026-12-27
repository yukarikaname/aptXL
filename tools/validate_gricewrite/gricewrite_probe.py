#!/usr/bin/env python3
"""Vendor AxEntropyComposerGRiceWrite validation probe.

Runs the *user-supplied* library's AxEntropyComposerGRiceWrite under
qemu-system-hexagon for a matrix of synthetic composer states, intercepts
every AxBitWr_Write call with a recorder stub, and compares the emitted
(value, width) sequence against the reference mirror (grice_write in
crates/aptx-r3). Nothing proprietary is stored here: the vendor code
bytes are extracted at run time from the library the user points at.

The routine calls two internal functions through their PLT slots:
AxBitWr_Write (intercepted by the recorder) and AxHist_GolombRiceEncode
(the real extracted code, so the mirror's encode_words is what gets
checked end-to-end).

Usage:
    gricewrite_probe.py <libaptXAdaptiveEnc3.so>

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
REC = 0x30000
REC_COUNT = REC
REC_PAIRS = REC + 0x100
MARKER = 0x2FF00
STACK = 0x40000
WR_CAP = 512

# Composer field offsets (relative to the composer base).
OFF_COMP0 = 0x0
OFF_NSYM = 0x4
OFF_COMP8 = 0x8
OFF_CODE = 0x10
OFF_HANDLE = 0x2280
OFF_LENW = OFF_HANDLE + 0xC      # handle[0xc]
OFF_R3 = OFF_HANDLE + 0xD        # handle[0xd..]
OFF_SYM = 0x22C8
OFF_TABLE = 0x22F4
OFF_COUNT = 0x29CC
OFF_BITCNT = 0x2A18

GRICEW_ADDR = 0xB210
GRICEW_SIZE = 0x180
GOLENC_ADDR = 0xCDC0
GOLENC_SIZE = 0x84
PLT_BITWR = 0x3280
PLT_GOLENC = 0x32A0
REC_BODY = 0x3300  # recorder body (the PLT slots are one-instruction trampolines)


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


# ---------------------------------------------------------------------------
# Model of the vendor routine (mirrors grice_write in crates/aptx-r3).
# ---------------------------------------------------------------------------
def encode_model(value, k, r3_in):
    """Model of AxHist_GolombRiceEncode -> [word0, width0, word1, width1]."""
    sign = 1 if value < 0 else 0
    folded = (~value) & 0xFFFFFFFF if value < 0 else value
    q = folded >> k
    low_k = folded & ((1 << k) - 1) if k else 0
    suffix = (low_k << 1) | sign
    if q <= 18:
        return [1, q + 1, suffix, k + 1]
    if r3_in == 1:
        t = q - 18
        bl = t.bit_length()
        return [1, 20, (t << (k + 1)) | suffix, k + 2 * bl]
    return [0x800 | (q - 19), 31, suffix, k + 1]


def model_grice_write(comp0, nsym, count, code, sym, table, len_width, r3):
    """Returns the list of (value, width) writes the vendor emits."""
    writes = []
    count_eff = count & ~1
    if count_eff <= 0:
        return writes
    comp0 = int(comp0)
    iter_ = 0
    r19 = 0
    while 2 * iter_ < count_eff:
        r22 = 2 * iter_
        if (r22 & 0x3E) == 0:
            g = r22 >> 6
            if g >= len(r3):
                raise IndexError("r3 bytes exhausted")
            r19 = r3[g]
            # length field: value is the constant 1 (r1 = high half of
            # combine(#0x1, handle)); the width carries r19.
            writes.append((1, len_width + 1 - r19))
        if nsym > 0:
            for i in range(nsym):
                sb = nsym - 1 - i
                r4 = sym[sb]
                if r4 >= len(table):
                    raise IndexError("table exhausted")
                if table[r4] == 0:
                    continue
                base = iter_ * 2 * comp0
                idx1 = base + r4
                idx2 = base + comp0 + r4
                if idx2 >= len(code):
                    raise IndexError("code exhausted")
                # k = r19 (the per-group byte), r3_in = 1 (constant).
                e1 = encode_model(code[idx1], r19, 1)
                e2 = encode_model(code[idx2], r19, 1)
                writes.append((e1[0], e1[1]))
                writes.append((e1[2], e1[3]))
                writes.append((e2[0], e2[1]))
                writes.append((e2[2], e2[3]))
        iter_ += 1
    return writes


# ---------------------------------------------------------------------------
# Case matrix: (label, comp0, nsym, count, code, sym, table, len_width, r3)
# ---------------------------------------------------------------------------
CASES = [
    ("basic 1sym",      1, 1, 2,   [0, 0],        [0],   [1],   8, [0]),
    ("gate skip",       1, 1, 2,   [0, 0],        [0],   [0],   8, [0]),
    ("2sym reverse",    1, 2, 2,   [5, 6, 7, 8],  [0, 1], [1, 1], 8, [0]),
    ("3sym mixed gate", 1, 3, 2,   [1, 2, 3, 4, 5, 6], [0, 1, 2], [1, 0, 1], 8, [0]),
    ("4iters",          1, 1, 8,   list(range(8)), [0],   [1],   8, [0]),
    ("group boundary",  1, 0, 66,  [0],           [],    [1],   8, [3, 5]),
    ("3 groups",        1, 0, 130, [0],           [],    [1],   8, [1, 2, 3]),
    ("escape k=0",      1, 1, 2,   [100, 200],    [0],   [1],   8, [0]),
    ("escape k=1",      1, 1, 2,   [100, 200],    [0],   [1],   8, [1]),
    ("comp0=2",         2, 1, 2,   [0, 0, 0, 0],  [0],   [1],   8, [0]),
    ("r3 nonzero len",  1, 1, 2,   [3, 4],        [0],   [1],   12, [7]),
    ("big code vals",   1, 1, 4,   [1 << 20, (1 << 20) + 1, (2 << 20), (2 << 20) + 1], [0], [1], 8, [0]),
]


def build_image(so, case):
    label, comp0, nsym, count, code, sym, table, len_width, r3 = case
    gw_addr, gw_size = nm_func(so, "AxEntropyComposerGRiceWrite")
    ge_addr, ge_size = nm_func(so, "AxHist_GolombRiceEncode")
    assert (gw_addr, gw_size) == (GRICEW_ADDR, GRICEW_SIZE), f"GRiceWrite layout {gw_addr:#x} {gw_size:#x}"
    assert (ge_addr, ge_size) == (GOLENC_ADDR, GOLENC_SIZE), f"GolombRiceEncode layout {ge_addr:#x} {ge_size:#x}"
    with open(so, "rb") as f:
        f.seek(gw_addr)
        gc = f.read(gw_size)
        f.seek(ge_addr)
        ge = f.read(ge_size)

    code_data = "\n".join("    .word " + str(c) for c in code)
    r3_data = "\n".join("    .byte " + str(b) for b in r3)
    sym_data = "\n".join("    .byte " + str(b) for b in sym) if sym else "    .byte 0"
    table_data = "\n".join("    .word " + str(t) for t in table)

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    r0 = #{COMPOSER:#x}
    r1 = #{COMPOSER + OFF_HANDLE:#x}
    call GRICEW
    r3 = #{MARKER:#x}
    memw(r3+#0x0) = #0xDEAD
spin:
    jump spin

.org {PLT_BITWR:#x}
PLT_BITWR_STUB:
    jump REC_MAIN

.org {PLT_GOLENC:#x}
PLT_GOLENC_STUB:
    jump GOLENC

.org {REC_BODY:#x}
REC_MAIN:
    r4 = #{REC:#x}
    r5 = memw(r4)
    p0 = cmp.gtu(r5,#{WR_CAP})
    if (p0) jump rec_done
    r6 = add(r5,#0x1)
    memw(r4) = r6
    r7 = asl(r5,#0x3)
    r8 = add(r7,#{REC_PAIRS:#x})
    memw(r8) = r1
    r9 = add(r8,#0x4)
    memw(r9) = r2
rec_done:
    jumpr r31

.org {gw_addr:#x}
GRICEW:
{by(gc)}

.org {ge_addr:#x}
GOLENC:
{by(ge)}

.org {COMPOSER:#x}
    .word {comp0}
    .word {nsym}
    .word 0
.org {COMPOSER + OFF_CODE:#x}
{code_data}

.org {COMPOSER + OFF_LENW:#x}
    .byte {len_width}
.org {COMPOSER + OFF_R3:#x}
{r3_data}

.org {COMPOSER + OFF_SYM:#x}
{sym_data}

.org {COMPOSER + OFF_TABLE:#x}
{table_data}

.org {COMPOSER + OFF_COUNT:#x}
    .word {count}

.org {MARKER:#x}
    .word 0

.org {REC:#x}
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
            cnt = monitor_cmd(sock, f"xp/1xw {REC_COUNT:#x}")
            n = parse_words(cnt)
            n = n[0] if n else 0
            pairs = []
            if n:
                pt = monitor_cmd(sock, f"xp/{2 * n}xw {REC_PAIRS:#x}")
                pw = parse_words(pt)
                pairs = [(s32(pw[2 * i]), s32(pw[2 * i + 1])) for i in range(min(n, len(pw) // 2))]
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    completed = parse_words(mark)[:1] == [0xDEAD]
    return {"completed": completed, "n": n, "writes": pairs}


def emit_rust(rows):
    L = []
    L.append("    #[test]")
    L.append("    fn vendor_grice_write_matches() {")
    L.append("        // Generated by `tools/validate_gricewrite/gricewrite_probe.py`:")
    L.append("        // the (value, width) write sequence the vendor emits, per case.")
    for label, comp0, nsym, count, code, sym, table, len_width, r3, writes in rows:
        L.append(f"            // {label}")
        L.append("            {")
        L.append(f"                let inp = GriceWriteInputs {{")
        L.append(f"                    comp0: {comp0}, nsym: {nsym}, count: {count},")
        L.append(f"                    code: &[{', '.join(f'{c}i32' for c in code)}],")
        L.append(f"                    symbol_bytes: &[{', '.join(f'{b}' for b in sym)}],")
        L.append(f"                    table: &[{', '.join(f'{t}i32' for t in table)}],")
        L.append(f"                    len_width: {len_width},")
        L.append(f"                    k_bytes: &[{', '.join(f'{b}' for b in r3)}],")
        L.append("                };")
        L.append(f"                let want: [(i32, i32); {len(writes)}] = [")
        for (v, w) in writes:
            L.append(f"                    ({v}i32, {w}i32),")
        L.append("                ];")
        L.append("                let mut buf = [RiceWrite { value: 0, width: 0 }; 512];")
        L.append("                let n = grice_write(&inp, &mut buf).unwrap();")
        L.append("                assert_eq!(n, want.len(), \"count\");")
        L.append("                for (i, &(ev, ew)) in want.iter().enumerate() {")
        L.append("                    assert_eq!(buf[i].value, ev, \"write {i} value\");")
        L.append("                    assert_eq!(buf[i].width, ew, \"write {i} width\");")
        L.append("                }")
        L.append("            }")
    L.append("    }")
    return "\n".join(L)


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    so = argv[1]
    bad = 0
    rows = []
    for case in CASES:
        label, comp0, nsym, count, code, sym, table, len_width, r3 = case
        r = run_case(so, case)
        try:
            want = model_grice_write(comp0, nsym, count, code, sym, table, len_width, r3)
        except IndexError as e:
            want = None
            print(f"ERR {label}: model error {e}")
        got = r["writes"]
        ok = r["completed"] and want is not None and got == want
        bad += not ok
        rows.append((*case, got if ok else want))
        status = "OK  " if ok else "DIFF"
        detail = "" if ok else f"\n      got={got}\n      want={want} completed={r['completed']}"
        print(f"{status} {label:18s} n={r['n']:3d}{detail}")
    print(f"\n{len(CASES) - bad}/{len(CASES)} cases match the model")
    if not bad:
        print("\n// ---- paste into crates/aptx-r3/src/gricewrite.rs (mod vendor_cmp) ----\n")
        print(emit_rust(rows))
    return 1 if bad else 0


if __name__ == "__main__":
    main(sys.argv)