#!/usr/bin/env python3
"""Vendor AxEntropyComposerGRice_C10 orchestration probe.

Runs the *user-supplied* library's AxEntropyComposerGRice_C10 (0xb390)
under qemu-system-hexagon for synthetic composer fixtures, stubbing every
sub-function it calls through its PLT slot with an op-tagged recorder, and
records the emitted operation sequence. This pins the orchestration: the
frame-type branch, the FT-0x10 field write, and the call order of the
already-mirrored sub-functions (GRiceSetup / EntropySearch / WriteUExGR /
WriteChunkSize / PredictorInfo / GRiceWrite).

Nothing proprietary is stored here: the vendor code bytes are extracted at
run time from the library the user points at; the composer fixtures are
synthetic.

GRice_C10 uses only r0-r3 and r16-r19 (verified: no r4-r15), so the
recorder may clobber r4-r9 (scratch) and r12 (the op carrier the PLT stub
sets before jumping to the common recorder).

Usage:
    gricec10_probe.py <libaptXAdaptiveEnc3.so>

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
REC_BUF = 0x30000
REC_COUNT = REC_BUF
REC_PAIRS = REC_BUF + 0x100
MARKER = 0x2FF00
STACK = 0x40000
REC_COMMON = 0x3700
WR_CAP = 64

C10_ADDR = 0xB390
C10_SIZE = 0x140

# PLT slot -> op id. The recorder logs (op, r1, r2) per call.
OP_BITWR = 0
OP_MEMSET = 1
OP_GRICESETUP = 2
OP_ENTROPY = 3
OP_GETUNWROTE = 4
OP_WRTBITALLOC = 5
OP_WRITEUEXGR = 6
OP_WRITECHUNK = 7
OP_PREDINFO = 8
OP_GRICEWRITE = 9
OP_PTRUPDATE = 10

PLT_OPS = [
    (0x3200, OP_GETUNWROTE),
    (0x3240, OP_MEMSET),
    (0x3280, OP_BITWR),
    (0x32d0, OP_WRITEUEXGR),
    (0x3680, OP_WRITECHUNK),
    (0x3690, OP_WRTBITALLOC),
    (0x36a0, OP_PREDINFO),
    (0x36b0, OP_PTRUPDATE),
    (0x36c0, OP_GRICESETUP),
    (0x36d0, OP_ENTROPY),
    (0x36e0, OP_GRICEWRITE),
]

OP_NAMES = {
    OP_BITWR: "BitWr",
    OP_MEMSET: "memset",
    OP_GRICESETUP: "GRiceSetup",
    OP_ENTROPY: "EntropySearch",
    OP_GETUNWROTE: "GetUnWrote",
    OP_WRTBITALLOC: "WrtBitAlloc",
    OP_WRITEUEXGR: "WriteUExGR",
    OP_WRITECHUNK: "WriteChunkSz",
    OP_PREDINFO: "PredInfo",
    OP_GRICEWRITE: "GRiceWrite",
    OP_PTRUPDATE: "PtrUpdate",
}

# Composer field offsets.
OFF_FT = 0x12A5        # frame-type byte
OFF_FIELD = 0x22F4     # field-write input word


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
# Model of the orchestration (the sequence GRice_C10 emits).
#
# Statically decoded (0xb390): memset -> GRiceSetup -> EntropySearch ->
# GetUnWrote -> FT branch -> [0x11: WriterBitAllocation | 0x10: the field
# BitWr_Write | other: none] -> GetUnWrote -> WriteUExGR -> GetUnWrote ->
# WriteChunkSize -> PredictorInfo -> GRiceWrite -> GetUnWrote ->
# PointerUpdate. The field write (FT 0x10 only) emits
# (value = (field > 0x16 ? -1 : 0) + field - 0x10, width = 3). The
# probe CONFIRMED width 3: the .new reading of `if (p1.new) r2 = #3` at
# 0xb414 holds — p1.new is the same-packet 0xb418 result
# (`field-type == 0x10`), so the incoming p1 (EntropySearch's outgoing)
# is irrelevant and the write fires exactly for FT 0x10.
# ---------------------------------------------------------------------------
def model_c10(ft, field):
    ops = [
        (OP_MEMSET, 0, 0),
        (OP_GRICESETUP, 0, 0),
        (OP_ENTROPY, 0, 0),
        (OP_GETUNWROTE, 0, 0),
    ]
    if ft == 0x11:
        ops.append((OP_WRTBITALLOC, 0, 0))
    elif ft == 0x10:
        val = (-1 if field > 0x16 else 0) + field - 0x10
        ops.append((OP_BITWR, val, 3))  # width 3 per the .new reading
    ops += [
        (OP_GETUNWROTE, 0, 0),
        (OP_WRITEUEXGR, 0, 0),
        (OP_GETUNWROTE, 0, 0),
        (OP_WRITECHUNK, 0, 0),
        (OP_PREDINFO, 0, 0),
        (OP_GRICEWRITE, 0, 0),
        (OP_GETUNWROTE, 0, 0),
        (OP_PTRUPDATE, 0, 0),
    ]
    return ops


# ---------------------------------------------------------------------------
# Case matrix: (label, frame-type byte, field word).
# ---------------------------------------------------------------------------
CASES = [
    ("FT 0x10", 0x10, 0x20),
    ("FT 0x11", 0x11, 0x20),
    ("FT 0x12", 0x12, 0x20),
    ("FT 0x10 f<=0x16", 0x10, 0x10),
]

COMPOSER_SIZE = 0x2800


def build_composer(ft, field):
    buf = bytearray(COMPOSER_SIZE)
    buf[OFF_FT] = ft & 0xFF
    buf[OFF_FIELD : OFF_FIELD + 4] = (field & 0xFFFFFFFF).to_bytes(4, "little")
    return buf


def emit_sparse(base, buf):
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


def plt_stub_asm():
    lines = []
    for addr, op in PLT_OPS:
        lines.append(f".org {addr:#x}")
        lines.append(f"    r12 = #{op}")
        lines.append("    jump REC_COMMON")
    return "\n".join(lines)


def build_image(so, ft, field):
    ca, cs = nm_func(so, "AxEntropyComposerGRice_C10")
    assert (ca, cs) == (C10_ADDR, C10_SIZE), f"C10 layout {ca:#x} {cs:#x}"
    with open(so, "rb") as f:
        f.seek(C10_ADDR)
        c10 = f.read(C10_SIZE)

    composer = build_composer(ft, field)

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    r0 = #{COMPOSER:#x}
    call C10
    r3 = #{MARKER:#x}
    memw(r3+#0x0) = #0xDEAD
spin:
    jump spin

{plt_stub_asm()}

.org {REC_COMMON:#x}
REC_COMMON:
    r4 = #{REC_BUF:#x}
    r5 = memw(r4)
    p0 = cmp.gtu(r5,#{WR_CAP})
    if (p0) jump rec_done
    r6 = add(r5,#0x1)
    memw(r4) = r6
    r7 = asl(r5,#0x2)
    r8 = asl(r7,#0x1)
    r7 = add(r7,r8)
    r8 = add(r7,#{REC_PAIRS:#x})
    memw(r8) = r12
    r9 = add(r8,#0x4)
    memw(r9) = r1
    r9 = add(r8,#0x8)
    memw(r9) = r2
rec_done:
    r0 = #0
    jumpr r31

.org {C10_ADDR:#x}
C10:
{by(c10)}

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


def run_case(so, ft, field):
    asm = build_image(so, ft, field)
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
            recs = []
            if n:
                pt = monitor_cmd(sock, f"xp/{3 * n}xw {REC_PAIRS:#x}")
                pw = parse_words(pt)
                recs = [
                    (s32(pw[3 * i]), s32(pw[3 * i + 1]), s32(pw[3 * i + 2]))
                    for i in range(min(n, len(pw) // 3))
                ]
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    completed = parse_words(mark)[:1] == [0xDEAD]
    return {"completed": completed, "n": n, "recs": recs}


def seq_matches(got, want):
    """Compare the op sequence; for the BitWr field write also compare
    (value, width). The r1/r2 of the stubbed sub-function calls are
    residual register values (GRice_C10 does not reset them per call and
    the stubs preserve them), not orchestration outputs, so only the op
    code is compared for those."""
    if len(got) != len(want):
        return False
    for (go, gv, ga), (wo, wv, wa) in zip(got, want):
        if go != wo:
            return False
        if go == OP_BITWR and (gv, ga) != (wv, wa):
            return False
    return True


def emit_branch_rust(rows):
    L = []
    L.append("    #[test]")
    L.append("    fn vendor_grice_c10_branch_matches() {")
    L.append("        // Generated by `tools/validate_gricec10/gricec10_probe.py`:")
    L.append("        // the FT-branch decision the vendor emits, per case.")
    for label, ft, field, got in rows:
        branch = got[4]  # the op between the first GetUnWrote and WriteUExGR
        L.append(f"            // {label}")
        L.append("            assert_eq!(")
        L.append(f"                grice_c10_branch({ft}u8, {field}i32),")
        if branch[0] == OP_BITWR:
            L.append(
                f"                GriceC10Branch::FieldWrite {{ value: {branch[1]}i32, width: {branch[2]}i32 }}"
            )
        elif branch[0] == OP_WRTBITALLOC:
            L.append("                GriceC10Branch::WriterBitAllocation")
        else:
            L.append("                GriceC10Branch::None")
        L.append("            );")
    L.append("    }")
    return "\n".join(L)


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    so = argv[1]
    bad = 0
    rows = []
    for label, ft, field in CASES:
        r = run_case(so, ft, field)
        want = model_c10(ft, field)
        got = r["recs"]
        ok = r["completed"] and seq_matches(got, want)
        bad += not ok
        rows.append((label, ft, field, got))
        status = "OK  " if ok else "DIFF"
        print(f"{status} {label:16s} completed={r['completed']} n={r['n']}")
        print(f"      seq  ={[OP_NAMES.get(o, o) for (o, _, _) in got]}")
        bw = [(v, a) for (o, v, a) in got if o == OP_BITWR]
        if bw:
            print(f"      BitWr={bw}")
        if not ok:
            print(f"      want seq={[OP_NAMES.get(o, o) for (o, _, _) in want]}")
    print(f"\n{len(CASES) - bad}/{len(CASES)} cases match the model")
    if not bad:
        print("\n// ---- paste into crates/aptx-r3/src/gricec10.rs (mod vendor_cmp) ----\n")
        print(emit_branch_rust(rows))
    return 1 if bad else 0


if __name__ == "__main__":
    main(sys.argv)
