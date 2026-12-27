#!/usr/bin/env python3
"""Vendor AxFramerWrOLAHdr validation probe (framing harness seed).

Runs the *user-supplied* library's AxFramerWrOLAHdr under
qemu-system-hexagon for a matrix of framer-kind bytes, intercepts the
single AxBitWr_Write call with a recorder stub, and compares the emitted
(value, width) against the reference mirror (ola_header in
crates/aptx-r3). Nothing proprietary is stored here: the vendor code
bytes are extracted at run time from the library the user points at.

AxFramerWrOLAHdr (0x7280, 20 bytes) is the smallest framing routine.
Its first packet is ``{r0 = r1 + 0x2280; r2 = memub(r0 + 3)}`` — the
memub shares the packet with the r0 write, so per the same-packet
old-value rule it reads the *entry* r0 (the caller's handle), not the
recomputed ``r1 + 0x2280``. The caller (aptX3Encode) sets r0 = handle =
framer + 0x2280, so the kind byte comes from ``memub(handle + 3)``:

    kind = memub(r0_entry + 3)           (= handle[0x3], the framer kind)
    BitWr_Write(handle = r1 + 0x2280, value = kind & 0x7f, width = 8)

The probe therefore sets BOTH r0 = handle and r1 = framer base (setting
only r1 reads memub(3) = 0 — a real trap this probe hit first).

This probe establishes the framing harness (recorder on PLT slot 0x3280)
that the larger framing routines reuse.

Usage:
    olaheader_probe.py <libaptXAdaptiveEnc3.so>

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

FRAMER = 0x20000
REC = 0x30000
REC_COUNT = REC
REC_PAIRS = REC + 0x100
MARKER = 0x2FF00
STACK = 0x40000
WR_CAP = 64

OFF_HANDLE = 0x2280         # handle = framer base + 0x2280
# The framer-kind byte the routine reads: handle[0x3] where handle =
# FRAMER + 0x2280, i.e. absolute FRAMER + 0x2283. Read via the ENTRY r0
# (same-packet old-value rule), so the harness must set r0 = handle.
OFF_KIND = 0x2283

OLA_ADDR = 0x7280
OLA_SIZE = 0x14
PLT_BITWR = 0x3280
REC_BODY = 0x3300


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
# Case matrix: the framer-kind byte. Covers the 0x7f mask boundary.
# ---------------------------------------------------------------------------
CASES = [
    ("kind 0x00", 0x00),
    ("kind 0x01", 0x01),
    ("kind 0x42", 0x42),
    ("kind 0x7f", 0x7F),
    ("kind 0x80", 0x80),
    ("kind 0xfe", 0xFE),
    ("kind 0xff", 0xFF),
]


def model_ola_header(kind):
    """Returns the (value, width) writes the vendor emits."""
    return [(kind & 0x7F, 8)]


def build_image(so, kind):
    oa, os_ = nm_func(so, "AxWriteOverlapLen")  # layout sanity anchor
    assert os_ == 0xBC, f"AxWriteOverlapLen size {os_:#x}"
    la, ls = nm_func(so, "AxFramerWrOLAHdr")
    assert (la, ls) == (OLA_ADDR, OLA_SIZE), f"OLA layout {la:#x} {ls:#x}"
    with open(so, "rb") as f:
        f.seek(OLA_ADDR)
        ola = f.read(OLA_SIZE)

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    r1 = #{FRAMER:#x}
    r0 = #{FRAMER + OFF_HANDLE:#x}
    call OLA
    r3 = #{MARKER:#x}
    memw(r3+#0x0) = #0xDEAD
spin:
    jump spin

.org {PLT_BITWR:#x}
PLT_BITWR_STUB:
    jump REC_MAIN

.org {REC_BODY:#x}
REC_MAIN:
    r4 = #{REC:#x}
    r5 = memw(r4)
    p0 = cmp.gtu(r5,#{WR_CAP})
    if (p0) jump rec_done
    r6 = add(r5,#0x1)
    memw(r4) = r6
    r7 = asl(r5,#0x2)
    r8 = add(r7,#{REC_PAIRS:#x})
    memw(r8) = r1
    r9 = add(r8,#0x4)
    memw(r9) = r2
rec_done:
    jumpr r31

.org {OLA_ADDR:#x}
OLA:
{by(ola)}

.org {FRAMER + OFF_KIND:#x}
    .byte {kind}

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


def run_case(so, kind):
    asm = build_image(so, kind)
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
    L.append("    fn vendor_ola_header_matches() {")
    L.append("        // Generated by `tools/validate_olaheader/olaheader_probe.py`:")
    L.append("        // the (value, width) write the vendor emits, per framer-kind byte.")
    for label, kind, writes in rows:
        L.append(f"            // {label}")
        L.append("            {")
        L.append(f"                let w = ola_header({kind}u8);")
        for (v, wd) in writes:
            L.append(f"                assert_eq!(w, FramingWrite {{ value: {v}i32, width: {wd}i32 }});")
        L.append("            }")
    L.append("    }")
    return "\n".join(L)


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    so = argv[1]
    bad = 0
    rows = []
    for label, kind in CASES:
        r = run_case(so, kind)
        want = model_ola_header(kind)
        got = r["writes"]
        ok = r["completed"] and got == want
        bad += not ok
        rows.append((label, kind, got if ok else want))
        status = "OK  " if ok else "DIFF"
        detail = "" if ok else f"\n      got={got}\n      want={want} completed={r['completed']}"
        print(f"{status} {label:12s} n={r['n']} writes={got}{detail}")
    print(f"\n{len(CASES) - bad}/{len(CASES)} cases match the model")
    if not bad:
        print("\n// ---- paste into crates/aptx-r3/src/framing.rs (mod vendor_cmp) ----\n")
        print(emit_rust(rows))
    return 1 if bad else 0


if __name__ == "__main__":
    main(sys.argv)
