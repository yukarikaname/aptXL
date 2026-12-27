#!/usr/bin/env python3
"""Vendor AxComposerWriteChunkSize validation probe.

Runs the *user-supplied* library's AxComposerWriteChunkSize under
qemu-system-hexagon for a matrix of (frame-type, flag, count) cases,
intercepting every AxBitWr_Write call with a recorder stub, and prints
the (handle, value, width) write sequence. This pins the chunk-size
field encoding: a 1-bit zero default, 4-bit codes 0x8..0xf selected by
a 49-entry jump table (extracted from the library's rodata at run
time), and the r2 == 96/108/120 specials.

The jump table base is 0xf268 for the v3 library (the `add(pc,##0x43f0)`
at 0xae7c resolves there under qemu — verified by trace). The write-site
map below is analysis for that library layout; adjust it if you point
the probe at a differently-laid-out build.

Nothing proprietary is stored here: the vendor code bytes and the jump
table are extracted at run time from the library the user points at.

Usage:
    chunksize_probe.py <libaptXAdaptiveEnc3.so>

Requires: qemu-system-hexagon and llvm-nm / llvm-mc / llvm-objcopy.
"""
import os
import struct
import subprocess
import socket
import sys
import tempfile
import time

LLVM = os.environ.get("LLVM_BIN", "")
QEMU = os.environ.get("QEMU_HEXAGON", "qemu-system-hexagon")

BASE = 0x10000          # synthetic composer base
REC = 0x20000           # write recorder
MARKER = 0x28000        # completion marker
TABLE_VADDR = 0xF268    # jump table rodata (qemu-verified base)
TABLE_WORDS = 49        # entries [0..48]; >= 49 is string data

# Write sites (vaddr -> (value, width)) in the v3 library layout.
SITE_MAP = {
    0xAE8C: (0x8, 4),
    0xAEBC: (0x9, 4),
    0xAEC8: (0xA, 4),
    0xAED4: (0xB, 4),
    0xAEE0: (0xC, 4),
    0xAEFC: (0xD, 4),
    0xAF00: (0xE, 4),
    0xAEB0: (0xF, 4),
    0xAF0C: (0x0, 1),
}

# (label, ft, flag, count)
CASES = [
    ("ft10 c288  r2=36  tbl[0]",   0x10, 0x100, 288),
    ("ft10 c368  r2=46  tbl[10]",  0x10, 0x100, 368),
    ("ft10 c384  r2=48  tbl[12]",  0x10, 0x100, 384),
    ("ft10 c480  r2=60  tbl[24]",  0x10, 0x100, 480),
    ("ft10 c576  r2=72  tbl[36]",  0x10, 0x100, 576),
    ("ft10 c656  r2=82  tbl[46]",  0x10, 0x100, 656),
    ("ft10 c672  r2=84  tbl[48]",  0x10, 0x100, 672),
    ("ft10 c680  r2=85  escape",   0x10, 0x100, 680),
    ("ft10 c768  r2=96  special",  0x10, 0x100, 768),
    ("ft10 c864  r2=108 special",  0x10, 0x100, 864),
    ("ft10 c960  r2=120 special",  0x10, 0x100, 960),
    ("ft10 c1024 r2=128 escape",   0x10, 0x100, 1024),
    ("ft10 flag0 c288  (flag NA)", 0x10, 0x0,   288),
    ("ft6  c288  r3=0",            0x6,  0x0,   288),
    ("ft0  c40   r2=count",        0x0,  0x100, 40),
    ("ft1  c300  r2=count",        0x1,  0x100, 300),
    ("ft11 c296  r2=37  tbl[1]",   0x11, 0x100, 296),
    ("ft10 c16   r2=2   negative", 0x10, 0x100, 16),
]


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


def model(so, ft, count):
    """Expected (value, width) writes for (ft, count), derived from the
    library's own jump table (extracted at run time) plus the documented
    r2 specials/escapes. The flag field does not affect this function."""
    with open(so, "rb") as f:
        f.seek(TABLE_VADDR)
        table = [struct.unpack("<i", f.read(4))[0] for _ in range(TABLE_WORDS)]

    masked = ft & ~1
    if masked == 0x0:
        r2 = count              # ft in {0,1}: no >>3 shift
    elif masked == 0x10:
        r2 = count >> 3         # ft in {0x10,0x11}
    else:
        r2 = 0                  # everything else reads r3 = 0
    if r2 > 95:
        # The specials jump outside the table straight into 4-bit sites
        # (qemu-observed: 96 -> (0xd,4), 108 -> (0xe,4), 120 -> (0xf,4);
        # the 108 entry point sits mid-packet at 0xaf00 and still writes
        # (0xe,4)).
        if r2 == 96:
            return [(0xD, 4)]
        if r2 == 108:
            return [(0xE, 4)]
        if r2 == 120:
            return [(0xF, 4)]
        return [(0, 1)]
    adj = r2 - 36
    if 0 <= adj < TABLE_WORDS:
        tgt = TABLE_VADDR + table[adj]
        if tgt in SITE_MAP:
            return [SITE_MAP[tgt]]
    return [(0, 1)]


def build_image(so, ft, flag, count):
    cs_addr, _ = nm_func(so, "AxComposerWriteChunkSize")
    with open(so, "rb") as f:
        f.seek(cs_addr)
        # Cover WriteChunkSize and the WriteChunkSize2 block after it.
        code = f.read(0xAF4C - cs_addr)
        f.seek(TABLE_VADDR)
        table = f.read(4 * TABLE_WORDS)

    return f""".text
.globl _start
_start:
    r29 = #0x3000
    r30 = #0x3000
    r0 = #{BASE:#x}
    r1 = #0x0
    r2 = #0x0
    call WRITECS
    r3 = #{MARKER:#x}
    memw(r3+#0x0) = #0xDEAD
spin:
    jump spin

.org 0x3280
RECORDER:
    // AxBitWr_Write(handle=r0, value=r1, width=r2) — record
    // (handle, value, width) triples at REC+0x200 (12 bytes each),
    // count at REC. Clobbers r4-r9 only (all write sites reach here by
    // tail jump).
    r4 = #{REC:#x}
    r5 = memw(r4)
    p0 = cmp.gtu(r5,#0x18)
    if (p0) jump rec_done
    r6 = add(r5,#0x1)
    memw(r4) = r6
    // Slot offset from the OLD count (the reader indexes 0-based).
    r7 = asl(r5,#0x3)
    r9 = asl(r5,#0x2)
    r7 = add(r7,r9)
    r8 = add(r7,#{REC + 0x200:#x})
    memw(r8) = r0
    memw(r8+#0x4) = r1
    memw(r8+#0x8) = r2
rec_done:
    jumpr r31

.org 0x3680
STUB_WCS2:
    jump WRITECS

.org {cs_addr:#x}
WRITECS:
{by(code)}

.org {TABLE_VADDR:#x}
{by(table)}

.org {BASE:#x}
    // Synthetic base: FT byte at +0x12a5, flag at +0x2968, count at
    // +0x29cc (the +0x29fc read is dead). Gaps are never read; the
    // region sits at 0x10000, above the ~0xb000 code end.
.org {BASE + 0x12A5:#x}
    .byte {ft}
.org {BASE + 0x2968:#x}
    .word {flag}
.org {BASE + 0x29CC:#x}
    .word {count}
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


def run_case(so, ft, flag, count, timeout=4.0):
    asm = build_image(so, ft, flag, count)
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
            mark = monitor_cmd(sock, f"xp/1xw {MARKER:#x}", timeout=timeout)
            recn = monitor_cmd(sock, f"xp/1xw {REC:#x}", timeout=timeout)
            slots = monitor_cmd(sock, f"xp/72xw {REC + 0x200:#x}", timeout=timeout)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()

    def first_word(txt):
        for line in txt.splitlines():
            if ":" in line:
                _, _, rest = line.partition(":")
                vs = rest.split()
                if vs and vs[0].startswith("0x"):
                    return int(vs[0], 16)
        return None

    words = []
    for line in slots.splitlines():
        if ":" in line:
            _, _, rest = line.partition(":")
            for v in rest.split():
                if v.startswith("0x"):
                    words.append(int(v, 16))
    n = first_word(recn) or 0
    triples = [tuple(words[3 * i : 3 * i + 3]) for i in range(min(n, len(words) // 3))]
    return {"completed": first_word(mark) == 0xDEAD, "n_writes": n, "writes": triples}


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    so = argv[1]
    bad = 0
    for label, ft, flag, count in CASES:
        r = run_case(so, ft, flag, count)
        want = model(so, ft, count)
        got = [(v, w) for (_, v, w) in r["writes"]]
        if want is None:
            print(
                f"OBSV {label:26s} -> "
                f"{'done' if r['completed'] else 'NO-COMPLETE'} writes={got}"
            )
            continue
        ok = r["completed"] and got == want
        bad += not ok
        handle = r["writes"][0][0] if r["writes"] else None
        print(
            f"{'OK  ' if ok else 'DIFF'} {label:26s} -> "
            f"{'done' if r['completed'] else 'NO-COMPLETE'} "
            f"writes={got} want={want}"
            + (f" handle={handle:#x}" if handle is not None else "")
        )
    print(f"\n{len(CASES) - bad}/{len(CASES)} cases match the model")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))