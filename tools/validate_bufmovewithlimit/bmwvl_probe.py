#!/usr/bin/env python3
"""Vendor AxBufMoveWithLimit isolation probe.

Runs the *user-supplied* library's AxBufMoveWithLimit (0xd144, 116 B)
under qemu-system-hexagon with controlled descriptors, pinning:

  * the limit guard ((limit+1) unsigned > 0x801 → 0x800a; limit == -1
    is the no-limit sentinel),
  * the min(avail2, avail1) clamping (source pending vs dest free),
  * whether a positive limit caps the move (the 0xd194 predicate reads
    the 0xd16c cmp — the 0xd188 compound cmp-jump does not write
    predicates, per the recorded ISA rule; the `lim5` variant settles
    it empirically),
  * the descriptor updates (desc2[1] += n, desc1[2] += n) and the
    moved bytes' provenance.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic.

Usage:
    bmwvl_probe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    bmwvl_probe.py emit  <libaptXAdaptiveEnc3.so>
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

LLVM = os.environ.get("LLVM_BIN", "")
QEMU = os.environ.get("QEMU_HEXAGON", "qemu-system-hexagon")

FUNC_ADDR = 0xD144
FUNC_SIZE = 0x74
COPY_PLT = 0x3260          # memcpy@plt — the function's only call
H_COPY = 0x7300            # real-copy stub

DESC1 = 0x2000             # dst descriptor (framer+0xc role)
DESC2 = 0x2100             # src descriptor (composer+0x2264 role)
DST = 0x3000               # dst region (0x40 bytes, 0xCC prefill)
SRC = 0x3100               # src region (0x40 bytes, 0xA0+i prefill)
RESULT = 0x4000            # [0]=ret, [4..8]=desc1 words, [8..12]=desc2
STACK = 0x7F00

# variant -> (write_off1, x1, read_off2, write_off2, limit)
VARIANTS = {
    # limit == -1: the no-limit sentinel; moves min(avail2, avail1)
    "full":    (0x00, 0x20, 0x00, 0x10, -1),
    # limit == 0: also no-limit (p0 = limit > 0 is false) — documents it
    "lim0":    (0x00, 0x20, 0x00, 0x10, 0),
    # limit == 5 > 0: caps the move IF the 0xd194 predicate is the 0xd16c
    # cmp (expect moved == 5; moved == 16 would mean the cap is dead)
    "lim5":    (0x00, 0x20, 0x00, 0x10, 5),
    # dest free space (x - write_off = 8) clamps below avail2 (16)
    "dstdoor": (0x18, 0x20, 0x00, 0x10, -1),
    # source pending (write_off2 - read_off2 = 8) clamps below avail1 (32)
    "srcshort": (0x00, 0x20, 0x08, 0x10, -1),
    # empty source: no-op, ret 0
    "empty":   (0x00, 0x20, 0x10, 0x10, -1),
    # limit == 0x800: guard passes (0x801 <=u 0x801), cap == avail
    "lim800":  (0x00, 0x20, 0x00, 0x10, 0x800),
    # limit == 0x801: guard fails → 0x800a, nothing moves
    "err801":  (0x00, 0x20, 0x00, 0x10, 0x801),
    # limit == -2: (limit+1) wraps to 0xffffffff → 0x800a
    "errneg2": (0x00, 0x20, 0x00, 0x10, -2),
    # NEGATIVE avail1 (dest "over-full": x < write_off) with positive
    # avail2: the vendor's minu picks avail2 (the negative wraps huge)
    # → the move still happens (pinned by the BEP nopad analysis)
    "negavail1": (0x10, 0x08, 0x00, 0x10, -1),
    # NEGATIVE avail2 (write_off < read_off) with positive avail1:
    # minu picks avail1 → the move still happens (from a negative
    # src offset — the vendor's raw-pointer behaviour)
    "negavail2": (0x00, 0x20, 0x10, 0x08, -1),
}


def _tool(name):
    return os.path.join(LLVM, name) if LLVM else name


def sh(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


def s32(v):
    if v is None:
        return None
    return v - (1 << 32) if v >= (1 << 31) else v


def read_text(so, vaddr, size):
    with open(so, "rb") as f:
        f.seek(vaddr)
        return f.read(size)


def by(b, per=8):
    return "\n".join(
        "    .byte " + ",".join(f"0x{x:02x}" for x in b[i : i + per])
        for i in range(0, len(b), per)
    )


def monitor_cmd(sock, cmd, timeout=2.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    s.settimeout(timeout)
    time.sleep(0.2)
    try:
        s.recv(65536)
    except OSError:
        pass
    s.sendall((cmd + "\n").encode())
    time.sleep(0.25)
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


def words(txt, count):
    vals = []
    for line in txt.splitlines():
        if ":" not in line:
            continue
        head, _, rest = line.partition(":")
        if not re.match(r"^[0-9a-f]{8}$", head.strip()):
            continue
        for v in rest.split():
            try:
                vals.append(int(v, 16))
            except ValueError:
                pass
    return (vals + [0] * count)[:count]


def build_image(so, p):
    w1, x1, r2, w2, limit = p
    func = read_text(so, FUNC_ADDR, FUNC_SIZE)
    desc1 = [DST, 0, w1, x1]
    desc2 = [SRC, r2, w2, 0]

    def wds(lst):
        return "\n".join(f"    .word {v & 0xFFFFFFFF:#x}" for v in lst)

    src_prefill = "\n".join(
        "    .byte " + ",".join(f"0x{(0xA0 + i) & 0xFF:02x}"
                                for i in range(j, min(j + 8, 0x40)))
        for j in range(0, 0x40, 8)
    )

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    // AxBufMoveWithLimit(desc1, desc2, limit)
    r0 = #{DESC1:#x}
    r1 = #{DESC2:#x}
    r2 = #{limit & 0xFFFFFFFF:#x}
    call FUNC
    r3 = #{RESULT:#x}
    memw(r3+#0x0) = r0
    r4 = #{DESC1:#x}
    r5 = memw(r4+#0x0)
    memw(r3+#0x4) = r5
    r5 = memw(r4+#0x4)
    memw(r3+#0x8) = r5
    r5 = memw(r4+#0x8)
    memw(r3+#0xc) = r5
    r5 = memw(r4+#0xc)
    memw(r3+#0x10) = r5
    r4 = #{DESC2:#x}
    r5 = memw(r4+#0x0)
    memw(r3+#0x14) = r5
    r5 = memw(r4+#0x4)
    memw(r3+#0x18) = r5
    r5 = memw(r4+#0x8)
    memw(r3+#0x1c) = r5
    r5 = memw(r4+#0xc)
    memw(r3+#0x20) = r5
spin:
    jump spin

.org {DESC1:#x}
{wds(desc1)}
.org {DESC2:#x}
{wds(desc2)}
.org {DST:#x}
""" + "\n".join("    .byte 0xCC" for _ in range(0x40)) + f"""
.org {SRC:#x}
{src_prefill}
.org {COPY_PLT:#x}
    jump H_COPY
.org {H_COPY:#x}
H_COPY:
    // memcpy(dst=r0, src=r1, len=r2): byte copy, return dst.
    r3 = r0
    r5 = r2
    r6 = #0x1
    p0 = cmp.eq(r5, #0x0)
    if (p0) jump copy_done
copy_loop:
    r4 = memb(r1)
    memb(r3) = r4
    r3 = add(r3, r6)
    r1 = add(r1, r6)
    r5 = sub(r5, r6)
    p0 = cmp.eq(r5, #0x0)
    if (!p0) jump copy_loop
copy_done:
    jumpr r31
.org {FUNC_ADDR:#x}
FUNC:
{by(func)}
"""


def run_variant(so, name):
    p = VARIANTS[name]
    asm = build_image(so, p)
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "case.s")
        op = os.path.join(td, "case.o")
        bp = os.path.join(td, "case.bin")
        sock = os.path.join(td, "case.sock")
        with open(sp, "w") as f:
            f.write(asm)
        sh([_tool("llvm-mc"), "-triple=hexagon", "-filetype=obj", sp, "-o", op])
        sh([_tool("llvm-objcopy"), "-O", "binary", op, bp])
        proc = subprocess.Popen(
            [QEMU, "-machine", "virt",
             "-device", f"loader,file={bp},addr=0x0",
             "-display", "none",
             "-monitor", f"unix:{sock},server,nowait"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.2)
        try:
            res = [s32(w) for w in
                   words(monitor_cmd(sock, f"xp/13xw {RESULT:#x}"), 13)]
            dst = []
            for off in range(0, 0x40, 4):
                w = words(monitor_cmd(
                    sock, f"xp/1xw {DST + off:#x}"), 1)[0]
                dst.extend((w >> (8 * i)) & 0xFF for i in range(4))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, res, dst


def report(name, p, res, dst):
    w1, x1, r2, w2, limit = p
    ret = res[0]
    d1 = res[1:5]
    d2 = res[5:9]
    moved = [b for b, orig in zip(dst, [0xCC] * 0x40) if b != 0xCC]
    print(f"== {name}: w1={w1:#x} x1={x1:#x} r2={r2:#x} w2={w2:#x} "
          f"limit={limit} ==")
    print(f"  ret={ret:#x}  desc1={[hex(v & 0xFFFFFFFF) for v in d1]}")
    print(f"  desc2={[hex(v & 0xFFFFFFFF) for v in d2]}")
    print(f"  dst changed bytes: {len(moved)} "
          f"(first={moved[:8] if moved else []})")
    print()


def emit_rust(rows):
    L = []
    L.append("#[cfg(test)]")
    L.append("mod vendor_bmwvl {")
    L.append("    use super::*;")
    L.append("")
    L.append("    /// The vendor fixture's region bases (the mirror works")
    L.append("    /// on descriptor offsets only — the bases are inert).")
    L.append("    const DST: i32 = 0x3000;")
    L.append("    const SRC: i32 = 0x3100;")
    L.append("")
    L.append("    #[test]")
    L.append("    fn vendor_buf_move_with_limit_matches() {")
    L.append("        // Generated by `tools/validate_bufmovewithlimit/"
           "bmwvl_probe.py emit <so>`:")
    L.append("        // vendor AxBufMoveWithLimit outputs (return, desc")
    L.append("        // updates, moved bytes) for the limit/clamp matrix.")
    for name, p, res, dst in rows:
        w1, x1, r2, w2, limit = p
        ret = res[0]
        d1 = [v & 0xFFFFFFFF for v in res[1:5]]
        d2 = [v & 0xFFFFFFFF for v in res[5:9]]
        n = d1[2] - w1  # bytes moved into dst (desc1[2] delta)
        L.append(f"        // {name}: w1={w1:#x} x1={x1:#x} r2={r2:#x} "
                 f"w2={w2:#x} limit={limit}")
        L.append("        {")
        L.append("            let mut desc1 = SrcDesc {")
        L.append("                base: DST,")
        L.append("                read_off: 0,")
        L.append(f"                write_off: {w1},")
        L.append(f"                x: {x1},")
        L.append("            };")
        L.append("            let mut desc2 = SrcDesc {")
        L.append("                base: SRC,")
        L.append(f"                read_off: {r2},")
        L.append(f"                write_off: {w2},")
        L.append("                x: 0,")
        L.append("            };")
        L.append("            let mut dst = [0xCC_u8; 0x40];")
        L.append("            let src = [")
        for j in range(0, 0x40, 8):
            row = ", ".join(f"0x{(0xA0 + i) & 0xFF:02x}"
                            for i in range(j, j + 8))
            L.append(f"                {row},")
        L.append("            ];")
        L.append(f"            let ret = buf_move_with_limit(")
        L.append("                &mut desc1, &mut desc2, &mut dst, &src,")
        L.append(f"                {limit},")
        L.append("            );")
        L.append(f"            assert_eq!(ret, {ret});")
        L.append("            assert_eq!(")
        L.append("                (desc1.write_off, desc2.read_off),")
        L.append(f"                ({d1[2]}, {d2[1]}),")
        L.append("            );")
        if n > 0:
            L.append("            assert_eq!(")
            L.append(f"                &dst[{w1}..{w1 + n}],")
            L.append(f"                &src[{r2}..{r2 + n}],")
            L.append("            );")
        else:
            L.append("            assert_eq!(dst, [0xCC_u8; 0x40]);")
        L.append("        }")
    L.append("    }")
    L.append("}")
    return "\n".join(L)


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    so = argv[2]
    if argv[1] == "emit":
        rows = []
        for name in VARIANTS:
            p, res, dst = run_variant(so, name)
            rows.append((name, p, res, dst))
        print(emit_rust(rows))
        return
    if argv[1] != "probe":
        raise SystemExit(__doc__)
    which = argv[3] if len(argv) > 3 else "all"
    names = list(VARIANTS) if which == "all" else [which]
    for name in names:
        p, res, dst = run_variant(so, name)
        report(name, p, res, dst)


if __name__ == "__main__":
    main(sys.argv)