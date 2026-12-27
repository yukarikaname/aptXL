#!/usr/bin/env python3
"""Vendor AxBitBufferMove isolation probe.

Runs the *user-supplied* library's AxBitBufferMove (0x7760, 656 B —
fully self-contained, no PLT calls) under qemu-system-hexagon with
controlled handle pairs, pinning the operational model decoded from the
disassembly and byte-replayed against the AxFramerBegain Rlong8d64 run:

  * mailbox: src[0x0] = pending value, src[0x4] = pending width. If
    width != 0: value &= (1 << width) - 1, stored back, then an
    inlined BitWr_Write(dst, value, width); the mailbox is then cleared.
    The third call argument is DEAD (0x7764 sets r2 = -1 unconditionally
    — the 7 AxFramerBegain passes is a vestige; `mailbox_arg3` proves
    it).
  * stitch copy: while (src.wp >u src.read): merged = dst.acc |
    (*src.read >> dst_used) with dst_used = 8 - dst.bitpos (constant
    across the loop); *dst.wp = merged; dst.acc = *src.read <<
    dst.bitpos; src.read++, dst.wp++.
  * partial merge: if src.bitpos != 8: an inlined BitWr_Write(dst,
    src.acc >> src.bitpos, 8 - src.bitpos), then src.acc = 0 /
    src.bitpos = 8 (same-group with the return).
  * returns the dst handle (r0, never written).

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic.

Usage:
    bbm_probe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    bbm_probe.py emit  <libaptXAdaptiveEnc3.so>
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

FUNC_ADDR = 0x7760
FUNC_SIZE = 0x290

DST = 0x2000             # dst handle (0x28 bytes)
SRC = 0x2100             # src handle
DSTBUF = 0x3000          # dst data buffer (0x40, 0xCC prefill)
SRCBUF = 0x3100          # src data buffer (0x40, 0xA0+i pattern)
RESULT = 0x4000
STACK = 0x7F00

# variant -> (dst_bitpos, dst_acc, dst_wp, src_word0, src_mailbox_width,
#             src_bitpos, src_acc, src_read, src_wp, arg3)
VARIANTS = {
    # stitch copy on a fresh dst (used = 0): plain byte transfer
    "bytes_only":  (8, 0x00, 0, 0, 0, 8, 0x00, 0, 4, -1),
    # the Rlong8d64 shape: dst partial (1 used bit), stitch carries
    "stitch1":     (7, 0x80, 2, 0, 0, 8, 0x00, 0, 3, -1),
    # mailbox only: 3 bits of 0xFF mask to 0x7 -> BitWr(dst, 7, 3)
    "mailbox_only": (8, 0x00, 0, 0xFF, 3, 8, 0x00, 0, 0, -1),
    # mailbox width 5: 0xFF & 0x1F = 0x1F -> BitWr(dst, 0x1F, 5)
    "mailbox_mask": (8, 0x00, 0, 0xFF, 5, 8, 0x00, 0, 0, -1),
    # arg3 = 7 instead of -1: must be IDENTICAL (arg3 is dead)
    "mailbox_arg3": (8, 0x00, 0, 0xFF, 3, 8, 0x00, 0, 0, 7),
    # mailbox width 9 (> 8): mask 0x1FF -> BitWr(dst, 0x1FF, 9)
    "mailbox_w9":   (8, 0x00, 0, 0x1FF, 9, 8, 0x00, 0, 0, -1),
    # src partial acc only: BitWr(dst, 0x60 >> 5 = 3, 3); src reset
    "src_partial":  (8, 0x00, 0, 0, 0, 5, 0x60, 0, 0, -1),
    # everything at once: mailbox + bytes + partial
    "combined":     (7, 0x80, 1, 0xFF, 3, 5, 0x60, 0, 2, -1),
    # read > wp: the stitch loop must not run (unsigned compare)
    "read_gt_wp":   (8, 0x00, 0, 0, 0, 8, 0x00, 4, 2, -1),
    # dst bitpos == 0 (byte full): drains the old acc first, then the
    # src bytes flow through (acc = src_byte << 0)
    "dst_bitpos0":  (0, 0x55, 0, 0, 0, 8, 0x00, 0, 2, -1),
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


def handle_words(word0, bitoff, acc, bitpos, read, wp):
    """10 handle words: [0]=word0 [1]=bitoff [2]=acc [3]=bitpos
    [4]=read [5]=wp [6]=spare [7]=desc [8]=got [9]=w24."""
    return [word0, bitoff, acc, bitpos, read, wp, 0, 0, 0, 0]


def build_image(so, p):
    (dst_bitpos, dst_acc, dst_wp, src_word0, src_mb,
     src_bitpos, src_acc, src_read, src_wp, arg3) = p
    func = read_text(so, FUNC_ADDR, FUNC_SIZE)

    dst_h = handle_words(0, 0, dst_acc, dst_bitpos, DSTBUF, DSTBUF + dst_wp)
    src_h = handle_words(src_word0, src_mb, src_acc, src_bitpos,
                         SRCBUF + src_read, SRCBUF + src_wp)

    def wds(lst):
        return "\n".join(f"    .word {v & 0xFFFFFFFF:#x}" for v in lst)

    src_prefill = "\n".join(
        "    .byte " + ",".join(f"0x{(0xA0 + i) & 0xFF:02x}"
                                for i in range(j, j + 8))
        for j in range(0, 0x40, 8)
    )

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    // AxBitBufferMove(dst, src, arg3)
    r0 = #{DST:#x}
    r1 = #{SRC:#x}
    r2 = #{arg3 & 0xFFFFFFFF:#x}
    call FUNC
    r3 = #{RESULT:#x}
    memw(r3+#0x00) = r0
    r4 = #{DST:#x}
    r5 = memw(r4+#0x08)
    memw(r3+#0x04) = r5
    r5 = memw(r4+#0x0c)
    memw(r3+#0x08) = r5
    r5 = memw(r4+#0x14)
    memw(r3+#0x0c) = r5
    r4 = #{SRC:#x}
    r5 = memw(r4+#0x00)
    memw(r3+#0x10) = r5
    r5 = memw(r4+#0x04)
    memw(r3+#0x14) = r5
    r5 = memw(r4+#0x08)
    memw(r3+#0x18) = r5
    r5 = memw(r4+#0x0c)
    memw(r3+#0x1c) = r5
    r5 = memw(r4+#0x10)
    memw(r3+#0x20) = r5
    r5 = memw(r4+#0x14)
    memw(r3+#0x24) = r5
spin:
    jump spin

.org {DST:#x}
{wds(dst_h)}
.org {SRC:#x}
{wds(src_h)}
.org {DSTBUF:#x}
""" + "\n".join("    .byte 0xCC" for _ in range(0x40)) + f"""
.org {SRCBUF:#x}
{src_prefill}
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
                   words(monitor_cmd(sock, f"xp/10xw {RESULT:#x}"), 10)]
            dst = []
            for off in range(0, 0x40, 4):
                w = words(monitor_cmd(
                    sock, f"xp/1xw {DSTBUF + off:#x}"), 1)[0]
                dst.extend((w >> (8 * i)) & 0xFF for i in range(4))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, res, dst


def report(name, p, res, dst):
    (dst_bitpos, dst_acc, dst_wp, src_word0, src_mb,
     src_bitpos, src_acc, src_read, src_wp, arg3) = p
    ret = res[0]
    print(f"== {name}: dst(bp={dst_bitpos} acc={dst_acc:#x} wp=+{dst_wp})"
          f" src(mb={src_word0:#x}/{src_mb} bp={src_bitpos}"
          f" acc={src_acc:#x} r={src_read} w={src_wp}) arg3={arg3} ==")
    print(f"  ret={ret:#x} (dst handle={DST:#x})")
    print(f"  dst post: acc={res[1]:#x} bitpos={res[2]} wp=+{res[3] - DSTBUF:#x}")
    print(f"  src post: word0={res[4] & 0xFFFFFFFF:#x} bitoff={res[5]}"
          f" acc={res[6]:#x} bitpos={res[7]} read=+{res[8] - SRCBUF:#x}"
          f" wp=+{res[9] - SRCBUF:#x}")
    changed = [(i, b) for i, b in enumerate(dst) if b != 0xCC]
    print(f"  dst buf changed: {[(hex(i), hex(b)) for i, b in changed[:10]]}")
    print()


def emit_rust(rows):
    """Emit the paste-ready vendor_cmp test for the bit_buffer_move mirror."""
    L = []
    L.append("#[cfg(test)]")
    L.append("mod vendor_bitbuffermove {")
    L.append("    use super::*;")
    L.append("")
    L.append("    /// The vendor fixture's region bases.")
    L.append("    const DSTBUF: i32 = 0x3000;")
    L.append("    const SRCBUF: i32 = 0x3100;")
    L.append("")
    L.append("    #[test]")
    L.append("    fn vendor_bit_buffer_move_matches() {")
    L.append("        // Generated by `tools/validate_bitbuffermove/"
           "bbm_probe.py emit <so>`:")
    L.append("        // vendor AxBitBufferMove outputs (dst/src post-state"
           " +")
    L.append("        // dst buffer) for the phase matrix. The src pattern")
    L.append("        // is 0xA0+i per byte, as in the probe fixture.")
    for name, p, res, dst in rows:
        (dst_bitpos, dst_acc, dst_wp, src_word0, src_mb,
         src_bitpos, src_acc, src_read, src_wp, arg3) = p
        L.append(f"        // {name}: dst(bp={dst_bitpos} acc={dst_acc:#x}"
                 f" wp=+{dst_wp}) src(mb={src_word0:#x}/{src_mb}"
                 f" bp={src_bitpos} acc={src_acc:#x} r=+{src_read}"
                 f" w=+{src_wp})")
        L.append("        {")
        L.append("            let mut dst = BitBuffer {")
        L.append("                word0: 0,")
        L.append("                bitoff: 0,")
        L.append(f"                acc: {dst_acc:#x},")
        L.append(f"                bitpos: {dst_bitpos},")
        L.append("                read: DSTBUF,")
        dw = "DSTBUF" if dst_wp == 0 else f"DSTBUF + {dst_wp}"
        L.append(f"                write: {dw},")
        L.append("                spare: 0,")
        L.append("                desc: SrcDesc {")
        L.append("                    base: DSTBUF,")
        L.append("                    read_off: 0,")
        L.append("                    write_off: 0,")
        L.append("                    x: 0,")
        L.append("                },")
        L.append("            };")
        L.append("            let mut src = BitBuffer {")
        L.append(f"                word0: {src_word0:#x},")
        L.append(f"                bitoff: {src_mb},")
        L.append(f"                acc: {src_acc:#x},")
        L.append(f"                bitpos: {src_bitpos},")
        sr = "SRCBUF" if src_read == 0 else f"SRCBUF + {src_read}"
        sw = "SRCBUF" if src_wp == 0 else f"SRCBUF + {src_wp}"
        L.append(f"                read: {sr},")
        L.append(f"                write: {sw},")
        L.append("                spare: 0,")
        L.append("                desc: SrcDesc {")
        L.append("                    base: SRCBUF,")
        L.append("                    read_off: 0,")
        L.append("                    write_off: 0,")
        L.append("                    x: 0,")
        L.append("                },")
        L.append("            };")
        L.append("            let mut dst_buf = [0xCC_u8; 0x40];")
        L.append("            let src_buf = [")
        for j in range(0, 0x40, 8):
            row = ", ".join(f"0x{(0xA0 + i) & 0xFF:02x}"
                            for i in range(j, j + 8))
            L.append(f"                {row},")
        L.append("            ];")
        L.append("            bit_buffer_move(&mut dst, &mut src,")
        L.append("                            &mut dst_buf, &src_buf);")
        L.append("            assert_eq!(")
        L.append("                (dst.acc, dst.bitpos, dst.write - DSTBUF),")
        L.append(f"                ({res[1] & 0xFF}, {res[2]},"
                 f" {res[3] - DSTBUF}),")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                (src.word0, src.bitoff, src.acc,"
                 " src.bitpos, src.read - SRCBUF, src.write - SRCBUF),")
        L.append(f"                ({res[4] & 0xFFFFFFFF}, {res[5]},"
                 f" {res[6] & 0xFF}, {res[7]},"
                 f" {res[8] - SRCBUF}, {res[9] - SRCBUF}),")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                dst_buf,")
        L.append("                [" + ", ".join(f"0x{b:02x}" for b in dst) + "],")
        L.append("            );")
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