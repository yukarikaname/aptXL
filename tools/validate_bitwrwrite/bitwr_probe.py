#!/usr/bin/env python3
"""Vendor AxBitWr_Write isolation probe (bit-packing ground truth).

Runs the *user-supplied* library's AxBitWr_Write (0x7658) and
AxBitWr8BS1_Flush (0x7bf4) under qemu-system-hexagon with a controlled
handle state, to pin the bit-packing rules AxFramerBegain's header write
depends on:

  * entry handle[0xc] (bitpos) x handle[0x8] (acc) x value x width;
  * which bytes land in the data buffer, and where;
  * the exit handle state (acc / bitpos / write-ptr) and both return
    values (BitWr_Write's r0, Flush's r0);
  * the state again after a following Flush — the exact sequence
    AxFramerBegain performs (BitWr_Write then Flush on the frame handle).

Handle layout (framer+0x28 style, offsets from the handle base):
  [0x4]=bit offset  [0x8]=acc byte  [0xc]=bitpos (8=fresh)
  [0x10]=read ptr   [0x14]=write ptr
  [0x18]=base+x     [0x1c]=src desc [0x20]=(GOT, unused here)

The vendor code bytes are extracted at run time from the library the user
points at; all fixtures are synthetic. Nothing proprietary is stored here.

Usage:
    bitwr_probe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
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

# ---- vendor functions (resolved by symbol, placed at original address) --
SYM_BITWR = "AxBitWr_Write"
SYM_FLUSH = "AxBitWr8BS1_Flush"

# ---- memory map (immediates < 0x8000) -----------------------------------
HANDLE = 0x2000          # 0x28-byte handle
BUF = 0x2100             # 32-byte data buffer, pre-filled 0xCC
DESC = 0x2300            # 28-byte src descriptor (Flush writes desc[2])
RESULT = 0x3000          # observation cells
STACK = 0x7F00

# result cells (offsets from RESULT)
R_BITWR_RET = 0x00
R_ACC_W = 0x04           # handle[0x8] after BitWr_Write
R_BITPOS_W = 0x08        # handle[0xc] after BitWr_Write
R_WP_W = 0x0C            # handle[0x14] after BitWr_Write
R_FLUSH_RET = 0x10
R_ACC_F = 0x14           # handle[0x8] after Flush
R_BITPOS_F = 0x18        # handle[0xc] after Flush
R_WP_F = 0x1C            # handle[0x14] after Flush
R_DESC2 = 0x20           # desc[2] after Flush

# ---- variants: name -> (bitpos, acc, value, width) -----------------------
VARIANTS = {
    # the exact Rshort entry state observed under full AxFramerBegain
    "w5_20_9":   (5, 0x00, 0x020, 9),
    # same write on a fresh handle
    "w8_20_9":   (8, 0x00, 0x020, 9),
    # full 9-bit value, fresh
    "w8_1ff_9":  (8, 0x00, 0x1FF, 9),
    # exactly one byte, fresh
    "w8_20_8":   (8, 0x00, 0x020, 8),
    # two bytes, fresh
    "w8_5aa5_16": (8, 0x00, 0x5AA5, 16),
    # bitpos==0 entry (takes the 0x765c branch inside BitWr_Write)
    "w0_20_9":   (0, 0x00, 0x020, 9),
    # nonzero acc with partial bitpos
    "w5_ab_9":   (5, 0xAB, 0x020, 9),
    # single bit
    "w8_1_1":    (8, 0x00, 0x001, 1),
    # 13-bit value from bitpos 3
    "w3_7f_13":  (3, 0x00, 0x07F, 13),
    # 17-bit value from fresh (crosses two byte drains)
    "w8_1ffff_17": (8, 0x00, 0x1FFFF, 17),
    # acc!=0 merge-rule probes (the w5_ab_9 anomaly family)
    "w5_ab_8": (5, 0xAB, 0x020, 8),
    "w5_ff_9": (5, 0xFF, 0x020, 9),
    "w5_01_9": (5, 0x01, 0x020, 9),
    "w4_ab_9": (4, 0xAB, 0x020, 9),
    "w5_ab_1": (5, 0xAB, 0x001, 1),
    "w5_ab_3": (5, 0xAB, 0x007, 3),
    "w5_ab_5": (5, 0xAB, 0x01F, 5),
    "w7_ab_9": (7, 0xAB, 0x020, 9),
    "w6_ab_9": (6, 0xAB, 0x020, 9),
    # Round 16p: the EXACT (1,17) GW write (enc(16,0)'s unary word:
    # value=1, width=17) at every entry bitpos — the byte-6+ divergence
    # target. width=17 > 16 → deterministic doesn't-fit (2*bitpos <= 16
    # < 17 for both p0 branches), so the probe's call-site p0 is
    # irrelevant and the result is the GW-flow ground truth.
    "g17_bp0": (0, 0x00, 0x1, 17),
    "g17_bp1": (1, 0x00, 0x1, 17),
    "g17_bp2": (2, 0x00, 0x1, 17),
    "g17_bp3": (3, 0x00, 0x1, 17),
    "g17_bp4": (4, 0x00, 0x1, 17),
    "g17_bp5": (5, 0x00, 0x1, 17),
    "g17_bp6": (6, 0x00, 0x1, 17),
    "g17_bp7": (7, 0x00, 0x1, 17),
    "g17_bp8": (8, 0x00, 0x1, 17),
}


# ---- Round 16r: the caseG3 cascade sequence (chained-write trace) ----
# The mirror's exact raw (value, width) write sequence for the true-seed
# caseG3 drive: field, UE(1), chunk, pred (4 BitWr + 4 ExGrK(0,3) =
# (1,1)+(0,4) each), GW len, enc(16,0), enc(0,0) iter0-v2, iter1-3.
# Run against the VENDOR's AxBitWr_Write from the true seed state
# (acc=0x4, bitpos=2, write=BUF+1) — the per-write (acc, bitpos, write)
# trace + the final buffer decide whether the vendor's cascade on THESE
# ops produces the vendor's caseG3 bytes (02 49 09) or the mirror's
# (00 02 09): ops/state wrong vs BitWr_Write diverging in-sequence.
SEQ = [
    (0x0, 3),    # field
    (0x2, 3),    # UE(1) = "010"
    (0x0, 1),    # chunk
    (0x0, 1), (0x0, 1), (0x1, 1), (0x1, 1),        # pred BitWr x4
    (0x1, 1), (0x0, 4), (0x1, 1), (0x0, 4),        # ExGrK(0,3) x4
    (0x1, 1), (0x0, 4), (0x1, 1), (0x0, 4),
    (0x1, 1),                                          # GW len
    (0x1, 17), (0x0, 1),                               # enc(16,0)
    (0x1, 1), (0x0, 1),                                # enc(0,0) iter0 v2
    (0x1, 1), (0x0, 1), (0x1, 1), (0x0, 1),            # iter1
    (0x1, 1), (0x0, 1), (0x1, 1), (0x0, 1),            # iter2
    (0x1, 1), (0x0, 1), (0x1, 1), (0x0, 1),            # iter3
]
# Seed state (16g transfer / 16j true seed): acc=0x4, bitpos=2,
# read=write=BUF+1.
SEQ_ACC = 0x4
SEQ_BITPOS = 2
SEQ_WOFF = 1


def _tool(name):
    return os.path.join(LLVM, name) if LLVM else name


def sh(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


def s32(v):
    if v is None:
        return None
    return v - (1 << 32) if v >= (1 << 31) else v


def nm_func(so, name):
    out = sh([_tool("llvm-nm"), "-S", so]).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] == "T" and parts[3] == name:
            return int(parts[0], 16), int(parts[1], 16)
    raise SystemExit(f"symbol {name} not found in {so}")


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


def build_image(so, bitwr, bitwr_size, flush, flush_size, p):
    bitpos, acc, value, width = p
    bitwr_bytes = read_text(so, bitwr, bitwr_size)
    flush_bytes = read_text(so, flush, flush_size)

    handle = [0] * 10                      # 0x28 bytes = 10 words
    handle[2] = acc                        # [0x8]
    handle[3] = bitpos                     # [0xc]
    handle[4] = BUF                        # [0x10] read ptr
    handle[5] = BUF                        # [0x14] write ptr
    handle[6] = BUF                        # [0x18]
    handle[7] = DESC                       # [0x1c]
    desc = [BUF, 0, 0, 0, 0, 0, 0]

    handle_asm = "\n".join(f"    .word {w:#x}" for w in handle)
    desc_asm = "\n".join(f"    .word {w:#x}" for w in desc)

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    // BitWr_Write(handle, value, width)
    r0 = #{HANDLE:#x}
    r1 = #{value:#x}
    r2 = #{width:#x}
    call BITWR
    // stash post-write state
    r3 = #{RESULT:#x}
    memw(r3+#0x0) = r0
    r4 = #{HANDLE:#x}
    r5 = memw(r4+#0x8)
    memw(r3+#0x4) = r5
    r5 = memw(r4+#0xc)
    memw(r3+#0x8) = r5
    r5 = memw(r4+#0x14)
    memw(r3+#0xc) = r5
    // Flush(handle) — the exact AxFramerBegain follow-up.
    // NOTE: Flush clobbers r3/r4 (it loads its desc pointer into r3),
    // so reload RESULT/HANDLE after the call.
    r0 = #{HANDLE:#x}
    call FLUSH
    r3 = #{RESULT:#x}
    r4 = #{HANDLE:#x}
    memw(r3+#0x10) = r0
    r5 = memw(r4+#0x8)
    memw(r3+#0x14) = r5
    r5 = memw(r4+#0xc)
    memw(r3+#0x18) = r5
    r5 = memw(r4+#0x14)
    memw(r3+#0x1c) = r5
    r6 = #{DESC:#x}
    r5 = memw(r6+#0x8)
    memw(r3+#0x20) = r5
spin:
    jump spin

.org {HANDLE:#x}
{handle_asm}
.org {BUF:#x}
""" + "\n".join("    .byte 0xCC" for _ in range(32)) + f"""
.org {DESC:#x}
{desc_asm}
.org {bitwr:#x}
BITWR:
{by(bitwr_bytes)}
.org {flush:#x}
FLUSH:
{by(flush_bytes)}
"""


def run_variant(so, name):
    p = VARIANTS[name]
    bitwr, bitwr_size = nm_func(so, SYM_BITWR)
    flush, flush_size = nm_func(so, SYM_FLUSH)
    asm = build_image(so, bitwr, bitwr_size, flush, flush_size, p)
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
            res = words(monitor_cmd(sock, f"xp/9xw {RESULT:#x}"), 9)
            buf = []
            for off in range(0, 32, 4):
                w = words(monitor_cmd(sock, f"xp/1xw {BUF + off:#x}"), 1)[0]
                buf.extend((w >> (8 * i)) & 0xFF for i in range(4))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, res, buf


def report(name, p, res, buf):
    bitpos, acc, value, width = p
    print(f"== {name}: entry bitpos={bitpos} acc={acc:#04x} "
          f"value={value:#x} width={width} ==")
    print(f"  buf[0..16]: {' '.join(f'{b:02x}' for b in buf[:16])}")
    print(f"  BitWr_Write ret={s32(res[0]):#x}  "
          f"post-write: acc={res[1]:#x} bitpos={res[2]} wp=+{res[3] - BUF:#x}")
    print(f"  Flush ret={s32(res[4]):#x}  "
          f"post-flush: acc={res[5]:#x} bitpos={res[6]} wp=+{res[7] - BUF:#x}"
          f"  desc[2]={res[8]:#x}")
    print()


def emit_rust(rows):
    """Emit the paste-ready vendor_cmp test for the BitBuffer mirror."""
    L = []
    L.append("#[cfg(test)]")
    L.append("mod vendor_bitbuf {")
    L.append("    use super::*;")
    L.append("")
    L.append("    /// The vendor fixture's buffer base (BUF).")
    L.append("    const BUF: i32 = 0x2100;")
    L.append("")
    L.append("    #[test]")
    L.append("    fn vendor_bitwr_write_matches() {")
    L.append("        // Generated by `tools/validate_bitwrwrite/bitwr_probe.py"
           " emit <so>`:")
    L.append("        // vendor AxBitWr_Write + AxBitWr8BS1_Flush outputs for")
    L.append("        // the entry-state matrix (acc / bitpos / write-ptr /")
    L.append("        // value / width), including the dirty-acc OR-merge rules.")
    for name, p, res, buf in rows:
        bitpos, acc, value, width = p
        L.append(f"        // {name}: entry bitpos={bitpos} acc={acc:#04x}"
                 f" value={value:#x} width={width}")
        L.append("        {")
        L.append("            let mut bb = BitBuffer {")
        L.append("                word0: 0,")
        L.append("                bitoff: 0,")
        L.append(f"                acc: {acc:#x},")
        L.append(f"                bitpos: {bitpos},")
        L.append("                read: BUF,")
        L.append("                write: BUF,")
        L.append("                spare: BUF,")
        L.append("                desc: SrcDesc {")
        L.append("                    base: BUF,")
        L.append("                    read_off: 0,")
        L.append("                    write_off: 0,")
        L.append("                    x: 0,")
        L.append("                },")
        L.append("            };")
        L.append(f"            let mut buf = [0xCC_u8; {len(buf)}];")
        L.append(f"            bb.bitwr_write(&mut buf, {value:#x}, {width});")
        L.append("            assert_eq!(")
        L.append("                (bb.acc, bb.bitpos, bb.write - BUF),")
        L.append(f"                ({res[1] & 0xFF}, {res[2]}, {res[3] - BUF}),")
        L.append("            );")
        L.append("            bb.flush(&mut buf);")
        L.append("            assert_eq!(")
        L.append("                (bb.acc, bb.bitpos, bb.write - BUF,"
                 " bb.desc.write_off),")
        L.append(f"                ({res[5] & 0xFF}, {res[6]}, {res[7] - BUF},"
                 f" {res[8]}),")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                buf,")
        L.append("                [" + ", ".join(f"{b:#x}" for b in buf) + "],")
        L.append("            );")
        L.append("        }")
    L.append("    }")
    L.append("}")
    return "\n".join(L)


def build_seq_image(so, bitwr, bitwr_size, flush, flush_size):
    """The chained caseG3 cascade: SEQ writes from the true seed state,
    stashing (acc, bitpos, write) after EACH write at RESULT+i*12, then
    Flush + the post-flush state at RESULT+len(SEQ)*12."""
    bitwr_bytes = read_text(so, bitwr, bitwr_size)
    flush_bytes = read_text(so, flush, flush_size)

    handle = [0] * 10
    handle[2] = SEQ_ACC                       # [0x8]  acc
    handle[3] = SEQ_BITPOS                    # [0xc]  bitpos
    handle[4] = BUF + SEQ_WOFF                # [0x10] read
    handle[5] = BUF + SEQ_WOFF                # [0x14] write
    handle[6] = BUF + 0xA40                   # [0x18] spare headroom
    handle[7] = DESC                          # [0x1c] desc
    desc = [BUF, 0, 0, 0, 0, 0, 0]

    handle_asm = "\n".join(f"    .word {w:#x}" for w in handle)
    desc_asm = "\n".join(f"    .word {w:#x}" for w in desc)

    b = ["    r29 = #%#x" % STACK, "    r30 = #%#x" % STACK]
    for i, (v, w) in enumerate(SEQ):
        base = RESULT + i * 12
        b += [
            f"    r0 = #{HANDLE:#x}",
            f"    r1 = #{v:#x}",
            f"    r2 = #{w:#x}",
            "    call BITWR",
            f"    r3 = #{base:#x}",
            f"    r4 = #{HANDLE:#x}",
            "    r5 = memw(r4+#0x8)",
            "    memw(r3+#0x0) = r5",
            "    r5 = memw(r4+#0xc)",
            "    memw(r3+#0x4) = r5",
            "    r5 = memw(r4+#0x14)",
            "    memw(r3+#0x8) = r5",
        ]
    fbase = RESULT + len(SEQ) * 12
    b += [
        f"    r0 = #{HANDLE:#x}",
        "    call FLUSH",
        f"    r3 = #{fbase:#x}",
        f"    r4 = #{HANDLE:#x}",
        "    r5 = memw(r4+#0x8)",
        "    memw(r3+#0x0) = r5",
        "    r5 = memw(r4+#0xc)",
        "    memw(r3+#0x4) = r5",
        "    r5 = memw(r4+#0x14)",
        "    memw(r3+#0x8) = r5",
        f"    r6 = #{DESC:#x}",
        "    r5 = memw(r6+#0x8)",
        "    memw(r3+#0xc) = r5",
        "spin:",
        "    jump spin",
    ]
    body = "\n".join(b)
    return f""".text
.globl _start
_start:
{body}

.org {HANDLE:#x}
{handle_asm}
.org {BUF:#x}
""" + "\n".join("    .byte 0xCC" for _ in range(32)) + f"""
.org {DESC:#x}
{desc_asm}
.org {bitwr:#x}
BITWR:
{by(bitwr_bytes)}
.org {flush:#x}
FLUSH:
{by(flush_bytes)}
"""


def run_seq(so):
    bitwr, bitwr_size = nm_func(so, SYM_BITWR)
    flush, flush_size = nm_func(so, SYM_FLUSH)
    asm = build_seq_image(so, bitwr, bitwr_size, flush, flush_size)
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "seq.s")
        op = os.path.join(td, "seq.o")
        bp = os.path.join(td, "seq.bin")
        sock = os.path.join(td, "seq.sock")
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
        time.sleep(1.5)
        try:
            nres = len(SEQ) * 3 + 4
            res = words(monitor_cmd(sock, f"xp/{nres}xw {RESULT:#x}"), nres)
            bufw = []
            for off in range(0, 32, 4):
                w = words(monitor_cmd(sock, f"xp/1xw {BUF + off:#x}"), 1)[0]
                bufw.extend((w >> (8 * i)) & 0xFF for i in range(4))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return res, bufw


def report_seq(res, bufw):
    print(f"== caseG3 cascade seq: {len(SEQ)} writes from "
          f"acc={SEQ_ACC:#x} bitpos={SEQ_BITPOS} write=+{SEQ_WOFF} ==")
    for i, (v, w) in enumerate(SEQ):
        # stash layout per write: [acc, bitpos, write] (no ret slot)
        acc = res[i * 3]
        bp = res[i * 3 + 1]
        wp = res[i * 3 + 2] - BUF
        print(f"  w{i:02d} ({v:#x},{w:2d}): acc={acc:#04x} bp={bp} wp=+{wp}")
    f = len(SEQ) * 3
    print(f"  post-flush: acc={res[f]:#04x} bp={res[f + 1]} "
          f"wp=+{res[f + 2] - BUF} desc2={res[f + 3]:#x}")
    print(f"  buf[0..16]: {' '.join(f'{x:02x}' for x in bufw[:16])}")


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    so = argv[2]
    if argv[1] == "seq":
        report_seq(*run_seq(so))
        return
    if argv[1] == "emit":
        rows = []
        for name in VARIANTS:
            p, res, buf = run_variant(so, name)
            rows.append((name, p, res, buf))
        print(emit_rust(rows))
        return
    if argv[1] != "probe":
        raise SystemExit(__doc__)
    which = argv[3] if len(argv) > 3 else "all"
    names = list(VARIANTS) if which == "all" else [which]
    for name in names:
        p, res, buf = run_variant(so, name)
        report(name, p, res, buf)


if __name__ == "__main__":
    main(sys.argv)