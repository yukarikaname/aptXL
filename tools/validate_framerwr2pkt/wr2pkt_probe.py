#!/usr/bin/env python3
"""Vendor AxFramerWr2Pkt isolation probe.

Runs the *user-supplied* library's AxFramerWr2Pkt (0x6cec, 264 B) under
qemu-system-hexagon with the real AxBufMoveWithLimit (0xd144) and
AxBitWr8BS1_Flush (0x7bf4) placed at their original addresses (the PLT
slots 0x3450/0x3460 redirect to them; BufMoveWithLimit's memcpy@plt
hits a real-copy stub). Confirms the decoded model:

  * unconditional BufMoveWithLimit(framer+0xc, composer+0x2264, -1)
    (the -1 is same-group with the call — the probe would show a no-op
    move if the limit were instead the GOT value);
  * gate: packet path iff composer[0x29fc] != 0 && framer[0x2] != 1;
  * packet path: Flush(composer+0x2280 handle) + a second move when
    framer[0x18] > framer[0x14]; then c2290 = base+off1,
    c2294 = &c2298 (an address!), c2298 = base+x;
  * bookkeeping path: off1 == off2 → both zeroed; c2290 = c2294 =
    base + (off2 != off1 ? off2 : 0).

Field mapping (the composer struct): 0x2264..0x2270 = the composer's
SrcDesc (base/read_off/write_off/x); 0x2280 = the composer handle whose
[0x10]/[0x14]/[0x18] are 0x2290/0x2294/0x2298 (read/wp/spare); the
framer's 0x14/0x18 alias its desc copy's write_off/x (free space =
framer18 - framer14). The GOT read at 0x101d8 is stubbed with a dummy;
its store to composer[0x22a0] is read back (unmodelled vendor detail).

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic.

Usage:
    wr2pkt_probe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    wr2pkt_probe.py emit  <libaptXAdaptiveEnc3.so>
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

FUNC = 0x6CEC
FUNC_SIZE = 0x108
R_BUFWITHLIM = 0xD144
BMWL_SIZE = 0x74
R_FLUSH = 0x7BF4
FLUSH_SIZE = 0x3C
PLT_BUFWITHLIM = 0x3450
PLT_FLUSH = 0x3460
PLT_MEMCPY = 0x3260
GOT_CELL = 0x101D8
GOT_VAL = 0x5A5AA5A5

FRAMER = 0x2000        # 0xb0 bytes; gate byte at +0x2, desc at +0xc
COMPOSER = 0x3500      # ~0x2a10 bytes; desc at +0x2264, handle +0x2280
FRMBUF = 0x6000        # 0x100 bytes, pattern 0xB0+i
CMPCBUF = 0x6200       # 0x100 bytes, pattern 0xC0+i
SDESC = 0x6400         # composer handle's desc (sdesc): 4 words
RESULT = 0x7000        # 22 words
STACK = 0x7F00
H_COPY = 0x7300

# variant -> (gate, framer14, framer18, c29fc, cdesc(off1, off2, x),
#             h_acc, h_bitpos, h_read_off, h_wp_off)
VARIANTS = {
    # bookkeeping path (c29fc=0), nothing pending: off1==off2 -> zeroed
    "book_eq":          (1, 0x00, 0x40, 0, (4, 4, 0x20), 0x00, 8, 4, 4),
    # bookkeeping path, full move (4 pending, framer room 0x40)
    "book_full_move":   (1, 0x00, 0x40, 0, (2, 6, 0x20), 0x00, 8, 2, 6),
    # bookkeeping path, partial move (framer room 2): off1=4 != off2=6
    "book_partial_move": (1, 0x00, 0x02, 0, (2, 6, 0x20), 0x00, 8, 2, 6),
    # packet path, framer18 <= framer14: skip flush+move
    "packet_skip":      (0, 0x05, 0x05, 1, (2, 6, 0x20), 0x00, 8, 2, 6),
    # packet path, framer18 > framer14: Flush (drains 0x30) + 2nd move
    "packet_flush_move": (0, 0x02, 0x08, 1, (2, 6, 0x20), 0x30, 5, 2, 6),
    # gate=1 forces bookkeeping even with c29fc=1
    "packet_gate1":     (1, 0x02, 0x08, 1, (2, 6, 0x20), 0x00, 8, 2, 6),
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
    gate, f14, f18, c29fc, (off1, off2, cx), h_acc, h_bp, h_ro, h_wp = p
    func = read_text(so, FUNC, FUNC_SIZE)
    bmovel = read_text(so, R_BUFWITHLIM, BMWL_SIZE)
    flush = read_text(so, R_FLUSH, FLUSH_SIZE)

    # framer: word 0 carries the gate byte at +0x2; desc at +0xc:
    # [base=FRMBUF, read_off=0, write_off=f14, x=f18]
    fr = {}
    fr[0] = (gate & 0xFF) << 16
    fr[0xC // 4] = FRMBUF
    fr[0x10 // 4] = 0
    fr[0x14 // 4] = f14
    fr[0x18 // 4] = f18

    # composer: desc at 0x2264 [base=CMPCBUF, off1, off2, x];
    # handle at 0x2280: [0x4]=0 [0x8]=acc [0xc]=bitpos
    # [0x10]=read=CMPCBUF+h_ro [0x14]=wp=CMPCBUF+h_wp [0x1c]=SDesc;
    # 0x29fc byte.
    co = {}
    co[0x2264 // 4] = CMPCBUF
    co[0x2268 // 4] = off1
    co[0x226C // 4] = off2
    co[0x2270 // 4] = cx
    co[(0x2280 + 0x8) // 4] = h_acc
    co[(0x2280 + 0xC) // 4] = h_bp
    co[(0x2280 + 0x10) // 4] = CMPCBUF + h_ro
    co[(0x2280 + 0x14) // 4] = CMPCBUF + h_wp
    co[(0x2280 + 0x1C) // 4] = SDESC
    co[0x29FC // 4] = c29fc

    sdesc = [CMPCBUF, 0, 0, 0]

    def fr_asm():
        out = []
        i = 0
        while i < 0xB0 // 4:
            if i in fr:
                out.append(f".org {FRAMER + 4 * i:#x}")
                out.append(f"    .word {fr[i] & 0xFFFFFFFF:#x}")
            i += 1
        return "\n".join(out)

    def co_asm():
        out = []
        i = 0
        while i < 0x2A10 // 4:
            if i in co:
                out.append(f".org {COMPOSER + 4 * i:#x}")
                out.append(f"    .word {co[i] & 0xFFFFFFFF:#x}")
            i += 1
        return "\n".join(out)

    def wds(lst):
        return "\n".join(f"    .word {w & 0xFFFFFFFF:#x}" for w in lst)

    frmbuf = "\n".join(
        "    .byte " + ",".join(f"0x{(0xB0 + i) & 0xFF:02x}"
                                for i in range(j, j + 8))
        for j in range(0, 0x100, 8)
    )
    cmpbuf = "\n".join(
        "    .byte " + ",".join(f"0x{(0xC0 + i) & 0xFF:02x}"
                                for i in range(j, j + 8))
        for j in range(0, 0x100, 8)
    )

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    // AxFramerWr2Pkt(framer, composer)
    r0 = #{FRAMER:#x}
    r1 = #{COMPOSER:#x}
    call FUNC
    r3 = #{RESULT:#x}
    r4 = #{FRAMER:#x}
    r6 = memw(r4+#0x00)
    memw(r3+#0x00) = r6
    r6 = memw(r4+#0x14)
    memw(r3+#0x04) = r6
    r6 = memw(r4+#0x18)
    memw(r3+#0x08) = r6
    r5 = add(r4, #0xc)
    r6 = memw(r5+#0x0)
    memw(r3+#0x0c) = r6
    r6 = memw(r5+#0x4)
    memw(r3+#0x10) = r6
    r6 = memw(r5+#0x8)
    memw(r3+#0x14) = r6
    r6 = memw(r5+#0xc)
    memw(r3+#0x18) = r6
    r7 = #{COMPOSER + 0x2264:#x}
    r6 = memw(r7)
    memw(r3+#0x1c) = r6
    r6 = memw(r7+#4)
    memw(r3+#0x20) = r6
    r6 = memw(r7+#8)
    memw(r3+#0x24) = r6
    r6 = memw(r7+#0xc)
    memw(r3+#0x28) = r6
    r7 = #{COMPOSER + 0x2290:#x}
    r6 = memw(r7)
    memw(r3+#0x2c) = r6
    r6 = memw(r7+#4)
    memw(r3+#0x30) = r6
    r6 = memw(r7+#8)
    memw(r3+#0x34) = r6
    r7 = #{COMPOSER + 0x22a0:#x}
    r6 = memw(r7)
    memw(r3+#0x38) = r6
    r4 = #{SDESC:#x}
    r6 = memw(r4+#0x0)
    memw(r3+#0x3c) = r6
    r6 = memw(r4+#0x4)
    memw(r3+#0x40) = r6
    r6 = memw(r4+#0x8)
    memw(r3+#0x44) = r6
    r7 = #{COMPOSER + 0x2288:#x}
    r6 = memw(r7)
    memw(r3+#0x48) = r6
    r6 = memw(r7+#4)
    memw(r3+#0x4c) = r6
spin:
    jump spin

.org {FRAMER:#x}
{fr_asm()}
.org {PLT_MEMCPY:#x}
    jump H_COPY
.org {PLT_BUFWITHLIM:#x}
    jump R_BUFWITHLIM
.org {PLT_FLUSH:#x}
    jump R_FLUSH
.org {COMPOSER:#x}
{co_asm()}
.org {FRMBUF:#x}
{frmbuf}
.org {CMPCBUF:#x}
{cmpbuf}
.org {SDESC:#x}
{wds(sdesc)}
.org {FUNC:#x}
FUNC:
{by(func)}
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
.org {R_FLUSH:#x}
R_FLUSH:
{by(flush)}
.org {R_BUFWITHLIM:#x}
R_BUFWITHLIM:
{by(bmovel)}
.org {GOT_CELL:#x}
    .word {GOT_VAL:#x}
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
                   words(monitor_cmd(sock, f"xp/20xw {RESULT:#x}"), 20)]
            frmbuf = read_mem(sock, FRMBUF, 16)
            cmpbuf = read_mem(sock, CMPCBUF, 16)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, res, frmbuf, cmpbuf


def read_mem(sock, addr, count):
    out = []
    for off in range(0, count, 4):
        w = words(monitor_cmd(sock, f"xp/1xw {addr + off:#x}"), 1)[0]
        out.extend((w >> (8 * i)) & 0xFF for i in range(4))
    return out[:count]


def report(name, p, res, frmbuf, cmpbuf):
    gate, f14, f18, c29fc, (off1, off2, cx), h_acc, h_bp, h_ro, h_wp = p
    print(f"== {name}: gate={gate} f14={f14:#x} f18={f18:#x} c29fc={c29fc}"
          f" cdesc=({off1},{off2},{cx:#x}) h=(acc={h_acc:#x},bp={h_bp},"
          f"r={h_ro},w={h_wp}) ==")
    labels = ["framer[0]", "framer[0x14]", "framer[0x18]",
              "fdesc.base", "fdesc.ro", "fdesc.wo", "fdesc.x",
              "cdesc.base", "cdesc.off1", "cdesc.off2", "cdesc.x",
              "c2290(read)", "c2294(wp)", "c2298(spare)", "c22a0(got)",
              "sdesc[0]", "sdesc[1]", "sdesc[2]",
              "handle.acc", "handle.bitpos"]
    for lab, v in zip(labels, res):
        print(f"  {lab:<14} = {v & 0xFFFFFFFF:#x}")
    print(f"  FRMBUF[0..16]: {' '.join(f'{b:02x}' for b in frmbuf)}")
    print(f"  CMPCBUF[0..16]: {' '.join(f'{b:02x}' for b in cmpbuf)}")
    print()


def emit_rust(rows):
    """Emit the paste-ready vendor_cmp test for the framer_wr2pkt mirror."""
    L = []
    L.append("#[cfg(test)]")
    L.append("mod vendor_wr2pkt {")
    L.append("    use super::*;")
    L.append("")
    L.append("    /// The vendor fixture's region bases.")
    L.append("    const FRMBUF: i32 = 0x6000;")
    L.append("    const CMPCBUF: i32 = 0x6200;")
    L.append("")
    L.append("    /// The fixture buffer patterns: byte i = base + i.")
    L.append("    const fn pat(base: u8) -> [u8; 0x100] {")
    L.append("        let mut a = [0u8; 0x100];")
    L.append("        let mut i = 0;")
    L.append("        while i < 0x100 {")
    L.append("            a[i] = base.wrapping_add(i as u8);")
    L.append("            i += 1;")
    L.append("        }")
    L.append("        a")
    L.append("    }")
    L.append("")
    L.append("    #[test]")
    L.append("    fn vendor_framer_wr2pkt_matches() {")
    L.append("        // Generated by `tools/validate_framerwr2pkt/"
           "wr2pkt_probe.py emit <so>`:")
    L.append("        // vendor AxFramerWr2Pkt outputs (desc updates,")
    L.append("        // handle pointers, buffer bytes) for the 6-variant")
    L.append("        // path matrix.")
    for name, p, res, frmbuf, cmpbuf in rows:
        gate, f14, f18, c29fc, (off1, off2, cx), h_acc, h_bp, h_ro, h_wp = p
        packet = c29fc != 0 and gate != 1
        L.append(f"        // {name}: gate={gate} f14={f14:#x} f18={f18:#x}"
                 f" c29fc={c29fc} cdesc=({off1},{off2},{cx:#x})"
                 f" h=(acc={h_acc:#x},bp={h_bp},r={h_ro},w={h_wp})")
        L.append("        {")
        L.append("            let mut fdesc = SrcDesc {")
        L.append("                base: FRMBUF,")
        L.append("                read_off: 0,")
        L.append(f"                write_off: {f14},")
        L.append(f"                x: {f18},")
        L.append("            };")
        L.append("            let mut cdesc = SrcDesc {")
        L.append("                base: CMPCBUF,")
        L.append(f"                read_off: {off1},")
        L.append(f"                write_off: {off2},")
        L.append(f"                x: {cx},")
        L.append("            };")
        L.append("            let mut composer = BitBuffer {")
        L.append("                word0: 0,")
        L.append("                bitoff: 0,")
        L.append(f"                acc: {h_acc:#x},")
        L.append(f"                bitpos: {h_bp},")
        rw = "CMPCBUF" if h_ro == 0 else f"CMPCBUF + {h_ro}"
        ww = "CMPCBUF" if h_wp == 0 else f"CMPCBUF + {h_wp}"
        L.append(f"                read: {rw},")
        L.append(f"                write: {ww},")
        L.append("                spare: 0,")
        L.append("                desc: SrcDesc {")
        L.append("                    base: CMPCBUF,")
        L.append("                    read_off: 0,")
        L.append("                    write_off: 0,")
        L.append("                    x: 0,")
        L.append("                },")
        L.append("            };")
        L.append("            let mut frmbuf = pat(0xB0);")
        L.append("            let mut cmpbuf = pat(0xC0);")
        L.append("            let out = framer_wr2pkt(")
        L.append(f"                {gate}, {c29fc},")
        L.append("                &mut fdesc, &mut cdesc, &mut composer,")
        L.append("                &mut frmbuf, &mut cmpbuf,")
        L.append("            );")
        c2298 = f"Some({res[13] & 0xFFFFFFFF})" if packet else "None"
        L.append("            assert_eq!(")
        L.append("                out,")
        L.append("                Wr2PktOut {")
        L.append(f"                    c2290: {res[11] & 0xFFFFFFFF},")
        L.append(f"                    c2294: {res[12] & 0xFFFFFFFF},")
        L.append(f"                    c2298: {c2298},")
        L.append("                }")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                (fdesc.write_off, cdesc.read_off,"
                 " cdesc.write_off),")
        L.append(f"                ({res[5] & 0xFFFFFFFF},"
                 f" {res[8] & 0xFFFFFFFF}, {res[9] & 0xFFFFFFFF}),")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                (composer.acc, composer.bitpos,"
                 " composer.desc.write_off),")
        L.append(f"                ({res[18] & 0xFF}, {res[19]},"
                 f" {res[17] & 0xFFFFFFFF}),")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                &frmbuf[..16],")
        L.append("                &[" + ", ".join(f"0x{b:02x}"
                                                  for b in frmbuf) + "],")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                &cmpbuf[..16],")
        L.append("                &[" + ", ".join(f"0x{b:02x}"
                                                  for b in cmpbuf) + "],")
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
            p, res, frmbuf, cmpbuf = run_variant(so, name)
            rows.append((name, p, res, frmbuf, cmpbuf))
        print(emit_rust(rows))
        return
    if argv[1] != "probe":
        raise SystemExit(__doc__)
    which = argv[3] if len(argv) > 3 else "all"
    names = list(VARIANTS) if which == "all" else [which]
    for name in names:
        p, res, frmbuf, cmpbuf = run_variant(so, name)
        report(name, p, res, frmbuf, cmpbuf)


if __name__ == "__main__":
    main(sys.argv)