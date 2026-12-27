#!/usr/bin/env python3
"""Vendor AxFramerBuildExtendedPacket isolation probe.

Runs the *user-supplied* library's AxFramerBuildExtendedPacket
(0x6aa0, 588 B) under qemu-system-hexagon with the real SetBuf
(0x760c), AxBufMoveWithLimit (0xd144) and AxBitWr8BS1_Flush (0x7bf4)
at their original addresses (memcpy/amemcpy PLT slots hit a real-copy
stub). Confirms the composed model:

  * AxFramerBegain prologue (desc copy, SetBuf, framer[0x18] =
    desc[3] - framer[4], byte reservation + handle snapshot);
  * framer[0x14] += 1, then the unconditional
    BufMoveWithLimit(framer_desc, composer_desc, -1);
  * the AxFramerWr2Pkt-identical gate/bookkeeping block (packet path
    iff composer[0x29fc] != 0 && framer[0x2] != 1; Flush + second move
    when framer[0x18] > framer[0x14]);
  * *framer[0xa0] = 0x02 (the reserved byte), then new_total =
    framer[0x18] + framer[0x4] stored back, L = new_total - framer[0x14];
  * the framer_wr_padding-identical inline padding (L > 0 &&
    framer[0x8] != 0): zero region, 0x80 head marker, short/long
    0xff run + tail, *framer[0xa0] |= 0x80, consumed = new_total;
  * desc_arg[0x8] = framer[0x14] (the caller's descriptor sync);
    return 0.

Open questions the probe settles: the framer[0xa0] reservation quirk
(pre- vs post-increment, as in AxFramerBegain), the marker value after
the padding (0x82 vs 0x80 — whether the zeroing clears the 0x02 first),
and the exact buffer/state outputs.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic.

Usage:
    beprobe.py probe <libaptXAdaptiveEnc3.so> [variant|all]
    beprobe.py emit  <libaptXAdaptiveEnc3.so>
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

FUNC = 0x6AA0
FUNC_SIZE = 0x24C
R_SETBUF = 0x760C
SETBUF_SIZE = 0x4C
R_BUFWITHLIM = 0xD144
BMWL_SIZE = 0x74
R_FLUSH = 0x7BF4
FLUSH_SIZE = 0x3C
PLT_SETBUF = 0x3210
PLT_MEMCPY = 0x3260
PLT_MEMSET = 0x3240
PLT_AMCOPY = 0x3290
PLT_BUFWITHLIM = 0x3450
PLT_FLUSH = 0x3460
GOT_CELL = 0x101D8
GOT_VAL = 0x5A5AA5A5

FRAMER = 0x2000        # 0xb0 bytes
DESCARG = 0x2100       # the 28-byte source descriptor (r2 arg)
COMPOSER = 0x3500      # ~0x2a10 bytes
FRMBUF = 0x6000        # 0x400 bytes, pattern 0xB0+i
CMPCBUF = 0x6500       # 0x100 bytes, pattern 0xC0+i
SDESC = 0x6700         # composer handle's desc
RESULT = 0x7000
STACK = 0x7F00
H_COPY = 0x7300

# variant -> (gate, flag, framer4, c29fc, consumed0, x0,
#             off1, off2, cx, h_acc, h_bp, h_ro, h_wp)
VARIANTS = {
    # L = x0 - (consumed0+1) = -1 <= 0 -> no padding
    "nopad":       (1, 1, 0, 0, 0x10, 0x10, 0, 0, 0, 0x00, 8, 0, 0),
    # L = 31 > 0 but flag == 0 -> no padding
    "flag0":       (1, 0, 0, 0, 0x00, 0x20, 0, 0, 0, 0x00, 8, 0, 0),
    # short padding: L = 31
    "short_pad":   (1, 1, 0, 0, 0x00, 0x20, 0, 0, 0, 0x00, 8, 0, 0),
    # mid padding: L = 383 (256..510 -> R = 0)
    "mid_pad":     (1, 1, 0, 0, 0x00, 0x180, 0, 0, 0, 0x00, 8, 0, 0),
    # long padding: L = 767 (> 510 -> R = 2)
    "long_pad":    (1, 1, 0, 0, 0x00, 0x300, 0, 0, 0, 0x00, 8, 0, 0),
    # packet path (c29fc=1, gate=0): Flush + second move + short padding
    "packet_path": (0, 1, 0, 1, 0x00, 0x20, 2, 6, 0x20, 0x30, 5, 2, 6),
    # framer[0x4] = 4: framer[0x18] = x0 - 4, new_total = x0 (cancels)
    "f4_nz":       (1, 1, 4, 0, 0x00, 0x20, 0, 0, 0, 0x00, 8, 0, 0),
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
    gate, flag, f4, c29fc, consumed0, x0, off1, off2, cx, h_acc, h_bp, \
        h_ro, h_wp = p
    func = read_text(so, FUNC, FUNC_SIZE)
    setbuf = read_text(so, R_SETBUF, SETBUF_SIZE)
    bmovel = read_text(so, R_BUFWITHLIM, BMWL_SIZE)
    flush = read_text(so, R_FLUSH, FLUSH_SIZE)

    # framer: gate byte at +0x2, flag byte at +0x8, framer4 at +0x4.
    # The desc copy (framer+0xc) is written by the vendor's memcpy.
    fr = {}
    fr[0] = (gate & 0xFF) << 16
    fr[0x4 // 4] = f4
    fr[0x8 // 4] = flag

    # desc_arg: [base=FRMBUF, read_off=0, write_off=consumed0, x=x0]
    desc_arg = [FRMBUF, 0, consumed0, x0, 0, 0, 0]

    # composer desc at 0x2264; handle at 0x2280; 0x29fc byte.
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

    def sparse(base, d, total_words):
        out = []
        i = 0
        while i < total_words:
            if i in d:
                out.append(f".org {base + 4 * i:#x}")
                out.append(f"    .word {d[i] & 0xFFFFFFFF:#x}")
            i += 1
        return "\n".join(out)

    frmbuf = "\n".join(
        "    .byte " + ",".join(f"0x{(0xB0 + i) & 0xFF:02x}"
                                for i in range(j, j + 8))
        for j in range(0, 0x400, 8)
    )
    cmpbuf = "\n".join(
        "    .byte " + ",".join(f"0x{(0xC0 + i) & 0xFF:02x}"
                                for i in range(j, j + 8))
        for j in range(0, 0x100, 8)
    )

    def wds(lst):
        return "\n".join(f"    .word {w & 0xFFFFFFFF:#x}" for w in lst)

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    // AxFramerBuildExtendedPacket(framer, composer, desc_arg)
    r0 = #{FRAMER:#x}
    r1 = #{COMPOSER:#x}
    r2 = #{DESCARG:#x}
    call FUNC
    r3 = #{RESULT:#x}
    r4 = #{FRAMER:#x}
    r6 = memw(r4+#0x14)
    memw(r3+#0x00) = r6
    r6 = memw(r4+#0x18)
    memw(r3+#0x04) = r6
    r6 = memw(r4+#0xa0)
    memw(r3+#0x08) = r6
    r7 = memw(r6+#0x0)
    memw(r3+#0x0c) = r7
    r6 = memw(r4+#0x3c)
    memw(r3+#0x10) = r6
    r6 = memw(r4+#0x0c)
    memw(r3+#0x14) = r6
    r7 = #{COMPOSER + 0x2268:#x}
    r6 = memw(r7)
    memw(r3+#0x18) = r6
    r6 = memw(r7+#4)
    memw(r3+#0x1c) = r6
    r7 = #{COMPOSER + 0x2290:#x}
    r6 = memw(r7)
    memw(r3+#0x20) = r6
    r6 = memw(r7+#4)
    memw(r3+#0x24) = r6
    r6 = memw(r7+#8)
    memw(r3+#0x28) = r6
    r7 = #{COMPOSER + 0x2288:#x}
    r6 = memw(r7)
    memw(r3+#0x2c) = r6
    r6 = memw(r7+#4)
    memw(r3+#0x30) = r6
    r7 = #{SDESC:#x}
    r6 = memw(r7+#0x8)
    memw(r3+#0x34) = r6
    r4 = #{DESCARG:#x}
    r6 = memw(r4+#0x8)
    memw(r3+#0x38) = r6
    r4 = #{FRAMER:#x}
    r5 = add(r4, #0x78)
    r6 = memw(r5+#0x0)
    memw(r3+#0x3c) = r6
    r6 = memw(r5+#0x4)
    memw(r3+#0x40) = r6
    r6 = memw(r5+#0x8)
    memw(r3+#0x44) = r6
    r6 = memw(r5+#0xc)
    memw(r3+#0x48) = r6
    r6 = memw(r5+#0x10)
    memw(r3+#0x4c) = r6
    r6 = memw(r5+#0x14)
    memw(r3+#0x50) = r6
    r6 = memw(r5+#0x18)
    memw(r3+#0x54) = r6
    r6 = memw(r5+#0x1c)
    memw(r3+#0x58) = r6
    r6 = memw(r5+#0x20)
    memw(r3+#0x5c) = r6
    r6 = memw(r5+#0x24)
    memw(r3+#0x60) = r6
spin:
    jump spin

.org {FRAMER:#x}
{sparse(FRAMER, fr, 0xB0 // 4)}
.org {DESCARG:#x}
{wds(desc_arg)}
.org {PLT_SETBUF:#x}
    jump R_SETBUF
.org {PLT_MEMSET:#x}
    jump H_MEMSET
.org {PLT_MEMCPY:#x}
    jump H_COPY
.org {PLT_AMCOPY:#x}
    jump H_COPY
.org {PLT_BUFWITHLIM:#x}
    jump R_BUFWITHLIM
.org {PLT_FLUSH:#x}
    jump R_FLUSH
.org {COMPOSER:#x}
{sparse(COMPOSER, co, 0x2A10 // 4)}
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
H_MEMSET:
    // memset(dst=r0, val=r1, len=r2): fill, return dst.
    r3 = r0
    r5 = r2
    r6 = #0x1
    p0 = cmp.eq(r5, #0x0)
    if (p0) jump memset_done
memset_loop:
    memb(r3) = r1
    r3 = add(r3, r6)
    r5 = sub(r5, r6)
    p0 = cmp.eq(r5, #0x0)
    if (!p0) jump memset_loop
memset_done:
    jumpr r31
.org {R_SETBUF:#x}
R_SETBUF:
{by(setbuf)}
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
                   words(monitor_cmd(sock, f"xp/25xw {RESULT:#x}"), 25)]
            frmbuf = read_mem(sock, FRMBUF, 0x40)
            gate, flag, f4, c29fc, consumed0, x0, off1, off2, cx, h_acc, \
                h_bp, h_ro, h_wp = p
            tail = read_mem(sock, FRMBUF + x0 - 0x10, 0x18)
            cmpbuf = read_mem(sock, CMPCBUF, 0x20)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, res, frmbuf, tail, cmpbuf


def read_mem(sock, addr, count):
    out = []
    for off in range(0, count, 4):
        w = words(monitor_cmd(sock, f"xp/1xw {addr + off:#x}"), 1)[0]
        out.extend((w >> (8 * i)) & 0xFF for i in range(4))
    return out[:count]


def report(name, p, res, frmbuf, tail, cmpbuf):
    gate, flag, f4, c29fc, consumed0, x0, off1, off2, cx, h_acc, h_bp, \
        h_ro, h_wp = p
    labels = ["framer[0x14]", "framer[0x18]", "framer[0xa0]",
              "*framer[0xa0]", "framer[0x3c]", "fdesc.base",
              "cdesc.off1", "cdesc.off2", "c2290", "c2294", "c2298",
              "handle.acc", "handle.bitpos", "sdesc[2]", "desc_arg[2]",
              "snap.h0", "snap.h4", "snap.acc", "snap.bitpos",
              "snap.read", "snap.write", "snap.spare", "snap.descptr",
              "snap.got", "snap.w24"]
    print(f"== {name}: gate={gate} flag={flag} f4={f4} c29fc={c29fc}"
          f" consumed0={consumed0:#x} x0={x0:#x}"
          f" cdesc=({off1},{off2},{cx:#x}) ==")
    for lab, v in zip(labels, res):
        print(f"  {lab:<15} = {v & 0xFFFFFFFF:#x}")
    print(f"  FRMBUF[0..{len(frmbuf)}]:   {' '.join(f'{b:02x}' for b in frmbuf)}")
    print(f"  FRMBUF[x0-16..]:  {' '.join(f'{b:02x}' for b in tail)}")
    print(f"  CMPCBUF[0..32]:   {' '.join(f'{b:02x}' for b in cmpbuf)}")
    print()


def emit_rust(rows):
    """Emit the paste-ready vendor_cmp test for the BEP mirror."""
    L = []
    L.append("#[cfg(test)]")
    L.append("mod vendor_bep {")
    L.append("    use super::*;")
    L.append("")
    L.append("    /// The vendor fixture's region bases.")
    L.append("    const FRMBUF: i32 = 0x6000;")
    L.append("    const CMPCBUF: i32 = 0x6500;")
    L.append("")
    L.append("    /// The fixture buffer patterns: byte i = base + i.")
    L.append("    const fn pat(base: u8) -> [u8; 0x400] {")
    L.append("        let mut a = [0u8; 0x400];")
    L.append("        let mut i = 0;")
    L.append("        while i < 0x400 {")
    L.append("            a[i] = base.wrapping_add(i as u8);")
    L.append("            i += 1;")
    L.append("        }")
    L.append("        a")
    L.append("    }")
    L.append("")
    L.append("    #[test]")
    L.append("    fn vendor_framer_build_ext_packet_matches() {")
    L.append("        // Generated by `tools/validate_framerbuildextpacket/"
           "beprobe.py emit <so>`:")
    L.append("        // vendor AxFramerBuildExtendedPacket outputs for the")
    L.append("        // 7-variant matrix (padding gates, short/mid/long,")
    L.append("        // packet path, framer4 cancellation).")
    for name, p, res, frmbuf, tail, cmpbuf in rows:
        gate, flag, f4, c29fc, consumed0, x0, off1, off2, cx, h_acc, h_bp, \
            h_ro, h_wp = p
        packet = c29fc != 0 and gate != 1
        L.append(f"        // {name}: gate={gate} flag={flag} f4={f4}"
                 f" c29fc={c29fc} consumed0={consumed0:#x} x0={x0:#x}"
                 f" cdesc=({off1},{off2},{cx:#x})")
        L.append("        {")
        L.append("            let mut desc_arg = SrcDesc {")
        L.append("                base: FRMBUF,")
        L.append("                read_off: 0,")
        L.append(f"                write_off: {consumed0},")
        L.append(f"                x: {x0},")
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
        ro = "CMPCBUF" if h_ro == 0 else f"CMPCBUF + {h_ro}"
        wp = "CMPCBUF" if h_wp == 0 else f"CMPCBUF + {h_wp}"
        L.append(f"                read: {ro},")
        L.append(f"                write: {wp},")
        L.append("                spare: 0,")
        L.append("                desc: SrcDesc {")
        L.append("                    base: CMPCBUF,")
        L.append("                    read_off: 0,")
        L.append("                    write_off: 0,")
        L.append("                    x: 0,")
        L.append("                },")
        L.append("            };")
        L.append("            let mut frmbuf = pat(0xB0);")
        L.append("            let mut cmpbuf: [u8; 0x100] =")
        L.append("                core::array::from_fn(")
        L.append("                    |i| 0xC0u8.wrapping_add(i as u8));")
        L.append("            let out = framer_build_ext_packet(")
        L.append(f"                {gate}, {f4}, {flag}, {c29fc},")
        L.append("                &mut desc_arg, &mut cdesc, &mut composer,")
        L.append("                &mut frmbuf, &mut cmpbuf,")
        L.append("            );")
        c2298 = f"Some({res[10] & 0xFFFFFFFF})" if packet else "None"
        L.append("            assert_eq!(")
        L.append("                out,")
        L.append("                BuildExtPacketOut {")
        L.append(f"                    consumed: {res[0] & 0xFFFFFFFF},")
        L.append(f"                    new_total: {res[1] & 0xFFFFFFFF},")
        L.append(f"                    reserved_wp: {res[2] & 0xFFFFFFFF},")
        L.append(f"                    marker: {res[3] & 0xFF:#x},")
        L.append(f"                    handle_wp: {res[4] & 0xFFFFFFFF},")
        L.append("                    snapshot: BitBuffer {")
        L.append("                        word0: 0,")
        L.append("                        bitoff: 0,")
        L.append(f"                        acc: {res[17] & 0xFF},")
        L.append(f"                        bitpos: {res[18]},")
        L.append(f"                        read: {res[19] & 0xFFFFFFFF},")
        L.append(f"                        write: {res[20] & 0xFFFFFFFF},")
        L.append(f"                        spare: {res[21] & 0xFFFFFFFF},")
        L.append("                        desc: SrcDesc {")
        L.append("                            base: FRMBUF,")
        L.append("                            read_off: 0,")
        L.append(f"                            write_off: {consumed0},")
        # The snapshot's descriptor view carries the step-3-adjusted x
        # (framer[0x18] = desc[3] - framer4 commits before SetBuf).
        L.append(f"                            x: {x0 - f4},")
        L.append("                        },")
        L.append("                    },")
        L.append("                    wr2pkt: Wr2PktOut {")
        L.append(f"                        c2290: {res[8] & 0xFFFFFFFF},")
        L.append(f"                        c2294: {res[9] & 0xFFFFFFFF},")
        L.append(f"                        c2298: {c2298},")
        L.append("                    },")
        L.append("                }")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                (cdesc.read_off, cdesc.write_off,"
                 " desc_arg.write_off),")
        L.append(f"                ({res[6] & 0xFFFFFFFF},"
                 f" {res[7] & 0xFFFFFFFF}, {res[14] & 0xFFFFFFFF}),")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                (composer.acc, composer.bitpos,"
                 " composer.desc.write_off),")
        L.append(f"                ({res[11] & 0xFF}, {res[12]},"
                 f" {res[13] & 0xFFFFFFFF}),")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append(f"                &frmbuf[..{len(frmbuf)}],")
        L.append("                &[" + ", ".join(f"0x{b:02x}"
                                                  for b in frmbuf) + "],")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append(f"                &frmbuf[{x0 - 16}..{x0 + 8}],")
        L.append("                &[" + ", ".join(f"0x{b:02x}"
                                                  for b in tail) + "],")
        L.append("            );")
        L.append("            assert_eq!(")
        L.append("                &cmpbuf[..32],")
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
            p, res, frmbuf, tail, cmpbuf = run_variant(so, name)
            rows.append((name, p, res, frmbuf, tail, cmpbuf))
        print(emit_rust(rows))
        return
    if argv[1] != "probe":
        raise SystemExit(__doc__)
    which = argv[3] if len(argv) > 3 else "all"
    names = list(VARIANTS) if which == "all" else [which]
    for name in names:
        p, res, frmbuf, tail, cmpbuf = run_variant(so, name)
        report(name, p, res, frmbuf, tail, cmpbuf)


if __name__ == "__main__":
    main(sys.argv)