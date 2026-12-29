#!/usr/bin/env python3
"""Vendor AxFramerBegain validation probe (first cut).

Runs the *user-supplied* library's AxFramerBegain (0x6f30, the frame
opener) under qemu-system-hexagon. All eight PLT calls it makes are
stubbed:

  * memcpy / __hexagon_memcpy_likely_aligned  -> real byte copy
    (dst=r0, src=r1, len=r2; returns dst), because the 28-byte copy into
    framer+0xc and the 40-byte copy into framer+0x78 feed later reads;
  * AxBitBufferGetUnRead                      -> returns a controlled
    "unwritten bits" value from a fixture cell (it drives the
    chunk-counter / short-vs-long branch);
  * AxBitWr_Write                             -> records (r0=handle,
    r1=value, r2=width) — the bitstream header fields — and returns 0;
  * AxBitBuffer_SetBuf / AxBitWr8BS1_Flush /
    AxBufMoveWithLimit / AxBitBufferMove      -> record (op, r0..r3) and
    return 0 (buffer bookkeeping; the mirror's BitWriter owns this).

The bitstream-critical observations are the AxBitWr_Write triples and
the framer[0x30]/[0x34] overlap prefix + the handle[0x2288]/[0x228c]
copies. Group semantics matter here: several stub calls share their
argument setup / follow-up stores with the call packet, so the stubs
follow the "group ops run before the callee" rule pinned in
tools/validate_blockr3q.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic.

Usage:
    frmbeg_probe.py probe <libaptXAdaptiveEnc3.so> [variant]
    frmbeg_probe.py emit  <libaptXAdaptiveEnc3.so>

Recorder variants: short (counter==0, Lossless), long / longN
(counter!=0), nonlossless (counter==0, FT not 0x10/0x11), nogate
(framer[0x2]!=1). Real variants: Rshort, Rnonlossless, RlongN,
RlongNdM. `emit` prints the paste-ready vendor_cmp test.

Status (2026-12-22) — the **short form is verified and mirrored**
(`aptx_r3::framing::framer_begain`; the emitted `vendor_cmp` test is
green); the long paths are call-log-documented and classified, pending
the `BufMoveWithLimit` / `BitBufferMove` mirrors. Real-mode variants
(`Rshort` / `Rnonlossless` / `RlongN[dM]`) run the seven vendor
bit-buffer functions at their original addresses behind PLT logging
trampolines; the recorder variants below keep the older stub setup
(its header pins are valid, its long-path observations are not).
See README.md for the full findings.

Pinned (matches the §5.3 spec, all variants):
  * the header field write, gated on ``framer[0x2] == 1``:
      - Lossless (``clrbit(composer[0x12a5], 0) == 0x10``): a single
        9-bit ``BitWr_Write(handle = framer+0x28, composer[0x29c8] >> 3,
        9)``;
      - otherwise: a 1-bit write (value 1) then a 9-bit write of
        ``composer[0x29c8]`` (unshifted);
    and no header write when the gate is off.
  * the overlap prefix + handle copy: ``framer[0x30]`` / ``framer[0x34]``
    are copied to ``handle[0x2288]`` / ``[0x228c]`` and reset to
    ``{0, 8}``; the counter==0 short form sets ``framer[0x34] = 5`` and
    ``framer[0x30] = 0x20 | ((type_byte << 6) & 0xff)``.

Open (why this is not yet mirrored):
  * the counter!=0 ("long") overlap-length path: the variable-width
    overlap write at 0x718c and its interaction with
    ``framer[0x34] = 8 - overlap_length`` do not reconcile under the
    recorder stubs — the stubs leave the bit-buffer state inconsistent
    with what the vendor's buffer management (SetBuf / GetUnRead /
    BufMoveWithLimit / BitBufferMove) expects, so the r3 / overlap-length
    flow is distorted. Finishing this likely needs the real
    bit-buffer functions in the fixture (or tightly controlled buffer
    state), then re-deriving the overlap-length encoding.

Requires: qemu-system-hexagon and llvm-nm / llvm-objdump / llvm-mc /
llvm-objcopy (via LLVM_BIN).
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

# ---- PLT slots called by AxFramerBegain --------------------------------
PLT_SETBUF = 0x3210
PLT_MEMCPY = 0x3260
PLT_BITWR = 0x3280
PLT_AMCOPY = 0x3290
PLT_BUFWITHLIM = 0x3450
PLT_FLUSH = 0x3460
PLT_GETUNREAD = 0x34E0
PLT_BBMOVE = 0x34F0

# op ids
OP_SETBUF = 0
OP_MEMCPY = 1
OP_BITWR = 2
OP_AMCOPY = 3
OP_BUFWITHLIM = 4
OP_FLUSH = 5
OP_GETUNREAD = 6
OP_BBMOVE = 7

# ---- memory map (immediates < 0x8000) ---------------------------------
FRAMER = 0x2000          # 0xb0 bytes
SRC = 0x2100             # 28-byte copy source
UNREAD = 0x2120          # GetUnRead return cell
REC_BUF = 0x2200         # [count] then records
REC_DATA = 0x2204
REC_CAP = 32
REC_WORDS = 8            # 32 bytes per record
COMPOSER = 0x4000        # ~0x2a10 bytes
STACK = 0x7F00
FUNC = 0x6F30
FUNC_SIZE = 0x344

# handler addresses (after the function)
H_COPY = 0x7300
H_GETUNREAD = 0x7380
H_LOG = 0x73A0


def variant_params(name):
    p = {
        "unread": 0,          # GetUnRead return (bits); 0 -> counter==0 short form
        "ft": 0x10,           # composer[0x12a5] FT byte
        "type_byte": 0x01,    # composer[0x12b4]
        "h29c8": 0x100,       # composer[0x29c8] (Lossless header value)
        "h29e4": 0x55,        # composer[0x29e4] (non-Lossless)
        "framer2": 1,         # framer[0x2] header gate
        "framer4": 0,         # framer[0x4]
        "framer14": 0,        # framer[0x14]
        "framer30": 0,        # framer[0x30] initial
        "framer34": 8,        # framer[0x34] initial
        "framer3c": 0,        # framer[0x3c] counter
    }
    if name == "short":
        pass
    elif name == "long":
        p["unread"] = 0x100   # counter = 0x100>>3 = 0x20 != 0 -> long form
    elif name.startswith("long"):
        # long<c>: explicit counter via unread = counter<<3
        p["unread"] = int(name[4:], 0) << 3
    elif name == "nonlossless":
        p["ft"] = 0x06        # clrbit(0x06,0)=0x06 != 0x10 -> non-Lossless
    elif name == "nogate":
        p["framer2"] = 0      # header gate off
    else:
        raise SystemExit(f"unknown variant {name!r}")
    return p


# ---- real bit-buffer harness (resolves the long-path overlap encoding) --
# The seven vendor bit-buffer functions, extracted at run time and placed
# at their original addresses; AxFramerBegain's PLT slots jump to them.
REAL_FUNCS = [
    ("SetBuf", 0x760C, 0x4C),
    ("BitWr_Write", 0x7658, 0x108),
    ("BitBufferMove", 0x7760, 0x290),
    ("GetUnRead", 0x7A00, 0x18),
    ("PointerUpdate", 0x7BE0, 0x14),
    ("Flush", 0x7BF4, 0x3C),
    ("BufMoveWithLimit", 0xD144, 0x74),
]
# real-mode memory map
R_FRAMER = 0x2000        # 0xb0 bytes; frame handle = R_FRAMER+0x28
R_DESC = 0x2100          # src28 descriptor (r2 arg), 28 bytes
R_HDRBUF = 0x2200        # header bitstream target (0x100 bytes)
R_SDESC = 0x2400         # scratch src_desc for the composer handle (0x20)
R_COMPOSER = 0x3500      # ~0x2a10 bytes; bit-buffer handle at +0x2280
R_STACK = 0x7F00
R_H_COPY = 0x7300        # memcpy/amemcpy real-copy stub

# PLT slots AxFramerBegain calls (real mode redirects these)
R_PLT = {
    "SetBuf": 0x3210, "memcpy": 0x3260, "BitWr_Write": 0x3280,
    "amemcpy": 0x3290, "BufMoveWithLimit": 0x3450, "Flush": 0x3460,
    "GetUnRead": 0x34e0, "BitBufferMove": 0x34f0,
}
# real-function address by PLT name (memcpy/amemcpy stay as the copy stub)
R_REAL_TARGET = {
    "SetBuf": 0x760C, "BitWr_Write": 0x7658, "BufMoveWithLimit": 0xD144,
    "Flush": 0x7BF4, "GetUnRead": 0x7A00, "BitBufferMove": 0x7760,
}

# ---- logging trampolines (real mode) ------------------------------------
# The PLT slots are only 1-instruction apart in places (BitWr_Write's slot
# 0x3280 has 0x10 bytes before amemcpy's), so each slot keeps a single
# `jump T_<name>` and the logging body lives in the free zone below FUNC.
# Body: append {op, r0, r1, r2, ret} to the call log, then tail-behaviour
# via call R_<name> + jumpr r31 (r0 preserved as the callee's return).
# Only r8-r12 are touched — AxFramerBegain never uses them (r0-r6 scratch,
# r16-r27 state, r29-r31).
R_LOG = 0x6000           # [0]=count, then 32-byte records (8 words each)
R_LOG_CAP = 32
R_SAVE = 0x6500          # per-slot record-pointer save cells (4 bytes each)
R_TRAMP = 0x6600         # trampoline bodies (contiguous)
LOG_OPS = {
    "SetBuf": 0, "BitWr_Write": 2, "BufMoveWithLimit": 4,
    "Flush": 5, "GetUnRead": 6, "BitBufferMove": 7,
}


def emit_sparse(base, words_dict, total_words):
    """Emit .org/.word for a sparse {word_index: value} map."""
    out = []
    i = 0
    while i < total_words:
        if i in words_dict:
            out.append(f".org {base + 4 * i:#x}")
            out.append(f"    .word {words_dict[i] & 0xFFFFFFFF:#x}")
            i += 1
        else:
            # skip a run of zeros
            j = i
            while j < total_words and j not in words_dict:
                j += 1
            i = j
    return "\n".join(out)


def real_variant(name):
    """Parse an R-prefixed real-mode variant: Rshort, RlongN[dM],
    Rnonlossless.  `dM` sets src_desc[3] (the buffer-mgmt branch input:
    r26 = src_desc[3] - framer[0x30]_old - framer[0x4]); M>0 with a small
    counter reaches the 0x7140 fall-through sub-path (no buffer mgmt)."""
    p = {
        "counter": 0,         # composer handle: write_ptr - read_ptr
        "desc2": 0,           # src_desc[2]
        "desc3": 0,           # src_desc[3]
        "ft": 0x10,
        "type_byte": 0x01,
        "h29c8": 0x100,
        "h29e4": 0x55,
        "framer2": 1,
        "cbitpos": 8,         # composer handle[0xc] (free capacity)
        "cacc": 0,            # composer handle[8] (in-flight acc)
    }
    if name == "Rshort":
        pass
    elif name.startswith("Rf2c"):
        # The round-18 in-vivo "Begain-after-drives" state (the
        # 0x6f30 capture hits #3/#4): the composer handle carries the
        # previous frame's drive residue — <c> = handle[0xc] free
        # capacity, <a> = handle[8] acc, desc2 == desc3 == <d>. Pins
        # the post-Flush GetUnRead != 0 sub-path (the 0x71a8
        # BitBufferMove + overlap write) that produces the f2/f3
        # carry {0x4, 2}. type=0 / h29c8=8 mirror the capture.
        #   Rf2c<bitpos>a<acc>d<desc3>[e<desc2>]  (hex; e defaults to d)
        m = re.match(r"^Rf2c(.*?)a(.*?)d(.*?)(?:e(.*))?$", name)
        if m is None:
            return None
        p["cbitpos"] = int(m.group(1), 16)
        p["cacc"] = int(m.group(2), 16)
        p["desc3"] = int(m.group(3), 16)
        p["desc2"] = int(m.group(4), 16) if m.group(4) else p["desc3"]
        p["type_byte"] = 0x00
        p["h29c8"] = 0x8
    elif name.startswith("Rlong"):
        m = re.match(r"^(\d+)(?:d(\d+))?$", name[5:])
        if m is None:
            return None
        p["counter"] = int(m.group(1), 0)
        p["desc3"] = int(m.group(2), 0) if m.group(2) else 0
    elif name == "Rnonlossless":
        p["ft"] = 0x06
    elif name.startswith("Rf4d"):
        # framer4 != 0: pins the same-group-commit rule — SetBuf's
        # spare must see framer[0x18] = desc[3] - framer4 (the 0x6f84
        # store commits before the callee reads).
        m = re.match(r"^Rf4d(\d+)$", name)
        if m is None:
            return None
        p["framer4"] = 4
        p["desc3"] = int(m.group(1), 0)
    else:
        return None
    p.setdefault("framer4", 0)
    return p


def build_real_image(so, p):
    func_bytes = {nm: read_text(so, addr, size) for nm, addr, size in REAL_FUNCS}
    frmbeg = read_text(so, FUNC, FUNC_SIZE)

    composer = R_COMPOSER
    handle = composer + 0x2280          # composer bit-buffer handle
    rd = composer + 0x2280 + 0x10       # not used; placeholders below
    # composer handle fields (offsets from handle):
    #   [0x4]=0  [0x8]=cacc  [0xc]=cbitpos  [0x10]=read_ptr
    #   [0x14]=write_ptr  [0x1c]=sdesc  [0x0]=0  [0x18]=0  [0x20]=0
    comp = {}
    comp[0x12a4 // 4] = (p["ft"] & 0xFF) << 8     # FT byte at 0x12a5
    comp[0x12b4 // 4] = p["type_byte"]            # type byte at 0x12b4
    comp[0x29c8 // 4] = p["h29c8"]
    comp[0x29e4 // 4] = p["h29e4"]
    # handle at 0x2280: word index (0x2280+off)//4
    comp[(0x2280 + 0x8) // 4] = p.get("cacc", 0)  # handle[8] = acc
    comp[(0x2280 + 0xC) // 4] = p.get("cbitpos", 8)  # handle[0xc] free cap
    comp[(0x2280 + 0x10) // 4] = R_HDRBUF         # handle[0x10] = read ptr
    comp[(0x2280 + 0x14) // 4] = R_HDRBUF + p["counter"]  # write ptr
    comp[(0x2280 + 0x1C) // 4] = R_SDESC          # handle[0x1c] = scratch desc
    # framer[0x2] gate (byte 2 of word 0)
    fr = {}
    fr[0] = (p["framer2"] & 0xFF) << 16
    fr[0x4 // 4] = p.get("framer4", 0)
    fr[0x30 // 4] = 0
    fr[0x34 // 4] = 8
    fr[0x3C // 4] = 0
    fr[0x40 // 4] = 0x100
    # src28 descriptor: [base, read_off, write_off, x, ...]
    desc = [R_HDRBUF, 0, p.get("desc2", 0), p["desc3"], 0, 0, 0]
    # scratch src_desc for the composer handle: [base, .., .., ..]
    sdesc = [R_HDRBUF, 0, 0, 0, 0, 0, 0]

    comp_asm = emit_sparse(composer, comp, 0x2A00 // 4)
    fr_asm = emit_sparse(R_FRAMER, fr, 0xB0 // 4)
    desc_asm = "\n".join(f"    .word {w:#x}" for w in desc)
    sdesc_asm = "\n".join(f"    .word {w:#x}" for w in sdesc)

    # PLT redirects: memcpy/amemcpy -> copy stub; the six real functions ->
    # logging trampolines
    plt_asm = []
    for nm, slot in R_PLT.items():
        if nm in ("memcpy", "amemcpy"):
            plt_asm.append(f".org {slot:#x}")
            plt_asm.append("    jump R_COPY")
        else:
            plt_asm.append(f".org {slot:#x}")
            plt_asm.append(f"    jump T_{nm}")
    plt_asm = "\n".join(plt_asm)

    # trampoline bodies (contiguous, in R_PLT order = ascending addresses).
    # The inner `call R_<nm>` clobbers r31, so the caller's return address
    # must be saved/restored around it (8-byte save cells per slot).
    tramp_asm = []
    save_i = 0
    for nm in R_PLT:
        if nm in ("memcpy", "amemcpy"):
            continue
        save = R_SAVE + 8 * save_i
        save_i += 1
        tramp_asm.append(f"""T_{nm}:
    r8 = #{R_LOG:#x}
    r9 = memw(r8)
    r10 = add(r9, #1)
    memw(r8) = r10
    r11 = asl(r9, #5)
    r12 = #{R_LOG + 4:#x}
    r8 = add(r12, r11)
    r10 = #{LOG_OPS[nm]:#x}
    memw(r8) = r10
    memw(r8+#4) = r0
    memw(r8+#8) = r1
    memw(r8+#0xc) = r2
    // entry handle state (r0 = handle for all instrumented calls)
    r9 = memw(r0+#0x8)
    memw(r8+#0x14) = r9
    r9 = memw(r0+#0xc)
    memw(r8+#0x18) = r9
    r9 = memw(r0+#0x14)
    memw(r8+#0x1c) = r9
    r12 = #{save:#x}
    memw(r12) = r8
    memw(r12+#4) = r31
    call R_{nm}
    r12 = #{save:#x}
    r8 = memw(r12)
    memw(r8+#0x10) = r0
    r31 = memw(r12+#4)
    jumpr r31""")
    tramp_asm = "\n".join(tramp_asm)

    func_placements = []
    for nm, addr, size in REAL_FUNCS:
        func_placements.append(f".org {addr:#x}\nR_{nm}:\n{by(func_bytes[nm])}")
    func_placements = "\n".join(func_placements)

    return f""".text
.globl _start
_start:
    r29 = #{R_STACK:#x}
    r30 = #{R_STACK:#x}
    // AxFramerBegain(r0=framer, r1=composer, r2=src28)
    r0 = #{R_FRAMER:#x}
    r1 = #{composer:#x}
    r2 = #{R_DESC:#x}
    call FRMBEG
spin:
    jump spin

.org {R_FRAMER:#x}
{fr_asm}
.org {R_DESC:#x}
{desc_asm}
.org {R_HDRBUF:#x}
""" + "\n".join("    .byte 0xCC" for _ in range(0x40)) + f"""
.org {R_SDESC:#x}
{sdesc_asm}
{plt_asm}
.org {R_COMPOSER:#x}
{comp_asm}
.org {R_TRAMP:#x}
{tramp_asm}
.org {FUNC:#x}
FRMBEG:
{by(frmbeg)}
.org {R_H_COPY:#x}
R_COPY:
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
{func_placements}
"""


def run_real_probe(so, name):
    p = real_variant(name)
    asm = build_real_image(so, p)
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
        time.sleep(1.5)
        try:
            obs = {"counter": p["counter"]}
            # header bitstream in HDR_BUF (first 32 bytes)
            obs["hdr"] = read_bytes(sock, R_HDRBUF, 32)
            # framer overlap prefix + handle copies
            obs["framer30"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_FRAMER + 0x30:#x}"), 1)[0])
            obs["framer34"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_FRAMER + 0x34:#x}"), 1)[0])
            obs["h2288"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_COMPOSER + 0x2288:#x}"), 1)[0])
            obs["h228c"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_COMPOSER + 0x228C:#x}"), 1)[0])
            # composer handle write pointer (advanced by BitWr_Write/Flush)
            obs["hw14"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_COMPOSER + 0x2280 + 0x14:#x}"), 1)[0])
            # frame handle write pointer (framer+0x28+0x14)
            obs["fw14"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_FRAMER + 0x28 + 0x14:#x}"), 1)[0])
            # call log: count, then 8-word records {op,r0,r1,r2,ret,...}
            n = s32(words(monitor_cmd(sock, f"xp/1xw {R_LOG:#x}"), 1)[0])
            n = max(0, min(n, R_LOG_CAP))
            log = []
            for i in range(n):
                ws = words(monitor_cmd(
                    sock, f"xp/8xw {R_LOG + 4 + i * 32:#x}"), 8)
                log.append(ws)
            obs["log"] = log
            # mirror-output fields: framer[0x18], framer[0xa0], snapshot,
            # desc[2] (the framer+0xc copy's synced write offset)
            obs["framer18"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_FRAMER + 0x18:#x}"), 1)[0])
            obs["framer_a0"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_FRAMER + 0xa0:#x}"), 1)[0])
            obs["snapshot"] = [
                s32(w) for w in words(
                    monitor_cmd(sock, f"xp/10xw {R_FRAMER + 0x78:#x}"), 10)
            ]
            obs["desc2"] = s32(words(monitor_cmd(
                sock, f"xp/1xw {R_FRAMER + 0x14:#x}"), 1)[0])
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, obs


def report_real(name, p, obs):
    print(f"== real variant: {name} (counter={p['counter']} ft={p['ft']:#x}) ==")
    print(f"  hdr bitstream[0..32]: {' '.join(f'{b:02x}' for b in obs['hdr'])}")
    print(f"  framer[0x30]={obs['framer30']:#x} framer[0x34]={obs['framer34']:#x}")
    print(f"  handle[0x2288]={obs['h2288']:#x} handle[0x228c]={obs['h228c']:#x}")
    print(f"  composer handle write_ptr={obs['hw14']:#x} (base {R_HDRBUF:#x}"
          f" +{obs['hw14'] - R_HDRBUF:#x})")
    print(f"  frame   handle write_ptr={obs['fw14']:#x} (base {R_HDRBUF:#x}"
          f" +{obs['fw14'] - R_HDRBUF:#x})")
    print("  call log (entry state: acc=handle[8] bitpos=handle[0xc]"
          " wp=handle[0x14]-base):")
    for rec in obs.get("log", []):
        op, a0, a1, a2, ret = rec[0], rec[1], rec[2], rec[3], rec[4]
        acc_e, bp_e, wp_e = rec[5], rec[6], rec[7]
        nm = OP_NAMES.get(op, f"op{op}")
        print(f"    {nm:<16} r0={a0:#x} r1={a1:#x} r2={a2 & 0xFFFFFFFF:#x}"
              f" ret={s32(ret):#x} | acc={acc_e:#x} bitpos={bp_e}"
              f" wp=+{wp_e - R_HDRBUF:#x}")
    print(f"  framer[0x18]={obs['framer18']:#x}"
          f" framer[0xa0]={obs['framer_a0']:#x}")
    snap = obs.get("snapshot", [])
    print(f"  snapshot framer[0x78..0xa0]: "
          + " ".join(f"{w & 0xFFFFFFFF:x}" for w in snap))
    print()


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


def build_image(so, p):
    func_addr, func_size = nm_func(so, "AxFramerBegain")
    assert (func_addr, func_size) == (FUNC, FUNC_SIZE), \
        f"layout {func_addr:#x} {func_size:#x}"

    # composer fields (word index = offset//4); only the touched fields matter.
    # 0x12a5 is byte 1 of the word at 0x12a4 -> shift the byte into place.
    comp = {}
    comp[0x12a4 // 4] = (p["ft"] & 0xFF) << 8   # FT byte at 0x12a5
    comp[0x12b4 // 4] = p["type_byte"]          # type byte at 0x12b4 (aligned)
    comp[0x29c8 // 4] = p["h29c8"]
    comp[0x29e4 // 4] = p["h29e4"]
    comp[0x2264 // 4] = 0
    comp[0x2268 // 4] = 0
    comp[0x226c // 4] = 0
    comp[0x2280 // 4] = FRAMER + 0x28           # bit-buffer handle
    comp[0x29fc // 4] = 0
    comp_n = 0x2a00 // 4
    comp_words = [comp.get(i, 0) for i in range(comp_n)]
    comp_asm = "\n".join(f"    .word {w & 0xFFFFFFFF:#x}" for w in comp_words)

    # framer fields. 0x2 is byte 2 of the word at 0x0 -> shift into place.
    fr = {}
    fr[0] = (p["framer2"] & 0xFF) << 16        # framer[0x2] byte
    fr[0x4 // 4] = p["framer4"]
    fr[0x14 // 4] = p["framer14"]
    fr[0x18 // 4] = 0
    fr[0x30 // 4] = p["framer30"]
    fr[0x34 // 4] = p["framer34"]
    fr[0x3c // 4] = p["framer3c"]
    fr[0x40 // 4] = 0x100
    fr_n = 0xb0 // 4
    fr_words = [fr.get(i, 0) for i in range(fr_n)]
    fr_asm = "\n".join(f"    .word {w & 0xFFFFFFFF:#x}" for w in fr_words)

    src_words = "\n".join(
        "    .word " + f"{(0x1000 + i):#x}" for i in range(7)
    )  # 28 bytes

    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    r0 = #{UNREAD:#x}
    r1 = #{p["unread"] & 0xFFFFFFFF:#x}
    memw(r0) = r1
    // AxFramerBegain(r0=framer, r1=composer, r2=src28)
    r0 = #{FRAMER:#x}
    r1 = #{COMPOSER:#x}
    r2 = #{SRC:#x}
    call FRMBEG
spin:
    jump spin

.org {FRAMER:#x}
{fr_asm}
.org {SRC:#x}
{src_words}
.org {UNREAD:#x}
    .word 0
.org {PLT_SETBUF:#x}
    r12 = #{OP_SETBUF}
    jump H_LOG
.org {PLT_MEMCPY:#x}
    jump H_COPY
.org {PLT_BITWR:#x}
    r12 = #{OP_BITWR}
    jump H_LOG
.org {PLT_AMCOPY:#x}
    jump H_COPY
.org {PLT_BUFWITHLIM:#x}
    r12 = #{OP_BUFWITHLIM}
    jump H_LOG
.org {PLT_FLUSH:#x}
    r12 = #{OP_FLUSH}
    jump H_LOG
.org {PLT_GETUNREAD:#x}
    jump H_GETUNREAD
.org {PLT_BBMOVE:#x}
    r12 = #{OP_BBMOVE}
    jump H_LOG
.org {COMPOSER:#x}
{comp_asm}
.org {FUNC:#x}
FRMBEG:
{by(read_text(so, func_addr, func_size))}
.org {H_COPY:#x}
H_COPY:
    // memcpy(dst=r0, src=r1, len=r2): byte copy, return dst (r0).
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
.org {H_GETUNREAD:#x}
H_GETUNREAD:
    r0 = #{UNREAD:#x}
    r0 = memw(r0)
    jumpr r31
.org {H_LOG:#x}
H_LOG:
    // record (op=r12, r0, r1, r2, r3); return 0.
    r4 = #{REC_BUF:#x}
    r5 = memw(r4)
    p0 = cmp.gtu(r5, #{REC_CAP})
    if (p0) jump log_done
    r6 = asl(r5, #0x5)
    r7 = #{REC_DATA:#x}
    r8 = add(r7, r6)
    memw(r8) = r12
    memw(r8+#0x4) = r0
    memw(r8+#0x8) = r1
    memw(r8+#0xC) = r2
    memw(r8+#0x10) = r3
    r6 = add(r5, #0x1)
    memw(r4) = r6
log_done:
    r0 = #0
    jumpr r31
"""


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


OP_NAMES = {
    OP_SETBUF: "SetBuf", OP_MEMCPY: "memcpy", OP_BITWR: "BitWr_Write",
    OP_AMCOPY: "amemcpy", OP_BUFWITHLIM: "BufMoveWithLimit",
    OP_FLUSH: "Flush", OP_GETUNREAD: "GetUnRead", OP_BBMOVE: "BitBufferMove",
}


def run_probe(so, name):
    p = variant_params(name)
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
        time.sleep(1.5)
        try:
            obs = {}
            obs["count"] = words(monitor_cmd(sock, f"xp/1xw {REC_BUF:#x}"), 1)[0]
            n = min(obs["count"], REC_CAP)
            recs = []
            for i in range(n):
                base = REC_DATA + REC_WORDS * 4 * i
                recs.append(words(monitor_cmd(sock, f"xp/5xw {base:#x}"), 5))
            obs["recs"] = recs
            obs["framer30"] = s32(words(
                monitor_cmd(sock, f"xp/2xw {FRAMER + 0x30:#x}"), 2)[0])
            obs["framer34"] = s32(words(
                monitor_cmd(sock, f"xp/2xw {FRAMER + 0x34:#x}"), 2)[0])
            obs["h2288"] = s32(words(monitor_cmd(
                sock, f"xp/2xw {COMPOSER + 0x2288:#x}"), 2)[0])
            obs["h228c"] = s32(words(monitor_cmd(
                sock, f"xp/2xw {COMPOSER + 0x228C:#x}"), 2)[0])
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, obs


def report(name, p, obs):
    print(f"== variant: {name} (unread={p['unread']:#x} ft={p['ft']:#x} "
          f"framer2={p['framer2']}) ==")
    print(f"  sub-calls: {obs['count']}")
    for i, r in enumerate(obs["recs"]):
        opid = r[0]
        nm = OP_NAMES.get(opid, f"?{opid}")
        print(f"  [{i}] {nm}: r0={r[1]:#x} r1={r[2]:#x} r2={r[3]:#x} r3={r[4]:#x}")
    print(f"  framer[0x30]={obs['framer30']:#x} framer[0x34]={obs['framer34']:#x}")
    print(f"  handle[0x2288]={obs['h2288']:#x} handle[0x228c]={obs['h228c']:#x}")
    print()


def read_bytes(sock, addr, count):
    """Read `count` little-endian bytes via the qemu monitor."""
    if count <= 0:
        return []
    nwords = (count + 3) // 4
    ws = words(monitor_cmd(sock, f"xp/{nwords}xw {addr:#x}"), nwords)
    out = []
    for w in ws:
        for i in range(4):
            out.append((w >> (8 * i)) & 0xFF)
    return out[:count]


EMIT_VARIANTS = ["Rshort", "Rnonlossless", "Rlong8", "Rlong1", "Rlong8d64",
                 "Rf4d32", "Rf2c6a0d800e0", "Rf2c4a40d800e0"]

# The vendor fixture aliases ONE buffer (R_HDRBUF) for the composer +
# framer handles, so the stitch copy reads its OWN writes (iteration 2
# consumes iteration 1's overlap-drained byte). The in-vivo route has
# separate buffers (DATA vs ENC_OUT) and the mirror takes them
# separately — for these fixtures only the pre-divergence prefix +
# the handle/carry state are assertable (the stitch itself is
# verified by tools/validate_bitbuffermove).
ALIAS_FIXTURES = {"Rlong8d64"}


def expected_route(p):
    """Replicate the mirror's route dispatch (the vendor branch
    semantics): the internal flush makes a nonzero post-flush unread a
    multiple of 8; the buffer-management gate (r27 > r2 AND r26-3 <=
    r27); the zero-fill bound (r2' >= 127); the 0x71bc epilogue gate
    (spare = base+desc3-framer4 vs the post-stitch wp = base+desc2+1+
    r2')."""
    counter = p["counter"]
    desc2 = p.get("desc2", 0)
    desc3 = p["desc3"]
    framer4 = p.get("framer4", 0)
    cbitpos = p.get("cbitpos", 8)
    unread = counter * 8 + (0 if cbitpos == 8 else 8)
    r26 = desc3 - desc2 - framer4
    r2 = r26 - (r26 >> 2)
    r27 = unread >> 3
    if r27 > r2 and r26 - 3 <= r27:
        return "Long"
    if unread == 0:
        return "Short"
    r2p = unread >> 3
    if r2p >= 127:
        return "Long"
    if (desc3 - framer4) <= (desc2 + 1 + r2p):
        return "Long"
    return "Overlap"


def emit_rust(rows):
    """Emit the paste-ready vendor_cmp test for the framer_begain mirror."""
    L = []
    L.append("#[cfg(test)]")
    L.append("mod vendor_framerbegain {")
    L.append("    use super::*;")
    L.append("")
    L.append("    /// The vendor fixture's buffer base (R_HDRBUF).")
    L.append("    const BASE: i32 = 0x2200;")
    L.append("")
    L.append("    #[test]")
    L.append("    fn vendor_framer_begain_matches() {")
    L.append("        // Generated by `tools/validate_framerbegain/frmbeg_probe.py"
           " emit <so>`:")
    L.append("        // vendor AxFramerBegain outputs (real bit-buffer functions +")
    L.append("        // PLT logging trampolines) for the R-variant fixtures.")
    for name, p, obs in rows:
        snap = obs["snapshot"]
        route = expected_route(p)
        L.append(f"        // {name}: counter={p['counter']}"
                 f" desc2={p.get('desc2', 0):#x} desc3={p['desc3']:#x}"
                 f" cbitpos={p.get('cbitpos', 8)}"
                 f" cacc={p.get('cacc', 0):#x} ft={p['ft']:#x}"
                 f" -> {route}")
        L.append("        {")
        L.append("            let inp = FramerBegainIn {")
        L.append(f"                gate: {p['framer2']},")
        L.append(f"                framer4: {p.get('framer4', 0)},")
        L.append("                desc: SrcDesc {")
        L.append("                    base: BASE,")
        L.append("                    read_off: 0,")
        L.append(f"                    write_off: {p.get('desc2', 0)},")
        L.append(f"                    x: {p['desc3']},")
        L.append("                },")
        L.append(f"                ft: {p['ft']:#x},")
        L.append(f"                type_byte: {p['type_byte']},")
        L.append(f"                h29c8: {p['h29c8']:#x},")
        L.append("                composer_sdesc_base: BASE,")
        L.append("            };")
        L.append("            // The composer handle seed (the R_HDRBUF-based")
        L.append("            // scratch sdesc); the mirror flushes it")
        L.append("            // internally (the vendor's 0x6fa8 Flush).")
        L.append("            let mut composer = BitBuffer {")
        L.append("                word0: 0,")
        L.append("                bitoff: 0,")
        L.append(f"                acc: {p.get('cacc', 0):#x},")
        L.append(f"                bitpos: {p.get('cbitpos', 8)},")
        L.append("                read: BASE,")
        L.append(f"                write: BASE + {p['counter']},"
                 if p["counter"] else "                write: BASE,")
        L.append("                spare: 0,")
        L.append("                desc: SrcDesc {")
        L.append("                    base: BASE,")
        L.append("                    read_off: 0,")
        L.append("                    write_off: 0,")
        L.append("                    x: 0,")
        L.append("                },")
        L.append("            };")
        L.append("            let mut composer_buf = [0xCC_u8; 32];")
        L.append("            let mut buf = [0xCC_u8; 32];")
        L.append("            let out = framer_begain(")
        L.append("                &inp, &mut buf, &mut composer, &mut composer_buf);")
        if route == "Short":
            L.append("            assert_eq!(")
            L.append("                buf,")
            L.append("                [" + ", ".join(f"{b:#x}"
                                                     for b in obs["hdr"]) + "],")
            L.append("            );")
        elif route == "Overlap":
            if name in ALIAS_FIXTURES:
                # The stitch reads its own writes in the aliased
                # fixture — the mirror matches only the pre-divergence
                # prefix: [flush/CC, the overlap drain, stitch iter 1].
                L.append("            // The alias fixture: the vendor's stitch")
                L.append("            // reads its own writes (one R_HDRBUF); the")
                L.append("            // mirror's separate buffers match only the")
                L.append("            // pre-divergence prefix.")
                L.append("            assert_eq!(&buf[..3], ["
                         + ", ".join(f"{b:#x}" for b in obs["hdr"][:3])
                         + "]);")
            else:
                # hdr[0] is the composer flush byte (the vendor aliases
                # ONE buffer); hdr[1..3] the stitch merge + header drain.
                L.append('            assert_eq!(composer_buf[0],'
                         f' {obs["hdr"][0]:#x}, "the flushed residue byte");')
                want = [0xCC] + list(obs["hdr"][1:3]) + [0xCC] * 29
                L.append("            assert_eq!(")
                L.append("                buf,")
                L.append("                [" + ", ".join(f"{b:#x}" for b in want)
                         + "],")
                L.append("            );")
        L.append("            match out {")
        L.append(f"                FramerBegainOut::{route} {{")
        if route == "Long":
            L.append("                    framer18,")
            L.append("                    reserved_wp,")
            L.append("                    snapshot,")
            L.append("                } => {")
            L.append(f"                    assert_eq!(framer18, {obs['framer18']});")
            L.append(f"                    assert_eq!(reserved_wp, {obs['framer_a0']});")
            L.append("                    assert_eq!(")
            L.append("                        (snapshot.acc, snapshot.bitpos,"
                     " snapshot.read, snapshot.write, snapshot.spare),")
            L.append(f"                        ({snap[2] & 0xFF}, {snap[3] & 0xFF},"
                     f" {snap[4]}, {snap[5]}, {snap[6]}),")
            L.append("                    );")
        else:
            L.append("                    framer18,")
            L.append("                    reserved_wp,")
            L.append("                    snapshot,")
            L.append("                    handle,")
            L.append("                    carry,")
            L.append("                    composer_base,")
            L.append("                } => {")
            L.append(f"                    assert_eq!(framer18, {obs['framer18']});")
            L.append(f"                    assert_eq!(reserved_wp, {obs['framer_a0']});")
            L.append("                    assert_eq!(")
            L.append("                        (snapshot.acc, snapshot.bitpos,"
                     " snapshot.read, snapshot.write, snapshot.spare),")
            L.append(f"                        ({snap[2] & 0xFF}, {snap[3] & 0xFF},"
                     f" {snap[4]}, {snap[5]}, {snap[6]}),")
            L.append("                    );")
            L.append("                    assert_eq!(")
            L.append("                        (handle.acc, handle.bitpos,"
                     " handle.write, handle.desc.write_off),")
            L.append(f"                        (0, 8, {obs['fw14']},"
                     f" {obs['desc2']}),")
            L.append("                    );")
            L.append("                    assert_eq!(")
            L.append("                        (carry.acc, carry.bitpos),"
                     f" ({obs['h2288'] & 0xFF}, {obs['h228c']}),")
            L.append("                    );")
            L.append("                    assert_eq!(composer_base, BASE);")
        L.append("                }")
        L.append('                other => panic!("expected '
                 + route + ', got {other:?}"),')
        L.append("            };")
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
        for v in EMIT_VARIANTS:
            p, obs = run_real_probe(so, v)
            rows.append((v, p, obs))
        print(emit_rust(rows))
        return
    if argv[1] != "probe":
        raise SystemExit(__doc__)
    variant = argv[3] if len(argv) > 3 else "short"
    if real_variant(variant) is not None:
        p, obs = run_real_probe(so, variant)
        report_real(variant, p, obs)
        return
    p, obs = run_probe(so, variant)
    report(variant, p, obs)


if __name__ == "__main__":
    main(sys.argv)