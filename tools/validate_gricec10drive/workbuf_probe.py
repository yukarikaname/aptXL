#!/usr/bin/env python3
"""Round 16t: read the workbuf bytes GRiceWrite actually uses.

The 0xb210 disassembly (16s follow-up) shows GRice_C10 calls
GRiceWrite(composer, workbuf) with arg1 = composer[0x2a20] (the WORKBUF
fixture at 0x1d000), and the length field reads

    r19 = byte[workbuf + (r22>>6)*64 + 0xd]      (the Rice k)
    len_width = byte[workbuf+0xc] + 1 - r19

i.e. **workbuf**, not handleA — GRiceSetup/EntropySearch stash the search
result there. The standalone gricewrite probe passed only because its
fixture aliased workbuf == handleA. This probe runs the true caseG3 drive
and dumps workbuf[0..0x20], the mode byte composer[0x12a5], and the gate
table head composer[0x22f4], so the mirror can be re-pointed at the true
k/len source.

Usage:  workbuf_probe.py <libaptXAdaptiveEnc3.so>
Env:    LLVM_BIN, QEMU_HEXAGON
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
QDIR = os.path.join(HERE, "..", "qemu-oracle")
sys.path.insert(0, QDIR)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


op = _load("op", os.path.join(QDIR, "oracle_probe.py"))
gv = _load("gv", os.path.join(HERE, "gricec10drive_probe.py"))

SO = sys.argv[1] if len(sys.argv) > 1 else ""
if not SO:
    raise SystemExit(__doc__)

case = next(c for c in gv.CASES if c[0] == "caseG3")
label, ft, field, count, src, w22dc = case[:6]
case_d = {"ft": ft, "field": field, "count": count, "src": src,
          "w22dc": w22dc}
if len(case) > 6:
    case_d["extra"] = case[6]
body = gv.build_body(case_d)

C = gv.COMPOSER
read_cmds = [
    (gv.MARKER, 1),
    (gv.WORKBUF, 8),                 # workbuf[0..0x20): the k/len source
    (C + 0x12A0, 2),                 # mode byte at +0x12a5
    (C + 0x22F4, 4),                 # gate table head
    (C + gv.OFF_HANDLE_A, 11),       # handleA (cross-check)
    (gv.BUFA, 16),                   # output bytes (cross-check)
]
words, trap = op.run_driver(SO, body, read_cmds, sleep=2.5)


def take(n):
    global _i
    out = words[_i:_i + n]
    _i += n
    return out


_i = 0
marker = take(1)[0]
wb = take(8)
mode_w = take(2)
gate = take(4)
ha = take(11)
bufa = take(16)

print(f"trap={trap} marker={marker:#x}")
print("workbuf[0x00..0x20):")
# flatten words to bytes (little-endian)
raw = bytearray()
for w in wb:
    raw += (w & 0xFFFFFFFF).to_bytes(4, "little")
for row in range(0, 32, 16):
    line = " ".join(f"{b:02x}" for b in raw[row:row + 16])
    print(f"  +{row:02x}: {line}")
print(f"workbuf[0x0c] (len_width source byte) = {raw[0x0c]:#04x}")
print(f"workbuf[0x0d] (k source byte, r19)    = {raw[0x0d]:#04x}")
print(f"composer[0x12a0..0x12a8] words = {[f'{w:#010x}' for w in mode_w]}")
mode_byte = (mode_w[0] >> (8 * 5)) & 0xFF  # 0x12a5 = 0x12a0 + 5
print(f"mode byte composer[0x12a5] = {mode_byte:#04x}")
print(f"gate table composer[0x22f4..0x2304) = {[f'{w:#010x}' for w in gate]}")
print(f"handleA words = {[f'{w:#010x}' for w in ha]}")
braw = bytearray()
for w in bufa:
    braw += (w & 0xFFFFFFFF).to_bytes(4, "little")
print("BUFA bytes: " + " ".join(f"{b:02x}" for b in braw[:16]))
