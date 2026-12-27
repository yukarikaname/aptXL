#!/usr/bin/env python3
"""Round 16v: read back the vendor's GRiceWrite inputs after the caseG3
drive — the code matrix, symbol bytes, gate table, field/count.

16u proved the first GW symbol encodes value 8 (writes (1,9)+(0,1)) where
the mirror's op list claims 16 ((1,17)+(0,1)). The GW writer itself is
proven exact, so the divergence is UPSTREAM: whatever filled the code
matrix at composer+0x10 (front-end quantize/N-pipeline, or GRiceSetup/
EntropySearch). This probe dumps those inputs for the diff.

GRiceWrite reads (0xb210 disasm):
  field  = composer[0x8]           (word)
  nsym   = composer[0x4]           (word)
  matrix = composer+0x10 + field*4 (word-indexed; iter0/sym r4:
           value1 = word[base + r4], value2 = word[base + comp0 + r4])
  syms   = bytes at composer+0x22c7+nsym downwards
  gate   = composer+0x22f4 (word-indexed by the symbol byte)
  counter= composer+0x29cc

Usage:  codemat_probe.py <libaptXAdaptiveEnc3.so>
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
    (C + 0x04, 2),          # composer[4]=nsym, composer[8]=field
    (C + 0x10, 16),         # code matrix words 0x10..0x50
    (C + 0x22C4, 4),        # symbol bytes region 0x22c4..0x22d4
    (C + 0x22F4, 8),        # gate table 0x22f4..0x2314
    (C + 0x29CC, 1),        # outer-loop counter
    (C + 0x00, 1),          # comp0 byte (stride)
]
words, trap = op.run_driver(SO, body, read_cmds, sleep=2.5)


def take(n):
    global _i
    out = words[_i:_i + n]
    _i += n
    return out


_i = 0
marker = take(1)[0]
nf = take(2)
mat = take(16)
syms = take(4)
gate = take(8)
cnt = take(1)[0]
comp0 = take(1)[0]

print(f"trap={trap} marker={marker:#x}")
nsym = nf[0] & 0xFFFFFFFF
field_w = nf[1] & 0xFFFFFFFF
print(f"composer[4] nsym={nsym:#x}  composer[8] field={field_w:#x}  "
      f"comp0=byte[0]={comp0 & 0xFF:#x}  counter[0x29cc]={cnt & 0xFFFFFFFF:#x}")
print("code matrix composer+0x10 (16 words):")
for i in range(0, 16, 8):
    print("  " + " ".join(f"[{i+j:02d}]{w & 0xFFFFFFFF:08x}"
                          for j, w in enumerate(mat[i:i + 8])))
sraw = bytearray()
for w in syms:
    sraw += (w & 0xFFFFFFFF).to_bytes(4, "little")
print("sym region composer+0x22c4: " +
      " ".join(f"{b:02x}" for b in sraw))
print("gate table composer+0x22f4: " +
      " ".join(f"{w & 0xFFFFFFFF:08x}" for w in gate))
# The GRiceWrite symbol order (from the disasm): the first symbol byte read
# is at 0x22c7+nsym, descending. value1 = word[0x10 + field*4 + r4*4],
# value2 = word[0x10 + field*4 + (comp0+r4)*4]; mat[j] = word[0x10+4j].
comp0v = comp0 & 0xFF
base_j = 4 + field_w  # mat index of word[0x10 + field*4]
print(f"\nGRiceWrite view: matrix base word idx={base_j}, "
      f"sym bytes 0x22c7+{nsym:x}.. descending")
for i in range(nsym):
    addr = 0x22c7 + nsym - i
    off = addr - 0x22c4
    if 0 <= off < len(sraw):
        r4 = sraw[off]
        g = gate[r4 // 4] >> (8 * (r4 % 4)) & 0xFF if r4 // 4 < len(gate) else None
        j1, j2 = base_j + r4, base_j + comp0v + r4
        v1 = mat[j1] & 0xFFFFFFFF if j1 < len(mat) else None
        v2 = mat[j2] & 0xFFFFFFFF if j2 < len(mat) else None
        s1 = lambda x: "None" if x is None else (str(x - (1 << 32)) if x >= 1 << 31 else str(x))
        print(f"  sym{i}: byte[{addr:#x}]={r4:02x} gate={g} "
              f"v1={s1(v1)} v2={s1(v2)}")
