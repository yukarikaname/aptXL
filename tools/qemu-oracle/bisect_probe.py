#!/usr/bin/env python3
"""Driver-level stage bisection: who writes BandW[0] (FT[10]) = 0xa?

After frame 0 completes (clean contract), replays frame-1's encode
pipeline MANUALLY with the trace-recorded arguments, reading
BandW[0] / FT[29] / FT[0] / composer[4] after each stage. The first
stage that moves BandW[0] off zero is the writer.

Recorded frame-1 entries (.scratch/hextrace_probe.log):
  ConvData  r0=stackbuf r1=ENC_DESC  r2=0x800 r3=0x5e800 r4=0x5e000 r5=0x5f000
  Begain    r0=framer(0x47310) r1=composer r2=stackbuf
  SetBuf    r0=handleB(0x47338) r1=descB(0x4731c) r2=0x800
  BPA       r0=composer r1=0 r2=state+0x2c r3=0x400 r4=1 r5=1
  MM        r0=composer r1=0 r2=0x52d0 r3=0 r4=8 r5=0
  ComprRun  r0=composer r1=state+0xc r2=0x1a0 r3=0x1a0 r4=0x1a0 r5=-1
    (ComprRun -> Process -> MM + C08Run; guarded: only called while
     BandW[0]==0 so C08Run's band loop cannot run away)

Results at 0x13a00 + 0x10*i (4 words: BandW0, FT29, FT0, composer[4]).
"""
import importlib.util
import os
import subprocess
import sys
import tempfile

_orig = sys.argv
sys.argv = ["x", "encode"]
spec = importlib.util.spec_from_file_location(
    "op", "tools/qemu-oracle/oracle_probe.py")
op = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)

# Path to the user-supplied libaptXAdaptiveEnc3.so (never committed).
SO = os.environ.get("APTX3_SO", "libaptXAdaptiveEnc3.so")
C = 0x448E8                 # composer
FRAMER = 0x47310            # state+0x3310
HB = 0x47338                # handleB (framer+0x28)
DESCB = 0x4731C             # descB (framer+0xc)
HA = C + 0x2280             # handleA
DDESC = op.WS_STATE + 0x2B4C
BANDW0 = 0x46C04            # C+0x231c = FT[10]
FT29 = 0x46C50              # C+0x2368
FT0 = 0x46BDC               # C+0x22f4
C4 = 0x448EC                # composer[4]
MYBUF = 0x2E000             # scratch (well below STACK=0x30000 usage)
RES = 0x13A00               # results region (clear of R readback window)
NFRAMES = op.ENC_NFRAMES


def rd4(i):
    return f"""    r4 = #{RES + i * 0x10:#x}
    r5 = #{BANDW0:#x}
    r6 = memw(r5)
    memw(r4+#0x00) = r6
    r5 = #{FT29:#x}
    r6 = memw(r5)
    memw(r4+#0x04) = r6
    r5 = #{FT0:#x}
    r6 = memw(r5)
    memw(r4+#0x08) = r6
    r5 = #{C4:#x}
    r6 = memw(r5)
    memw(r4+#0x0c) = r6
"""


def callr6(addr, a):
    out = []
    for i, v in enumerate(a):
        if v == 0xFFFFFFFF:
            out.append(f"    r{i} = #-0x1")
        else:
            out.append(f"    r{i} = #{v:#x}")
    out.append(f"    r8 = #{addr:#x}")
    out.append("    callr r8")
    return "\n".join(out) + "\n"


def pre_block(i):
    """arm + SetupQ + io advance + PCM + framer2 plant (exp contract)."""
    return f"""    r5 = #{op.WS_STATE:#x}
    r6 = #0x1
    memb(r5+#0x8) = r6
    r5 = #{op.ENC_IO:#x}
    r6 = memw(r5+#0x0)
    memw(r5+#0x4) = r6
    r0 = #{C:#x}
    r1 = #{op.ENC_IO:#x}
    r8 = #{0x3D8C:#x}
    callr r8
    r5 = #{op.ENC_IO:#x}
    r6 = memw(r5+#0x8)
    memw(r5+#0x0) = r6
    r7 = add(r6, #{op.ENC_FRAME_BYTES:#x})
    memw(r5+#0x8) = r7
    r10 = #{op.ENC_RING:#x}
    r10 = add(r10, r6)
    r11 = #0x0
pcm_b{i}:
    r6 = mpyi(r11, #0x61)
    memh(r10+#0x0) = r6
    r11 = add(r11, #0x1)
    r10 = add(r10, #0x2)
    p0 = cmp.gt(r11, #{op.ENC_FRAME_BYTES // 2 - 1:#x})
    if (!p0) jump pcm_b{i}
    r5 = #{op.WS_STATE + 0x3312:#x}
    r6 = #0x1
    memb(r5+#0x0) = r6
    r5 = #{op.ENC_DESC:#x}
    r6 = #{op.ENC_OUT:#x}
    memw(r5+#0x8) = r6
"""


def build_body():
    b = f"""    r3 = #{op._INIT:#x}
    callr r3
    r0 = #{op.HEAP:#x}
    r1 = #0x0
    r2 = #0x20000
    r3 = #{op.STUBS["memset"]:#x}
    callr r3
    r8 = #{op._APTX3INIT:#x}
    callr r8
    r5 = #{op.WS_CLIENT:#x}
    r6 = #0x2
    memb(r5+#0x2) = r6
    r6 = #0x1
    memb(r5+#0x0) = r6
    r0 = #{op.WS_HANDLE:#x}
    r1 = #{op.WS_CLIENT:#x}
    r2 = #{op.WS_CAPX:#x}
    r3 = #{op.WS_STATE:#x}
    r4 = #0x0
    r8 = #{op._CREATE:#x}
    callr r8
    r0 = #{op.WS_STATE:#x}
    r1 = #0x5d000
    r8 = #{0x4C08:#x}
    callr r8
    r0 = #{op.WS_STATE:#x}
    r1 = #0x1
    r8 = #{0x4C34:#x}
    callr r8
    r0 = #{op.WS_STATE:#x}
    r1 = #6
    r2 = #0x0
    r8 = #{0x4A60:#x}
    callr r8
    r5 = #{op.ENC_DESC:#x}
    r6 = #{op.ENC_OUT:#x}
    memw(r5+#0x0) = r6
    memw(r5+#0x4) = r6
    memw(r5+#0x8) = r6
    r6 = #{op.ENC_OUT + 0x800:#x}
    memw(r5+#0xc) = r6
    r6 = #{op.ENC_OUT + 0x1000:#x}
    memw(r5+#0x10) = r6
    r5 = #{op.ENC_RING:#x}
    r6 = #0x10000
    memw(r5+#0xc) = r6
    r5 = #{op.ENC_IO:#x}
    r6 = #{op.ENC_FRAME_BYTES:#x}
    memw(r5+#0x8) = r6
    r6 = #{op.ENC_RING:#x}
    memw(r5+#0x10) = r6
    r6 = #{op.ENC_FRAME_BYTES:#x}
    memw(r5+#0x18) = r6
    // SetBuf(handleA, ddesc)
    r0 = #{HA:#x}
    r1 = #{DDESC:#x}
    r8 = #{0x760C:#x}
    callr r8
"""
    # frame 0: full encode (completes)
    b += pre_block(0)
    b += f"""    r0 = #{op.WS_STATE:#x}
    r1 = #{op.ENC_IO:#x}
    r2 = #{op.ENC_DESC:#x}
    r8 = #{op._ENCODE:#x}
    callr r8
    r4 = #{op.RESULT:#x}
    memw(r4+#0x0) = r0
"""
    # frame 1: manual stage bisection (FULL trace order)
    b += pre_block(1)
    b += rd4(0)                                    # A: baseline
    b += callr6(0xD200, (MYBUF, op.ENC_DESC, 0x800,
                         op.ENC_OUT + 0x800, op.ENC_OUT,
                         op.ENC_OUT + 0x1000))     # ConvData
    b += rd4(1)                                    # B
    b += callr6(0x6A80, (MYBUF, 0x51100, 0, 0x800, 2, 0x52000))
    b += rd4(2)                                    # C: Packet_alignment
    b += callr6(0x7A00, (HA, 0x51100, 1, 0, 2, 0x52000))
    b += rd4(3)                                    # D: GetUnRead(handleA)
    b += callr6(0x38D8, (op.WS_STATE, 0x198, 0x7F7, 0x17FC, 0, 0))
    b += rd4(4)                                    # E: CheckConfig
    b += callr6(0x6F30, (FRAMER, C, MYBUF, 0x3C, 0x1E0, 0))  # Begain
    b += rd4(5)                                    # F
    b += callr6(0x760C, (HB, DESCB, 0x800, 0, 0, 0))         # SetBuf
    b += rd4(6)                                    # G
    b += callr6(0x3AB8, (C, 0, op.WS_STATE + 0x2C, 0x400, 1, 1))  # BPA
    b += rd4(7)                                    # H
    b += callr6(0x52D0, (C, 0, 0x52D0, 0, 8, 0))             # MonoMusic
    b += rd4(8)                                    # I
    # ComprRun guarded: only while BandW[0]==0 (C08Run cannot run away)
    b += f"""    r5 = #{BANDW0:#x}
    r6 = memw(r5)
    p0 = cmp.eq(r6, #0x0)
    if (!p0) jump bisect_noproc
"""
    b += callr6(0xC734, (C, op.WS_STATE + 0xC, 0x1A0, 0x1A0, 0x1A0,
                         0xFFFFFFFF))              # ComprRun
    b += rd4(9)                                    # J
    b += f"""bisect_noproc:
    r4 = #{op.RESULT:#x}
    r6 = #0xdeadbeef
    memw(r4+#0x10) = r6
"""
    return b


def main():
    body = build_body()
    driver = op.build_driver(body)
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "d.s")
        open(sp, "w").write(driver)
        p = subprocess.run(
            [op._tool("llvm-mc"), "-triple=hexagon", "-filetype=obj",
             sp, "-o", os.path.join(td, "d.o")],
            capture_output=True, text=True)
        if p.returncode != 0:
            print("ASSEMBLY FAILED:")
            print(p.stderr[-800:])
            return
    res, trap = op.run_driver(SO, body, [(RES, 44)], sleep=6.0)
    names = ["A baseline ", "B ConvData", "C PktAlign", "D GetUnRead",
             "E CheckCfg", "F Begain  ", "G SetBuf  ", "H BPA     ",
             "I MonoMusc", "J ComprRun"]
    for i, nm in enumerate(names):
        w = res[i * 4:i * 4 + 4]
        if len(w) < 4:
            break
        print(f"{nm}: BandW0={w[0] & 0xffffffff:#010x} "
              f"FT29={w[1] & 0xffffffff:#010x} FT0={w[2] & 0xffffffff:#010x} "
              f"c4={w[3] & 0xffffffff:#010x}")
    print("trap:", hex(trap))


if __name__ == "__main__":
    main()
