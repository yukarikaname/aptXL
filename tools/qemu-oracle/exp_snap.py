#!/usr/bin/env python3
"""Experimental: wide per-frame snapshot runs of the encode oracle.

Variant "committed": the committed _encode_body (SetProfileMode arm, no
SetupQ/SetCompression/SetBuf) with snapshots injected after each frame.

Variant "exp": the session-5 experimental producer contract — per frame
arm state[8]=1, io[4]=io[0], SetupQ(composer, io), io advance + PCM
plant, encode; setup adds SetCompression(state,1) and SetBuf(handleA,
state+0x2b4c).

Snapshot layout, 32 words/frame at SNAP=0x13200 (0x80 words/frame):
  +0x00 A.rp    +0x04 A.wp    +0x08 A.end   +0x0c A.bitpos
  +0x10 state[0x3c] (GetUnRead)             +0x14 B.wp
  +0x18 B.rp    +0x1c B.bitpos
  +0x20 ENC_OUT[0]  +0x24 data[0]  +0x28 ENC_DESC[2]  +0x2c ENC_DESC[3]
  +0x30 dataDesc[0] +0x34 dataDesc[4] +0x38 dataDesc[8] +0x3c dataDesc[0xc]
  +0x40 c2264     +0x44 c2268     +0x48 c226c     +0x4c c2270
  +0x50 c2290     +0x54 c2294     +0x58 c2298     +0x5c c22a0
  +0x60 framer[4] +0x64 handleB[8] +0x68 descB[0] +0x6c descB[4]
  +0x70 descB[8]  +0x74 descB[0xc] +0x78 data[4]   +0x7c ENC_OUT[4]
A pre-frame region (same layout) sits at SNAP+0x200, captured after
setup/SetBuf and before frame 0.
"""
import importlib.util
import os
import sys

sys.argv = ["x", "encode"]
spec = importlib.util.spec_from_file_location(
    "op", "tools/qemu-oracle/oracle_probe.py")
op = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)

# Path to the user-supplied libaptXAdaptiveEnc3.so (never committed).
SO = os.environ.get("APTX3_SO", "libaptXAdaptiveEnc3.so")
SNAP = 0x13200
PRE = SNAP + 0x200
A = 0x46B68          # composer+0x2280 handle A
B = 0x47338          # framer+0x28 handle B
DATA_DESC = op.WS_STATE + 0x2B4C
DATA = 0x473C0
C = op.WS_STATE + 0x8E8

NAMES = ["A.rp", "A.wp", "A.end", "A.bitpos", "UnRead", "B.wp", "B.rp",
         "B.bitpos", "OUT0", "data0", "desc2", "desc3", "ddesc0",
         "ddesc4", "ddesc8", "ddescC", "c2264", "c2268", "c226c",
         "c2270", "c2290", "c2294", "c2298", "c22a0", "fr4", "B8",
         "dB0", "dB4", "dB8", "dBc", "data4", "OUT4"]
# second snapshot block (16 words) — post-flush mini state
NAMES2 = ["A.rp", "A.wp", "B.wp", "B.rp", "OUT0", "data0", "s32a8",
          "s32cc", "s32d0", "s32e0", "c2268", "c226c", "mk1b78",
          "mk1b88", "mk1b9c", "desc2"]


def snap(o):
    """Store the 32-word snapshot block at memory address `o`."""
    return f"""    r5 = #{A:#x}
    r4 = #{o:#x}
    r6 = memw(r5+#0x10)
    memw(r4+#0x00) = r6
    r6 = memw(r5+#0x14)
    memw(r4+#0x04) = r6
    r6 = memw(r5+#0x18)
    memw(r4+#0x08) = r6
    r6 = memw(r5+#0xc)
    memw(r4+#0x0c) = r6
    r5 = #{op.WS_STATE:#x}
    r6 = memw(r5+#0x3c)
    memw(r4+#0x10) = r6
    r5 = #{B:#x}
    r6 = memw(r5+#0x14)
    memw(r4+#0x14) = r6
    r6 = memw(r5+#0x10)
    memw(r4+#0x18) = r6
    r6 = memw(r5+#0xc)
    memw(r4+#0x1c) = r6
    r6 = memw(r5+#0x8)
    memw(r4+#0x64) = r6
    r5 = #{op.ENC_OUT:#x}
    r6 = memw(r5+#0x0)
    memw(r4+#0x20) = r6
    r6 = memw(r5+#0x4)
    memw(r4+#0x7c) = r6
    r5 = #{DATA:#x}
    r6 = memw(r5+#0x0)
    memw(r4+#0x24) = r6
    r6 = memw(r5+#0x4)
    memw(r4+#0x78) = r6
    r5 = #{op.ENC_DESC:#x}
    r6 = memw(r5+#0x8)
    memw(r4+#0x28) = r6
    r6 = memw(r5+#0xc)
    memw(r4+#0x2c) = r6
    r5 = #{DATA_DESC:#x}
    r6 = memw(r5+#0x0)
    memw(r4+#0x30) = r6
    r6 = memw(r5+#0x4)
    memw(r4+#0x34) = r6
    r6 = memw(r5+#0x8)
    memw(r4+#0x38) = r6
    r6 = memw(r5+#0xc)
    memw(r4+#0x3c) = r6
    r5 = #{C:#x}
    r6 = memw(r5+#0x2264)
    memw(r4+#0x40) = r6
    r6 = memw(r5+#0x2268)
    memw(r4+#0x44) = r6
    r6 = memw(r5+#0x226c)
    memw(r4+#0x48) = r6
    r6 = memw(r5+#0x2270)
    memw(r4+#0x4c) = r6
    r6 = memw(r5+#0x2290)
    memw(r4+#0x50) = r6
    r6 = memw(r5+#0x2294)
    memw(r4+#0x54) = r6
    r6 = memw(r5+#0x2298)
    memw(r4+#0x58) = r6
    r6 = memw(r5+#0x22a0)
    memw(r4+#0x5c) = r6
    r5 = #{op.WS_STATE + 0x3310:#x}
    r6 = memw(r5+#0x4)
    memw(r4+#0x60) = r6
    r5 = #{op.WS_STATE + 0x3310 + 0xc:#x}
    r6 = memw(r5+#0x0)
    memw(r4+#0x68) = r6
    r6 = memw(r5+#0x4)
    memw(r4+#0x6c) = r6
    r6 = memw(r5+#0x8)
    memw(r4+#0x70) = r6
    r6 = memw(r5+#0xc)
    memw(r4+#0x74) = r6
"""


def committed_with_snaps():
    body = op._encode_body()
    body = body.replace("    // --- frame 0:",
                        snap(PRE) + "    // --- frame 0:", 1)
    for i in range(op.ENC_NFRAMES):
        anchor = f"    memw(r4+#{i * 4:#x}) = r0"
        assert anchor in body, anchor
        body = body.replace(anchor, anchor + "\n" + snap(SNAP + i * 0x80))
    return body


SNAP2 = 0x13500          # post-flush mini snapshots (16 words/frame)
                         # (PRE = SNAP+0x200 = 0x13400 — keep clear!)


def snap2(o):
    """Post-flush mini state: A/B cursors, drain counters, markers."""
    return f"""    r5 = #{A:#x}
    r4 = #{o:#x}
    r6 = memw(r5+#0x10)
    memw(r4+#0x00) = r6
    r6 = memw(r5+#0x14)
    memw(r4+#0x04) = r6
    r5 = #{B:#x}
    r6 = memw(r5+#0x14)
    memw(r4+#0x08) = r6
    r6 = memw(r5+#0x10)
    memw(r4+#0x0c) = r6
    r5 = #{op.ENC_OUT:#x}
    r6 = memw(r5+#0x0)
    memw(r4+#0x10) = r6
    r5 = #{DATA:#x}
    r6 = memw(r5+#0x0)
    memw(r4+#0x14) = r6
    r5 = #{op.WS_STATE:#x}
    r6 = memb(r5+#0x32a8)
    memw(r4+#0x18) = r6
    r6 = memw(r5+#0x32cc)
    memw(r4+#0x1c) = r6
    r6 = memw(r5+#0x32d0)
    memw(r4+#0x20) = r6
    r6 = memw(r5+#0x32e0)
    memw(r4+#0x24) = r6
    r6 = memw(r5+#0x1b78)
    memw(r4+#0x38) = r6
    r6 = memw(r5+#0x1b88)
    memw(r4+#0x3c) = r6
    r6 = memw(r5+#0x1b9c)
    memw(r4+#0x28) = r6
    r5 = #{C:#x}
    r6 = memw(r5+#0x2268)
    memw(r4+#0x2c) = r6
    r6 = memw(r5+#0x226c)
    memw(r4+#0x30) = r6
    r5 = #{op.ENC_DESC:#x}
    r6 = memw(r5+#0x8)
    memw(r4+#0x34) = r6
"""


def exp_body(with_flush=False):
    """Experimental producer contract with snapshots."""
    steps = []
    for i in range(op.ENC_NFRAMES):
        steps.append(f"""    // --- frame {i}: arm + SetupQ + encode ---
    // restore the encoder-clobbered desc[2] (write-cursor advance)
    r5 = #{op.ENC_DESC:#x}
    r6 = #{op.ENC_OUT:#x}
    memw(r5+#0x8) = r6
    r5 = #{op.WS_STATE:#x}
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
pcm_e{i}:
    r6 = mpyi(r11, #0x61)
    memh(r10+#0x0) = r6
    r11 = add(r11, #0x1)
    r10 = add(r10, #0x2)
    p0 = cmp.gt(r11, #{op.ENC_FRAME_BYTES // 2 - 1:#x})
    if (!p0) jump pcm_e{i}
    r0 = #{op.WS_STATE:#x}
    r1 = #{op.ENC_IO:#x}
    r2 = #{op.ENC_DESC:#x}
    r8 = #{op._ENCODE:#x}
    callr r8
    r4 = #{op.RESULT:#x}
    memw(r4+#{i * 4:#x}) = r0
""" + snap(SNAP + i * 0x80) + (f"""    // --- frame {i}: FLUSH (encode with io=NULL) ---
    r0 = #{op.WS_STATE:#x}
    r1 = #0x0
    r2 = #{op.ENC_DESC:#x}
    r8 = #{op._ENCODE:#x}
    callr r8
    r4 = #{op.RESULT:#x}
    memw(r4+#{0x20 + i * 4:#x}) = r0
""" + snap2(SNAP2 + i * 0x40) if with_flush else ""))
    pre = committed_with_snaps()
    head = pre.split("    // --- frame 0:")[0]
    tail_store = f"""    r4 = #{op.RESULT:#x}
    r6 = #0xdeadbeef
    memw(r4+#0x10) = r6
"""
    setbuf = "" if os.environ.get("EXP_NO_SETBUF") else f"""    // SetBuf(handleA, data-desc)
    r0 = #{A:#x}
    r1 = #{DATA_DESC:#x}
    r8 = #{0x760C:#x}
    callr r8
"""
    # SetProfileMode(state, profile, 0) — the producer's profile-change
    # path (module Param INIT): sets framer[2]=1 (state+0x3312), which
    # selects the SANE Wr2Pkt path (0x6d44: A.wp = ddesc[0]+counter,
    # not the &c2298 sentinel) and Begain's 0x7020 counter-sync block.
    # Without it framer[2]=0 and every completion path plants the
    # sentinel → frame-1 payload lands in the composer → freeze.
    profm = ""
    if os.environ.get("EXP_PROFM"):
        profm = f"""    // SetProfileMode(STATE, {op.ENC_PROFILE}, 0)
    r0 = #{op.WS_STATE:#x}
    r1 = #{op.ENC_PROFILE:#x}
    r2 = #0x0
    r8 = #{0x4A60:#x}
    callr r8
"""
    setup_extra = f"""    // SetCompression(STATE, 1)
    r0 = #{op.WS_STATE:#x}
    r1 = #0x1
    r8 = #{0x4C34:#x}
    callr r8
""" + profm + setbuf + snap(PRE)
    return head + setup_extra + "\n".join(steps) + tail_store


def report(tag, res, trap, with_flush=False):
    print(f"===== {tag} =====")
    print("rets:", " ".join(f"{r & 0xffffffff:#x}" for r in res[:4]),
          " canary:", f"{res[4] & 0xffffffff:#x}")
    n = op.ENC_NFRAMES
    pre = res[16 + 32 * n + (16 * n if with_flush else 0):
              16 + 32 * n + (16 * n if with_flush else 0) + 32]
    frames = res[16:16 + 32 * n]

    def show(w, label, names, width):
        if not w or (w[0] == 0 and all(x == 0 for x in w)):
            print(f" {label}: <all zero>")
            return
        print(f" {label}:")
        for i in range(0, width, 4):
            print("   " + "  ".join(
                f"{names[j]}={w[j] & 0xffffffff:#010x}"
                for j in range(i, min(i + 4, width))))
    show(pre, "PRE (after setup/SetBuf)", NAMES, 32)
    for i in range(n):
        show(frames[i * 32:(i + 1) * 32], f"frame {i}", NAMES, 32)
    if with_flush:
        frets = res[8:8 + n]
        print("flush rets:", " ".join(f"{r & 0xffffffff:#x}"
                                      for r in frets))
        snap2 = res[16 + 32 * n:16 + 32 * n + 16 * n]
        for i in range(n):
            show(snap2[i * 16:(i + 1) * 16], f"postflush {i}", NAMES2, 16)
    print("trap:", f"{trap:#x}")


def main():
    which = os.environ.get("EXP_WHICH", "both")
    n = op.ENC_NFRAMES
    reads = [(op.RESULT, 16), (SNAP, 32 * n), (SNAP2, 16 * n), (PRE, 32)]
    if which in ("committed", "both"):
        res, trap = op.run_driver(SO, committed_with_snaps(), reads,
                                  sleep=3.0)
        report("COMMITTED contract", res, trap)
    if which in ("exp", "both"):
        res, trap = op.run_driver(SO, exp_body(), reads, sleep=3.0)
        report("EXPERIMENTAL contract", res, trap)
    if which == "flush":
        res, trap = op.run_driver(SO, exp_body(with_flush=True), reads,
                                  sleep=8.0)
        report("EXPERIMENTAL + per-frame FLUSH", res, trap, with_flush=True)


if __name__ == "__main__":
    main()
