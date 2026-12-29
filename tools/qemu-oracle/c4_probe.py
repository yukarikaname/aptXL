#!/usr/bin/env python3
"""composer[4] corruption probe: phase-by-phase readback.

Runs the exp-style contract (SetProfileMode included) and stores
composer[4] (0x448ec) into probe-result slots after each phase, so a
single run shows exactly which phase corrupts the band-loop bound.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile

sys.argv = ["x", "encode"]
spec = importlib.util.spec_from_file_location(
    "op", "tools/qemu-oracle/oracle_probe.py")
op = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)

SO = os.environ.get("APTX3_SO", "libaptXAdaptiveEnc3.so")
C4 = 0x448EC            # composer[4] — C08Run band-loop bound
FT = 0x46BDC            # composer[0x22f4] — framer type field
R = 0x13600             # probe results (clear of RESULT/SNAP/SNAP2/PRE)
NFRAMES = int(os.environ.get("C4_NFRAMES", "2"))
# Collision-free readback layout (R-relative), any NFRAMES:
#   0x00-0x1C phase c4 | 0x20 canary | 0x30/0x38 framer2 | 0x40+i*0x30 fields
#   0x80+idx*0x20 phase c5 slots (phase c5s get clobbered by fields f1+;
#   phase signal lives in the c4 lines) | _C5F+i*0x20 per-frame c5
#   _DUMPS+i*0x80 per-frame array dumps | _PRE+i*4 pre-enc BandW[0]
_C5F = 0x140
_DUMPS = _C5F + NFRAMES * 0x20 + 0x20
_PRE = _DUMPS + NFRAMES * 0x80 + 0x20
_PUMP = _PRE + 0xC0
# per-frame pump truth block (26 words) at R+_PUMP+i*0x80:
#  +0x00 mode byte [C+0x12a5] | +0x04 io_int[4] cursor | +0x08 io_int[8]
#  +0x0c io_int[0x18] step   | +0x10 pending [C+0x29e4]           | +0x14
#  cap [C+0x29c8]            | +0x18..0x34 pump dest C+0x60..0x7c | +0x38
#  budget [C+0x29f0] post-encode
#  +0x3c breadcrumb byte[C+0x29c0] (ComprRun entry writes 2)
#  +0x40 state[0x32b4] (N slot, 0x4538)   | +0x44 state[0x32dc] (0x41bc)
#  +0x48 state[0x54]  \ +0x4c state[0x50]  > BPA block writes 0x400
#  +0x50 state[0x4c]  /                   | +0x54 state[0x24]
#  +0x58 state[0x2c] byte
_SQW = _PUMP + NFRAMES * 0x80 + 0x20
_PRERQS = _SQW + NFRAMES * 0x40 + 0x20
_HANDLE = _PRERQS + 0x40
# per-frame composer-handle block (16 words) at R+_HANDLE+i*0x40:
#  +0x00..0x28 handleA (comp+0x2280, 11 words: word0/bitoff/acc/bitpos/
#  read/write/spare/desc — the round-9 validator layout) | +0x2c acc
#  [comp+0x2a10] (u64) | +0x34 sample_cnt [comp+0x2a18] (u64). Captured
#  AFTER each frame's encode: frame 0's post-state IS frame 1's drive
#  input (the 16b residual seed).
# pre-loop snapshot (7 words) at R+_PRERQS: outA type[0x3a0bc], outB type
# [0x3c81c], seqA [0x38054], seqB [0x3a7b4], [C+0x22d8] subflags,
# byte[C+0] mask, composer[4] bands — settles setup-era vs in-frame RQS.
# per-frame SetupQ witness (16 words) at R+_SQW+i*0x40:
#  PRE  +0x00 mode | +0x04 budget            (before the SetupQ callr)
#  POST +0x08 mode | +0x0c budget | +0x10 N [C+0x29cc]
#       +0x14 mask [C+0x29f8] | +0x18 io[0] | +0x1c io[4] | +0x20 io[8]
#       +0x24 io[0x18] | +0x28 state[0x10] | +0x2c state[0x14]
#       +0x30 state[0x24] | +0x34 state[0x3c]
# per-frame field block (12 words) at R+0x40+i*0x30:
#  +0x00 composer[4]   +0x04 FT          +0x08 A.wp
#  +0x0c data0         +0x10 OUT0        +0x14 B.wp
#  +0x18 ddesc4        +0x1c ddesc8      +0x20 state[0x3c]
#  +0x24 ret           +0x28 c2264       +0x2c composer[0x22a0]


def c4_store(slot):
    return f"""    r4 = #{R:#x}
    r5 = #{C4:#x}
    r6 = memw(r5)
    memw(r4+#{slot:#x}) = r6
"""


CHEAD = 0x448E8         # composer base
C2A20 = CHEAD + 0x2A20  # composer[0x2a20] — C08Run band-desc pointer


def c5_store(slot):
    """composer[0], [4], [8], [0xc], [0x2a20] -> R+0x80+slot (5 words)."""
    return f"""    r4 = #{R + 0x80 + slot:#x}
    r5 = #{CHEAD:#x}
    r6 = memw(r5)
    memw(r4+#0x00) = r6
    r6 = memw(r5+#0x4)
    memw(r4+#0x04) = r6
    r6 = memw(r5+#0x8)
    memw(r4+#0x08) = r6
    r6 = memw(r5+#0xc)
    memw(r4+#0x0c) = r6
    r5 = #{C2A20:#x}
    r6 = memw(r5)
    memw(r4+#0x10) = r6
"""


C22F4 = CHEAD + 0x22F4   # FT array (BitAlloc output, WritePredictorInfo input)
C231C = CHEAD + 0x231C   # per-band value words (band-loop p0 test) + type bytes
C21E0 = CHEAD + 0x21E0   # strategy flag word (r19 source)
C29CC = CHEAD + 0x29CC   # copy-block count N
C4F30 = CHEAD + 0x4F30   # double-buffer toggle


def array_dump(slot):
    """16-word post-frame array dump at R+slot:
    +0x00..0x24 FT[0..9]   +0x28..0x4c BandW[0..9]
    +0x50 flag(0x21e0)     +0x54 N(0x29cc)   +0x58 toggle(0x4f30)
    +0x5c c2a20            +0x60 state[0x32c4]  +0x64 state[8]
    """
    lines = [f"    r4 = #{R + slot:#x}"]
    addrs = [(0x00 + 4 * k, C22F4 + 4 * k) for k in range(10)]   # FT[0..9]
    addrs += [(0x28 + 4 * k, C231C + 4 * k) for k in range(10)]  # BandW[0..9]
    addrs += [(0x50, C21E0), (0x54, C29CC), (0x58, C4F30),
              (0x5C, C2A20), (0x60, op.WS_STATE + 0x32C4)]
    for off, addr in addrs:
        lines.append(f"    r5 = #{addr:#x}")
        lines.append(f"    r6 = memw(r5)")
        lines.append(f"    memw(r4+#{off:#x}) = r6")
    lines.append(f"    r5 = #{op.WS_STATE + 0x8:#x}")
    lines.append(f"    r6 = memb(r5)")
    lines.append(f"    memw(r4+#0x64) = r6")
    return "\n".join(lines) + "\n"


def desc_dump(i):
    """Per-frame ENC_DESC readback (5 words) at R+_PRE+0x40+i*0x20."""
    lines = [f"    r4 = #{R + _PRE + 0x40 + i * 0x20:#x}"]
    for k in range(5):
        lines.append(f"    r5 = #{op.ENC_DESC + 4 * k:#x}")
        lines.append(f"    r6 = memw(r5)")
        lines.append(f"    memw(r4+#{4 * k:#x}) = r6")
    return "\n".join(lines) + "\n"


def pump_store(i):
    """Per-frame pump truth block at R+_PUMP+i*0x40 (see layout above).

    io_int[4] (state+0x10) is the decisive discriminator: the path-A
    copy loop advances it by io_int[0x18]*count, so 64 (8*8) after the
    frame means the block copy RAN; 0 means path B / count=0 no-op.
    """
    C = CHEAD
    lines = [f"    r4 = #{R + _PUMP + i * 0x80:#x}"]
    # mode byte [C+0x12a5] (post-frame: tail SetCfg already applied)
    lines += [f"    r5 = #{C + 0x12A5:#x}",
              f"    r6 = memb(r5)",
              f"    memw(r4+#0x00) = r6"]
    # io_int = state+0xc: [4] cursor, [8] avail, [0x18] step
    for off, addr in ((0x04, op.WS_STATE + 0x10),
                      (0x08, op.WS_STATE + 0x14),
                      (0x0c, op.WS_STATE + 0x24),
                      (0x10, C + 0x29E4),      # pending
                      (0x14, C + 0x29C8)):     # cap
        lines += [f"    r5 = #{addr:#x}",
                  f"    r6 = memw(r5)",
                  f"    memw(r4+#{off:#x}) = r6"]
    # pump dest words C+0x60..0x7c
    for k in range(8):
        lines += [f"    r5 = #{C + 0x60 + 4 * k:#x}",
                  f"    r6 = memw(r5)",
                  f"    memw(r4+#{0x18 + 4 * k:#x}) = r6"]
    # budget post-encode
    lines += [f"    r5 = #{C + 0x29F0:#x}",
              f"    r6 = memw(r5)",
              f"    memw(r4+#0x38) = r6"]
    # breadcrumb: byte[C+0x29c0] — ComprRun's entry writes 2 UNCONDITIONALLY
    # (c758); 2 after the frame => ComprRun ran (and picks the 0x4024 io
    # route for later frames); 0 => encode never reached 0xc734.
    lines += [f"    r5 = #{C + 0x29C0:#x}",
              f"    r6 = memb(r5)",
              f"    memw(r4+#0x3c) = r6"]
    # flow breadcrumbs: N slot (0x4538, after the Begain call), state
    # [0x32dc] (0x41bc), the BPA block's state[0x4c/0x50/0x54] = 0x400
    # stores (0x4264-0x4274), state[0x24]/[0x2c] (PktAlign/mode inputs).
    S = op.WS_STATE
    for off, addr, byte in ((0x40, S + 0x32B4, False),
                            (0x44, S + 0x32DC, False),
                            (0x48, S + 0x54, False),
                            (0x4c, S + 0x50, False),
                            (0x50, S + 0x4C, False),
                            (0x54, S + 0x24, False),
                            (0x58, S + 0x2C, True)):
        lines += [f"    r5 = #{addr:#x}",
                  f"    r6 = {'memb' if byte else 'memw'}(r5)",
                  f"    memw(r4+#{off:#x}) = r6"]
    # desc buffer pointers (post-frame): did C08Run's a144/a14c rewrite
    # them, and did the C4_SWAPDESC swap survive?
    lines += [f"    r5 = #0x38008", f"    r6 = memw(r5)",
              f"    memw(r4+#0x60) = r6",
              f"    r5 = #0x3800C", f"    r6 = memw(r5)",
              f"    memw(r4+#0x64) = r6"]
    return "\n".join(lines) + "\n"


def sqw_pre(i):
    """Witness BEFORE the SetupQ callr: mode + budget as the previous
    frame's encode left them."""
    C = CHEAD
    return f"""    r4 = #{R + _SQW + i * 0x40:#x}
    r5 = #{C + 0x12A5:#x}
    r6 = memb(r5)
    memw(r4+#0x00) = r6
    r5 = #{C + 0x29F0:#x}
    r6 = memw(r5)
    memw(r4+#0x04) = r6
"""


def sqw_store(i):
    """SetupQ witness AFTER the callr (before ioadv): mode, budget, N,
    mask, io fields, and the state words the encode divsi3 sites use."""
    C = CHEAD
    S = op.WS_STATE
    lines = [f"    r4 = #{R + _SQW + i * 0x40 + 8:#x}"]
    addrs = [(0x00, C + 0x12A5, "b"),   # mode
             (0x04, C + 0x29F0, "w"),   # budget
             (0x08, C + 0x29CC, "w"),   # N
             (0x0c, C + 0x29F8, "w"),   # mask
             (0x10, op.ENC_IO, "w8"),   # io[0]  (base+r10 handled below)
             ]
    for off, addr, kind in addrs:
        if kind == "b":
            lines += [f"    r5 = #{addr:#x}", f"    r6 = memb(r5)"]
        elif kind == "w8":
            lines += [f"    r5 = #{addr:#x}", f"    r6 = memw(r5)"]
        else:
            lines += [f"    r5 = #{addr:#x}", f"    r6 = memw(r5)"]
        lines.append(f"    memw(r4+#{off:#x}) = r6")
    # io[4], io[8], io[0x18] from ENC_IO
    for off, iooff in ((0x14, 0x4), (0x18, 0x8), (0x1c, 0x18)):
        lines += [f"    r5 = #{op.ENC_IO + iooff:#x}",
                  f"    r6 = memw(r5)",
                  f"    memw(r4+#{off:#x}) = r6"]
    # state words
    for off, so in ((0x20, 0x10), (0x24, 0x14), (0x28, 0x24),
                    (0x2c, 0x3C)):
        lines += [f"    r5 = #{S + so:#x}",
                  f"    r6 = memw(r5)",
                  f"    memw(r4+#{off:#x}) = r6"]
    return "\n".join(lines) + "\n"


def handle_store(i):
    """Per-frame composer-handle block at R+_HANDLE+i*0x40 (see layout).

    handleA = comp+0x2280 (11 words, the round-9 validator layout);
    the [comp+0x2a10]/[comp+0x2a18] u64 drive accumulators. Post-frame
    readback: frame 0's block is frame 1's drive INPUT state.
    """
    C = CHEAD
    lines = [f"    r4 = #{R + _HANDLE + i * 0x40:#x}"]
    # handleA 11 words at C+0x2280..0x22ac
    for k in range(11):
        lines += [f"    r5 = #{C + 0x2280 + 4 * k:#x}",
                  f"    r6 = memw(r5)",
                  f"    memw(r4+#{4 * k:#x}) = r6"]
    # acc [C+0x2a10] (2 words) + sample_cnt [C+0x2a18] (2 words)
    for off, addr in ((0x2C, C + 0x2A10), (0x34, C + 0x2A18)):
        lines += [f"    r5 = #{addr:#x}",
                  f"    r6 = memw(r5)",
                  f"    memw(r4+#{off:#x}) = r6",
                  f"    r6 = memw(r5+#4)",
                  f"    memw(r4+#{off + 4:#x}) = r6"]
    return "\n".join(lines) + "\n"


def stages_block():
    """Post-frame-0 stage bisection: replay the recorded frame-1 pipeline
    calls (BitPoolAdjust, MonoMusic) with their trace-captured arguments
    and read BandW[0]/FT/composer[4]/mode-byte after each.

    Recorded frame-1 entries (hextrace_probe.log):
      BitPoolAdjust(r0=composer, r1=0, r2=state+0x2c, r3=0x400, r4=1, r5=1)
      MonoMusic    (r0=composer, r1=0, r2=0x52d0, r3=0, r4=8, r5=0)
    Results at R+0x180 (4 words per stage).
    """
    R2 = R + _PRE + 0x80
    comp = op.WS_STATE + 0x8E8
    which = os.environ.get("C4_STAGES", "1")
    out = [f"""    // ---- stage bisection: who writes BandW[0] (C+0x231c)? ----
    r4 = #{R2:#x}
    r5 = #{C231C:#x}
    r6 = memw(r5)
    memw(r4+#0x00) = r6
    r5 = #{C22F4:#x}
    r6 = memw(r5)
    memw(r4+#0x04) = r6
    r5 = #{comp + 0x12A5:#x}
    r6 = memb(r5)
    memw(r4+#0x08) = r6          // mode byte composer[0x12a5]
    r5 = #{op.WS_STATE + 0x35:#x}
    r6 = memb(r5)
    memw(r4+#0x0c) = r6          // state[0x35] (SetCfg mode source)"""]
    if which in ("1", "2"):
        out.append(f"""    // BitPoolAdjust(composer, 0, state+0x2c, 0x400, 1, 1)
    r0 = #{comp:#x}
    r1 = #0x0
    r2 = #{op.WS_STATE + 0x2C:#x}
    r3 = #0x400
    r4 = #0x1
    r5 = #0x1
    r8 = #{0x3AB8:#x}
    callr r8
    r4 = #{R2 + 0x10:#x}
    r5 = #{C231C:#x}
    r6 = memw(r5)
    memw(r4+#0x00) = r6          // BandW[0] after BPA
    r5 = #{C22F4:#x}
    r6 = memw(r5)
    memw(r4+#0x04) = r6          // FT[0] after BPA
    r5 = #{C4:#x}
    r6 = memw(r5)
    memw(r4+#0x08) = r6          // composer[4] after BPA""")
    if which in ("1", "3"):
        out.append(f"""    // MonoMusic(composer, 0, 0x52d0, 0, 8, 0)
    r0 = #{comp:#x}
    r1 = #0x0
    r2 = #{0x52D0:#x}
    r3 = #0x0
    r4 = #0x8
    r5 = #0x0
    r8 = #{0x52D0:#x}
    callr r8
    r4 = #{R2 + 0x20:#x}
    r5 = #{C231C:#x}
    r6 = memw(r5)
    memw(r4+#0x00) = r6          // BandW[0] after MonoMusic
    r5 = #{C231C + 4:#x}
    r6 = memw(r5)
    memw(r4+#0x04) = r6          // BandW[1]
    r5 = #{C22F4:#x}
    r6 = memw(r5)
    memw(r4+#0x08) = r6          // FT[0]
    r5 = #{C22F4 + 0x24:#x}
    r6 = memw(r5)
    memw(r4+#0x0c) = r6          // FT[9]
    r5 = #{C4:#x}
    r6 = memw(r5)
    memw(r4+#0x10) = r6          // composer[4]""")
    return "\n".join(out) + "\n"


def fields_store(slot):
    return f"""    r4 = #{R + 0x40 + slot:#x}
    r5 = #{C4:#x}
    r6 = memw(r5)
    memw(r4+#0x00) = r6
    r5 = #{FT:#x}
    r6 = memw(r5)
    memw(r4+#0x04) = r6
    r5 = #{0x46B68 + 0x14:#x}
    r6 = memw(r5)
    memw(r4+#0x08) = r6
    r5 = #{0x473C0:#x}
    r6 = memw(r5)
    memw(r4+#0x0c) = r6
    r5 = #{op.ENC_OUT:#x}
    r6 = memw(r5)
    memw(r4+#0x10) = r6
    r5 = #{0x47338 + 0x14:#x}
    r6 = memw(r5)
    memw(r4+#0x14) = r6
    r5 = #{op.WS_STATE + 0x8E8 + 0x2268:#x}
    r6 = memw(r5)
    memw(r4+#0x18) = r6
    r6 = memw(r5+#0x4)
    memw(r4+#0x1c) = r6
    r5 = #{op.WS_STATE:#x}
    r6 = memw(r5+#0x3c)
    memw(r4+#0x20) = r6
    r5 = #{op.WS_STATE + 0x8E8 + 0x2264:#x}
    r6 = memw(r5)
    memw(r4+#0x28) = r6
    r6 = memw(r5+#0x38)
    memw(r4+#0x2c) = r6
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
""" + c4_store(0x00) + c5_store(0) + f"""    r5 = #{op.WS_CLIENT:#x}
    r6 = #0x2
    memb(r5+#0x2) = r6
    r6 = #0x1
    memb(r5+#0x0) = r6
""" + (f"""    // C4_CW4: the client WORD4 — the module's process() passes
    // -0x60 (ch0) / -0x40 (ch1) (round-20 session-5c decode), and
    // aptX3Encode_Create maps it into state[0x30] (0x49a8). The
    // allocator (AxBitAlloc_Run_MonoMusic 0x52dc) and BPA (the
    // 0xbb81=48001 guard at 0x3c44) read state[0x30]: 0 (this
    // driver's default) and the negative module value take DIFFERENT
    // branches (the threshold ladder 0x10 vs 0x20; the BPA budget
    // tier). Knob = the hex word value (0xffffffa0 = -0x60).
    r5 = #{op.WS_CLIENT:#x}
    r6 = #{int(os.environ.get("C4_CW4", "0"), 0) & 0xFFFFFFFF:#x}
    memw(r5+#0x4) = r6
""" if os.environ.get("C4_CW4") else "") + f"""    r0 = #{op.WS_HANDLE:#x}
    r1 = #{op.WS_CLIENT:#x}
    r2 = #{op.WS_CAPX:#x}
    r3 = #{op.WS_STATE:#x}
    r4 = #0x0
    r8 = #{op._CREATE:#x}
    callr r8
""" + c4_store(0x04) + c5_store(0x20)
    # C4_S34 (ARMED POST-SetProfileMode — see below): Create copies
    # byte[capX+0] into state[0x34] (0x499c); our zeroed capX leaves it
    # 0 — but CheckConfig (0x38e8) requires ==7 to run its full config
    # path incl. the three CTU calls (0x398c/0x39cc/0x3a24) that compute
    # cap [C+0x29c8]. NOTE: SetProfileMode(7) ALSO writes state[0x34]=7
    # (0x4aec) — and arming it BEFORE the call short-circuits the call:
    # 0x4a78 compares profile arg vs state[0x34] and returns 0 on equal,
    # so state[0x8]=1 / state[0x9]=0x10 (0x4b4c/0x4b50) never land and
    # the tail SetCfg(state[0x9]=0) kills the mode byte after frame 0.
    # The arming block therefore moved AFTER the SetProfileMode callr.
    # C4_POOL: seed state[0x40] (bitpool accumulator input). The 0x4460
    # block computes state[0x70] = ((state[0x40]*205 +
    # (state[0x6c]+state[0x68])*410)>>10); CheckConfig (0x3948) divides
    # by state[0x70] and feeds SetCfg's mode arg — a fresh zero pool
    # gives mode 0 and kills every later frame. 85 -> state[0x70]=17=0x11.
    if os.environ.get("C4_POOL"):
        b += f"""    r5 = #{op.WS_STATE + 0x40:#x}
    r6 = #{int(os.environ.get("C4_POOL", "0"), 0):#x}
    memw(r5+#0x0) = r6
"""
    b += f"""    r0 = #{op.WS_STATE:#x}
    r1 = #{int(os.environ.get("C4_RATE", "0x5d000"), 0):#x}
    r8 = #{0x4C08:#x}
    callr r8
"""  # (SetBitRate done; C4_RATE knob: cap/N distribution scan)
    # C4_ZC4: zero composer[4] after Create so frame-0's C08Run skips the
    # band loop (p1 false → 0xa458) — removes the zero-fill type-byte
    # watchpoint noise (bands 0-3 write type bytes into FT[10]'s word) for
    # watchpoint runs. Frame-0 output impact: none material (all bands were
    # zero-filled anyway); frame-1 tail SetCfg(0x11) still sets composer[4]=1.
    if os.environ.get("C4_ZC4"):
        b += f"""    r5 = #{C4:#x}
    r6 = #0x0
    memw(r5+#0x0) = r6
"""
    # C4_COMP2: aptX3Encode_SetCompression passes r2 through to
    # axCompressorSetCompression, which stores [C+0x129c] = r2 (0xbb24).
    # CheckConfig (0x38d8) decoded: r19 = [C+0x129c]-3; r17 =
    # ((r19*64)/[C+0x1298])>>10; p1 = (state[0x3c]>>3 > r17). p1 TRUE →
    # 0x39a0 branch (SetCfg 0x11 + CTU, gated on mode byte == 0x10);
    # p1 FALSE + low16(r19*64) > 42 → 0x3948 path: needs mode byte
    # == 0x11 AND ((r19*64)/[C+0x1298])/r19 << 10 > 40 → SetCfg 0x10 +
    # FramerSetCfg + CTU (0x3974-0x398c). With r2=0, r19=-3 → the
    # mode==0x11 CTU branch is skipped and cap [C+0x29c8] stays 0 →
    # first feed's ComprRun gate min(cap-pending, …) = 0 → pump never
    # copies (watchpoint-proven). [C+0x129c] >= 3 flips p1 FALSE.
    # Producer's exact value unknown; sweep candidates.
    b += f"""    r0 = #{op.WS_STATE:#x}
    r1 = #{int(os.environ.get("C4_COMP", "1")):#x}
    r2 = #{int(os.environ.get("C4_COMP2", "0"), 0):#x}
    r8 = #{0x4C34:#x}
    callr r8
    r0 = #{op.WS_STATE:#x}
    r1 = #{int(os.environ.get("C4_PROFILE", "6")):#x}
    r2 = #0x0
    r8 = #{0x4A60:#x}
    callr r8
"""
    # C4_S34 (post-SetProfileMode): with C4_PROFILE=7 the call itself
    # writes state[0x34]=7 (0x4aec); with other profiles (6/2/3)
    # CheckConfig still needs the 7, so keep the knob as belt-and-braces.
    if os.environ.get("C4_S34"):
        b += f"""    r5 = #{op.WS_STATE + 0x34:#x}
    r6 = #0x7
    memb(r5+#0x0) = r6
"""
    # C4_INIT6: SetCfg(composer, 6) — the FULL-INIT path (0xba2c, taken
    # for any mode != 7/0x10/0x11): memset(C+0x10, 0, 0x1280), band table
    # 8x0xd4 at C+0x1b68 (0xf4/8/-1 pattern), AxCWBuf_Reset,
    # CmfbPRPDAnalysis_Create, cap/N/0x29d8 = 0x40, mask=8, mode byte=6.
    # Without it the band table is uninitialized garbage → axComputeLp-
    # CoefficientsBack's LPC descriptor (0x98c0) gets garbage loop bounds →
    # AxLpcComputeAutocorrelation_32bFixPt inner loop spins forever
    # (TB-trace-proven freeze at 0xa4e0/0xa548 with C4_COMP>=8). The
    # producer's init sequence must include this before mode arming.
    if os.environ.get("C4_INIT6"):
        b += f"""    r0 = #{CHEAD:#x}
    r1 = #0x6
    r8 = #{0xB8B4:#x}
    callr r8
"""
    b += c4_store(0x08) + c5_store(0x40) + f"""    r5 = #{op.ENC_DESC:#x}
"""  # (placeholder, replaced below)
    pre_setcfg = ""
    if os.environ.get("C4_PRESETCFG"):
        # Producer parity: the mode byte must be set BEFORE frame 0.
        # encode's tail only calls SetCfg(composer, state[9]=0x11) AFTER
        # frame 0, so frame 0 runs with mode 0 (MonoMusic mode-0 path,
        # flags never set) — the pipeline never reaches a consistent
        # state and frame 1's C08Run hits the degenerate normal path.
        # SetCfg early-returns when the mode byte is unchanged (0xb8cc);
        # AxCompressorCreate left it at 7, so 0x11 takes the full path.
        pre_setcfg = f"""    // SetCfg(composer, 0x11) — pre-frame-0 mode arming
    r0 = #{CHEAD:#x}
    r1 = #0x11
    r8 = #{0xB8B4:#x}
    callr r8
"""
    # C4_R23: hardware-parity fix for C08Run's r23. Create's 0x4938 store
    # (memw(r18+0x3308) = r20) shares a packet with 0x492c; hardware's
    # packet-start read stores the STALE r20 = the producer module's
    # register at the Create call — a benign >=0x27a4 working buffer. Our
    # bit15 flip at 0x492c makes QEMU store C itself, so C08Run's normal
    # path (a144-a15c) corrupts composer[4] <- pointer -> runaway. Inject
    # a scratch buffer pointer (0x38000, free 32KB between stack and heap)
    # to mimic the hardware buffer; mode 0x11/0x10 frames should survive.
    r23seed = ""
    if os.environ.get("C4_R23"):
        r23seed = f"""    r5 = #{C2A20:#x}
    r6 = #0x38000
    memw(r5+#0x0) = r6
"""
        # (C4_SWAPDESC swap moved into the frame loop — the bufA/bufB
        # pointers are written during setup/first frames, AFTER Create, so
        # a post-Create swap would exchange zeros.)
    b += r23seed
    nseed = ""
    if os.environ.get("C4_NSEED"):
        # SetupQ (0x3D8C) computes N = [C+0x29cc] = (remaining>>3) &
        # -state[0x29f8], clamped by state[0x29c8]. NEITHER field has a
        # vendor writer (scan-verified) — caller-injected config the
        # producer must initialize. With them 0 (our contract), N=0
        # forever and every Huff/Rice N-consumer idles -> ~12 bytes of
        # output over 4 frames. Hypothesis test: 0x29f8=1 (every 8-byte
        # block), 0x29c8=0x10000 (generous cap).
        nseed = f"""    r5 = #{op.WS_STATE + 0x29F8:#x}
    r6 = #0x1
    memw(r5+#0x0) = r6
    r5 = #{op.WS_STATE + 0x29C8:#x}
    r6 = #0x10000
    memw(r5+#0x0) = r6
    // readback proof: R+0x10 = state[0x29f8], R+0x18 = state[0x29c8]
    r4 = #{R + 0x10:#x}
    r5 = #{op.WS_STATE + 0x29F8:#x}
    r6 = memw(r5)
    memw(r4+#0x0) = r6
    r5 = #{op.WS_STATE + 0x29C8:#x}
    r6 = memw(r5)
    memw(r4+#0x8) = r6
"""
    b += nseed + pre_setcfg + f"""    r5 = #{op.ENC_DESC:#x}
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
""" + c4_store(0x0C) + c5_store(0x60)
    # C4_IOPT: pointer-model io. The ComprRun pump copy source is
    # io_int[0] + r18 with io_int[0] = ENC_IO[0] (ConvData#2, 0xd200) —
    # with the offset model the source lands at ~0xa00 (image header =
    # zeros) and the quantizer input never fills. The producer's io[0]
    # is expected to be an absolute ring pointer: io[0]/[4]/[8]/[0x10]
    # = ENC_RING + offset.
    if os.environ.get("C4_IOPT"):
        b += f"""    r5 = #{op.ENC_IO:#x}
    r6 = #{op.ENC_RING:#x}
    memw(r5+#0x0) = r6
    memw(r5+#0x8) = r6
    memw(r5+#0x10) = r6
"""
    if os.environ.get("C4_SETBUF"):
        b += f"""    // SetBuf(handleA, data-desc) — the variant under test
    r0 = #{op.WS_STATE + 0x8E8 + 0x2280:#x}
    r1 = #{op.WS_STATE + 0x2B4C:#x}
    r8 = #{0x760C:#x}
    callr r8
""" + c4_store(0x14) + c5_store(0x80)
    # pre-loop snapshot: setup-era RQS/type/seq state before any encode
    _pre_addrs = [0x3A0BC, 0x3C81C, 0x38054, 0x3A7B4,
                  CHEAD + 0x22D8, CHEAD, CHEAD + 4]
    b += f"    r4 = #{R + _PRERQS:#x}\n" + "".join(
        f"    r5 = #{a:#x}\n    r6 = memw(r5)\n    memw(r4+#{4 * k:#x}) = r6\n"
        for k, a in enumerate(_pre_addrs))
    for i in range(NFRAMES):
        restore = ""
        if os.environ.get("C4_RESTORE") and i > 0:
            restore = f"""    r5 = #{op.ENC_DESC:#x}
    r6 = #{op.ENC_OUT:#x}
    memw(r5+#0x8) = r6
"""
        # pre-encode composer[4] readback at R+0x28+i*4 (tells us whether
        # the corruption lands during frame i-1's encode or in the
        # between-frames block / frame i's earlier stages)
        pre = f"""    r4 = #{R + 0x28 + i * 4:#x}
    r5 = #{C4:#x}
    r6 = memw(r5)
    memw(r4+#0x0) = r6
    r4 = #{R + 0x30 + i * 4:#x}
    r5 = #{op.WS_STATE + 0x3310:#x}
    r6 = memub(r5+#0x2)
    memw(r4+#0x0) = r6
"""
        if os.environ.get("C4_IOPT"):
            # Pointer model + fake "available". The ComprRun pump copy gate
            # is min(cap-pending, (io_int[8] - r21)/8 & -8) where r21 is
            # NEVER reloaded inside ComprRun — it is encode's r21 = the
            # FRAMER pointer (state+0x3310, set once at 0x3fd8). The copy
            # therefore needs io_int[8] > framer_ptr + 8; our offset model
            # gives io_int[8] = 0x780 and the copy NEVER ran — the
            # quantizer input never filled (zero-output root cause).
            # io_int[8] = ENC_IO[8] - ENC_IO[0] (ConvData#2 0xd214), so
            # io[8] = io[0] + 0x60000 makes "available" huge; io[0] =
            # ENC_RING + i*frame (absolute read pointer) lands the copy
            # source (io_int[0] + r18) inside the planted PCM.
            ioadv = f"""    r5 = #{op.ENC_IO:#x}
    r6 = #{op.ENC_RING + i * op.ENC_FRAME_BYTES:#x}
    memw(r5+#0x0) = r6
    r7 = add(r6, #0x60000)
    memw(r5+#0x8) = r7
    memw(r5+#0x4) = r6
    memw(r5+#0x10) = r6
    r10 = r6
"""
        else:
            ioadv = f"""    r5 = #{op.ENC_IO:#x}
    r6 = memw(r5+#0x8)
    memw(r5+#0x0) = r6
    r7 = add(r6, #{op.ENC_FRAME_BYTES:#x})
    memw(r5+#0x8) = r7
    r10 = #{op.ENC_RING:#x}
    r10 = add(r10, r6)
"""
        b += restore + pre + f"""    r5 = #{op.WS_STATE:#x}
    r6 = #0x1
    memb(r5+#0x8) = r6
    r5 = #{op.ENC_IO:#x}
    r6 = memw(r5+#0x0)
    memw(r5+#0x4) = r6
""" + sqw_pre(i) + f"""    r0 = #{op.WS_STATE + 0x8E8:#x}
    r1 = #{op.ENC_IO:#x}
    r8 = #{0x3D8C:#x}
    callr r8
""" + sqw_store(i) + ioadv + (f"""    // C4_S24: 32-bit sample containers (S24 <<8) — the module
    // rejects 16-bit input ("aptX codec expects 24 or 32 bits per
    // sample"); 480 words per 0x780 slot = the real per-channel
    // 10 ms count. The pump's 8-byte src stride then reads the
    // stereo-interleaved L channel (the per-channel instance split,
    // session 5c).
    r11 = #0x0
    r6 = #0x0
pcm_q{i}:
    memw(r10+#0x0) = r6
    r6 = add(r6, #0x6100)
    r11 = add(r11, #0x1)
    r10 = add(r10, #0x4)
    p0 = cmp.gt(r11, #{op.ENC_FRAME_BYTES // 4 - 1:#x})
    if (!p0) jump pcm_q{i}
""" if os.environ.get("C4_S24") else f"""    r11 = #0x0
pcm_q{i}:
    r6 = mpyi(r11, #0x61)
    memh(r10+#0x0) = r6
    r11 = add(r11, #0x1)
    r10 = add(r10, #0x2)
    p0 = cmp.gt(r11, #{op.ENC_FRAME_BYTES // 2 - 1:#x})
    if (!p0) jump pcm_q{i}
""") + f"""    // re-arm framer[2] (one-shot flag consumed by the previous encode)
    r5 = #{op.WS_STATE + 0x3312:#x}
    r6 = #0x1
    memb(r5+#0x0) = r6
    // pre-encode BandW[0] read (R+0x170+i*4): settles whether the value
    // C08Run's p0 test sees was set before encode or inside it
    r4 = #{R + _PRE + i * 4:#x}
    r5 = #{C231C:#x}
    r6 = memw(r5)
    memw(r4+#0x0) = r6
""" + (f"""    // C4_SWAPDESC: swap desc[8]/desc[0xc] (bufA<->bufB) right before the
    // encode call, so C08Run's a340 type read hits the buffer RQS wrote
    // last (bufB, type 3) instead of the stale bufA (type 1). The vendor
    // swap block (C08Run a2e0-a2f0) is dead code (a298 jumps over it) and
    // AxComQr3 has no callers — driver-side swap tests the hypothesis.
    // NOTE: neutralized — C08Run a144/a14c rewrite desc[8]=r1/desc[0xc]=r0
    // from Process's args (Process passes desc[8]/desc[0xc] in order), so
    // the pointers rotate back inside the call.
    r5 = #0x38000
    r6 = memw(r5+#0x8)
    r7 = memw(r5+#0xc)
    memw(r5+#0x8) = r7
    memw(r5+#0xc) = r6
""" if os.environ.get("C4_SWAPDESC") else "") \
        + (f"""    // C4_TYPE3: inject type byte 3 at outA+0x207c (0x38040+0x207c =
    // 0x3a0bc) — the byte C08Run's a340/a344 tail copies into BandW[0].
    // Type 3 ∈ {3,8} (WPI mask 0x108) => band 0 INCLUDED => r1 != 0.
    // Tests the whole type->WPI->Huff chain with one injection.
    r5 = #0x3a0bc
    r6 = #0x3
    memb(r5+#0x0) = r6
""" if os.environ.get("C4_TYPE3") else "") + f"""    r0 = #{op.WS_STATE:#x}
    r1 = #{op.ENC_IO:#x}
    r2 = #{op.ENC_DESC:#x}
    r8 = #{op._ENCODE:#x}
    callr r8
    r4 = #{op.RESULT:#x}
    memw(r4+#0x0) = r0
    r5 = #{R:#x}
    r6 = memw(r4)
    memw(r5+#{0x40 + i * 0x30 + 0x24:#x}) = r6
    r4 = #{R + 0x38 + i * 4:#x}
    r5 = #{op.WS_STATE + 0x3310:#x}
    r6 = memub(r5+#0x2)
    memw(r4+#0x0) = r6
""" + fields_store(i * 0x30) + c5_store(0xC0 + i * 0x20) \
             + array_dump(_DUMPS + i * 0x80) + desc_dump(i) \
             + pump_store(i) + handle_store(i)
        if os.environ.get("C4_STAGES") and i == 0:
            b += stages_block()
        # C4_SEEDTEST: tooling validation — the driver itself performs the
        # known seed store (BandW[0] = 0xa) after frame 0. A BandW
        # watchpoint run MUST stop on this driver store; if it doesn't,
        # QEMU's Z2 is unreliable for this address and every "missed"
        # vendor seed store so far is a tooling artifact.
        if os.environ.get("C4_SEEDTEST") and i == 0:
            b += f"""    r5 = #{C231C:#x}
    r6 = #0xa
    memw(r5+#0x0) = r6
"""
    # C4_FLUSH: the io==0 encode call is the OUTPUT/flush path (block at
    # 0x404c: Begain -> Process loop -> BPA -> Wr2Pkt -> OnChunkComplete
    # -> WrPadding -> flag resets). The feed calls (io!=0) only convert /
    # compute N / run the compressor / build packets. Test whether a
    # trailing io=0 call emits packets (OUT/B.wp growth).
    if os.environ.get("C4_FLUSH"):
        b += f"""    r5 = #{op.ENC_DESC:#x}
    r6 = #{op.ENC_OUT:#x}
    memw(r5+#0x8) = r6
    r0 = #{op.WS_STATE:#x}
    r1 = #0x0
    r2 = #{op.ENC_DESC:#x}
    r8 = #{op._ENCODE:#x}
    callr r8
    r4 = #{R + 0x1C:#x}
    memw(r4+#0x0) = r0
"""
    b += f"""    r4 = #{R:#x}
    r6 = #0xdeadbeef
    memw(r4+#0x20) = r6
"""
    return b


def main():
    body = build_body()
    driver = op.build_driver(body)
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "d.s")
        oo = os.path.join(td, "d.o")
        open(sp, "w").write(driver)
        p = subprocess.run(
            [op._tool("llvm-mc"), "-triple=hexagon", "-filetype=obj",
             sp, "-o", oo], capture_output=True, text=True)
        if p.returncode != 0:
            print("ASSEMBLY FAILED:")
            print(p.stderr[-800:])
            return
    words = max(208, (_HANDLE + NFRAMES * 0x40 + 0x20) // 4)
    # extra capture regions: ENC_OUT (output buffer), ddesc (state+0x2b4c,
    # the framer output descriptor), data region head (0x473c0).
    n_out, n_dd, n_dat = 0x100, 8, 0x20
    n_st10, n_st32 = 2, 16
    res, trap = op.run_driver(
        SO, body,
        [(R, words), (op.ENC_OUT, n_out),
         (op.WS_STATE + 0x2B4C, n_dd), (0x473C0, n_dat),
         (op.WS_STATE + 0x10, n_st10),
         (op.WS_STATE + 0x32B0, n_st32),
         (op.ENC_DESC, 5), (op.WS_STATE + 0x38, 2),
         # data-flow verification regions (session 6 output-chain work):
         (0x38000, 32),               # r23 double-buffer scratch
         (CHEAD + 0x1B10, 16),        # band structures
         (CHEAD + 0x22D0, 16),        # chunk entries
         (op.WS_STATE + 0xC, 32),     # internal io struct (state+0xc)
         (C22F4, 8),                  # FT[0..7]
         (0x46AC8, 1),                # strategy flag [C+0x21e0]
         (0x46B50, 4),                # c2264/c2268/c226c/c2270
         (CHEAD + 0x10, 504),         # composer head C+0x10..0x800 (wide)
         (0x3A070, 32),               # RQS out region A (0x38040+0x2030)
         (0x3C7D0, 32),               # RQS out region B (0x3a7a0+0x2030)
         (0x3A6C8, 16),               # export-memcpy source ([r23+8]+0x2688)
         (0x38040, 16),               # secondary buffer ([r23+8])
         (CHEAD + 0x1B60, 64),        # band structures (0xd4 stride)
         (0x38000, 256),              # r23 buffer wide scan
         # round-12: the C08Run quantize-path state —
         (CHEAD + 0x231C, 12),        # TYPE words [C+0x231c..0x2348]
         (CHEAD + 0x22DC, 1),         # w22dc [C+0x22dc]
         (CHEAD + 0x21B4, 1),         # cnt_21b4 [C+0x21b4]
         (0x3A0B8, 18),               # bufA ws+0x2078 window (strategy
         (0x3C818, 18),               # bytes at +4: 0x207c+band)
         # round-15s: the replay boundary state —
         (CHEAD + 0x2264, 16),        # composer desc+handle+carry+sdesc
         (op.WS_STATE + 0x3310, 44),  # framer struct (gate..wp)
         # round-15w: comp[8] (the SRC code-matrix pointer: src =
         # C+0x10 + comp[8]*4) + the first code-matrix words.
         (CHEAD + 0x8, 2),            # comp[8], comp[0xc]
         # round-16b: the drive-state fields the threading harness's
         # PredInfoInputs/GriceWriteInputs consume but no prior region
         # covered — the symbol-index bytes at C+0x22c8 (the chunk
         # region starts 2 words late at 0x22d0) and the band-0 record
         # block at C+0x2344 (the 0xbc-byte vendor block; the type-word
         # region ends at 0x2348, one word into it).
         (CHEAD + 0x22C8, 4),         # symbol_bytes window 0x22c8..0x22d8
         (CHEAD + 0x2344, 48),        # band-0 record block 0x2344..0x2404
         ],
        sleep=float(os.environ.get("C4_SLEEP", "5.0")))
    out_w = res[words:words + n_out]
    dd_w = res[words + n_out:words + n_out + n_dd]
    dat_w = res[words + n_out + n_dd:words + n_out + n_dd + n_dat]
    st10_w = res[words + n_out + n_dd + n_dat:]
    st10 = st10_w[:n_st10]
    st32 = st10_w[n_st10:n_st10 + n_st32]
    desc_w = st10_w[n_st10 + n_st32:][:5]
    st38_w = st10_w[n_st10 + n_st32 + 5:][:7]
    base = n_st10 + n_st32 + 7
    buf_w = st10_w[base:base + 32]
    band_w = st10_w[base + 32:base + 48]
    chunk_w = st10_w[base + 48:base + 64]
    iio_w = st10_w[base + 64:base + 96]
    ft_w = st10_w[base + 96:base + 104]
    flag_w = st10_w[base + 104:base + 105]
    cnt_w = st10_w[base + 105:base + 109]
    ahead_w = st10_w[base + 109:base + 613]
    rqsa_w = st10_w[base + 613:base + 645]
    rqsB_w = st10_w[base + 645:base + 677]
    exp_w = st10_w[base + 677:base + 693]
    sec_w = st10_w[base + 693:base + 709]
    band2_w = st10_w[base + 709:base + 773]
    bufw_w = st10_w[base + 773:base + 1029]
    tyw_w = st10_w[base + 1029:base + 1041]
    w22dc_w = st10_w[base + 1041:base + 1042]
    c21b4_w = st10_w[base + 1042:base + 1043]
    sa_w = st10_w[base + 1043:base + 1061]
    sb_w = st10_w[base + 1061:base + 1079]
    chdr_w = st10_w[base + 1079:base + 1095]
    frm_w = st10_w[base + 1095:base + 1139]
    comp8_w = st10_w[base + 1139:base + 1141]
    symw_w = st10_w[base + 1141:base + 1145]
    recw_w = st10_w[base + 1145:base + 1193]
    names = ["afterInit", "afterCreate", "afterSetup", "afterDescInit",
             "afterEncode0", "afterEncode1"]
    # phase slots: 0x00,0x04,0x08,0x0c, then (if setbuf) 0x14=afterSetBuf,
    # frames at 0x40+i*0x30; canary 0x20
    print("phase composer[4]:")
    for idx, slot in ((0, 0x00), (1, 0x04), (2, 0x08), (3, 0x0C)):
        print(f"  {names[idx]:14s} = {res[slot // 4] & 0xffffffff:#x}")
    if os.environ.get("C4_SETBUF"):
        print(f"  afterSetBuf    = {res[0x14 // 4] & 0xffffffff:#x}")
    print(f"  canary         = {res[0x20 // 4] & 0xffffffff:#x}")
    if os.environ.get("C4_FLUSH"):
        print(f"  flush ret      = {res[0x1C // 4] & 0xffffffff:#x}")
    if os.environ.get("C4_NSEED"):
        print(f"  nseed proof    : state[0x29f8]={res[0x10 // 4] & 0xffffffff:#x}"
              f" state[0x29c8]={res[0x18 // 4] & 0xffffffff:#x}")
    for i in range(NFRAMES):
        print(f"  f{i}: pre-enc c4={res[(0x28 + i * 4) // 4] & 0xffffffff:#x}"
              f"  framer2(pre)={res[(0x30 + i * 4) // 4] & 0xff:#x}"
              f"  framer2(post)={res[(0x38 + i * 4) // 4] & 0xff:#x}"
              f"  BandW0(pre-enc)={res[(_PRE + i * 4) // 4] & 0xffffffff:#x}")
    fnames = ["c4", "FT", "A.wp", "data0", "OUT0", "B.wp",
              "ddesc4", "ddesc8", "st3c", "ret", "c2264", "c22a0"]
    for i in range(NFRAMES):
        base = (0x40 + i * 0x30) // 4
        w = res[base:base + 12]
        print(f" frame {i}: " + "  ".join(
            f"{fnames[j]}={w[j] & 0xffffffff:#x}" for j in range(12)))
    c5names = ["init", "create", "setup", "descinit"]
    if os.environ.get("C4_SETBUF"):
        c5names.append("setbuf")
    c5names += [f"frame{i}" for i in range(NFRAMES)]
    nph = 4 + (1 if os.environ.get("C4_SETBUF") else 0)
    for idx, nm in enumerate(c5names):
        off = (0x80 + idx * 0x20) if idx < nph \
            else (_C5F + (idx - nph) * 0x20)
        base = off // 4
        w = res[base:base + 5]
        print(f" c5[{nm:8s}]: c0={w[0] & 0xffffffff:#x} c4={w[1] & 0xffffffff:#x}"
              f" c8={w[2] & 0xffffffff:#x} cc={w[3] & 0xffffffff:#x}"
              f" c2a20={w[4] & 0xffffffff:#x}")
    for i in range(NFRAMES):
        base = (_DUMPS + i * 0x80) // 4
        w = res[base:base + 26]
        ft = " ".join(f"{v & 0xffffffff:x}" for v in w[0:10])
        bw = " ".join(f"{v & 0xffffffff:x}" for v in w[10:20])
        s8 = (w[25] & 0xff) if len(w) > 25 else -1
        print(f" dump f{i}: FT=[{ft}]")
        print(f"          BandW=[{bw}]")
        print(f"          flag={w[20] & 0xffffffff:#x} N={w[21] & 0xffffffff:#x}"
              f" toggle={w[22] & 0xffffffff:#x} c2a20={w[23] & 0xffffffff:#x}"
              f" s32c4={w[24] & 0xffffffff:#x} s8={s8:#x}")
    pbase0 = (_PRERQS) // 4
    pw = res[pbase0:pbase0 + 7]
    print(f" pre-rqs: outA_t={pw[0] & 0xff} outB_t={pw[1] & 0xff}"
          f" seqA={pw[2] & 0xffffffff:#x} seqB={pw[3] & 0xffffffff:#x}"
          f" sub={pw[4] & 0xffffffff:#x} mask={pw[5] & 0xff:#x}"
          f" bands={pw[6] & 0xffffffff:#x}")
    # round-12: the C08Run quantize-path state
    print(f" strat: mask[C+0x21e0]={flag_w[0] & 0xffffffff:#x}"
          f" w22dc={w22dc_w[0] & 0xffffffff:#x}"
          f" cnt21b4={c21b4_w[0] & 0xffffffff:#x}")
    print("  type words [C+0x231c..0x2344]: "
          + " ".join(f"{v & 0xffffffff:#x}" for v in tyw_w))

    def strat_bytes(w):
        # ws+0x207c+band lives at window offset +4 (0x3A0B8 base)
        out = []
        for band in range(10):
            byte_off = 4 + band
            out.append((w[byte_off // 4] >> (8 * (byte_off % 4))) & 0xFF)
        return out

    print("  stratA: " + " ".join(f"{b:#x}" for b in strat_bytes(sa_w)))
    print("  stratB: " + " ".join(f"{b:#x}" for b in strat_bytes(sb_w)))
    # round-15s: the replay boundary state (post-run) —
    print(" chdr C+2264 (desc/handle/carry/sdesc): "
          + " ".join(f"{w & 0xffffffff:08x}" for w in chdr_w))
    print(" framer 3310 (gate..wp): "
          + " ".join(f"{w & 0xffffffff:08x}" for w in frm_w[:20]))
    # round-15w: comp[8] → src = C+0x10 + comp[8]*4 (the code matrix)
    print(f" comp[8]={comp8_w[0] & 0xffffffff:#x} "
          f"comp[0xc]={comp8_w[1] & 0xffffffff:#x} "
          f"-> src=C+{0x10 + 4 * (comp8_w[0] & 0xffffffff):#x}")
    # round-16b: the drive-state block the threading harness feeds —
    # PredInfoInputs (m22d4/m22d8/w22dc/cnt_21b4/gates/strats/w2324/recs)
    # + GriceWriteInputs (symbol_bytes/table/len_width/k_bytes). All
    # from the post-run readback of the healthy knob set.
    # n_bands = composer[4] — frame 0's field block c4 (R+0x40); the
    # R+0x10 word is the C4_NSEED proof slot, not composer[4].
    print(f" drive: m22d4={chunk_w[1] & 0xffffffff:#x}"
          f" m22d8={chunk_w[2] & 0xffffffff:#x}"
          f" w22dc={w22dc_w[0] & 0xffffffff:#x}"
          f" cnt21b4={c21b4_w[0] & 0xffffffff:#x}"
          f" n_bands={res[0x10] & 0xffffffff:#x}")
    print(" drive: gates(0x22f4)="
          + " ".join(f"{v & 0xffffffff:x}" for v in ft_w[:4]))
    strat_c = [((tyw_w[k // 4] >> (8 * (k % 4))) & 0xFF) for k in range(12)]
    print(" drive: strats(0x231c b)="
          + " ".join(f"{b:#x}" for b in strat_c))
    print(f" drive: w2324[0]={tyw_w[2] & 0xffffffff:#x}"
          f" w2324[1]={tyw_w[3] & 0xffffffff:#x}")
    print(" drive: sym(0x22c8)="
          + " ".join(f"{v & 0xffffffff:08x}" for v in symw_w))
    # handle[0xc]/[0xd..] = len_width + k bytes: handle base comp+0x2280
    # → chdr_w[10] (0x228c): byte0 = len_width, bytes1.. = k_bytes.
    lw = chdr_w[10] & 0xFF
    kb = [(chdr_w[10 + k // 4] >> (8 * ((4 + k) % 4))) & 0xFF for k in range(4)]
    print(f" drive: len_width={lw:#x} k_bytes="
          + " ".join(f"{b:#x}" for b in kb))
    for i in range(NFRAMES):
        base = (_SQW + i * 0x40) // 4
        s = res[base:base + 16]
        pbase = (_PUMP + i * 0x80) // 4
        w = res[pbase:pbase + 26]
        dest = " ".join(f"{v & 0xffffffff:08x}" for v in w[6:14])
        print(f" sqw f{i} PRE : mode={s[0] & 0xff:#x}"
              f" budget={s[1] & 0xffffffff:#x}")
        print(f"        POST : mode={s[2] & 0xff:#x}"
              f" budget={s[3] & 0xffffffff:#x}"
              f" N={s[4] & 0xffffffff:#x} mask={s[5] & 0xffffffff:#x}")
        print(f"        io   : 0={s[6] & 0xffffffff:#x}"
              f" 4={s[7] & 0xffffffff:#x} 8={s[8] & 0xffffffff:#x}"
              f" 18={s[9] & 0xffffffff:#x}")
        print(f"        st   : 10={s[10] & 0xffffffff:#x}"
              f" 14={s[11] & 0xffffffff:#x} 24={s[12] & 0xffffffff:#x}"
              f" 3c={s[13] & 0xffffffff:#x}")
        print(f" pump f{i}: mode={w[0] & 0xff:#x}"
              f" iio4={w[1] & 0xffffffff:#x} iio8={w[2] & 0xffffffff:#x}"
              f" step={w[3] & 0xffffffff:#x}"
              f" pend={w[4] & 0xffffffff:#x} cap={w[5] & 0xffffffff:#x}"
              f" budget={w[14] & 0xffffffff:#x} crumb={w[15] & 0xff:#x}")
        print(f"          dest60: {dest}")
        print(f" flow f{i}: n32b4={w[16] & 0xffffffff:#x}"
              f" s32dc={w[17] & 0xffffffff:#x}"
              f" st54={w[18] & 0xffffffff:#x} st50={w[19] & 0xffffffff:#x}"
              f" st4c={w[20] & 0xffffffff:#x}"
              f" st24={w[21] & 0xffffffff:#x} st2c={w[22] & 0xff:#x}"
              f" desc8={w[24] & 0xffffffff:#x}"
              f" descC={w[25] & 0xffffffff:#x}")
        # round-16c: the composer-handle block — frame 0's post-state
        # is frame 1's drive INPUT (the 16b residual seed).
        hbase = (_HANDLE + i * 0x40) // 4
        h = res[hbase:hbase + 16]
        hn = ["w0", "bitoff", "acc", "bitpos", "read", "write",
              "spare", "d0", "d1", "d2", "d3"]
        print(f" handle f{i}: " + " ".join(
            f"{hn[j]}={h[j] & 0xffffffff:#x}" for j in range(11)))
        acc_lo, acc_hi = h[11] & 0xffffffff, h[12] & 0xffffffff
        sc_lo, sc_hi = h[13] & 0xffffffff, h[14] & 0xffffffff
        print(f"          acc2a10={acc_hi:08x}{acc_lo:08x}"
              f" smp2a18={sc_hi:08x}{sc_lo:08x}")
    if os.environ.get("C4_STAGES"):
        base = (_PRE + 0x80) // 4
        w = res[base:base + 13]
        print(f" stages: base BandW0={w[0] & 0xffffffff:#x}"
              f" FT0={w[1] & 0xffffffff:#x}"
              f" mode={w[2] & 0xff:#x} s35={w[3] & 0xff:#x}")
        print(f"         BPA: BandW0={w[4] & 0xffffffff:#x}"
              f" FT0={w[5] & 0xffffffff:#x}"
              f" c4={w[6] & 0xffffffff:#x}")
        print(f"         MM: BandW0={w[8] & 0xffffffff:#x}"
              f" BandW1={w[9] & 0xffffffff:#x}"
              f" FT0={w[10] & 0xffffffff:#x}"
              f" FT9={w[11] & 0xffffffff:#x}"
              f" c4={w[12] & 0xffffffff:#x}")
    print(f" OUT: " + " ".join(f"{w & 0xffffffff:08x}" for w in out_w[:48]))
    print(f" ddesc: " + " ".join(f"{w & 0xffffffff:08x}" for w in dd_w))
    print(f" data: " + " ".join(f"{w & 0xffffffff:08x}" for w in dat_w[:8]))
    print(f" st10: [0x10]={st10[0] & 0xffffffff:#x}"
          f" [0x14]={st10[1] & 0xffffffff:#x}")
    print(" st32 (0x32b0..0x32ec): " + " ".join(
        f"{w & 0xffffffff:08x}" for w in st32))
    print(" desc after: " + " ".join(f"{w & 0xffffffff:08x}"
                                     for w in desc_w))
    for i in range(NFRAMES):
        base = (_PRE + 0x40 + i * 0x20) // 4
        w = res[base:base + 5]
        print(f" desc f{i}: " + " ".join(f"{x & 0xffffffff:08x}"
                                         for x in w))
    print(f" st38/3c: {st38_w[0] & 0xffffffff:#x} "
          f"{st38_w[1] & 0xffffffff:#x}")
    print(" buf38 (r23): " + " ".join(f"{w & 0xffffffff:08x}"
                                      for w in buf_w[:8]))
    print(" bands C+1b10: " + " ".join(f"{w & 0xffffffff:08x}"
                                       for w in band_w))
    print(" chunks C+22d0: " + " ".join(f"{w & 0xffffffff:08x}"
                                        for w in chunk_w))
    print(" iio state+c: " + " ".join(f"{w & 0xffffffff:08x}"
                                      for w in iio_w[:16]))
    print(" FT: " + " ".join(f"{w & 0xffffffff:08x}" for w in ft_w))
    cnt_s = " ".join(f"{w & 0xffffffff:08x}" for w in cnt_w)
    print(f" flag[21e0]={flag_w[0] & 0xffffffff:#x}"
          f" cnt(c2264..70)={cnt_s}")

    def nz(name, ws, base_off=0):
        idxs = [i for i, w in enumerate(ws) if w & 0xffffffff]
        items = " ".join(f"+{base_off + 4 * i:#x}={ws[i] & 0xffffffff:08x}"
                         for i in idxs[:12])
        print(f" {name}: nonzero={len(idxs)}/{len(ws)} {items}")

    nz("ahead C+0x10", ahead_w, 0x10)
    nz("drive rec 0x2344", recw_w, 0x2344)
    nz("rqs outA 3a070", rqsa_w, 0x2030)
    nz("rqs outB 3c7d0", rqsB_w, 0x2030)
    nz("export src 3a6c8", exp_w, 0x2688)
    nz("sec buf 38040", sec_w, 0x40)
    nz("bands C+1b60", band2_w, 0x1B60)
    nz("buf 0x38000 wide", bufw_w, 0)
    print("trap:", hex(trap))


if __name__ == "__main__":
    main()
