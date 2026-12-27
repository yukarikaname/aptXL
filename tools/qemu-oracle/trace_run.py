#!/usr/bin/env python3
"""Instruction-level trace runner: -d nochain,cpu over a 1-frame encode.

Parses the QEMU cpu log into (pc, regs) tuples and prints every TB entry
whose pc falls in a watch range, plus a post-run summary.
"""
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import time

sys.argv = ["x", "encode"]
spec = importlib.util.spec_from_file_location(
    "op", "tools/qemu-oracle/oracle_probe.py")
op = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)

# Path to the user-supplied libaptXAdaptiveEnc3.so (never committed).
SO = os.environ.get("APTX3_SO", "libaptXAdaptiveEnc3.so")
# QEMU trace log — respects $TMPDIR (override with HEXTRACE_LOG); kept
# outside the per-run TemporaryDirectory since it is parsed after the run.
LOG = os.environ.get("HEXTRACE_LOG",
                     os.path.join(tempfile.gettempdir(), "hextrace.log"))

# watch ranges (vendor .text): Begain, BuildExtPkt, Wr2Pkt, encode-core,
# compressor entries, DSP loop
WATCH = [(0x6F30, 0x7260, "Begain"),
         (0x6AA0, 0x6C00, "BuildExtPkt"),
         (0x6CEC, 0x6DF4, "Wr2Pkt"),
         (0x3F38, 0x4700, "encode"),
         (0xC734, 0xC740, "ComprRun"),
         (0xC1E0, 0xC1E8, "ComprProc"),
         (0xB210, 0xB218, "GRiceWr"),
         (0xD200, 0xD208, "ConvData")]


def one_frame_exp_body():
    """Experimental contract, ONE frame (+ flush if EXP_FLUSH), no SetBuf."""
    import exp_snap
    with_flush = os.environ.get("EXP_FLUSH") == "1"
    body = exp_snap.exp_body(with_flush=with_flush)
    # truncate after frame 0's snapshot (+ flush block): keep everything
    # up to the frame-1 comment, then finish with the canary.
    until = os.environ.get("EXP_UNTIL", "1")
    marker = f"    // --- frame {until}:"
    if marker in body:
        body = body.split(marker)[0]
    body += f"""    r4 = #{op.RESULT:#x}
    r6 = #0xdeadbeef
    memw(r4+#0x10) = r6
"""
    # rets: frame 0 stored at RESULT+0 already
    return body


def main():
    image = op.build_image(SO)
    driver = op.build_driver(one_frame_exp_body())
    with tempfile.TemporaryDirectory() as td:
        sp, oo, dp = (os.path.join(td, x) for x in ("d.s", "d.o", "d.bin"))
        open(sp, "w").write(driver)
        op.sh([op._tool("llvm-mc"), "-triple=hexagon", "-filetype=obj",
               sp, "-o", oo])
        op.sh([op._tool("llvm-objcopy"), "-O", "binary", oo, dp])
        flat = op.merge_image_driver(image, dp)
        ip = os.path.join(td, "i.bin")
        open(ip, "wb").write(flat)
        if os.path.exists(LOG):
            os.remove(LOG)
        dbg = os.environ.get("TRACE_DBG", "nochain,cpu")
        p = subprocess.Popen(
            [op.QEMU, "-machine", "virt",
             "-device", f"loader,file={ip},addr=0x0",
             "-display", "none", "-d", dbg, "-D", LOG],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(float(os.environ.get("TRACE_SLEEP", "6.0")))
        p.terminate()
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
    print(f"log size: {os.path.getsize(LOG) / 1e6:.1f} MB")
    # parse dumps
    pat_pc = re.compile(r"^  pc = (0x[0-9a-f]+)", re.M)
    pat_reg = re.compile(r"^  (r\d+|p\d_\d+) = (0x[0-9a-f]+)", re.M)
    with open(LOG, errors="replace") as f:
        content = f.read()
    dumps = content.split("General Purpose Registers = {")[1:]
    print(f"TB dumps: {len(dumps)}")
    recs = []
    for d in dumps:
        m = pat_pc.search(d)
        if not m:
            continue
        pc = int(m.group(1), 16)
        regs = {k: int(v, 16) for k, v in pat_reg.findall(d)}
        recs.append((pc, regs))
    # watch-range entries
    hits = 0
    for i, (pc, regs) in enumerate(recs):
        for lo, hi, name in WATCH:
            if lo <= pc < hi:
                hits += 1
                if hits <= 400:
                    interesting = {k: regs.get(k, 0) for k in
                                   ("r0", "r1", "r2", "r3", "r16", "r17",
                                    "r18", "r19", "r20", "r21", "r22",
                                    "r23", "r24", "r25", "r26", "r27")}
                    nz = " ".join(f"{k}={v:#x}" for k, v in
                                  sorted(interesting.items()) if v)
                    print(f"[{i:7d}] {name:11s} pc={pc:#07x} {nz}")
                break
    print(f"watch-range TB entries: {hits}")


if __name__ == "__main__":
    main()
