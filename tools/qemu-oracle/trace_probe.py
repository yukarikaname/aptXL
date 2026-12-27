#!/usr/bin/env python3
"""TB-trace runner for the c4_probe contract (framer2 plant + SetBuf).

Runs c4_probe.build_body() (2 frames; frame 1 is expected to hang), lets
QEMU run for TRACE_SLEEP seconds, terminates, then analyzes the cpu log:
total TB dumps, a PC histogram over the tail, and the last dumps'
register state — i.e. exactly where the hang lives.

Log goes to .scratch/hextrace_probe.log (persistent; /tmp got wiped by a
server restart once already).
"""
import collections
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
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("C4_RESTORE", "1")
os.environ.setdefault("C4_SETBUF", "1")
import c4_probe  # noqa: E402  (needs the env knobs set above)

SO = c4_probe.SO
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
LOG = os.path.join(ROOT, ".scratch", "hextrace_probe.log")


def main():
    image = op.build_image(SO)
    body = c4_probe.build_body()
    driver = op.build_driver(body)
    with tempfile.TemporaryDirectory() as td:
        sp, oo, dp = (os.path.join(td, x) for x in ("d.s", "d.o", "d.bin"))
        open(sp, "w").write(driver)
        op.sh([op._tool("llvm-mc"), "-triple=hexagon", "-filetype=obj",
               sp, "-o", oo])
        op.sh([op._tool("llvm-objcopy"), "-O", "binary", oo, dp])
        flat = op.merge_image_driver(image, dp)
        ip = os.path.join(td, "i.bin")
        open(ip, "wb").write(flat)
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        if os.path.exists(LOG):
            os.remove(LOG)
        dbg = os.environ.get("TRACE_DBG", "nochain,cpu")
        p = subprocess.Popen(
            [op.QEMU, "-machine", "virt",
             "-device", f"loader,file={ip},addr=0x0",
             "-display", "none", "-d", dbg, "-D", LOG],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(float(os.environ.get("TRACE_SLEEP", "5.0")))
        p.terminate()
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
    size = os.path.getsize(LOG) / 1e6
    print(f"log size: {size:.1f} MB")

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

    # tail histogram: where is it spinning?
    tail = recs[-2000:]
    hist = collections.Counter(pc for pc, _ in tail)
    print("--- tail-2000 PC histogram (top 12) ---")
    for pc, n in hist.most_common(12):
        print(f"  pc={pc:#07x}: {n}")

    # last 8 dumps in full-ish detail
    print("--- last 8 TB dumps ---")
    for pc, regs in recs[-8:]:
        nz = " ".join(
            f"{k}={v:#x}" for k, v in sorted(regs.items())
            if v and (k.startswith("r") or k.startswith("p"))
            and k in ("r0", "r1", "r2", "r3", "r16", "r17", "r18", "r19",
                      "r20", "r21", "r22", "r23", "r24", "r25", "r26",
                      "r27", "r29", "r31", "lc0", "sa0"))
        print(f"  pc={pc:#07x} {nz}")


if __name__ == "__main__":
    main()
