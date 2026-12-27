#!/usr/bin/env python3
"""trace_caseq — full -d in_asm,exec trace of the caseQ run (no
watchpoint; the Z2 catcher sticks at the first stop and truncates the
log). Runs to the driver spin, then kills QEMU. Greps nothing — dumps
the whole log to .scratch/trace_caseq_<mode>.log.

Env: Q_DIRECT=1 for the direct C08Run call. WP_DEADLINE bounds the run.
Usage: trace_caseq.py <libaptXAdaptiveEnc3.so>
"""
import os
import subprocess
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(_HERE, "..", "qemu-oracle"))

import oracle_probe as op  # noqa: E402
import gricec10drive_probe as g  # noqa: E402

SO = sys.argv[1] if len(sys.argv) > 1 else ""
MODE = "direct" if os.environ.get("Q_DIRECT") else "process"
LOG = os.path.join(".scratch", f"trace_caseq_{MODE}.log")
DEADLINE = float(os.environ.get("WP_DEADLINE", "60"))


def main():
    body = g.build_quant_body()
    image = op.build_image(SO)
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
        os.makedirs(".scratch", exist_ok=True)
        if os.path.exists(LOG):
            os.remove(LOG)
        proc = subprocess.Popen(
            [op.QEMU, "-machine", "virt",
             "-device", f"loader,file={ip},addr=0x0",
             "-display", "none",
             "-d", "nochain,cpu", "-D", LOG],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.time()
        try:
            while time.time() - t0 < DEADLINE:
                time.sleep(0.5)
                if proc.poll() is not None:
                    break
                # the driver ends in an infinite spin; give it a fixed
                # window then kill.
                if time.time() - t0 > 12:
                    break
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    n = sum(1 for _ in open(LOG)) if os.path.exists(LOG) else 0
    print(f"trace: {LOG} ({n} lines, mode={MODE})")


if __name__ == "__main__":
    main()