#!/usr/bin/env python3
"""Round 16w: Z1 breakpoint at GRiceWrite entry (0xb210) — read the ACTUAL
arg1 (r1) and its bytes.

16u proved the first GW symbol encodes value 16 with Rice order k=1
(writes (1,9)+(0,2)), but handleA[0xd]=0 (16s) and workbuf[0xd]=0 (16t) —
so the k source (byte[arg1+0xd], arg1 = GRiceWrite's r1) must live
elsewhere: hypothesis = r17 was clobbered by a callee between 0xb3e8 and
0xb494, or arg1 points at the EntropySearch result buffer. This probe
stops at GRiceWrite entry and dumps r0/r1 + memory at both.

If Z1 (software breakpoint) is unsupported by the QEMU hexagon gdbstub,
the reply will show "-" and we fall back.

Usage:  gwentry_probe.py <libaptXAdaptiveEnc3.so>
Env:    LLVM_BIN, QEMU_HEXAGON, WP_DEADLINE (default 120s)
"""
import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import time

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

GW_ENTRY = 0xB210  # AxEntropyComposerGRiceWrite


def cksum(data):
    return f"{sum(data) & 0xff:02x}".encode()


def pkt(payload):
    return b"$" + payload + b"#" + cksum(payload)


def main():
    image = op.build_image(SO)
    driver = op.build_driver(body)
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "d.s")
        oo = os.path.join(td, "d.o")
        dp = os.path.join(td, "d.bin")
        ip = os.path.join(td, "i.bin")
        open(sp, "w").write(driver)
        op.sh([op._tool("llvm-mc"), "-triple=hexagon", "-filetype=obj",
               sp, "-o", oo])
        op.sh([op._tool("llvm-objcopy"), "-O", "binary", oo, dp])
        flat = op.merge_image_driver(image, dp)
        open(ip, "wb").write(flat)
        proc = subprocess.Popen(
            [op.QEMU, "-machine", "virt",
             "-device", f"loader,file={ip},addr=0x0",
             "-display", "none", "-S", "-s"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        try:
            s = socket.create_connection(("127.0.0.1", 1234), timeout=5)
            DEADLINE = time.time() + float(os.environ.get("WP_DEADLINE", "120"))

            def recv_pkt(timeout=30):
                t0 = time.time()
                buf = b""
                while time.time() - t0 < timeout and time.time() < DEADLINE:
                    try:
                        s.settimeout(max(0.5, timeout - (time.time() - t0)))
                        chunk = s.recv(65536)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > (1 << 22):
                        print("GUARD: recv >4MB")
                        os._exit(3)
                    i = buf.find(b"$")
                    if i >= 0:
                        h = buf.find(b"#", i)
                        if h >= 0 and len(buf) >= h + 3:
                            return buf[i:h + 3]
                print("GUARD: deadline")
                os._exit(3)

            def bswap32(v):
                return (((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
                        ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF))

            def memread(addr, length):
                s.sendall(pkt(f"m{addr:x},{length:x}".encode()))
                r = recv_pkt(10)
                try:
                    body_ = r[1:r.rfind(b"#")]
                    if b"," in body_:
                        bs = [int(x, 16) for x in body_.split(b",") if x]
                    else:
                        bs = list(bytes.fromhex(body_.decode()))
                except (ValueError, IndexError):
                    return None
                return bs

            # Z1 software breakpoint at GRiceWrite entry.
            s.sendall(pkt(f"Z1,{GW_ENTRY:x},2".encode()))
            r = recv_pkt(5)
            print(f"Z1 reply at {GW_ENTRY:#x}: {r[:24]!r}")
            if r[:1] in (b"", b"-"):
                print("Z1 rejected — gdbstub has no software breakpoints")
                s.close()
                return
            s.sendall(pkt(b"c"))
            reply = recv_pkt(60)
            print(f"continue reply: {reply[:24]!r}")
            if not reply or reply[:1] == b"-":
                print("no stop at the breakpoint")
                s.close()
                return
            s.sendall(pkt(b"g"))
            g = recv_pkt(10)
            idx = g.rfind(b"$")
            end = g.find(b"#", idx)
            payload = g[idx + 1:end]
            hexs = payload.decode(errors="replace")
            raw = [int(hexs[j:j + 8], 16) for j in range(0, len(hexs) - 7, 8)]
            w = [bswap32(x) for x in raw]
            print(f"g pack words: {len(w)}")
            for i, x in enumerate(w):
                if x & 0xFFFFFFFF:
                    print(f"  w[{i:2d}] = {x & 0xFFFFFFFF:#010x}")
            r0 = w[0] & 0xFFFFFFFF
            r1 = w[1] & 0xFFFFFFFF
            pc = w[41] & 0xFFFFFFFF if len(w) > 41 else 0
            print(f"\npc={pc:#x} r0(composer?)={r0:#x} r1(arg1?)={r1:#x}")
            for name, addr in (("r0", r0), ("r1", r1)):
                if 0x10000 <= addr < 0x40000:
                    m = memread(addr, 32)
                    if m:
                        print(f"{name}[+0..0x20] = " +
                              " ".join(f"{b:02x}" for b in m))
                        print(f"{name}[0xc]={m[0xc]:#04x} {name}[0xd]={m[0xd]:#04x}")
            # also dump the fixture regions for cross-reference
            for name, addr in (("workbuf", gv.WORKBUF),
                               ("handleA", gv.COMPOSER + gv.OFF_HANDLE_A)):
                m = memread(addr, 32)
                if m:
                    print(f"{name}[+0..0x20] = " +
                          " ".join(f"{b:02x}" for b in m))
            s.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
