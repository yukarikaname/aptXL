#!/usr/bin/env python3
"""step_caseq — gdbstub single-step through the caseQ run; log pc +
selected registers for every step inside C08Run (0x9fc0..0xa500).
Settles the gate-anomaly question with REAL values: what R2 the gate
load (a120) returns, what r29+0x20 holds at a114, whether R20 was
loaded at a020 (first-call jump direction).

Env: Q_DIRECT=1 for the direct call; STEP_DEADLINE bounds the run.
Usage: step_caseq.py <libaptXAdaptiveEnc3.so>
"""
import os
import socket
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
DEADLINE = time.time() + float(os.environ.get("STEP_DEADLINE", "120"))
C08_LO, C08_HI = 0x9FC0, 0xA500


def cksum(data):
    return f"{sum(data) & 0xff:02x}".encode()


def pkt(payload):
    return b"$" + payload + b"#" + cksum(payload)


def rd_ack(s, timeout=15.0):
    s.settimeout(timeout)
    buf = b""
    while not buf.endswith(b"#") or len(buf) < 3:
        chunk = s.recv(1)
        if not chunk:
            break
        buf += chunk
    return buf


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
        proc = op_start = None
        import subprocess
        proc = subprocess.Popen(
            [op.QEMU, "-machine", "virt",
             "-device", f"loader,file={ip},addr=0x0",
             "-display", "none", "-S", "-s"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        try:
            s = socket.create_connection(("127.0.0.1", 1234), timeout=5)

            def recv_pkt(timeout=15):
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
                return buf

            def bswap32(v):
                return (((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
                        ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF))

            def get_regs():
                s.sendall(pkt(b"g"))
                r = recv_pkt(10)
                idx = r.rfind(b"$")
                end = r.find(b"#", idx)
                payload = r[idx + 1:end] if idx >= 0 and end > idx else b""
                try:
                    hexs = payload.decode()
                except UnicodeDecodeError:
                    return []
                raw = [int(hexs[j:j + 8], 16) for j in range(0,
                       len(hexs) - 7, 8)] if hexs else []
                return [bswap32(x) for x in raw]

            def memread(addr, length):
                s.sendall(pkt(f"m{addr:x},{length:x}".encode()))
                r = recv_pkt(10)
                try:
                    body = r[1:r.rfind(b"#")]
                    bs = list(bytes.fromhex(body.decode()))
                except (ValueError, IndexError):
                    return None
                return [bs[i] | bs[i + 1] << 8 | bs[i + 2] << 16 |
                        bs[i + 3] << 24 for i in range(0, len(bs) - 3, 4)]

            # first 'g' to establish the byte order (PC should point at
            # the reset vector / driver start after ?g).
            w = get_regs()
            pc0 = w[41] if len(w) > 41 else 0
            print(f"mode={MODE} initial pc={pc0:#x} regs={len(w)}")
            steps = 0
            logged = 0
            in_c08 = False
            entries = 0
            TRACE_LO, TRACE_HI = (0xC1E0, 0xC740) if MODE != "direct" \
                else (C08_LO, C08_HI)
            last22f4 = None
            while steps < 200000 and time.time() < DEADLINE:
                s.sendall(pkt(b"s"))
                r = recv_pkt(10)
                if not r:
                    print("no ack — stopping")
                    break
                steps += 1
                w = get_regs()
                if len(w) < 42:
                    continue
                pc = w[41]
                # watch [C+0x22f4] / [C+0x231c] through Process+C08Run
                if TRACE_LO <= pc < TRACE_HI:
                    m = memread(0x1A2F4, 8)
                    if m:
                        cur = (m[0] & 0xFFFFFFFF, m[1] & 0xFFFFFFFF)
                        if cur != last22f4:
                            print(f"  MEM pc={pc:#07x} [C+0x22f4]="
                                  f"{cur[0]:#x} [C+0x231c]={cur[1]:#x}")
                            sys.stdout.flush()
                            last22f4 = cur
                if C08_LO <= pc < C08_HI:
                    in_c08 = True
                    def rr(n):
                        return w[n] if len(w) > n else 0
                    st = ""
                    if pc == 0x9FC0:
                        print(f"  == C08Run ENTRY lr={rr(31):#x} "
                              f"r0={rr(0):#x}")
                        sys.stdout.flush()
                    elif pc == 0xA128:
                        print(f"  == GATE r2={rr(2):#x} (FT[band] load)")
                        sys.stdout.flush()
                    elif pc == 0xA138:
                        print(f"  == memset call r0={rr(0):#x} "
                              f"r1={rr(1):#x} r2={rr(2):#x}")
                        sys.stdout.flush()
                    elif pc == 0xA460:
                        print(f"  == epilogue consumed+= r2={rr(2):#x}")
                        sys.stdout.flush()
                    if pc in (0xa000, 0xa014, 0xa01c, 0xa020, 0xa0a0,
                              0xa0a4, 0xa0b4, 0xa0c8, 0xa0cc, 0xa0f8,
                              0xa104, 0xa108, 0xa10c, 0xa110, 0xa114,
                              0xa118, 0xa11c, 0xa120, 0xa124, 0xa128,
                              0xa12c):
                        st = (f" r2={rr(2):#x} r16={rr(16):#x} "
                              f"r18={rr(18):#x} r19={rr(19):#x} "
                              f"r20={rr(20):#x} r21={rr(21):#x} "
                              f"r23={rr(23):#x} r29={rr(29):#x}")
                        if rr(29) and 0x2f000 < rr(29) < 0x31000:
                            m = memread(rr(29) + 0x10, 0x20)
                            if m:
                                st += " st=" + ",".join(
                                    f"{x & 0xFFFFFFFF:x}" for x in m)
                    if logged < 400:
                        print(f"  pc={pc:#07x}{st}")
                        logged += 1
                    sys.stdout.flush()
                elif pc == 0xC534:
                    print(f"  == callr dispatch r2={rr0(w, 2):#x} "
                          f"r0={rr0(w, 0):#x}")
                    sys.stdout.flush()
                elif in_c08 and entries >= 3 and pc < C08_LO:
                    break  # done: three C08Run entries logged
            print(f"steps={steps} logged={logged}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()