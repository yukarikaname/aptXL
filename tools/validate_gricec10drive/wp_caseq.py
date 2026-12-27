#!/usr/bin/env python3
"""wp_caseq — Z2 write watchpoint on [C+0x231c] (0x1a31c) during the
caseQ run; bisects the round-13 Process-route gate anomaly.

QEMU's watchpoint rollback semantics: the stop pc is the first
instruction AFTER the committing store (store−4/−8), so each stop's pc
brackets the writer; the in_asm log tail carries the translating TB.

Env: WP_MODE=process|direct (default process), WP_STOPS, WP_DEADLINE.
Usage: wp_caseq.py <libaptXAdaptiveEnc3.so>
"""
import os
import socket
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
MODE = os.environ.get("WP_MODE", "process")
WATCH = 0x1A31C  # C+0x231c, C = 0x18000
MAX_STOPS = int(os.environ.get("WP_STOPS", "16"))
DEADLINE = time.time() + float(os.environ.get("WP_DEADLINE", "100"))
INASM = os.path.join(".scratch", f"inasm_caseq_{MODE}.log")


def cksum(data):
    return f"{sum(data) & 0xff:02x}".encode()


def pkt(payload):
    return b"$" + payload + b"#" + cksum(payload)


def rd_ack(s, timeout=10.0):
    s.settimeout(timeout)
    buf = b""
    while not buf.endswith(b"#") or len(buf) < 3:
        chunk = s.recv(1)
        if not chunk:
            break
        buf += chunk
        if buf.startswith(b"$"):
            h = buf.rfind(b"#")
            if h >= 0 and len(buf) == h + 3:
                break
    return buf


def main():
    if MODE == "direct":
        os.environ["Q_DIRECT"] = "1"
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
        if os.path.exists(INASM):
            os.remove(INASM)
        proc = subprocess.Popen(
            [op.QEMU, "-machine", "virt",
             "-device", f"loader,file={ip},addr=0x0",
             "-display", "none", "-S", "-s",
             "-d", "in_asm", "-D", INASM],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        try:
            s = socket.create_connection(("127.0.0.1", 1234), timeout=5)
            z = pkt(f"Z2,{WATCH:x},4".encode())
            s.sendall(z)
            r = rd_ack(s, 5)
            print("Z2 reply:", r[:40], "(empty = unsupported)")
            if r[:1] in (b"", b"-"):
                print("watchpoint rejected — aborting")
                return

            def hard_abort(why):
                print(f"GUARD: {why} — killing QEMU")
                try:
                    proc.kill()
                except Exception:
                    pass
                sys.stdout.flush()
                os._exit(3)

            def recv_pkt(timeout=30):
                t0 = time.time()
                buf = b""
                while time.time() - t0 < timeout and \
                        time.time() < DEADLINE:
                    try:
                        s.settimeout(max(0.5, timeout - (time.time() - t0)))
                        chunk = s.recv(65536)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > (1 << 22):
                        hard_abort(f"recv buffer >4MB ({len(buf)})")
                    i = buf.find(b"$")
                    if i >= 0:
                        h = buf.find(b"#", i)
                        if h >= 0 and len(buf) >= h + 3:
                            return buf[i:h + 3]
                if time.time() >= DEADLINE:
                    hard_abort("wall-clock deadline")
                return buf

            def bswap32(v):
                return (((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
                        ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF))

            def memread(addr, length):
                s.sendall(pkt(f"m{addr:x},{length:x}".encode()))
                r = recv_pkt(10)
                try:
                    body = r[1:r.rfind(b"#")]
                    if b"," in body:
                        bs = [int(x, 16) for x in body.split(b",") if x]
                    else:
                        bs = list(bytes.fromhex(body.decode()))
                except (ValueError, IndexError):
                    return None
                return [bs[i] | bs[i + 1] << 8 | bs[i + 2] << 16 |
                        bs[i + 3] << 24 for i in range(0, len(bs) - 3, 4)]

            stops = 0
            for i in range(MAX_STOPS + 4):
                if time.time() >= DEADLINE:
                    hard_abort("main-loop deadline")
                s.sendall(pkt(b"c"))
                reply = recv_pkt()
                if not reply:
                    print("no stop — watchpoint never fired")
                    break
                s.sendall(pkt(b"g"))
                g_ = recv_pkt(10)
                idx = g_.rfind(b"$")
                end = g_.find(b"#", idx)
                payload = g_[idx + 1:end] if idx >= 0 and end > idx else b""
                try:
                    hexs = payload.decode()
                except UnicodeDecodeError:
                    hexs = ""
                raw = [int(hexs[j:j + 8], 16) for j in range(0,
                       len(hexs) - 7, 8)] if hexs else []
                w = [bswap32(x) for x in raw]
                stops += 1
                pc = w[41] if len(w) > 41 else 0
                def rr(n):
                    return w[n] if len(w) > n else 0
                r29 = rr(29)
                cur = memread(WATCH, 4)
                v = (cur[0] & 0xFFFFFFFF) if cur else None
                print(f"stop #{stops}: pc={pc:#07x} r0={rr(0):#x} "
                      f"r1={rr(1):#x} r16={rr(16):#x} r19={rr(19):#x} "
                      f"r21={rr(21):#x} r29={r29:#x} "
                      f"watch={[hex(v) if v is not None else None]}")
                # stack slots r29+0x10..0x30 (the preamble's stack area)
                if r29:
                    st = memread(r29 + 0x10, 0x20)
                    if st:
                        print("   stack+0x10: " + " ".join(
                            f"{x & 0xFFFFFFFF:08x}" for x in st))
                sys.stdout.flush()
                if stops >= MAX_STOPS:
                    break
            print(f"total stops: {stops}; in_asm log: {INASM}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
