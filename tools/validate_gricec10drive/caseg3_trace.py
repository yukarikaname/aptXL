#!/usr/bin/env python3
"""Round 16s: gdbstub Z2 trace of the caseG3 handle bitpos word.

Runs the caseG3 validator fixture (the vendor's GRice_C10 on the true
drive#10 seed) under QEMU with the gdbstub, sets a Z2 write watchpoint
on the handle's bitpos word (COMPOSER+OFF_HANDLE_A+0xc = 0x1A28C — the
4-byte watch also covers handle[0xd], the GRiceWrite r19/k source), and
logs the vendor's (pc, bitpos, handle[0xd], acc, write) at every stop.

This settles the 16l-vs-seq contradiction: the vendor's GW-entry
bitpos (0 inferred from len=1, vs the mirror/seq's 3) and the
handle[0xd]/r19 value at GW time — data no raw-write probe can give.

Usage:  caseg3_trace.py <libaptXAdaptiveEnc3.so> [MAX_STOPS]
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
MAX_STOPS = int(sys.argv[2]) if len(sys.argv) > 2 else 80
if not SO:
    raise SystemExit(__doc__)

# ---- the caseG3 fixture --------------------------------------------------
case = next(c for c in gv.CASES if c[0] == "caseG3")
label, ft, field, count, src, w22dc = case[:6]
case_d = {"ft": ft, "field": field, "count": count, "src": src,
          "w22dc": w22dc}
if len(case) > 6:
    case_d["extra"] = case[6]
body = gv.build_body(case_d)

HANDLE_A = gv.COMPOSER + gv.OFF_HANDLE_A   # 0x1A280
W_BITPOS = HANDLE_A + 0x0C                 # bitpos word (+0xd r19)
W_ACC = HANDLE_A + 0x08
W_WRITE = HANDLE_A + 0x14

# ---- gdbstub plumbing (adapted from watchpoint_catcher.py) ---------------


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
            s.sendall(pkt(f"Z2,{W_BITPOS:x},4".encode()))
            r = rd_ack(s, 5)
            print(f"Z2 reply on {W_BITPOS:#x}: {r[:20]!r}")
            if r[:1] in (b"", b"-"):
                print("watchpoint rejected — aborting")
                s.close()
                return
            DEADLINE = time.time() + float(os.environ.get("WP_DEADLINE", "120"))

            def hard_abort(why):
                print(f"GUARD: {why}")
                try:
                    proc.kill()
                except Exception:
                    pass
                sys.stdout.flush()
                os._exit(3)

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
                        hard_abort("recv >4MB")
                    i = buf.find(b"$")
                    if i >= 0:
                        h = buf.find(b"#", i)
                        if h >= 0 and len(buf) >= h + 3:
                            return buf[i:h + 3]
                if time.time() >= DEADLINE:
                    hard_abort("deadline")
                return buf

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
                return [bs[i] | bs[i + 1] << 8 | bs[i + 2] << 16 |
                        bs[i + 3] << 24 for i in range(0, len(bs) - 3, 4)]

            stops = 0
            for _ in range(MAX_STOPS + 5):
                if time.time() >= DEADLINE:
                    hard_abort("main-loop deadline")
                s.sendall(pkt(b"c"))
                reply = recv_pkt()
                if not reply:
                    print("no stop — watchpoint never fired / drive done")
                    break
                s.sendall(pkt(b"g"))
                g = recv_pkt(10)
                idx = g.rfind(b"$")
                end = g.find(b"#", idx)
                payload = g[idx + 1:end] if idx >= 0 and end > idx else b""
                try:
                    hexs = payload.decode()
                except UnicodeDecodeError:
                    hexs = ""
                raw = [int(hexs[j:j + 8], 16) for j in range(0,
                       len(hexs) - 7, 8)] if hexs else []
                w = [bswap32(x) for x in raw]
                pc = w[41] if len(w) > 41 else 0
                ww = memread(W_BITPOS, 4)
                wa = memread(W_ACC, 4)
                wr = memread(W_WRITE, 4)
                bitpos = (ww[0] & 0xFF) if ww else -1
                h0xd = ((ww[0] >> 8) & 0xFF) if ww else -1
                acc = (wa[0] & 0xFF) if wa else -1
                write = (wr[0] - gv.BUFA) if wr else -1
                stops += 1
                print(f"stop #{stops:02d}: pc={pc:#07x} bitpos={bitpos} "
                      f"h0xd={h0xd} acc={acc:#04x} write=+{write}")
                # skip dance: remove watchpoint, step past the store, re-add
                s.sendall(pkt(f"z2,{W_BITPOS:x},4".encode()))
                recv_pkt(5)
                s.sendall(pkt(b"s"))
                recv_pkt(10)
                s.sendall(pkt(f"Z2,{W_BITPOS:x},4".encode()))
                recv_pkt(5)
                if stops >= MAX_STOPS:
                    break
            s.close()
            print(f"total stops: {stops}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
