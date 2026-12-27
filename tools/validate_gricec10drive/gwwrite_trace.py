#!/usr/bin/env python3
"""Round 16u: full (value, width) write trace of the caseG3 drive.

The workbuf probe (16t) settled arg1 = handleA (r17 is overwritten with
composer+0x2280 at 0xb3e8 before the GRiceWrite call), so the mirror's
len/k model stands. The 2-byte tail divergence (BUFA[6..7] vendor
`02 49` vs mirror `00 02`) must therefore live in the per-symbol
GolombRiceEncode writes — this trace captures the ground truth.

Method: Z2 watchpoint on the handle's acc word (handleA+0x8, 4 bytes) —
AxBitWr_Write updates it on every logical write (merge at 0x7680/0x769c,
reset at 0x76a8). At each stop the full register set is dumped: the g
pack words carry r0..r31 (value in r1, width in r2 at the write sites)
and r31 = the return address into the caller (GRiceWrite 0xb2xx region,
WriteUExGR, ComposerWriteChunkSize, PackerCfg04, ...), so every write is
attributable. Output is diffed offline against the mirror's op list.

Usage:  gwwrite_trace.py <libaptXAdaptiveEnc3.so> [MAX_STOPS]
Env:    LLVM_BIN, QEMU_HEXAGON, WP_DEADLINE (default 240s)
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
MAX_STOPS = int(sys.argv[2]) if len(sys.argv) > 2 else 200
if not SO:
    raise SystemExit(__doc__)

case = next(c for c in gv.CASES if c[0] == "caseG3")
label, ft, field, count, src, w22dc = case[:6]
case_d = {"ft": ft, "field": field, "count": count, "src": src,
          "w22dc": w22dc}
if len(case) > 6:
    case_d["extra"] = case[6]
body = gv.build_body(case_d)

HANDLE_A = gv.COMPOSER + gv.OFF_HANDLE_A   # 0x1A280
W_ACC = HANDLE_A + 0x08                    # acc word (bytes 0x8..0xb)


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
            s.sendall(pkt(f"Z2,{W_ACC:x},4".encode()))
            r = _rd(s, 5)
            print(f"Z2 reply on {W_ACC:#x}: {r[:20]!r}")
            if r[:1] in (b"", b"-"):
                print("watchpoint rejected — aborting")
                s.close()
                return
            DEADLINE = time.time() + float(os.environ.get("WP_DEADLINE", "240"))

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
                return bs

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
                stops += 1
                # Full dump to the offline log (register-layout ground
                # truth); compact line to stdout.
                with open(os.path.join(
                        os.path.dirname(HERE), "..", ".scratch",
                        "gwtrace.log"), "a") as lf:
                    lf.write(f"stop {stops:03d} " + " ".join(
                        f"{x & 0xFFFFFFFF:08x}" for x in w) + "\n")
                pc = w[41] & 0xFFFFFFFF if len(w) > 41 else 0
                r1 = w[1] & 0xFFFFFFFF if len(w) > 1 else 0
                r2 = w[2] & 0xFFFFFFFF if len(w) > 2 else 0
                r31 = w[31] & 0xFFFFFFFF if len(w) > 31 else 0
                r0 = w[0] & 0xFFFFFFFF if len(w) > 0 else 0
                # handle state right after the acc store: bytes 0x8..0xf
                # (acc word, bitpos word) and the write pointer at 0x14.
                hm = memread(HANDLE_A + 8, 8) or []
                wp = memread(HANDLE_A + 0x14, 4) or []
                hstr = " ".join(f"{b:02x}" for b in hm[:8])
                wpv = (int.from_bytes(bytes(wp[:4]), "little")
                       if len(wp) >= 4 else -1)
                print(f"stop #{stops:03d}: pc={pc:#07x} r31={r31:#07x} "
                      f"r1={r1:#010x} r2={r2:#010x} handle8f=[{hstr}] "
                      f"wp=+{wpv - gv.BUFA if wpv >= 0 else -1}")
                # skip dance: remove watchpoint, step past the store, re-add
                s.sendall(pkt(f"z2,{W_ACC:x},4".encode()))
                recv_pkt(5)
                s.sendall(pkt(b"s"))
                recv_pkt(10)
                s.sendall(pkt(f"Z2,{W_ACC:x},4".encode()))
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


def _rd(s, timeout):
    s.settimeout(timeout)
    buf = b""
    try:
        while not buf.endswith(b"#") or len(buf) < 3:
            chunk = s.recv(1)
            if not chunk:
                break
            buf += chunk
            if buf.startswith(b"$"):
                h = buf.rfind(b"#")
                if h >= 0 and len(buf) == h + 3:
                    break
    except socket.timeout:
        pass
    return buf


if __name__ == "__main__":
    main()
