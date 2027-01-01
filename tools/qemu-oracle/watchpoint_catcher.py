#!/usr/bin/env python3
"""Catch the writer of BandW[0] (composer+0x231c = 0x46c04) via the QEMU
gdbstub hardware watchpoint + -d in_asm.

Boots the clean c4_probe contract (C4_SETBUF/C4_RESTORE, no stages) with
-qemu -S (frozen), sets a Z2 write watchpoint on 0x46c04 before releasing,
and kills QEMU on the first stop. The tail of the in_asm log then contains
the translating TB that executed the writing instruction.

Usage:  python3 tools/qemu-oracle/watchpoint_catcher.py [ADDR] [STOPS]
"""
import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import time

_orig_argv = sys.argv
sys.argv = ["x", "encode"]
spec = importlib.util.spec_from_file_location(
    "op", "tools/qemu-oracle/oracle_probe.py")
op = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("C4_RESTORE", "1")
os.environ.setdefault("C4_SETBUF", "1")
os.environ.pop("C4_STAGES", None)
import c4_probe  # noqa: E402

SO = c4_probe.SO
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
INASM = os.path.join(ROOT, ".scratch", "inasm.log")
WATCH_ADDR = int(_orig_argv[1], 16) if len(_orig_argv) > 1 else 0x46C04
MAX_STOPS = int(_orig_argv[2]) if len(_orig_argv) > 2 else 1


def cksum(data: bytes) -> bytes:
    return f"{sum(data) & 0xff:02x}".encode()


def pkt(payload: bytes) -> bytes:
    return b"$" + payload + b"#" + cksum(payload)


def rd_ack(s: socket.socket, timeout=10.0) -> bytes:
    s.settimeout(timeout)
    buf = b""
    while not buf.endswith(b"#") or len(buf) < 3:
        try:
            chunk = s.recv(1)
        except socket.timeout:
            # The stub may still be coming up (the QEMU boot + the
            # 294-patch image build can outlast a short ack window);
            # return what arrived and let the caller retry.
            return buf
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
    driver = op.build_driver(c4_probe.build_body())
    with tempfile.TemporaryDirectory() as td:
        sp, oo, dp = (os.path.join(td, x) for x in ("d.s", "d.o", "d.bin"))
        open(sp, "w").write(driver)
        op.sh([op._tool("llvm-mc"), "-triple=hexagon", "-filetype=obj",
               sp, "-o", oo])
        op.sh([op._tool("llvm-objcopy"), "-O", "binary", oo, dp])
        flat = op.merge_image_driver(image, dp)
        ip = os.path.join(td, "i.bin")
        open(ip, "wb").write(flat)
        os.makedirs(os.path.dirname(INASM), exist_ok=True)
        if os.path.exists(INASM):
            os.remove(INASM)
        proc = subprocess.Popen(
            [op.QEMU, "-machine", "virt",
             "-device", f"loader,file={ip},addr=0x0",
             "-display", "none", "-S", "-s",
             "-d", "in_asm", "-D", INASM],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(3.0)
        try:
            s = socket.create_connection(("127.0.0.1", 1234), timeout=5)
            z = pkt(f"Z2,{WATCH_ADDR:x},4".encode())
            s.sendall(z)
            r = rd_ack(s, 20)
            if b"OK" not in r:
                # The stub can still be initialising (the 294-patch
                # image build is slow); resend the watchpoint once.
                s.sendall(z)
                r = rd_ack(s, 20)
            print("Z2 reply:", r[:40], "(empty = unsupported)")
            if r[:1] in (b"", b"-"):
                print("watchpoint rejected — aborting")
                s.close()
                return
            # SAFETY (two local hangs during gdbstub runs): hard wall-clock
            # deadline + recv buffer cap. On breach: kill QEMU and exit.
            DEADLINE = time.time() + float(os.environ.get("WP_DEADLINE", "90"))

            def hard_abort(why):
                print(f"GUARD: {why} — killing QEMU")
                try:
                    proc.kill()
                except Exception:
                    pass
                sys.stdout.flush()
                os._exit(3)

            def recv_pkt(timeout=120):
                """Read one complete $...#xx packet (discard junk before $)."""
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
                        hard_abort(f"recv buffer >4MB ({len(buf)} bytes)")
                    i = buf.find(b"$")
                    if i >= 0:
                        h = buf.find(b"#", i)
                        if h >= 0 and len(buf) >= h + 3:
                            return buf[i:h + 3]
                if time.time() >= DEADLINE:
                    hard_abort(f"wall-clock deadline ({DEADLINE - t0:.0f}s "
                               f"budget) in recv_pkt")
                return buf

            def bswap32(v):
                return (((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
                        ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF))

            def memread(addr, length):
                """gdbstub 'm' read; returns list of LE words."""
                s.sendall(pkt(f"m{addr:x},{length:x}".encode()))
                r = recv_pkt(10)
                try:
                    body = r[1:r.rfind(b"#")]
                    # QEMU hexagon gdbstub returns contiguous hex (no
                    # commas); plain gdb returns comma-separated. Support
                    # both.
                    if b"," in body:
                        bs = [int(x, 16) for x in body.split(b",") if x]
                    else:
                        bs = list(bytes.fromhex(body.decode()))
                except (ValueError, IndexError):
                    return None
                return [bs[i] | bs[i + 1] << 8 | bs[i + 2] << 16 |
                        bs[i + 3] << 24 for i in range(0, len(bs) - 3, 4)]

            # Ground-truth regions dumped at every stop:
            #   0x47300: [C+0x2a20] (C08Run's r23 source) + framer head
            #   0x448e8: composer[0..0x40] (composer[4] at +4)
            #   0x46bf0: FT[6..] / BandW[0..9] (0x46c04) / FT[29] (0x46c50)
            #   0x46ab0: flags 0x21cc (0x46ab4), 0x21d0, 0x21e0 (0x46ac8)
            DUMP_REGIONS = [(0x47300, 0x20), (0x448E8, 0x40),
                            (0x46BF0, 0x90), (0x46AB0, 0x30),
                            (0x472C0, 0x30),   # pending/consumed/remaining
                            (0x44940, 0x40),   # pump dest C+0x58..0x98
                            # round-18 pump-witness round: the io struct
                            # (state+0xc: io[0]/[4]/[8]/[0xc]/[0x10]/
                            # [0x18]) + the CWBuf head (C+8 comp8 /
                            # C+0xc / C+0x10..C+0x68 — words [0..22],
                            # incl. the [12..20] f2+ pump dest).
                            (0x44000, 0x20), (0x448F0, 0x60),
                            (0x45B80, 0x20),   # C+0x1298 comp / 0x12a5 mode
                            # Round 26h cont.12: the block-length config
                            # C+0x32b8 (0x47ba0 — the 0x44d0 source that
                            # the 0x1e0-clamp copies to C+0x29c8) + the
                            # C+0x29c8 word itself (0x472b0).
                            (0x47BA0, 0x20), (0x472B0, 0x10),
                            # Round 26h cont.13: the OUT io struct
                            # (ENC_IO = 0x4e000) +0x32b8 — the 0x44d0
                            # config source — plus its byte-fill loop
                            # context (0xa1e0..0xa200).
                            (0x512B0, 0x20),
                            # round-15v: the Begain-input regions — at a
                            # stop INSIDE Begain these are the Begain-
                            # moment values (C+0x29c8 cap / C+0x29cc N /
                            # C+0x29d0 chunkthr-src; C+0x2288 handle
                            # acc/bitpos/read/write/spare + sdesc).
                            (0x472B0, 0x10), (0x46B70, 0x20),
                            # round-15v2: the FRAMER handle (framer+0x28
                            # = state+0x3338 = 0x47338) — the header
                            # write's target: word0/bitoff/acc/bitpos/
                            # read/write/spare/desc. The pre-occupy acc
                            # lives HERE, not at the composer handle.
                            (0x47338, 0x20),
                            # Round 26h cont.13: the quantiser state
                            # (WS_STATE=0x44000) +0x26c0..0x26e8 — the
                            # (l, scale, ctx8) triple at +0x26c8 = the
                            # record seed (244, 8, -1) and its evolution.
                            (0x466C0, 0x30)]

            def dump_mem(tag):
                for a, ln in DUMP_REGIONS:
                    w = memread(a, ln)
                    if w is None:
                        print(f"  {tag} mem {a:#x}: READ FAILED ({w!r})")
                        continue
                    print(f"  {tag} mem {a:#07x}: " + " ".join(
                        f"{x:08x}" for x in w))

            # WP_VALFILTER: after each stop, read the watch word via the
            # (reliable) 'm' packet. If it is nonzero and different from the
            # last seen value, print the stop pc — under QEMU's watchpoint
            # rollback semantics the stop pc is the first instruction AFTER
            # the committing store, so this brackets the seed writer without
            # trusting the (unreliable) skip-dance stop history.
            valfilter = bool(os.environ.get("WP_VALFILTER"))
            last_val = None
            seen_vals = set()

            stops = 0
            interesting = 0
            for i in range(300):
                if time.time() >= DEADLINE:
                    hard_abort("main-loop deadline")
                s.sendall(pkt(b"c"))
                reply = recv_pkt()
                if not reply:
                    print("no stop within 120s — watchpoint never fired")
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
                pc = w[41] if len(w) > 41 else 0
                r1 = w[1] if len(w) > 1 else 0
                r3 = w[3] if len(w) > 3 else 0
                # All stops: print registers, then z2/step/Z2/c past the
                # write (QEMU re-fires the same write on plain continue).
                def rr(n):
                    return w[n] if len(w) > n else 0
                r31 = rr(31)
                benign = (0x12100 <= pc <= 0x12130 and r1 == 0) or \
                         (0xA100 <= pc <= 0xA470)
                if valfilter:
                    # Read the watch word BEFORE this stop's pending store
                    # commits (rollback semantics). A NEW nonzero value here
                    # was committed by a store between the previous stop and
                    # this one — i.e. by a store the watch missed (cached-TB
                    # skip window). The stop pc brackets it from above.
                    cur = memread(WATCH_ADDR, 4)
                    v = (cur[0] & 0xffffffff) if cur else None
                    if v is not None and v != last_val:
                        seen_vals.add(v)
                        last_val = v
                        if v != 0:
                            print(f"stop #{stops}: *** VALFILTER "
                                  f"BandW0={v:#x} NEW pc={pc:#07x} "
                                  f"r31={rr(31):#x} r16={rr(16):#x} "
                                  f"r22={rr(22):#x} r7={rr(7):#x} "
                                  f"r8={rr(8):#x} ***")
                            dump_mem(f"val{v:#x}@stop{stops}pc={pc:#07x}")
                dump_mem(f"stop#{stops}pc={pc:#07x}")
                if benign and not os.environ.get("WP_NOSKIP"):
                    print(f"stop #{stops}: SKIP benign pc={pc:#07x} "
                          f"r0={rr(0):#x} r2={rr(2):#x} "
                          f"r1={r1:#x} r8={rr(8):#x} r20={rr(20):#x} "
                          f"r21={rr(21):#x} r22={rr(22):#x} r23={rr(23):#x}")
                else:
                    interesting += 1
                    print(f"stop #{stops}: *** INTERESTING *** "
                          f"pc={pc:#07x} r2={rr(2):#x} r7={rr(7):#x} "
                          f"r8={rr(8):#x} r9={rr(9):#x} r16={rr(16):#x} "
                          f"r17={rr(17):#x} r21={rr(21):#x} r22={rr(22):#x} "
                          f"r23={rr(23):#x} r26={rr(26):#x} r31={r31:#x}")
                    if interesting >= MAX_STOPS:
                        break
                # QEMU re-fires the same write on continue; step past it.
                s.sendall(pkt(f"z2,{WATCH_ADDR:x},4".encode()))
                recv_pkt(5)
                s.sendall(pkt(b"s"))
                recv_pkt(10)
                s.sendall(pkt(f"Z2,{WATCH_ADDR:x},4".encode()))
                recv_pkt(5)
            s.close()
            print(f"total stops: {stops}, interesting: {interesting}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    # tail of in_asm
    print(f"\n--- in_asm tail ({os.path.getsize(INASM) / 1e6:.1f} MB total) ---")
    with open(INASM, errors="replace") as f:
        lines = f.readlines()
    for l in lines[-24:]:
        print("  " + l.rstrip()[:110])


if __name__ == "__main__":
    main()
