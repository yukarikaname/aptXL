#!/usr/bin/env python3
"""Round 18: the Wr2Pkt per-call state trace — the ENC_OUT roll input.

Round 15z localized the payload→ENC_OUT mapping as a DOUBLE-BUFFER
roll: the payload appears twice in ENC_OUT with a 1-byte shift
(enc[4..12] = data[2..9]+data[0], enc[12..20] = data[1..9]). The
missing instrument (15u/15z) is the MID-CALL state: the framer and
composer descriptor/handle words AT EACH `AxFramerWr2Pkt` (0x6cec)
call — the post-frame dumps (c4_probe) cannot see the move inputs.

This probe boots the healthy c=8 encode driver (c4_probe's body,
NFRAMES frames) under the gdbstub, sets a Z0 execute breakpoint at
0x6cec, and at every hit logs:

  * r0 (framer) / r1 (composer) / r31 (return address — attributes the
    hit to the 0x45b0 packet chain vs the 0x4790 Loop B chain),
  * the framer descriptor (framer+0xc: base/ro/wo/x) and the framer
    bit-buffer handle (framer+0x28: word0/bitoff/acc/bitpos/read/
    write/spare),
  * the composer descriptor (C+0x2264) and handle (C+0x2280),
  * the frame inputs h29c8 [C+0x29c8], type [C+0x12b4], the Wr2Pkt
    packet-path gate c29fc [C+0x29fc] and the framer gate framer[2],
  * the data region head (0x473c0) and the ENC_OUT head (0x5e000).

With the return addresses + descriptor offsets per hit, the mirrored
`framer_wr2pkt` / `buf_move_with_limit` can be replayed against the
captured inputs and the ENC_OUT evolution diffed against the capture
(`.scratch/c8f4_old_patched.log` OUT stream).

Usage:  wr2pkt_probe.py [MAX_STOPS]
Env:    APTX3_SO, LLVM_BIN, QEMU_HEXAGON, WP_DEADLINE (default 300s),
        C4_NFRAMES (default 4), the healthy c=8 knob set.
"""
import importlib.util
import os
import random
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
# c4_probe's import clobbers sys.argv — capture our args first.
_ARGV = list(sys.argv)

# The healthy c=8 config (the c8f4/c8p16c contract) — set BEFORE the
# c4_probe import (it reads the knobs at import time).
for k, v in [("C4_INIT6", "1"), ("C4_PRESETCFG", "1"), ("C4_S34", "1"),
             ("C4_POOL", "85"), ("C4_R23", "1"), ("C4_PROFILE", "7"),
             ("C4_COMP", "8"), ("C4_COMP2", "-5"), ("C4_IOPT", "1"),
             ("C4_NFRAMES", "4"), ("C4_SETBUF", "1"), ("C4_RESTORE", "1"),
             ("C4_SLEEP", "30")]:
    os.environ.setdefault(k, v)
os.environ.setdefault("APTX3_SO",
                      "/Volumes/Lenovo/Developer/open-firmware/research/"
                      "qualcomm/openaptx8/qdsp6/libaptXAdaptiveEnc3.so")

spec = importlib.util.spec_from_file_location(
    "op", os.path.join(HERE, "oracle_probe.py"))
op = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op)
import c4_probe  # noqa: E402

SO = c4_probe.SO
# Round 26h cont.12: the bisect knob — build the image with the
# stale-write flips DISABLED (accepting the documented 0x492c-class
# freezes) to test whether the real flow (AxBlockR3Q's rounds) appears
# before the first freeze.
if os.environ.get("QEMU_NOFLIP"):
    op.patch_qemu_stale_writes = lambda im: (im, 0)
WR2PKT = 0x6CEC  # AxFramerWr2Pkt entry

# Workspace anchors (the deterministic probe layout — the same absolute
# addresses the c8f4/c8p16c captures use).
WS_STATE = op.WS_STATE
C = WS_STATE + 0x8E8          # the composer (0x448e8 in the captures)
FRAMER = WS_STATE + 0x3310    # the framer struct (0x47310)
DATA = 0x473C0                # the composer data buffer
ENC_OUT = op.ENC_OUT          # the output buffer (0x5e000)


def cksum(data):
    return f"{sum(data) & 0xff:02x}".encode()


def pkt(payload):
    return b"$" + payload + b"#" + cksum(payload)


def rd_ack(s, timeout=10.0):
    s.settimeout(timeout)
    buf = b""
    while not buf.endswith(b"#") or len(buf) < 3:
        try:
            chunk = s.recv(1)
        except socket.timeout:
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
    global WR2PKT
    max_stops = int(_ARGV[1]) if len(_ARGV) > 1 else 16
    # Breakpoint addresses (one or more). The legacy single-address
    # form (0xb390 = the GRice_C10 drive entry, 0xc890 = the Process
    # call site, …) still works; multiple addresses set multiple Z0s
    # (the round-24 wb_src trace uses the writeback + commit sites
    # together: 0xa410 0xa2e0).
    _BPS = [int(a, 16) for a in _ARGV[2:]] if len(_ARGV) > 2 else [WR2PKT]
    WR2PKT = _BPS[0]
    body = c4_probe.build_body()
    driver = op.build_driver(body)
    image = op.build_image(SO)
    port = random.randint(20000, 40000)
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
        globals()["_IMG_PATH"] = ip
        qemu_args = [op.QEMU, "-machine", "virt",
                    "-device", f"loader,file={ip},addr=0x0",
                    "-display", "none", "-S", "-gdb", f"tcp::{port}"]
        # QEMU_INASM=<path>: the TB-translation log — control-flow
        # ground truth for the region walks (a translated TB proves
        # execution reached it; the Z0 packet-head quirk cannot).
        inasm = os.environ.get("QEMU_INASM")
        if inasm:
            qemu_args += ["-d", "in_asm", "-D", inasm]
        # Round 26h cont.9: the Z0 breakpoints at 0x7ee8/0x8694/0x63d0
        # stopped firing after the 05:27-05:45 captures (six appended
        # "no stop" runs in op480_ctlstate.log) while 0x6cec/0x5020
        # kept firing — the TCG TB-cache chains past the breakpoint
        # check for TBs entered from a chained predecessor. QEMU
        # ONE-INSN-PER-TB collapses the chaining (every instruction a
        # TB — the breakpoint check runs at every fetch). QEMU_ONESTEP=1.
        if os.environ.get("QEMU_ONESTEP"):
            qemu_args += ["-accel", "tcg,one-insn-per-tb=on"]
        proc = subprocess.Popen(
            qemu_args,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        s = None
        for _ in range(20):
            time.sleep(0.5)
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=5)
                break
            except OSError:
                continue
        if s is None:
            print("GUARD: no gdbstub connection")
            proc.kill()
            return
        try:
            run(s, proc, max_stops, _BPS)
        finally:
            try:
                s.close()
            except Exception:
                pass
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()


def run(s, proc, max_stops, bps=None):
    bps = bps or [WR2PKT]
    DEADLINE = time.time() + float(os.environ.get("WP_DEADLINE", "300"))

    def hard_abort(why):
        print(f"GUARD: {why}")
        try:
            proc.kill()
        except Exception:
            pass
        sys.stdout.flush()
        os._exit(3)

    r = rd_ack(s, 5)
    print(f"hello: {r[:20]!r}")
    ack = rd_ack(s, 5) if r[:1] == b"+" else b""
    for bp in bps:
        s.sendall(pkt(f"Z0,{bp:x},4".encode()))
        r = rd_ack(s, 5)
        print(f"Z0 reply on {bp:#x}: {r[:20]!r}")
        if r[:1] in (b"", b"-"):
            print("breakpoint rejected — aborting")
            return

    def recv_pkt(timeout=20):
        t0 = time.time()
        buf = b""
        while time.time() - t0 < timeout and time.time() < DEADLINE:
            try:
                s.settimeout(max(0.5, min(timeout - (time.time() - t0), 5.0)))
                chunk = s.recv(65536)
            except socket.timeout:
                continue
            except OSError:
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

    def regs():
        s.sendall(pkt(b"g"))
        g = recv_pkt(10)
        idx = g.rfind(b"$")
        end = g.find(b"#", idx)
        payload = g[idx + 1:end] if idx >= 0 and end > idx else b""
        try:
            hexs = payload.decode()
        except UnicodeDecodeError:
            hexs = ""
        raw = [int(hexs[j:j + 8], 16) for j in range(0, len(hexs) - 7, 8)]
        return [bswap32(x) for x in raw]

    def words_hex(ws, n):
        return " ".join(f"{(w & 0xffffffff):08x}" for w in (ws or [])[:n])

    stops = 0
    # The Run-hit counter (C4_SKIP_RUN — the round-24 per-sample
    # state trace skips the first N Run hits to reach the
    # divergence window).
    run_hits = 0
    for _ in range(max_stops + 5):
        if time.time() >= DEADLINE:
            hard_abort("main-loop deadline")
        s.sendall(pkt(b"c"))
        # Round 26h cont.9: the 20s wait was marginal — the first
        # breakpoint can land past it on a cold cache (the successful
        # ctlstate run itself carries six "no stop" lines). 90s.
        reply = recv_pkt(90)
        if not reply or reply[:1] not in (b"+", b"$"):
            print("no stop — the run finished / breakpoint never re-fired")
            break
        # drain the stop reply's ack if present
        w = regs()
        pc = w[41] if len(w) > 41 else 0
        r0 = w[0] if w else 0
        r1 = w[1] if len(w) > 1 else 0
        r2 = w[2] if len(w) > 2 else 0
        r31 = w[31] if len(w) > 31 else 0
        stops += 1
        # Round 26h cont.11: the STALE-WRITE POLICE. A runtime store
        # corrupted the guest's own code at 0x8f00 (readback
        # 0xb018c098 vs the .so's 0xb0184098) — the corrupted tail
        # instruction loops the encode forever (40005 identical
        # (0,0) rounds at 0x5020; the 05:27 run without the
        # corruption ran AxBlockR3Q 16x and produced real output).
        # Check the known sites every stop and write the original
        # word back via the gdbstub M packet.
        if os.environ.get("R3Q_POLICE", "1"):
            for wa, wo in ((0x8F00, 0xB0184098), (0x63D0, 0x75424120)):
                wv = memread(wa, 4)
                if wv and (wv[0] & 0xFFFFFFFF) != wo:
                    print(f"   POLICE: {wa:#x} = {wv[0] & 0xffffffff:#010x}"
                          f" != {wo:#010x} — repairing")
                    b = wo.to_bytes(4, "little").hex()
                    s.sendall(pkt(f"M{wa:x},4:{b}".encode()))
                    recv_pkt(5)
        print(f"== hit #{stops}: pc={pc:#x} r31={r31 & 0xffffffff:#x} "
              f"r0={r0 & 0xffffffff:#x} r1={r1 & 0xffffffff:#x}")
        # Round 26h cont.10: R3Q_ONLY — the fast path for the deep
        # 0x5020 walks (the standard per-hit dumps cost 5+ memreads;
        # at 800 stops that dominates). Only the r31==0x8010 dump runs.
        # Round 26h cont.17: the AxR3Quantizer_Run internal search
        # loop (the round-return 0x64f8 = the call inside the loop0
        # [0x6478..]) — print the loop count r12 and the search state
        # to tell a legitimate long search (r12 finite, args evolving)
        # from a broken bound (r12 huge, args frozen). Placed BEFORE
        # the R3Q_ONLY gate (which continue-skips non-0x8010 hits).
        if (r31 & 0xFFFFFFFF) == 0x64F8:
            rr = w
            r12v = rr[12] & 0xFFFFFFFF if len(rr) > 12 else 0
            r13v = rr[13] & 0xFFFFFFFF if len(rr) > 13 else 0
            r8v = rr[8] & 0xFFFFFFFF if len(rr) > 8 else 0
            r5v = rr[5] & 0xFFFFFFFF if len(rr) > 5 else 0
            r2v = rr[2] & 0xFFFFFFFF if len(rr) > 2 else 0
            r24v = rr[24] & 0xFFFFFFFF if len(rr) > 24 else 0
            sv = memread(r24v, 4) if 0x2F000 <= r24v < 0x62000 else None
            print(f"   RUN loop: r12={r12v:#x} r2={r2v:#x} "
                  f"r24(smp)={r24v:#x}"
                  + (f" val={sv[0] & 0xffffffff:#x}" if sv else "")
                  + f" acc={w[1] & 0xffffffff:08x}_{w[0] & 0xffffffff:08x}")
        if os.environ.get("R3Q_ONLY"):
            if pc == 0x5020 and (r31 & 0xFFFFFFFF) in (0x8010, 0x8014):
                pass  # fall through to the 0x5020 block below
            else:
                continue
        # framer desc (framer+0xc) + handle (framer+0x28)
        fd = memread(FRAMER + 0xC, 16)
        fh = memread(FRAMER + 0x28, 32)
        print(f"   framer desc: {words_hex(fd, 4)}")
        print(f"   framer hnd : {words_hex(fh, 8)}")
        # composer desc (C+0x2264) + handle (C+0x2280)
        cd = memread(C + 0x2264, 16)
        ch = memread(C + 0x2280, 32)
        print(f"   comp   desc: {words_hex(cd, 4)}")
        print(f"   comp   hnd : {words_hex(ch, 8)}")
        # frame inputs: h29c8, type byte, c29fc gate, framer gate
        extra = memread(C + 0x29C8, 4) + memread(C + 0x12B4, 4) + \
            memread(C + 0x29FC, 4) + memread(FRAMER + 2, 4)
        print(f"   h29c8={extra[0] & 0xffffffff if extra else -1:#x} "
              f"type={extra[1] & 0xff if len(extra) > 1 else -1:#x} "
              f"c29fc={extra[2] & 0xff if len(extra) > 2 else -1:#x} "
              f"gate={extra[3] & 0xff if len(extra) > 3 else -1:#x}")
        # Round 26h cont.51: the AxFramerSetCfg-entry dump (0x7328 —
        # the real body; the r0 = the framer handle, the r1 = the
        # mode!) — the framer bytes + the mode copies per hit.
        if pc == 0x7328:
            fb = memread(C, 8)
            if fb:
                b = fb[0] & 0xffffffff
                print(f"   FSCfg: framer[0:4]={(b & 0xff):02x}"
                      f"{(b >> 8) & 0xff:02x}{(b >> 16) & 0xff:02x}"
                      f"{(b >> 24) & 0xff:02x} r1(mode)="
                      f"{w[1] & 0xffffffff:#x}")
        # The Begain-entry fields (meaningful at the 0x6f30 hits): ft
        # (C+0x12a5) + the framer[0x0..0x8] window (the gate bytes +
        # framer[4]) — the long-path carry mirror needs the exact
        # Begain-time framer state (desc.x/acc_in/framer4/ft).
        # Round 26h cont.22: the per-stop ROW dump — the rowA
        # (wsA+0x1030 = the mirror's comparison address) head + the
        # 240-word midpoint, per packet stop: the per-frame row
        # evolution with COMP2=-5 (the encode completes now).
        roww = memread(0x3B7D0, 0x400)
        if roww:
            print(f"   rowA[0:12]: {words_hex(roww, 12)}")
            print(f"   rowA[234:246]: "
                  + " ".join(f"{w & 0xffffffff:08x}"
                             for w in roww[234:246]))
            print(f"   rowA[30:48]: "
                  + " ".join(f"{w & 0xffffffff:08x}"
                             for w in roww[30:48]))
        # Round 26h cont.36: the framer's length-class bytes — the
        # handle = C (the Wr2Pkt's r1!): byte[0]/[1]/[3] = the framer
        # config (the SetCfg's memb targets!), byte[8] = the create
        # flag; plus the framer's bit-count words.
        fb = memread(0x47310, 16)
        if fb:
            b = fb[0] & 0xffffffff
            print(f"   framer[0:4] = {(b & 0xff):02x} {(b >> 8) & 0xff:02x} "
                  f"{(b >> 16) & 0xff:02x} {(b >> 24) & 0xff:02x}")
        ps = memread(0x46968, 8)
        if ps:
            print(f"   pool_smp(0x2968)={ps[0] & 0xffffffff:#x} "
                  f"next={ps[1] & 0xffffffff:#x}")
        mb = memread(0x44009, 4)
        mb2 = memread(0x44035, 4)
        if mb and mb2:
            print(f"   mode2(s9)={mb[0] & 0xff:02x} "
                  f"mode1(s35)={mb2[0] & 0xff:02x}")
        ftb = memread(C + 0x12A5, 4)
        fw = memread(FRAMER, 8)
        print(f"   ft={ftb[0] & 0xff if ftb else -1:#04x} "
              f"framer0_8={words_hex(fw, 2)}")
        # The Begain arg3 descriptor (r2 at the 0x6f30 entry): the
        # 28-byte src desc the prologue memcpy's into framer+0xc — the
        # long-path branch inputs are desc[2]/desc[3] (r26 = desc[3] -
        # acc_in - framer[4]; the buffer-mgmt compare uses desc[3]).
        # Round 26h cont.10: axBlock_TRUK_LPC's per-word loop tail
        # (0x8f00 — FIRES, unlike the 0x7ee8 set). r23:22 =
        # combine(ws+0x1030, 0) at 0x8dfc — the residual queue IS the
        # row. Dump the live pointers + the stack frame + the row head
        # to pin the sample/hist/coef streams in the executing path.
        if pc == 0x8F00:
            rr = w
            names = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
                     "r8", "r9", "r10", "r11", "r12", "r13", "r14",
                     "r15", "r16", "r17", "r18", "r19", "r20", "r21",
                     "r22", "r23", "r24", "r25", "r26", "r27"]
            sel = {nm: (rr[i] & 0xFFFFFFFF if len(rr) > i else 0)
                   for i, nm in enumerate(names)}
            print(f"   TL: r17(w#)={sel['r17']:#x} r18={sel['r18']:#x} "
                  f"r20(row)={sel['r20']:#x} r21={sel['r21']:#x} "
                  f"r22={sel['r22']:#x} r23={sel['r23']:#x} "
                  f"r24={sel['r24']:#x} r25={sel['r25']:#x} "
                  f"r26(shift)={sel['r26']:#x} "
                  f"r27={sel['r27']:#x} r19(C)={sel['r19']:#x}")
            # the sample (memw(r21)), the loop count (C+0x29cc), the
            # coef pointer (r25) + its window
            smp = memread(sel['r21'], 4)
            cnt = memread(sel['r19'] + 0x29CC, 4)
            print(f"   TL sample={smp[0] & 0xffffffff if smp else -1:#x} "
                  f"count(C+29cc)={cnt[0] & 0xffffffff if cnt else -1:#x}")
            cp = sel['r25']
            if 0x2F000 <= cp < 0x62000:
                cw = memread(cp, 32)
                print(f"   TL coef@{cp:#x}: {words_hex(cw, 8)}")
            sp = rr[29] & 0xFFFFFFFF if len(rr) > 29 else 0
            stk = memread(sp, 0x50)
            print(f"   TL stk@{sp:#x}: {words_hex(stk, 20)}")
            rowp = sel['r20']
            if 0x2F000 <= rowp < 0x62000:
                roww = memread(rowp, 32)
                print(f"   TL row@{rowp:#x}: {words_hex(roww, 8)}")
            # the residual just written (r23-4) and the queues
            for nm in ("r18", "r23", "r27"):
                p = sel[nm]
                if 0x2F000 <= p - 4 < 0x62000:
                    qv = memread(p - 4, 4)
                    print(f"   TL [{nm}-4]@{p - 4:#x} = "
                          f"{qv[0] & 0xffffffff if qv else -1:#x}")
        # Round 26h cont.10: the AxConvergentRoundS32 entry (0x5020 —
        # FIRES) is called per-word from AxBlockR3Q (return 0x8010) —
        # at that instant the registers ARE AxBlockR3Q's live state:
        # r16=ws, r24=sample ptr (the row producer's sample stream!),
        # r27=row write ptr, r25=desc. r0/r1 = the (acc<<5) round args.
        if pc == 0x5020 and ((w[31] & 0xFFFFFFFF) == 0x8010
                             or (w[31] & 0xFFFFFFFF) == 0x8014):
            r16v = w[16] & 0xFFFFFFFF
            r24v = w[24] & 0xFFFFFFFF
            r27v = w[27] & 0xFFFFFFFF
            r25v = w[25] & 0xFFFFFFFF
            print(f"   R3Q@round: ws(r16)={r16v:#x} r24={r24v:#x} "
                  f"r27(row)={r27v:#x} r25(desc)={r25v:#x} "
                  f"acc5={w[1] & 0xffffffff:08x}_{w[0] & 0xffffffff:08x}")
            # Round 26h cont.15: the quantiser state at the quantise
            # instant — WS_STATE(0x44000)+0x26c4 = (l, scale, ctx8).
            r2v = w[2] & 0xFFFFFFFF if len(w) > 2 else 0
            cnt = memread(r2v + 4, 4) if 0x2F000 <= r2v < 0x62000 else None
            smp_p = memread(r2v, 4) if 0x2F000 <= r2v < 0x62000 else None
            if cnt:
                print(f"   R3Q hnd: count={cnt[0] & 0xffffffff:#x} "
                      f"smp_ptr={smp_p[0] & 0xffffffff:#x}"
                      if smp_p else f"   R3Q hnd: count={cnt[0] & 0xffffffff:#x}")
            qst = memread(0x466C4, 12)
            if qst and len(qst) >= 3:
                print(f"   R3Q state: l={qst[0] & 0xffffffff:#x} "
                      f"scale={qst[1] & 0xffffffff:#x} "
                      f"ctx8={qst[2] & 0xffffffff:#x}")
            if 0x2F000 <= r24v < 0x62000:
                sv = memread(r24v, 4)
                print(f"   R3Q sample@{r24v:#x} = "
                      f"{sv[0] & 0xffffffff if sv else -1:#x}")
            if 0x2F000 <= r25v < 0x62000:
                dv = memread(r25v + 0x2C, 0x10)
                if dv and len(dv) >= 4:
                    print(f"   R3Q desc: [2c]={dv[0] & 0xffffffff:#x} "
                          f"[30]={dv[1] & 0xffffffff:#x} "
                          f"[38]={dv[3] & 0xffffffff:#x}")
                    hp = dv[1] & 0xFFFFFFFF
                    if 0x2F000 <= hp - 4 < 0x62000:
                        hw = memread(hp - 4, 8)
                        print(f"   R3Q hist@{hp - 4:#x}: "
                              f"{words_hex(hw, 2)}")
        if pc == 0x6F30:
            ad = memread(r2 & 0xFFFFFFFF, 28)
            print(f"   arg3(desc): {words_hex(ad, 7)}")
        # The AxBlockR3Q entry (0x7ee8): the per-BLOCK quantiser
        # capture — the Run's bits argument is [r1+0x20] (set at
        # 0x8044 from the r1 struct), so dumping [r1+0x20] here gives
        # the per-block width sequence (4 blocks/frame × 4 frames =
        # 16 entries — the stop budget) WITHOUT the per-sample noise
        # (Run fires 480× per block). The strategy-split hypothesis
        # (point 33: s1→B=2, s2→B=9) gets its confirmation here.
        if pc == 0x7EE8:
            r1v = r1 & 0xFFFFFFFF
            r2v = (w[2] if len(w) > 2 else 0) & 0xFFFFFFFF
            r3v = (w[3] if len(w) > 3 else 0) & 0xFFFFFFFF
            print(f"            r2={r2v:#x} r3={r3v:#x}")
            # Round 26h cont.9: the r2 HANDLE — [r2+0] = the sample
            # pointer (the MAC's r24 source, 0x8018 `r17 = memw(r24)`),
            # [r2+4] = the word count (the outer loop bound, 0x80b4).
            # The vendor's row-producer sample stream — the mirror
            # feeds the pump row; the f1 -1 codes need the actual
            # buffer.
            if 0x2F000 <= r2v < 0x62000:
                hnd = memread(r2v, 8)
                if hnd and len(hnd) >= 2:
                    smp_p = hnd[0] & 0xFFFFFFFF
                    smp_n = hnd[1] & 0xFFFFFFFF
                    print(f"   r2 hnd: [0]={smp_p:#x} [4](count)={smp_n:#x}")
                    if 0x2F000 <= smp_p < 0x62000 and 0 < smp_n <= 0x400:
                        sw = memread(smp_p, 64)
                        if sw:
                            print(f"   samp@{smp_p:#x}: {words_hex(sw, 16)}")
            if 0x2F000 <= r1v < 0x62000:
                bits = memread(r1v + 0x20, 4)
                head = memread(r1v, 16)
                print(f"   r1@{r1v:#x} [r1+0x20]={bits[0] & 0xffffffff if bits else -1:#x}"
                      f" head={words_hex(head, 4)}")
                # Round 26h: the R3Q descriptor's prediction pointers —
                # [r1+0x2c] = the order/count, [r1+0x30] = the hist
                # window base, [r1+0x38] = the coef window (the MAC
                # loop reads coef descending from it). The LPC-
                # prediction carrier hunt: dump the pointed-to windows
                # per call — the f1+ row divergence rides here (the
                # seed/sample/state captures all came back identical).
                desc = memread(r1v + 0x2C, 0x10)
                if desc and len(desc) >= 4:
                    order = desc[0] & 0xFFFFFFFF
                    hist_p = desc[1] & 0xFFFFFFFF
                    coef_p = desc[3] & 0xFFFFFFFF
                    print(f"   r1 desc: [2c]={order:#x} [30]={hist_p:#x}"
                          f" [38]={coef_p:#x}")
                    if 0x8000 <= hist_p < 0x62000:
                        hw = memread(hist_p, 32)
                        print(f"   hist@{hist_p:#x}: {words_hex(hw, 8)}")
                    if 0x8000 <= coef_p < 0x62000:
                        cw = memread(coef_p, 32)
                        print(f"   coef@{coef_p:#x}: {words_hex(cw, 8)}")
                # Round 26h: the ws state (l, scale, ctx8) at the R3Q
                # entry — the per-frame carrier check (the descriptor
                # head came back identical; the STATE may not).
                st = memread(0x3A7A0 + 0x26C8, 12)
                if st and len(st) >= 3:
                    print(f"   wsA state: l={st[0] & 0xFFFFFFFF:#x} "
                          f"scale={st[1] & 0xFFFFFFFF:#x} "
                          f"ctx8={st[2] & 0xFFFFFFFF:#x}")
                # Round 26h: the dispatch/state-evolution inputs —
                # the mask word (C+0x21e0, one-call-lagged), the delta
                # gates (C+0x21c8/c4), d21b8/d21bc, and c21b4. These
                # decide which R3_FIX path runs and how the state
                # evolves into the row producer's per-frame seed.
                ctlx = memread(C + 0x21B0, 0x40)
                if ctlx and len(ctlx) >= 16:
                    g = lambda i: ctlx[i] & 0xFFFFFFFF  # noqa: E731
                    print(f"   ctl: b0={g(0):#x} b4={g(1):#x} b8={g(2):#x} "
                          f"bc={g(3):#x} c0={g(4):#x} c4={g(5):#x} "
                          f"c8={g(6):#x} e0={g(12):#x}")
            # The ws+0x1030 code-row windows (point 33's code-row
            # semantics): dumped at EVERY R3Q entry, the evolution
            # across the blocks shows what each R3Q block actually
            # wrote — block 1's codes are visible at block 2's entry.
            for nm, addr in (("wsA", 0x3A7A0), ("wsB", 0x38010)):
                w1030 = memread(addr + 0x1030, 32)
                if w1030:
                    print(f"   {nm}+0x1030: {words_hex(w1030, 8)}")
        # The quantiser Run entry (0x63d0, called from AxBlockR3Q
        # 0x804c): the state-seed reconciliation (point 33's gap) —
        # r0/r1 = the struct pointers (Run reads [r1+0] = the table
        # base, [r0+4] = a state word), r2 = bits, r3 = the ctx.
        # Dump the registers + the pointee windows: the vendor's
        # quantiser state at the R3Q entry is the ground truth the
        # witness's record-triple seed diverges from.
        if pc == 0x63D0:
            # C4_SKIP_RUN: skip the first N Run hits without dumping —
            # the per-sample state trace (round 24's word-35 divergence
            # window) starts deeper into the block. Per hit: r3[0] =
            # the current sample, r0[0..2] = (l, scale, ctx8).
            run_hits += 1
            # The dump suppressor is a FLAG, not a `continue`: the
            # loop-tail skip-dance (z0/step/Z0) must still run, or the
            # guest re-stops at the SAME entry and never advances
            # (the round-24 first attempt's artifact).
            if run_hits > int(os.environ.get("C4_SKIP_RUN", "0")):
                r2v = (w[2] if len(w) > 2 else 0) & 0xFFFFFFFF
                r3v = (w[3] if len(w) > 3 else 0) & 0xFFFFFFFF
                print(f"            r2={r2v:#x} r3={r3v:#x}")
                for nm, base in (("r0", r0 & 0xFFFFFFFF),
                                 ("r1", r1 & 0xFFFFFFFF), ("r3", r3v)):
                    if 0x2F000 <= base < 0x62000:
                        win = memread(base, 32)
                        if win:
                            print(f"   {nm}@{base:#x}: "
                                  f"{words_hex(win, 8)}")
        # The C08Run flow landmarks (round 24's wb_src trace): where
        # does the per-band loop + write-back path die at the op point?
        # a01c = the [C+0x21cc] gate, a0c8 = the bands>0 skip gate,
        # a114 = the band loop head, a260 = the strategy loop head,
        # a2fc = post-strategy, a40c = the write-back head. The r16-31
        # dump pins the gate inputs (r16 = C, r20 = bands, r23 =
        # workbuf, r25 = the n offset, r27 = the dst base).
        if pc in (0xA01C, 0xA0C8, 0xA114, 0xA260, 0xA2FC, 0xA40C):
            hi = " ".join(f"r{k}={w[k] & 0xffffffff:#x}"
                          for k in range(16, 32) if len(w) > k)
            print(f"            {hi}")
        # The axBlock_R3_FIX entry (0x8694, round 24): the quantize
        # side's block runner — C+0x60 at entry shows whether the
        # PREVIOUS block/call already overwrote the sample row (the
        # in-place code-matrix write) or the row is still the pump's
        # ramp. r31 (in the header line) attributes the caller.
        if pc == 0x8694:
            cmw = memread(C + 0x60, 32)
            print(f"   cm(R3_FIX): {words_hex(cmw, 8)}")
        # The code write-back (C08Run a40c-a440, round 24's wb_src
        # trace): the per-band copy `dst_i = [stage1 + 4·comp0·i]`
        # with dst = r27 + [C+8]·4 + comp0·4·i (lands at C+0x60 — the
        # code matrix the drives consume) and src auto-incrementing
        # from stage1 = [r23+4]. r16 = C, r25 = the n offset, r23 =
        # the stage block, r27 = the band dst base, r29 = the desc.
        # Capture the stage words, the SOURCE contents (the wb_src the
        # mirror stands in for) and the pre-overwrite C+0x60 row.
        # The C08Run return point (0xc6b0, the instruction after the
        # Process-side C08Run call at 0xc6ac): the code-matrix state
        # when the quantize side finishes + the ws+0x1030 code rows
        # (the R3Q strategy outputs) — the matrix-vs-row relation is
        # the round-24 wb_src question.
        if pc == 0xC6B0:
            # The widened row (128 words): the shift hypothesis
            # (cm[i] == wsA_row[i+1]) needs the full window.
            for nm, addr in (("wsA", 0x3A7A0), ("wsB", 0x38010)):
                w1030 = memread(addr + 0x1030, int(
                    os.environ.get("C4_ROW_LEN", "32"), 0))
                if w1030:
                    print(f"   {nm}+0x1030: "
                          f"{words_hex(w1030, len(w1030))}")
        if pc == 0xA410:
            r16v = w[16] & 0xFFFFFFFF
            r23v = w[23] & 0xFFFFFFFF
            r25v = w[25] & 0xFFFFFFFF
            r27v = w[27] & 0xFFFFFFFF
            r29v = w[29] & 0xFFFFFFFF
            print(f"            r16={r16v:#x} r23={r23v:#x} r25={r25v:#x} "
                  f"r27={r27v:#x} r29={r29v:#x}")
            if r16v:
                nn = memread(r16v + r25v, 4)
                d2 = memread(r16v + 8, 4)
                c0 = memread(r16v, 4)
                print(f"            n={nn[0] & 0xffffffff if nn else -1:#x} "
                      f"desc2={d2[0] & 0xffffffff if d2 else -1:#x} "
                      f"comp0={c0[0] & 0xff if c0 else -1:#x}")
            if r23v:
                st = memread(r23v, 16)
                if st:
                    print(f"   stage[r23]: {words_hex(st, 4)}")
                    stage1 = st[1] & 0xFFFFFFFF
                    src = memread(stage1, 0x40)
                    print(f"   stage1={stage1:#x} src: {words_hex(src, 16)}")
            cmw = memread(C + 0x60, 32)
            print(f"   cm(pre): {words_hex(cmw, 8)}")
        # The commit block's stage1 restage (C08Run a2e0): the toggle
        # [r23+0x4f30] picks the slot sel; stage1 (r2, about to store)
        # = [r29+0x2c] + 0x1030 + sel·0x2790 — the write-back source
        # is the SLOT's 0x1030 code row (the cwbuf-head pair). Capture
        # the toggle, the slot base and the new stage1.
        if pc == 0xA2E0:
            r23v = w[23] & 0xFFFFFFFF
            r29v = w[29] & 0xFFFFFFFF
            r2v = w[2] & 0xFFFFFFFF
            print(f"            r23={r23v:#x} r29={r29v:#x} "
                  f"new_stage1(r2)={r2v:#x}")
            if r23v:
                tg = memread(r23v + 0x4F30, 4)
                print(f"   toggle[r23+0x4f30]="
                      f"{tg[0] & 0xffffffff if tg else -1:#x}")
            if r29v:
                sb = memread(r29v + 0x2C, 4)
                print(f"   slotbase[r29+0x2c]="
                      f"{sb[0] & 0xffffffff if sb else -1:#x}")
        # The quantiser table pointer slots (point 33): the Setup
        # jump-table's pc-relative pointer table (0x66dc/0x66e4 read
        # [0x101b4]/[0x101b8] for bits<=9, [0x101bc]/[0x101c0] for
        # bits>9) — the file slots are relocation-zero; the runtime
        # values are the resolved table addresses. Dump the slots and
        # follow them (the first 8 words of each target identify the
        # dq/incr/log arrays).
        slots = memread(0x101B4, 16)
        if slots and len(slots) >= 16:
            print(f"   tblslots: {words_hex(slots, 4)}")
            for k, nm in ((0, "t0"), (4, "t1"), (8, "t2"), (12, "t3")):
                p = slots[k] & 0xFFFFFFFF
                if p:
                    tw = memread(p, 32)
                    if tw:
                        print(f"   {nm}@{p:#x}: {words_hex(tw, 8)}")
        # The CMFB analysis capture (0x5f60 = CmfbPRPDAnalysisFilter8Bands
        # entry, round-20 point 21): r0 = the analysis state, r1/r2 = the
        # per-input descriptor structs (fields +0/+4/+8/+0x18 per the
        # prologue decode) — dump the structs, the ring bookkeeping
        # (state+0x848/0x84c/0x854) and the windows the struct words
        # point into (the prototype/coeff streams the runners consume).
        if pc == 0x5F60:
            r2v = (w[2] if len(w) > 2 else 0) & 0xFFFFFFFF
            r3v = (w[3] if len(w) > 3 else 0) & 0xFFFFFFFF
            print(f"            r2={r2v:#x} r3={r3v:#x}")
            st = memread(r0 & 0xFFFFFFFF, 0x40)
            ring = memread((r0 & 0xFFFFFFFF) + 0x848, 0x18)
            i1 = memread(r1 & 0xFFFFFFFF, 0x20)
            i2 = memread(r2v, 0x20)
            print(f"   anlst : {words_hex(st, 16)}")
            print(f"   ring  : {words_hex(ring, 6)}")
            print(f"   in1   : {words_hex(i1, 8)}")
            print(f"   in2   : {words_hex(i2, 8)}")
            for nm, base in (("in1", i1), ("in2", i2)):
                for k in (0, 1):
                    if not base or len(base) <= k:
                        continue
                    p = base[k] & 0xFFFFFFFF
                    # a workspace-shaped pointer only (the capture
                    # layout is 0x38000..0x60000)
                    if 0x30000 <= p < 0x62000:
                        win = memread(p, 64)
                        print(f"   {nm}[{k:#x}]@{p:#x}: {words_hex(win, 16)}")
        # The PUMP witness (0xc890 = the ComprRun Process-call site:
        # post-pump, PRE-quantize — the round-15w in-place write-back
        # has not run yet; 0xc734 = the ComprRun ENTRY: pre-pump — the
        # pair brackets every pump's bookkeeping (pend/io[4]/comp8/
        # cwbuf) without watchpoint-rollback ambiguity): the CWBuf
        # region, the io struct (state+0xc) and the composer counter
        # fields. This pins the pump's addressing + FIFO mechanics.
        if pc == 0xC890 or pc == 0xC734:
            # The CWBuf window: 40 words for the baseline c=8 route;
            # C4_DUMP_CWBUF widens it (the COMP=480 operating point
            # pumps 480 words per Process — 0x7c0 bytes covers 480
            # words + the head).
            cw_len = int(os.environ.get("C4_DUMP_CWBUF", "160"), 0)
            cw = memread(C + 0x10, cw_len)
            # The ws staging windows (round-25/28 witness need). The
            # pointers live at [0x38008]/[0x3800C] — the workbuf-head
            # desc words the C08Run a144/a14c rewrite (the c4_probe
            # flow dump's desc8/descC source; ENC_DESC[8]/[0xc] are
            # the OUTPUT buffers, not the staging — point 26's miss).
            for nm, addr in (("wsA", 0x38008), ("wsB", 0x3800C)):
                pr = memread(addr, 4)
                p = pr[0] & 0xFFFFFFFF if pr else 0
                if not p:
                    continue
                for off, ln in ((0x00, 0x40), (0x1030, 0x20),
                                (0x2030, 0x60), (0x27e0, 0x20)):
                    w = memread(p + off, ln)
                    print(f"   {nm}+{off:#x}@{p + off:#x}: "
                          f"{words_hex(w, ln // 4)}")
            io = memread(op.WS_STATE + 0xC, 32)
            c0 = memread(C, 16)              # byte0/bands/comp8/[C+0xc]
            cnt = memread(C + 0x29C8, 48)    # cap(0)..budget(0x29f0): 12 words
            print(f"   cwbuf: {words_hex(cw, cw_len // 4)}")
            print(f"   io:    {words_hex(io, 8)}")
            b0 = c0[0] & 0xFF if c0 else -1
            print(f"   ctrs:  byte0={b0:#x} bands={c0[1] if len(c0) > 1 else -1} "
                  f"comp8={c0[2] if len(c0) > 2 else -1:#x} c0c={c0[3] if len(c0) > 3 else -1:#x}")
            if cnt and len(cnt) >= 12:
                # The word indices: 0x29c8=cnt[0] cap, 0x29cc=cnt[1] N,
                # 0x29d8=cnt[4], 0x29dc=cnt[5], 0x29e0=cnt[6],
                # 0x29e4=cnt[7] pend, 0x29e8=cnt[8] consumed,
                # 0x29f0=cnt[10] budget.
                print(f"          cap={cnt[0]:#x} N={cnt[1]:#x} "
                      f"d29dc={cnt[5]:#x} d29e0={cnt[6]:#x} pend={cnt[7]:#x} "
                      f"cons={cnt[8]:#x} budget={cnt[10]:#x}")
            elif cnt:
                print(f"          cnt={words_hex(cnt, len(cnt))}")
            # The quantize-front state at the Process call: the workbuf
            # pointer chain ([[C+0x2a20]]) + its head.
            wb = memread(C + 0x2A20, 4)
            if wb and (wb[0] & 0xFFFFFFFF):
                ws = memread(wb[0] & 0xFFFFFFFF, 16)
                print(f"   wb[0]@{wb[0] & 0xFFFFFFFF:#x}: {words_hex(ws, 4)}")
            # The Process-INPUT state (the quantize-side comparison):
            # the d21xx control block (mask @0x21e0), the FT reset
            # words @0x22f4, the huff gate @0x2968, the N mask @0x29f8
            # and the record blocks. Round 26h: the span covers BOTH
            # variant 0 (words 0..52, C+0x1b10..0x1be4) AND variant 1
            # (words 53..105, C+0x1be4..0x1cb8) — the strategy-1
            # R3_FIX (the vendor row's producer, wsA+0x1030 480/480)
            # seeds from the VARIANT-1 triple (C+0x1c34 = word 73),
            # which the 0xD4 span never covered. The +0x5c write-back
            # slot (R3_LPC's output, R3_FIX's CLEAR-path read) is at
            # words 23-25 (variant 0) / 76-78 (variant 1).
            ctl = memread(C + 0x21B0, 64)
            rsw = memread(C + 0x22F4, 16)
            hg = memread(C + 0x2968, 4)
            nmk = memread(C + 0x29F8, 4)
            rec = memread(C + 0x1B10, 0x1A8)
            print(f"   ctl21: {words_hex(ctl, 16)}")
            print(f"   rsw22f4: {words_hex(rsw, 4)} "
                  f"huff={hg[0] & 0xFFFFFFFF if hg else -1:#x} "
                  f"nmask={nmk[0] & 0xFFFFFFFF if nmk else -1:#x}")
            if rec:
                nz = [(i, v & 0xFFFFFFFF) for i, v in enumerate(rec) if v]
                print(f"   rec1b10 nz={nz}")
        # Round 26: the vendor's EntropySearch k_bytes — GRiceWrite's
        # arg1 (r1) = the EntropySearch output buffer (GRice_C10's
        # r29+0x10 stack local; memset 0x50 at b3a4; filled by the b3e0
        # EntropySearch call; consumed by GRiceWrite at b498 — the
        # 0xb210 entry sees r1 = the filled buffer). Layout per the 16w
        # decode: [0xc] = max_k, the per-block k's follow (64-code
        # blocks). The full 80-byte dump pins the layout empirically.
        # The comparison target: the mirror's entropy_search at the op
        # point (480 codes / 8 blocks — the k rule was only Z1-verified
        # at count=8), to resolve the Rice window [10-13].
        if pc == 0xB210 or pc == 0xB458:
            # Round 26c: the packed data region + the handle state — the
            # stream bytes as the drive packed them (the Wr2Pkt move
            # copies data[0..] → enc[2..]). At 0xB458 (right after the
            # WBA branch, before UE/chunk/pred) the handle acc/bitpos
            # pin the Begain carry's bitpos; at 0xB210 (GRiceWrite
            # entry) the data head = carry+WBA+UE+chunk+pred bits.
            dat16 = memread(0x473C0, 16)
            if dat16:
                dbs = b"".join(
                    (w & 0xFFFFFFFF).to_bytes(4, "little") for w in dat16
                )
                print(f"   data16@0xb210: "
                      f"{' '.join(f'{b:02x}' for b in dbs)}")
            hbase = C + 0x2280
            hacc = memread(hbase + 0x8, 16)
            if hacc and len(hacc) >= 4:
                print(f"   handle: acc={hacc[0] & 0xff:#04x} "
                      f"bitpos={hacc[1] & 0xff} "
                      f"read={hacc[2] & 0xffffffff:#x} "
                      f"write={hacc[3] & 0xffffffff:#x}")
        if pc == 0xB430:
            # Round 26e: the ft=0x10 field-write call — r0 = handleA,
            # r1 = value, r2 = width (the drive#2 prologue bits).
            print(f"   FIELD@b430: r0={r0 & 0xFFFFFFFF:#x} "
                  f"r1={r1 & 0xFFFFFFFF:#x} "
                  f"r2={w[2] & 0xFFFFFFFF:#x}")
        if pc == 0xB460:
            # Round 26e: the WriteUExGR call — r1 = the UE value
            # (0 or max_k — the stale-register question).
            print(f"   UE@b460: r0={r0 & 0xFFFFFFFF:#x} "
                  f"r1={r1 & 0xFFFFFFFF:#x}")
        if pc == 0x73D4 or pc == 0x7420:
            # Round 26d: WBA entry / path-B entry — r0 = composer,
            # bands = memw(r0+4), the path-A input = memw(r0+0x22f4),
            # r1 = the emit fn, r2 = handleA, r3 = the table.
            r0v = r0 & 0xFFFFFFFF
            bw = memread(r0v + 4, 4) if r0v else None
            iw = memread(r0v + 0x22F4, 4) if r0v else None
            print(f"   WBA@{pc:#x}: r0={r0v:#x} r1={r1 & 0xFFFFFFFF:#x} "
                  f"r2={w[2] & 0xFFFFFFFF:#x} r3={w[3] & 0xFFFFFFFF:#x} "
                  f"bands={bw[0] & 0xFFFFFFFF if bw else -1:#x} "
                  f"in22f4={iw[0] & 0xFFFFFFFF if iw else -1:#x}")
        if pc == 0x7400:
            # Round 26d: the path-A GolombRiceEncode call — r0 = out
            # (stack), r1 = the ACTUAL input word (the flipped-packet
            # 0x73f4 may make 0x73fc read the fresh r0 = r29!), r2 = k,
            # r3 = r3_in.
            print(f"   WBA@7400: r0={r0 & 0xFFFFFFFF:#x} "
                  f"r1={r1 & 0xFFFFFFFF:#x} r2={w[2] & 0xFFFFFFFF:#x} "
                  f"r3={w[3] & 0xFFFFFFFF:#x}")
        if pc == 0x7408:
            # Round 26d: write#1's callr — r0 = handle, r1/r2 = the
            # ACTUAL (value, width) pair write#1 emits.
            print(f"   WBA@7408: r0={r0 & 0xFFFFFFFF:#x} "
                  f"r1={r1 & 0xFFFFFFFF:#x} r2={w[2] & 0xFFFFFFFF:#x} "
                  f"r16={w[16] & 0xFFFFFFFF:#x} r17={w[17] & 0xFFFFFFFF:#x}")
        if pc == 0x7414:
            # Round 26d: write#2's callr — r1/r2 = word0/width0.
            print(f"   WBA@7414: r0={r0 & 0xFFFFFFFF:#x} "
                  f"r1={r1 & 0xFFFFFFFF:#x} r2={w[2] & 0xFFFFFFFF:#x}")
        if pc == 0x740C:
            # Round 26d: WBA path-A emit forensics — the stop fires
            # right after write#1 (the 0x7408 callr) and before the
            # word0/width0 stack load: r1/r2 = write#1's args, r3 =
            # width0, r19 = bands, r16 = the emit fn, r17 = handleA,
            # stack[r29+0..0x10] = the GolombRiceEncode output
            # [word0, width0, word1, width1].
            r29v = (w[29] if len(w) > 29 else 0) & 0xFFFFFFFF
            st = memread(r29v, 16) if r29v else None
            print(f"   WBA@740c: r1={r1 & 0xFFFFFFFF:#x} "
                  f"r2={w[2] & 0xFFFFFFFF:#x} "
                  f"r3={w[3] & 0xFFFFFFFF:#x} "
                  f"r16={w[16] & 0xFFFFFFFF:#x} "
                  f"r17={w[17] & 0xFFFFFFFF:#x} "
                  f"bands={w[19] & 0xFFFFFFFF:#x} r29={r29v:#x}")
            if st:
                print(f"   WBA stack: {words_hex(st, 4)}")
        if pc == 0xB210:
            r1v = r1 & 0xFFFFFFFF
            kb = memread(r1v, 80)
            if kb:
                bs = b"".join(
                    (w & 0xFFFFFFFF).to_bytes(4, "little") for w in kb
                )
                print(f"   kbuf@{r1v:#x}: "
                      f"{' '.join(f'{b:02x}' for b in bs)}")
            else:
                print(f"   kbuf@{r1v:#x}: READ-FAIL")
            # Round 26c: the PredictorInfo inputs AT the GRiceWrite
            # entry — PredictorInfo (b490) has just run and nothing
            # rewrites the C words before b498, so these are the exact
            # values the vendor's pred path consumed (the wide-log
            # 0xc6b0 captures were the call#2 RETURN — the wrong
            # moment for drive#1, which runs BEFORE call#2).
            for nm, off, ln in (
                ("gates22f4", 0x22F4, 8),
                ("strats231c", 0x231C, 4),
                ("c21b4_21b4", 0x21B4, 4),
                ("w2324_2324", 0x2324, 8),
                ("m22d48_22d4", 0x22D4, 8),
                ("w22dc_22dc", 0x22DC, 4),
                ("cm_60", 0x60, 8),
                ("ft_12a5", 0x12A5, 4),
            ):
                wv = memread(C + off, ln)
                print(f"   {nm}: "
                      f"{words_hex(wv, max(1, ln // 4)) if wv else 'FAIL'}")
        # data region head + ENC_OUT head (C4_ENC_LEN: the round-25
        # packet ground truth — the full frame payload width; the
        # Run entry is BEFORE the frame's Process, so the head is the
        # previous frame's post-finalize ENC_OUT).
        dat = memread(DATA, 16)
        enc_len = int(os.environ.get("C4_ENC_LEN", "32"), 0)
        enc = memread(ENC_OUT, enc_len)
        print(f"   data: {words_hex(dat, 4)}")
        print(f"   enc : {words_hex(enc, max(8, enc_len // 4))}")
        # The GRice_C10 drive inputs (meaningful at the 0xb390 hits —
        # the round-18 re-capture on the 294-flip image): the code
        # matrix at C+0x60, the pred fields, the gw symbol window, the
        # band record and the two accumulators.
        def hx(ws):
            return " ".join(f"{(w & 0xffffffff):08x}" for w in (ws or []))
        # C4_CM_LEN: the code-matrix window (default 32 = 8 words; the
        # round-24 wb_src trace widens it to 512 = 128 words to check
        # the row's uniformity at the drive entry).
        cm = memread(C + 0x60, int(os.environ.get("C4_CM_LEN", "32"), 0))
        nb = memread(C + 4, 4)
        c21b4 = memread(C + 0x21B4, 4)
        c22c8 = memread(C + 0x22C8, 32)  # sym window + m22d4/m22d8/w22dc
        gates = memread(C + 0x22F4, 8)
        strats = memread(C + 0x231C, 4)
        w2324 = memread(C + 0x2324, 8)
        accs = memread(C + 0x2A10, 4)   # acc2a10 + smp2a18 (u64 pairs)
        recs = memread(C + 0x2344, 47)
        print(f"   drive: nb={nb[0] if nb else -1} "
              f"c21b4={c21b4[0] if c21b4 else -1} cm={hx(cm)}")
        print(f"          c22c8={hx(c22c8)}")
        print(f"          gates={hx(gates)} "
              f"strats={(strats[0] & 0xff) if strats else -1:#04x} "
              f"w2324={hx(w2324)}")
        if accs and len(accs) >= 4:
            a = (accs[0] & 0xFFFFFFFF) | ((accs[1] & 0xFFFFFFFF) << 32)
            s = (accs[2] & 0xFFFFFFFF) | ((accs[3] & 0xFFFFFFFF) << 32)
            print(f"          acc2a10={a:#x} smp2a18={s:#x}")
        nz = [(i, v & 0xFFFFFFFF) for i, v in enumerate(recs or []) if v]
        print(f"          rec nz={nz}")
        sys.stdout.flush()
        if stops >= max_stops:
            break
        # the skip dance: remove, step past the entry, re-add.
        # Round 26h cont.19: the SINGLE-STEP `s` DOES NOT STOP on this
        # QEMU hexagon — each `s` runs to the next breakpoint or the
        # encode end (the 10s recv timeout × 6 steps = the 56s/hit
        # measured at 0x6cec: 16 hits × 56s = the 900s GUARD exactly).
        # The leapfrog instead: remove the bp, drop a TEMPORARY Z0 at
        # bp+4 (the next word — the packet continues there), continue
        # (stops at bp+4 immediately), remove the temp, re-add the
        # original. Two stops per site, no single-step involved.
        s.sendall(pkt(f"z0,{WR2PKT:x},4".encode()))
        recv_pkt(5)
        s.sendall(pkt(f"Z0,{WR2PKT + 4:x},4".encode()))
        recv_pkt(5)
        s.sendall(pkt(b"c"))
        recv_pkt(20)
        s.sendall(pkt(f"z0,{WR2PKT + 4:x},4".encode()))
        recv_pkt(5)
        s.sendall(pkt(f"Z0,{WR2PKT:x},4".encode()))
        recv_pkt(5)

    # Round 26h cont.11: the Z0-integrity check — if the gdbstub's Z0
    # PATCHES guest code (and the restore is imperfect), the breakpoint
    # words differ from the .so bytes after the run and the flow itself
    # is config-dependent. .so originals: 0x7ee8=c4054367, 0x5020=
    # f501c002, 0x8f00=b0184098, 0x6cec=?, 0x89e0=5bff54b8.
    print("Z0 integrity:")
    for addr, orig in ((0x7EE8, 0xC4054367), (0x5020, 0xF501C002),
                       (0x8F00, 0xB0184098), (0x89E0, 0x5BFF54B8),
                       (0x63D0, None)):
        wv = memread(addr, 4)
        cur = wv[0] & 0xFFFFFFFF if wv else None
        tag = "OK" if (orig is None or cur == orig) else "PATCHED!"
        so_s = "n/a" if orig is None else f"{orig:#010x}"
        cur_s = "unreadable" if cur is None else f"{cur:#010x}"
        print(f"   {addr:#x}: {cur_s} (so={so_s}) {tag}")
    # Round 26h cont.11: the FULL-IMAGE diff — read the guest's code
    # region back and compare against the freshly-built flat image.
    # The stale-write quirk corrupts guest CODE at runtime (0x8f00
    # was caught by the police); this finds EVERY corrupted word.
    try:
        flat = open(globals().get("_IMG_PATH", ""), "rb").read()
        chunk = 4096
        diffs = 0
        for off in range(0, min(len(flat), 0x11000), chunk):
            seg = memread(off, min(chunk, len(flat) - off))
            if not seg:
                continue
            want = flat[off:off + 4 * len(seg)]
            got = b"".join((w & 0xFFFFFFFF).to_bytes(4, "little")
                           for w in seg)
            if want[:len(got)] != got:
                for i in range(0, len(got), 4):
                    a, b = want[i:i + 4], got[i:i + 4]
                    if a != b:
                        print(f"   IMGDIFF {off + i:#x}: "
                              f"guest={b.hex()} image={a.hex()}")
                        diffs += 1
                        if diffs > 40:
                            break
            if diffs > 40:
                break
        print(f"   imgdiff total (capped 40): {diffs}")
    except Exception as e:
        print(f"   imgdiff skipped: {e}")
    # Round 26h cont.21: the ROW dumps — the real flow's row producer
    # writes wsB-based rows (the capture: r16=0x38040, r27=0x39070 =
    # ws+0x1030). Read the row head + tail for the final-frame check.
    # Round 26h cont.23: the PACKET buffers — ENC_OUT = 0x5E000, the
    # per-frame packets at the desc offsets (bufA = OUT, bufB = OUT+
    # 0x800, bufC = OUT+0x1000): the vendor's f0-f3 packets = the
    # DIRECT mirror comparison.
    for nm, a, ln in (("pktA", 0x5E000, 0x60), ("pktB", 0x5E800, 0x60),
                      ("pktC", 0x5F000, 0x60)):
        pw = memread(a, ln)
        if pw:
            print(f"   {nm}@{a:#x}: {words_hex(pw, 16)}")
    # Round 26h cont.25: the FULL output region — 0x5e000..0x5f800
    # (1536 bytes = the 3 buffers) as one hex line set for the offline
    # byte-diff against .scratch/vendor_f*_enc.bin.
    full = memread(0x5E000, 0x1800)
    if full:
        for i in range(0, len(full), 16):
            print(f"   OUT+{i * 4:#05x}: "
                  + " ".join(f"{w & 0xffffffff:08x}"
                             for w in full[i:i + 16]))
    # Round 26h cont.29: the bitpool state — state+0x54 = the pool
    # (the BitPoolAdjust output), state+0x44 = the numerator, state+4
    # = the bitrate, state+0x70 = the pool-derived mode (85 -> 0x11).
    fw = memread(0x47310, 8)
    if fw:
        b = fw[0] & 0xffffffff
        print(f"   framer_final[0:4] = {(b & 0xff):02x} "
              f"{(b >> 8) & 0xff:02x} {(b >> 16) & 0xff:02x} "
              f"{(b >> 24) & 0xff:02x}")
    # Round 26h cont.46: the compression-config BYTE TABLE — the
    # COMP2 = the index; the table[COMP2] = the config entry.
    tbl = memread(0x44000, 0x800)
    if tbl:
        for i in range(0, len(tbl), 32):
            print(f"   TBL+{i:#05x}: "
                  + " ".join(f"{w & 0xffffffff:08x}"
                             for w in tbl[i:i + 32]))
    for nm, a in (("pool(0x54)", 0x44054), ("num(0x44)", 0x44044),
                  ("rate(4)", 0x44004), ("p70", 0x44070),
                  ("s3c(0x3c)", 0x4403C), ("s38", 0x44038),
                  ("mode2(9)", 0x44009), ("mode1(0x35)", 0x44035)):
        wv = memread(a, 4)
        print(f"   {nm} = {wv[0] & 0xffffffff:#x}" if wv
              else f"   {nm} = unreadable")
    for nm, a in (("rowB", 0x39070), ("rowA", 0x3B7D0)):
        rw = memread(a, 256)
        if rw:
            print(f"   {nm}@{a:#x} [0:16]: {words_hex(rw, 16)}")
            print(f"   {nm} [240:248]: "
                  + " ".join(f"{w & 0xffffffff:08x}" for w in rw[240:248]))
    # final state: ENC_OUT + the per-frame field blocks (OUT0/B.wp/
    # data0 per frame at R+0x40+i*0x30) — the same words c4_probe
    # prints, for correlating the hit sequence with the frames.
    print(f"total hits: {stops}")
    enc = memread(ENC_OUT, 32)
    print(f"FINAL enc : {words_hex(enc, 8)}")
    R = c4_probe.R
    for i in range(c4_probe.NFRAMES):
        f = memread(R + 0x40 + i * 0x30, 48)
        if f:
            # +0x08 A.wp +0x0c data0 +0x10 OUT0 +0x14 B.wp
            print(f"FINAL f{i}: data0={(f[3] or 0) & 0xffffffff:08x} "
                  f"OUT0={(f[4] or 0) & 0xffffffff:08x} "
                  f"B.wp={(f[5] or 0) & 0xffffffff:08x} "
                  f"c2264={(f[10] or 0) & 0xffffffff:08x}")


if __name__ == "__main__":
    main()