#!/usr/bin/env python3
"""Vendor AxFramerWrPadding validation probe.

Runs the *user-supplied* library's AxFramerWrPadding (0x6df4, the live
run-length padding writer shared by the packet framers) under
qemu-system-hexagon with a byte-fill memset stub at its memset@plt slot,
and reads back the padded bit-buffer region plus every struct side
effect. This pins the run-length padding layout (short tail byte vs the
0x80 marker + 0xff run + tail long form) and the magic-division run
count, against synthetic framer fixtures.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic. See tools/validate_blockr3q/README.md for the shared probe
technique.

Model under test (from the disassembly):
    L = (framer[0x18] + framer[0x4]) - framer[0x14]
    framer[0x18] += framer[0x4]                      (always)
    *framer[0xa0] = r4                               (always, 0x6e1c)
    if L <= 0: out3[0x8] = framer[0x14]; return
    if r2: r2[0x14] = L
    if framer[0x8] == 0: out3[0x8] = framer[0x14]; return
    framer[0x14] = new_total
    memset(buffer + consumed_old, 0, L)              (zero the region)
    *framer[0xa0] = 0x80                             (0x6e7c, same group)
    if L <= 0xff:  buffer[consumed_old + L - 1] = L - 1        (tail)
    else:
        buffer[consumed_old] = 0x80                  (marker)
        R = (L - 256) // 255                          (magic div, 0 if L<=510)
        memset(buffer + new_total - R - 1, 0xff, R + 1)  (run at end)
        buffer[new_total - R - 2] = (L - 256) - 255*R      (tail)
    out3[0x8] = new_total
    r1[0x22a0] = <GOT global>                          (side effect)

Usage:
    frwpad_probe.py probe <libaptXAdaptiveEnc3.so> [variant]
    frwpad_probe.py emit  <libaptXAdaptiveEnc3.so>

`emit` runs the battery and prints the paste-ready
`vendor_framer_wr_padding_matches` test for `crates/aptx-r3`.

Variants: short, short1, long255, long256, long300, long511, long766,
long767, off5, zero, neg, noflag, alias, nor2. (`alias` — the marker
pointing into the padded region, which the zeroing then clears — is a
documented edge case the separate-byte mirror does not model, so it is
excluded from `emit`.)

Requires: qemu-system-hexagon and llvm-nm / llvm-objdump / llvm-mc /
llvm-objcopy (via LLVM_BIN).
"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

LLVM = os.environ.get("LLVM_BIN", "")
QEMU = os.environ.get("QEMU_HEXAGON", "qemu-system-hexagon")

# ---- fixed memory map (all immediates < 0x8000) -----------------------
HARNESS = 0x0000
FRAMER = 0x2000          # 0xb0 bytes (fields up to 0xa0+4)
BUFFER = 0x2100          # 0x400 bytes, sentinel 0xCC
MARKER = 0x2500          # standalone marker byte
R2OUT = 0x2510           # optional out ([0x14])
R3OUT = 0x2530           # out ([0x8])
CTX = 0x4000             # r1 ctx, [0x22a0] at 0x62a0
GOT_FILL = 0x10000       # sentinel region for the GOT read (0x1400 bytes)
GOT_FILL_LEN = 0x1400
STACK = 0x7F00           # r29 = r30
FUNC = 0x6DF4            # AxFramerWrPadding
FUNC_SIZE = 0x13C
MEMSET = 0x6F40          # byte-fill memset stub (after the function)

SENT_BUF = 0xCC          # bit-buffer pre-fill
SENT_MARKER = 0xAA       # marker byte pre-fill
SENT_OUT = 0x55          # out-struct pre-fill
SENT_GOT = 0x5A5A5A5A    # GOT-region pre-fill


def variant_params(name):
    p = {
        "fr4": 10,        # framer[0x4] "new" amount
        "acc": 0,         # framer[0x18] accumulated
        "consumed": 0,    # framer[0x14]
        "flag": 1,        # framer[0x8]
        "r4": 0x3C,       # marker byte input
        "marker_in_buf": False,  # point framer[0xa0] into the buffer?
        "r2_null": False,
    }
    if name == "short":
        pass
    elif name == "short1":
        p["fr4"] = 1
    elif name == "long255":
        p["fr4"] = 255
    elif name == "long256":
        p["fr4"] = 256
    elif name == "long300":
        p["fr4"] = 300
    elif name == "long511":
        p["fr4"] = 511
    elif name == "long766":
        p["fr4"] = 766
    elif name == "long767":
        p["fr4"] = 767
    elif name == "zero":
        p["fr4"] = 0
        p["acc"] = 5
        p["consumed"] = 5
    elif name == "neg":
        p["fr4"] = 0
        p["acc"] = 0
        p["consumed"] = 10
    elif name == "noflag":
        p["flag"] = 0
    elif name == "alias":
        p["marker_in_buf"] = True
    elif name == "nor2":
        p["r2_null"] = True
    elif name == "off5":
        p["consumed"] = 5
        p["fr4"] = 10
    else:
        raise SystemExit(f"unknown variant {name!r}")
    return p


def _tool(name):
    return os.path.join(LLVM, name) if LLVM else name


def sh(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


def s32(v):
    if v is None:
        return None
    return v - (1 << 32) if v >= (1 << 31) else v


def nm_func(so, name):
    out = sh([_tool("llvm-nm"), "-S", so]).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] == "T" and parts[3] == name:
            return int(parts[0], 16), int(parts[1], 16)
    raise SystemExit(f"symbol {name} not found in {so}")


def read_text(so, vaddr, size):
    with open(so, "rb") as f:
        f.seek(vaddr)
        return f.read(size)


def by(b, per=8):
    return "\n".join(
        "    .byte " + ",".join(f"0x{x:02x}" for x in b[i : i + per])
        for i in range(0, len(b), per)
    )


def build_image(so, p):
    func_addr, func_size = nm_func(so, "AxFramerWrPadding")
    assert func_size == FUNC_SIZE, f"unexpected size {func_size:#x}"
    dis = sh([
        _tool("llvm-objdump"), "-d",
        f"--start-address={func_addr:#x}", f"--stop-address={func_addr + func_size:#x}", so,
    ]).stdout
    m = re.search(r"call\s+0x([0-9a-f]+)\s+<memset@plt>", dis)
    assert m, "memset@plt call not found"
    memset_plt = int(m.group(1), 16)

    fr4, acc, consumed, flag = p["fr4"], p["acc"], p["consumed"], p["flag"]
    marker_addr = (BUFFER + consumed + 5) if p["marker_in_buf"] else MARKER
    r2_addr = 0 if p["r2_null"] else R2OUT

    framer_words = [0] * 0x2C  # 0xb0 bytes / 4
    framer_words[0x4 // 4] = fr4
    framer_words[0x8 // 4] = flag
    framer_words[0xC // 4] = BUFFER
    framer_words[0x14 // 4] = consumed
    framer_words[0x18 // 4] = acc
    framer_words[0xA0 // 4] = marker_addr
    framer_asm = "\n".join(f"    .word {w & 0xFFFFFFFF:#x}" for w in framer_words)
    buf_asm = "\n".join("    .byte " + f"{SENT_BUF:#x}" for _ in range(0x40))
    got_asm = "\n".join("    .word " + f"{SENT_GOT:#x}" for _ in range(GOT_FILL_LEN // 4))

    # .org sections MUST ascend: FRAMER, BUFFER, memset_plt, ctx sentinel,
    # function, MEMSET stub, GOT sentinel.
    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    r0 = #{MARKER:#x}
    r1 = #{SENT_MARKER:#x}
    memw(r0) = r1
    r0 = #{R2OUT:#x}
    r1 = #{SENT_OUT:#x}
    memw(r0+#0x14) = r1
    r0 = #{R3OUT:#x}
    r1 = #{SENT_OUT:#x}
    memw(r0+#0x8) = r1
    r0 = #{CTX + 0x22A0:#x}
    r1 = #{SENT_OUT:#x}
    memw(r0) = r1
    // AxFramerWrPadding(r0=framer, r1=ctx, r2=optout, r3=out, r4=marker byte)
    r0 = #{FRAMER:#x}
    r1 = #{CTX:#x}
    r2 = #{r2_addr:#x}
    r3 = #{R3OUT:#x}
    r4 = #{p["r4"] & 0xFF:#x}
    call FRWPAD
spin:
    jump spin

.org {FRAMER:#x}
{framer_asm}
.org {BUFFER:#x}
{buf_asm}
.org {memset_plt:#x}
    jump MEMSET
.org {CTX + 0x22A0:#x}
    .word {SENT_OUT:#x}
.org {func_addr:#x}
FRWPAD:
{by(read_text(so, func_addr, func_size))}
.org {MEMSET:#x}
MEMSET:
    // memset(dst=r0, c=r1, len=r2): byte fill; preserves r16-r31 and r31.
    r3 = r0
    r5 = r2
    r6 = #0x1
    p0 = cmp.eq(r5, #0x0)
    if (p0) jumpr r31
mloop:
    memb(r3) = r1
    r3 = add(r3, r6)
    r5 = sub(r5, r6)
    p0 = cmp.eq(r5, #0x0)
    if (!p0) jump mloop
    jumpr r31
.org {GOT_FILL:#x}
{got_asm}
"""


def monitor_cmd(sock, cmd, timeout=2.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    s.settimeout(timeout)
    time.sleep(0.2)
    try:
        s.recv(65536)
    except OSError:
        pass
    s.sendall((cmd + "\n").encode())
    time.sleep(0.25)
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
            if b"(qemu)" in out:
                break
    except OSError:
        pass
    s.close()
    return out.decode(errors="replace")


def words(txt, count):
    vals = []
    for line in txt.splitlines():
        if ":" not in line:
            continue
        head, _, rest = line.partition(":")
        if not re.match(r"^[0-9a-f]{8}$", head.strip()):
            continue
        for v in rest.split():
            try:
                vals.append(int(v, 16))
            except ValueError:
                pass
    return (vals + [0] * count)[:count]


def read_bytes(sock, addr, count):
    """Read `count` little-endian bytes via the qemu monitor."""
    if count <= 0:
        return []
    nwords = (count + 3) // 4
    ws = words(monitor_cmd(sock, f"xp/{nwords}xw {addr:#x}"), nwords)
    out = []
    for w in ws:
        for i in range(4):
            out.append((w >> (8 * i)) & 0xFF)
    return out[:count]


def run_probe(so, name):
    p = variant_params(name)
    asm = build_image(so, p)
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "case.s")
        op = os.path.join(td, "case.o")
        bp = os.path.join(td, "case.bin")
        sock = os.path.join(td, "case.sock")
        with open(sp, "w") as f:
            f.write(asm)
        sh([_tool("llvm-mc"), "-triple=hexagon", "-filetype=obj", sp, "-o", op])
        sh([_tool("llvm-objcopy"), "-O", "binary", op, bp])
        proc = subprocess.Popen(
            [QEMU, "-machine", "virt",
             "-device", f"loader,file={bp},addr=0x0",
             "-display", "none",
             "-monitor", f"unix:{sock},server,nowait"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)
        try:
            L = p["acc"] + p["fr4"] - p["consumed"]
            obs = {"L": L}
            start = BUFFER + p["consumed"]
            obs["head"] = words(monitor_cmd(sock, f"xp/8xw {start:#x}"), 8)
            tail_at = start + max(L - 16, 0)
            obs["tail"] = words(monitor_cmd(sock, f"xp/4xw {tail_at:#x}"), 4)
            maddr = (BUFFER + p["consumed"] + 5) if p["marker_in_buf"] else MARKER
            obs["marker"] = words(monitor_cmd(sock, f"xp/1xw {maddr:#x}"), 1)
            obs["r2"] = words(monitor_cmd(sock, f"xp/1xw {R2OUT + 0x14:#x}"), 1)
            obs["r3"] = words(monitor_cmd(sock, f"xp/1xw {R3OUT + 0x8:#x}"), 1)
            obs["ctx"] = words(monitor_cmd(sock, f"xp/1xw {CTX + 0x22A0:#x}"), 1)
            obs["framer14"] = words(
                monitor_cmd(sock, f"xp/2xw {FRAMER + 0x14:#x}"), 2)
            # full region + surrounding sentinels (for the emitted test)
            obs["region"] = read_bytes(sock, start, max(L, 0))
            obs["post"] = read_bytes(sock, BUFFER + p["acc"] + p["fr4"], 4)
            pre_at = BUFFER + p["consumed"] - 4 if p["consumed"] >= 4 else None
            obs["pre"] = read_bytes(sock, pre_at, 4) if pre_at else []
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, obs


def hexbytes(ws):
    out = []
    for w in ws:
        for i in range(4):
            out.append(f"{(w >> (8 * i)) & 0xFF:02x}")
    return " ".join(out)


def report(name, p, obs):
    L = obs["L"]
    consumed = p["consumed"]
    new_total = p["acc"] + p["fr4"]
    print(f"== variant: {name} (L={L} consumed={consumed} new_total={new_total}"
          f" flag={p['flag']} r4={p['r4']:#x}) ==")
    print(f"  head[consumed..+16]: {hexbytes(obs['head'])}")
    if L >= 16:
        print(f"  tail[last 16]:       {hexbytes(obs['tail'])}")
    print(f"  marker = {obs['marker'][0] & 0xFF:#04x}   "
          f"r2[0x14] = {s32(obs['r2'][0]):#x}   r3[0x8] = {s32(obs['r3'][0]):#x}")
    print(f"  ctx[0x22a0] = {obs['ctx'][0]:#010x}   "
          f"framer[0x14] = {s32(obs['framer14'][0]):#x} "
          f"framer[0x18] = {s32(obs['framer14'][1]):#x}")
    print()


EMIT_VARIANTS = [
    "short", "short1", "long255", "long256", "long300", "long511",
    "long766", "long767", "off5", "zero", "neg", "noflag", "nor2",
]


def emit_rust(rows):
    L = []
    L.append("#[cfg(test)]")
    L.append("mod vendor_cmp {")
    L.append("    use super::*;")
    L.append("")
    L.append("    #[test]")
    L.append("    fn vendor_framer_wr_padding_matches() {")
    L.append("        // Generated by `frwpad_probe.py emit <so>`: vendor outputs")
    L.append("        // observed under qemu. buf is pre-filled with the 0xCC")
    L.append("        // sentinel; the mirror writes only the padded region.")
    for name, p, obs in rows:
        l = p["acc"] + p["fr4"] - p["consumed"]
        consumed = p["consumed"]
        new_total = p["acc"] + p["fr4"]
        flag = p["flag"]
        r4 = p["r4"]
        region = obs["region"]
        marker = obs["marker"][0] & 0xFF
        opt_len = max(l, 0)
        consumed_out = new_total if (l > 0 and flag != 0) else consumed
        L.append(
            f"        // == {name}: L={l} consumed={consumed} "
            f"new_total={new_total} flag={flag} r4={r4:#x} =="
        )
        L.append("        {")
        L.append("            let mut buf = [0xCCu8; 800];")
        L.append("            let mut marker = 0xAAu8;")
        L.append(
            f"            let out = framer_wr_padding(&mut buf, {consumed}, "
            f"{new_total}, {flag}, &mut marker, {r4:#x});"
        )
        L.append(f"            assert_eq!(out.opt_len, {opt_len});")
        L.append(f"            assert_eq!(out.consumed_out, {consumed_out});")
        L.append(f"            assert_eq!(marker, {marker:#x});")
        if l > 0 and flag != 0:
            if region:
                reg_lit = ",".join(f"{b:#x}" for b in region)
                L.append(
                    f"            assert_eq!(&buf[{consumed}..{new_total}], "
                    f"&[{reg_lit}]);"
                )
            L.append(
                f"            assert_eq!(&buf[{new_total}..{new_total + 4}], "
                f"&[0xCC, 0xCC, 0xCC, 0xCC]);"
            )
            if consumed >= 4:
                L.append(
                    f"            assert_eq!(&buf[{consumed - 4}..{consumed}], "
                    f"&[0xCC, 0xCC, 0xCC, 0xCC]);"
                )
        else:
            sent = ", ".join(["0xCC"] * 16)
            L.append(f"            assert_eq!(&buf[0..16], &[{sent}]);")
        L.append("        }")
    L.append("    }")
    L.append("}")
    return "\n".join(L)


def cmd_emit(so, _argv):
    rows = []
    for v in EMIT_VARIANTS:
        p, obs = run_probe(so, v)
        print(
            f"{v}: L={obs['L']} marker={obs['marker'][0] & 0xFF:#04x} "
            f"opt_len={max(obs['L'], 0)} consumed_out="
            f"{p['acc'] + p['fr4'] if (obs['L'] > 0 and p['flag']) else p['consumed']}",
            flush=True,
        )
        rows.append((v, p, obs))
    print("\n// ---- paste into crates/aptx-r3/src/framing.rs ----\n")
    print(emit_rust(rows))


def main(argv):
    if len(argv) < 3 or argv[1] not in ("probe", "emit"):
        raise SystemExit(__doc__)
    so = argv[2]
    if argv[1] == "emit":
        cmd_emit(so, argv[3:])
        return
    variant = argv[3] if len(argv) > 3 else "short"
    p, obs = run_probe(so, variant)
    report(variant, p, obs)


if __name__ == "__main__":
    main(sys.argv)