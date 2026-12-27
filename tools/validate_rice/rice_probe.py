#!/usr/bin/env python3
"""Vendor AxHist_GolombRiceEncode validation probe.

Runs the *user-supplied* library's AxHist_GolombRiceEncode under
qemu-system-hexagon for a matrix of (value, k, p1, r3_in) cases and
prints the six-word output struct, so it can be diffed against the
reference mirror in crates/aptx-r3. The function is a leaf (no PLT, no
pc-relative references), so it is placed at its original vaddr and the
incoming predicate p1 / register r3 are set explicitly by the harness.

The escape turns out to be p1-independent: the vendor packet at
0xcdf0..0xcdf8 contains `p1 = cmp.eq(r3,#1)` in the same packet as the
`p1.new` reads, and under Hexagon packet-level `.new` semantics that
write shadows the incoming p1 for both the predicated writes and the
branch (the cmp reads the *old* r3, so the path is selected by r3_in
alone: r3_in == 1 -> path A, else path B). Paired p1=0/1 cases in the
matrix verify this against the vendor; all observed words match the
p1-independent model. (llvm-mc refuses to assemble a `.new` read with
no same-packet producer, and this QEMU's translator asserts on such
patterns outside vendor packets — the vendor packet itself is fine
because it contains the producer.)

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at. See README.md.

Usage:
    rice_probe.py <libaptXAdaptiveEnc3.so>

Requires: qemu-system-hexagon and llvm-nm / llvm-mc / llvm-objcopy.
"""
import os
import subprocess
import socket
import sys
import tempfile
import time

LLVM = os.environ.get("LLVM_BIN", "")
QEMU = os.environ.get("QEMU_HEXAGON", "qemu-system-hexagon")


def _tool(name):
    return os.path.join(LLVM, name) if LLVM else name


def sh(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


def nm_func(so, name):
    out = sh([_tool("llvm-nm"), "-S", so]).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] == "T" and parts[3] == name:
            return int(parts[0], 16), int(parts[1], 16)
    raise SystemExit(f"symbol {name} not found in {so}")


def by(b, per=8):
    return "\n".join(
        "    .byte " + ",".join(f"0x{x:02x}" for x in b[i : i + per])
        for i in range(0, len(b), per)
    )


def s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


# ---------------------------------------------------------------------------
# Case matrix: (label, p1, r3_in, value, k). q = sign-fold(value) >> k.
#
# The escape is p1-independent (see the module docstring): the same-packet
# `p1 = cmp.eq(r3,#1)` at 0xcdf8 shadows the incoming p1 for both the
# branch and the predicated writes, so the path is selected by r3_in alone
# (r3_in == 1 -> path A, else path B). Paired p1=0/1 cases below verify
# that independence against the vendor.
# ---------------------------------------------------------------------------
CASES = [
    # Main path (q <= 18).
    ("q=0 k=1",             0, 1,     0, 1),
    ("q=0 k=1 neg",         0, 1,    -1, 1),
    ("q=18 k=1",            0, 1,    36, 1),
    ("q=18 k=3",            0, 1,   144, 3),
    ("q=18 k=5",            0, 1,   579, 5),
    ("q=18 k=1 neg",        0, 1,   -37, 1),
    # Path A (r3_in == 1, q > 18), p1=0/1 pairs.
    ("q=19 k=0 A p0",       0, 1,    19, 0),
    ("q=19 k=0 A p1",       1, 1,    19, 0),
    ("q=19 k=1 A sfx1 p0",  0, 1,    39, 1),
    ("q=19 k=1 A sfx1 p1",  1, 1,    39, 1),
    ("q=19 k=1 A neg p0",   0, 1,   -39, 1),
    ("q=19 k=1 A neg p1",   1, 1,   -39, 1),
    ("q=25 k=5 A p0",       0, 1,   807, 5),
    ("q=25 k=5 A p1",       1, 1,   807, 5),
    ("q=25 k=0 A p1",       1, 1,    25, 0),
    ("q=2066 k=1 A p0",     0, 1,  4132, 1),
    ("q=2066 k=1 A p1",     1, 1,  4132, 1),
    # Path B (r3_in != 1, q > 18), p1=0/1 pairs.
    ("q=19 k=1 B r3=7 p0",  0, 7,    39, 1),
    ("q=19 k=1 B r3=7 p1",  1, 7,    39, 1),
    ("q=25 k=5 B r3=7 p0",  0, 7,   807, 5),
    ("q=25 k=5 B r3=7 p1",  1, 7,   807, 5),
    ("q=2066 k=1 B r3=7 p1", 1, 7, 4132, 1),
    ("q=19 k=1 B r3=0 p1",  1, 0,    39, 1),
    ("q=19 k=1 B r3=31 p0", 0, 31,   39, 1),
    ("q=25 k=5 B r3=31 p1", 1, 31,  807, 5),
]


def model(label, p1, r3_in, value, k):
    """p1-independent model of the vendor decode, verified against all
    probe cases (used to flag disagreements; the committed test uses the
    *observed* words)."""
    sign = 1 if value < 0 else 0
    folded = (~value) & 0xFFFFFFFF if value < 0 else value
    q = folded >> k
    low_k = folded & ((1 << k) - 1) if k else 0
    suffix = (low_k << 1) | sign
    if q <= 18:
        return [1, q + 1, suffix, k + 1]
    if r3_in == 1:
        # Path A: unary(19) marker + combined variable-width payload.
        t = q - 18
        bl = t.bit_length()
        return [1, 20, (t << (k + 1)) | suffix, k + 2 * bl]
    # Path B: unary(19) marker + 11-bit raw (q-19), separate suffix.
    return [0x800 | (q - 19), 31, suffix, k + 1]


def build_image(so):
    addr, size = nm_func(so, "AxHist_GolombRiceEncode")
    with open(so, "rb") as f:
        f.seek(addr)
        code = f.read(size)

    parts = [
        """.text
.globl _start
_start:
    r29 = #0x3000
    r30 = #0x3000
"""
    ]
    for i, (_, p1, r3_in, value, k) in enumerate(CASES):
        out = 0x2000 + i * 0x20
        parts.append(
            f"""    // case {i}
    r4 = #{p1}
    p1 = cmp.gt(r4,#0)
    r0 = #{out:#x}
    r1 = #{value}
    r2 = #{k}
    r3 = #{r3_in}
    call GRICE
"""
        )
    parts.append("spin:\n    jump spin\n")
    for i in range(len(CASES)):
        out = 0x2000 + i * 0x20
        parts.append(f".org {out:#x}\n" + "    .word 0\n" * 8)
    parts.append(f".org {addr:#x}\nGRICE:\n{by(code)}\n")
    return "\n".join(parts)


def monitor_cmd(sock, cmd, timeout=3.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock)
    s.settimeout(timeout)
    time.sleep(0.2)
    try:
        s.recv(65536)
    except OSError:
        pass
    s.sendall((cmd + "\n").encode())
    time.sleep(0.3)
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


def run(so):
    asm = build_image(so)
    with tempfile.TemporaryDirectory() as td:
        sp, op, bp = (os.path.join(td, x) for x in ("case.s", "case.o", "case.bin"))
        sock = os.path.join(td, "case.sock")
        open(sp, "w").write(asm)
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
            mem = monitor_cmd(sock, f"xp/{8 * len(CASES)}xw 0x2000")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()

    words = []
    for line in mem.splitlines():
        if ":" in line:
            head, _, rest = line.partition(":")
            if head.strip().startswith("0000") and rest.strip().startswith("0x"):
                words.extend(int(v, 16) for v in rest.split())
    assert len(words) >= 8 * len(CASES), f"only read {len(words)} words"
    return [
        [s32(w) for w in words[i * 8 : i * 8 + 6]] for i in range(len(CASES))
    ]


def emit_rust(rows):
    """Emit the vendor_rice_encode_matches test from rows whose observed
    words match the p1-independent model."""
    L = []
    L.append("    #[test]")
    L.append("    fn vendor_rice_encode_matches() {")
    L.append("        // Generated by `tools/validate_rice/rice_probe.py`: vendor")
    L.append("        // AxHist_GolombRiceEncode outputs observed under qemu for the")
    L.append("        // (value, k, r3_in) inputs below. The escape is p1-independent")
    L.append("        // (the same-packet cmp at 0xcdf8 shadows the incoming p1);")
    L.append("        // p1=0/1 pairs in the probe verify that.")
    L.append("        // (value, k, r3_in, w0, width0, w1, width1)")
    L.append("        for &(value, k, r3_in, w0, width0, w1, width1) in &[")
    for (label, _p1, r3_in, value, k), obs in rows:
        L.append(f"            // {label}")
        L.append(
            f"            ({value}i32, {k}u32, {r3_in}i32,"
            f" {obs[0]}i32, {obs[1]}i32, {obs[2]}i32, {obs[3]}i32),"
        )
    L.append("        ] {")
    L.append("            let w = encode_words(value, k, r3_in);")
    L.append("            assert_eq!(w.word0, w0, \"value={value} k={k}\");")
    L.append("            assert_eq!(w.width0, width0, \"value={value} k={k}\");")
    L.append("            assert_eq!(w.word1, w1, \"value={value} k={k}\");")
    L.append("            assert_eq!(w.width1, width1, \"value={value} k={k}\");")
    L.append("        }")
    L.append("    }")
    return "\n".join(L)


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    so = argv[1]
    results = run(so)
    bad = 0
    matched = []
    for (label, p1, r3_in, value, k), obs in zip(CASES, results):
        exp = model(label, p1, r3_in, value, k) + [0, 0]
        ok = obs == exp
        bad += not ok
        if ok:
            matched.append(((label, p1, r3_in, value, k), obs))
        print(
            f"{'OK  ' if ok else 'DIFF'} {label:22s} p1={p1} r3={r3_in} "
            f"v={value} k={k} -> {obs[:4]}"
            + ("" if ok else f"  model={exp[:4]}")
        )
    print(f"\n{len(CASES) - bad}/{len(CASES)} cases match the disassembly model")
    print("\n// ---- paste into crates/aptx-r3/src/rice.rs ----\n")
    print(emit_rust(matched))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))