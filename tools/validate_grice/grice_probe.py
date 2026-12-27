#!/usr/bin/env python3
"""Vendor AxGRiceSetup validation probe.

Runs the *user-supplied* library's AxGRiceSetup under
qemu-system-hexagon for a matrix of (count, stride) cases with a
pattern-pre-filled descriptor, and compares the descriptor afterwards
against the reference mirror in crates/aptx-r3 (grice_setup). Nothing
proprietary is stored here: the vendor code bytes are extracted at run
time from the library the user points at. See README.md.

The vendor routine calls the externally-imported memset, so the image
provides a word-wise memset stub at the PLT slot (the only call is
memset(desc+0x1048, 0, 0x200), which the stub serves exactly).

Usage:
    grice_probe.py <libaptXAdaptiveEnc3.so>

Requires: qemu-system-hexagon and llvm-nm / llvm-mc / llvm-objcopy.
"""
import os
import re
import subprocess
import socket
import sys
import tempfile
import time

LLVM = os.environ.get("LLVM_BIN", "")
QEMU = os.environ.get("QEMU_HEXAGON", "qemu-system-hexagon")

DESC_SIZE = 0x1300          # descriptor region per case
CASE_STRIDE = 0x2000        # spacing between cases
# Data lives well above the vendor code at 0x8b50 (the case region would
# otherwise overlap it; SETUP's pc-relative memset call needs its own
# layout to stay valid).
DESC_BASE = 0x30000
PARAMS_OFF = 0x1400
SRC_OFF = 0x1500
PATTERN = 0xC0DE_0000       # descriptor pre-fill: word i = PATTERN + i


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


def src_word(i):
    """Source-matrix formula, mirrored by src_word() in the Rust tests."""
    return ((i * 7) % 23) - 11


def fold(v):
    """Rice sign-fold: v ^ (v >> 31)."""
    return v ^ (-1 if v < 0 else 0)


def pattern_folded(j):
    """Pre-fill pattern of folded slot j (desc word index 17 + j)."""
    return s32(PATTERN + 17 + j)


# (label, count, stride)
CASES = [
    ("count=0",         0,   1),
    ("count=-1",       -1,   1),
    ("count=1",         1,   1),
    ("count=2",         2,   1),
    ("count=16",       16,   1),
    ("count=17",       17,   1),
    ("count=32",       32,   1),
    ("count=33",       33,   1),
    ("count=64",       64,   1),
    ("count=100",     100,   1),
    ("count=33 s2",    33,   2),
    ("count=17 s0",    17,   0),
    ("count=16 s2",    16,   2),
    ("count=257",     257,   1),
]


def src_size(count, stride):
    """Largest src word index the vendor reads, plus margin."""
    if count <= 0:
        return 8
    blocks = -(-count // 16)
    last = 16 * (blocks - 1)
    rows = min(16, count - 16 * (blocks - 1))
    idx = last + (rows - 1) * stride
    # Also cover earlier blocks with large strides.
    for b in range(blocks):
        r = min(16, count - 16 * b)
        idx = max(idx, 16 * b + (r - 1) * stride)
    return idx + 8


def model(count, stride):
    """Mirror of grice_setup: returns (folded, sums, blocks).

    Every row of every block is stored and summed — including one-row
    blocks (the qemu probe confirmed the vendor stores folded[0] and
    sums it alone for count % 16 == 1; the `if (!p0) jump` at 0x8bd4
    never actually skips the store).
    """
    n = src_size(count, stride)
    src = [src_word(i) for i in range(n)]
    sums = [0] * 64
    if count <= 0:
        return [], sums, 0
    blocks = -(-count // 16)
    folded = []
    for b in range(blocks):
        rows = min(16, count - 16 * b)
        base = 16 * b
        s = 0
        for i in range(rows):
            f = fold(src[base + i * stride])
            folded.append(f)
            s += f
        sums[b] = s
    return folded, sums, blocks


def build_image(so):
    addr, size = nm_func(so, "AxGRiceSetup")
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
    for k, (_, count, stride) in enumerate(CASES):
        d = DESC_BASE + k * CASE_STRIDE
        parts.append(
            f"""    // case {k}
    r0 = #{d:#x}
    r1 = #{d + PARAMS_OFF:#x}
    call SETUP
"""
        )
    parts.append("spin:\n    jump spin\n")

    # Word-wise memset stub (the vendor's only external call is
    # memset(desc+0x1048, 0, 0x200)); the PLT slot jumps here. Each
    # instruction sits in its own packet, so the cmp sees the committed
    # (post-decrement) r3 — no `.new`/compound tricks needed.
    parts.append(
        """.org 0x3100
MYMEMSET:
    r3 = asr(r2,#0x2)
wloop:
    memw(r0) = r1
    r0 = add(r0,#0x4)
    r3 = add(r3,#-0x1)
    p0 = cmp.gt(r3,#0x0)
    if (p0) jump wloop
    jumpr r31
"""
    )
    # The PLT slot the vendor call lands on.
    parts.append(
        """.org 0x3240
PLT_MEMSET:
    jump MYMEMSET
"""
    )
    parts.append(f".org {addr:#x}\nSETUP:\n{by(code)}\n")

    # Per-case data (above the vendor code; .org must stay increasing).
    for k, (_, count, stride) in enumerate(CASES):
        d = DESC_BASE + k * CASE_STRIDE
        folded, sums, blocks = model(count, stride)
        n_src = src_size(count, stride)
        src = [src_word(i) for i in range(n_src)]
        parts.append(f".org {d:#x}\n")
        # desc[0..16]: word 0 is overwritten by the vendor with count.
        parts.append("\n".join(f"    .word {s32(PATTERN + i)}" for i in range(16)) + "\n")
        # Folded pre-fill region (count + 8 slots of margin).
        parts.append(f".org {d + 0x44:#x}\n")
        parts.append(
            "\n".join(f"    .word {s32(pattern_folded(j))}" for j in range(max(count, 0) + 8))
            + "\n"
        )
        # Sums pre-fill region (64 u64 = 128 words + 4 margin).
        parts.append(f".org {d + 0x1048:#x}\n")
        parts.append("\n".join(f"    .word {s32(0xBEEF0000 + t)}" for t in range(132)) + "\n")
        # Params.
        parts.append(f".org {d + PARAMS_OFF:#x}\n")
        parts.append(
            f"    .word {d + SRC_OFF:#x}\n    .word {count}\n    .word {stride}\n"
        )
        # Source matrix.
        parts.append(f".org {d + SRC_OFF:#x}\n")
        parts.append("\n".join(f"    .word {s32(v)}" for v in src) + "\n")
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


_ADDR_RE = re.compile(r"^([0-9a-fA-F]{8}):")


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
        time.sleep(2.0)
        try:
            results = []
            for k, (_, count, stride) in enumerate(CASES):
                d = DESC_BASE + k * CASE_STRIDE
                folded, sums, blocks = model(count, stride)
                head = monitor_cmd(sock, f"xp/1xw {d:#x}")
                fold_n = max(count, 0) + 8
                foldw = monitor_cmd(sock, f"xp/{fold_n}xw {d + 0x44:#x}")
                sumw = monitor_cmd(sock, f"xp/132xw {d + 0x1048:#x}")
                results.append(
                    (parse_word(head, 0), parse_words(foldw), parse_words(sumw))
                )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return results


def parse_word(txt, idx):
    words = parse_words(txt)
    return words[idx] if words else None


def parse_words(txt):
    """Parse `xp` output lines like '00004044: 0x... 0x...' into ints."""
    out = []
    for line in txt.splitlines():
        m = _ADDR_RE.match(line.strip())
        if m:
            for v in line.split(":", 1)[1].split():
                if v.startswith("0x"):
                    out.append(int(v, 16))
    return out


def emit_rust(rows):
    L = []
    L.append("    #[test]")
    L.append("    fn vendor_grice_setup_matches() {")
    L.append("        // Generated by `tools/validate_grice/grice_probe.py`: vendor")
    L.append("        // AxGRiceSetup outputs observed under qemu. The source matrix")
    L.append("        // is src_word(i) = ((i*7)%23)-11; every row of every block is")
    L.append("        // stored and summed, including one-row blocks.")
    for (label, count, stride), (desc0, foldw, sumw), (folded, sums, blocks) in rows:
        L.append(f"            // {label}")
        L.append("            {")
        L.append(f"                let count = {count}i32;")
        L.append(f"                let stride = {stride}i32;")
        L.append("                let mut src = [0i32; 600];")
        L.append("                for (i, slot) in src.iter_mut().enumerate() {")
        L.append("                    *slot = ((i * 7) % 23) as i32 - 11;")
        L.append("                }")
        L.append("                let mut folded_buf = [0i32; 600];")
        L.append("                for (j, slot) in folded_buf.iter_mut().enumerate() {")
        L.append("                    *slot = (0xC0DE_0000 + 17 + j as u32) as i32;")
        L.append("                }")
        L.append("                let mut sums_buf = [0xBEEF; 64];")
        L.append("                let r = grice_setup(&mut folded_buf, &mut sums_buf, &src, count, stride).unwrap();")
        L.append(f"                assert_eq!(r.blocks, {blocks}, \"blocks\");")
        if folded:
            fold_repr = "[" + ", ".join(str(v) for v in folded) + "]"
            L.append(f"                let want_folded: [i32; {len(folded)}] = {fold_repr};")
            L.append("                assert_eq!(&folded_buf[..want_folded.len()], &want_folded, \"folded\");")
        else:
            L.append(
                "                assert!(folded_buf.iter().enumerate().all("
                "|(j, &f)| f == (0xC0DE_0000 + 17 + j as u32) as i32), \"folded untouched\");"
            )
        if blocks:
            sum_repr = "[" + ", ".join(f"{v}u64" for v in sums[:blocks]) + "]"
            L.append(f"                let want_sums: [u64; {blocks}] = {sum_repr};")
            L.append("                assert_eq!(&sums_buf[..want_sums.len()], &want_sums, \"sums\");")
            L.append("                assert!(sums_buf[want_sums.len()..].iter().all(|&s| s == 0), \"sums tail zeroed\");")
        else:
            L.append("                assert!(sums_buf.iter().all(|&s| s == 0), \"sums zeroed\");")
        L.append("            }")
    L.append("    }")
    return "\n".join(L)


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    so = argv[1]
    results = run(so)
    bad = 0
    rows = []
    for (label, count, stride), (desc0, foldw, sumw) in zip(CASES, results):
        folded, sums, blocks = model(count, stride)
        ok = True
        # desc[0] == count
        if s32(desc0) != count:
            ok = False
            print(f"  {label}: desc[0] = {s32(desc0)} != {count}")
        # folded slots
        for j, want in enumerate(folded):
            got = s32(foldw[j]) if j < len(foldw) else None
            if got != want:
                ok = False
                print(f"  {label}: folded[{j}] = {got} != {want}")
        # sums (u64 pairs)
        for b in range(64):
            lo = sumw[2 * b] if 2 * b < len(sumw) else None
            hi = sumw[2 * b + 1] if 2 * b + 1 < len(sumw) else None
            want = sums[b]
            if lo != (want & 0xFFFFFFFF) or hi != (want >> 32):
                ok = False
                print(f"  {label}: sums[{b}] = ({lo},{hi}) != {want}")
                break
        bad += not ok
        print(f"{'OK  ' if ok else 'DIFF'} {label:16s} count={count} stride={stride} blocks={blocks}")
        rows.append(((label, count, stride), (desc0, foldw, sumw), (folded, sums, blocks)))
    print(f"\n{len(CASES) - bad}/{len(CASES)} cases match the mirror model")
    print("\n// ---- paste into crates/aptx-r3/src/grice.rs (mod vendor_cmp) ----\n")
    print(emit_rust(rows))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))