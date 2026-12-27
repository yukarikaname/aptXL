#!/usr/bin/env python3
"""Vendor AxEntropySearch observation probe.

Runs the *user-supplied* library's AxEntropySearch (a position-
independent leaf) under qemu-system-hexagon for a matrix of (count,
folded-pattern) cases, and reads back the output struct the routine
writes through its second argument:

    out+0x04  byte   constant 2 (observed in all 50 cases)
    out+0x08  word   budget-derived (formula verified for maxk == 0:
                     sum(block budgets) + nblocks*(maxk+1)
                     + 2*bitlen(maxk+1) - 1)
    out+0x0c  byte   max of the per-block k values (observed)
    out+0x0d  byte[] per-block chosen k (one per 64-code block, up to
                     16 blocks; 0 when the block's OR-fold is 0 or no k
                     fit)

The descriptor argument mirrors the GRiceSetup output: desc[0] = count,
desc+0x44 = the sign-folded code array. The search processes codes in
blocks of up to 64 (not 16 — the 16-row blocking is GRiceSetup's sum
layout), at most 16 blocks (the loop is bounded by r7 = 15).

The model was pinned by a register-level qemu trace (-d cpu) of the
count=16 ramp case and verifies 50/50 cases. Key facts the trace
established: the budget ratchets to the fitting cost at every k
(0xcba0 `if (!p1) r12 = r11`), and the per-block k write stores the
pre-increment r28 (the increment and the store share a packet —
same-packet write-then-read sees the old value), so out[0xd+i] is the
last fitting k itself, not k+1.

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at.

Usage:
    entropy_probe.py <libaptXAdaptiveEnc3.so>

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

DESC_BASE = 0x2000
CASE_STRIDE = 0x1000
OUT_OFF = 0x800
ENT_ADDR = 0xC9CC   # vaddr in the library (layout check only)
ENT_SIZE = 0x2A0
ENT_PLACEMENT = 0x1000  # image placement: ENT is a position-independent
                        # leaf (no pc-relative references), and the case
                        # data at 0x2000+ would overlap its original vaddr.
OUT_PATTERN = 0xBEEF_0000

# Folded-code patterns (values are non-negative, like the GRiceSetup
# output the search consumes).
PATTERNS = {
    "z": lambda i: 0,                    # all zeros
    "r": lambda i: i % 19,               # 0..18 (main path)
    "e": lambda i: 19 + (i % 10),        # 19..28 (escape estimator)
    "b": lambda i: (i % 7) << 20,        # large values (big maxbit)
    "m": lambda i: i % 23,               # crosses 18/19/20
}

COUNTS = [0, 1, 2, 16, 17, 33, 64, 65, 100, 257]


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


def cases():
    out = []
    for count in COUNTS:
        for name in PATTERNS:
            out.append((count, name))
    return out


def build_image(so):
    addr, size = nm_func(so, "AxEntropySearch")
    assert (addr, size) == (ENT_ADDR, ENT_SIZE), f"layout changed: {addr:#x} {size:#x}"
    with open(so, "rb") as f:
        f.seek(addr)
        code = f.read(size)

    cs = cases()
    parts = [
        """.text
.globl _start
_start:
    r29 = #0x3000
    r30 = #0x3000
"""
    ]
    for k, (count, name) in enumerate(cs):
        d = DESC_BASE + k * CASE_STRIDE
        parts.append(
            f"""    // case {k}: count={count} pattern={name}
    r0 = #{d:#x}
    r1 = #{d + OUT_OFF:#x}
    call ENT
"""
        )
    parts.append("spin:\n    jump spin\n")
    parts.append(f".org {ENT_PLACEMENT:#x}\nENT:\n{by(code)}\n")

    for k, (count, name) in enumerate(cs):
        d = DESC_BASE + k * CASE_STRIDE
        o = d + OUT_OFF
        folded = [PATTERNS[name](i) for i in range(max(count, 0))]
        parts.append(f".org {d:#x}\n")
        parts.append(f"    .word {count}\n")           # desc[0]
        parts.append(f".org {d + 0x44:#x}\n")
        parts.append("\n".join(f"    .word {v}" for v in folded) + "\n")
        # Out buffer pre-fill (16 words).
        parts.append(f".org {o:#x}\n")
        parts.append(
            "\n".join(f"    .word {s32(OUT_PATTERN + t)}" for t in range(16)) + "\n"
        )
    return "\n".join(parts)


def s32(v):
    return v - (1 << 32) if v >= (1 << 31) else v


# ---------------------------------------------------------------------------
# Model of AxEntropySearch, pinned by a register-level qemu trace (-d cpu)
# of the count=16 ramp case:
#
#   est(v)      v <= 18 -> v;  v == 19 -> 20;  v >= 20 -> 18 + 2*bitlen(v-18)
#   per 64-code block (up to 16 blocks):
#     budget   r12 = 2n + sum(est(v))
#     maxbit   bitlen(OR of block), capped at 30; OR == 0 -> k = 0 (skip)
#     k search k = 1..maxbit:
#       cost(k) = (k+2)*n - k + sum(est(v >> k))
#       if cost(k) <= r12:  out[0xd+i] = k;  r12 = cost(k)   (ratchet!)
#   out+0xc    max of the per-block k (r3, maxed across blocks)
#   out+4      constant 2
#   out+8      sum(block final r12) + nblocks*(maxk+1) + 2*bitlen(maxk+1) - 1
#
# The per-block k write stores the PRE-increment r28 (the increment and the
# store share a packet — same-packet write-then-read sees the old value), so
# out[0xd+i] is the last fitting k itself, not k+1.
# ---------------------------------------------------------------------------
def est(v):
    if v <= 18:
        return v
    if v == 19:
        return 20
    return 18 + 2 * (v - 18).bit_length()


def maxbit_of(or_val):
    """The 0xcae8 loop: r15 = (r15<<1)|1, r0 counts up; exits when
    or_val <= r15 or r0 > 29. Returns the final r0 (= min(bitlen, 30))."""
    r15, r0 = 0, 1
    while True:
        r14 = r0
        if r14 > 29:
            return r14
        r15 = (r15 << 1) | 1
        r0 = r14 + 1
        if not (or_val > r15):
            return r14


def model(count, folded):
    """Returns (o4, o8, oc, kb) for (count, folded array)."""
    if count <= 0:
        return 2, 1, 0, []
    nblocks = min((count + 63) // 64, 16)
    kb = []
    maxk = 0
    sum_r12 = 0
    pos = 0
    for _ in range(nblocks):
        n = min(count - pos, 64)
        blk = folded[pos : pos + n]
        pos += n
        budget = 2 * n + sum(est(v) for v in blk)
        or_val = 0
        for v in blk:
            or_val |= v
        if or_val == 0:
            kb.append(0)
            sum_r12 += budget
            continue
        mb = maxbit_of(or_val)
        r12 = budget
        k_last = 0
        for k in range(1, mb + 1):
            cost = (k + 2) * n - k + sum(est(v >> k) for v in blk)
            if cost <= r12:
                k_last = k
                r12 = cost
        kb.append(k_last)
        maxk = max(maxk, k_last)
        sum_r12 += r12
    o4 = 2
    oc = maxk
    o8 = sum_r12 + nblocks * (maxk + 1) + 2 * (maxk + 1).bit_length() - 1
    return o4, o8, oc, kb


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
        time.sleep(2.5)
        try:
            results = []
            for k in range(len(cases())):
                o = DESC_BASE + k * CASE_STRIDE + OUT_OFF
                txt = monitor_cmd(sock, f"xp/16xw {o:#x}")
                results.append(parse_words(txt))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return results


def parse_words(txt):
    out = []
    for line in txt.splitlines():
        if ":" in line:
            head, _, rest = line.partition(":")
            if head.strip() and all(c in "0123456789abcdefABCDEF" for c in head.strip()):
                for v in rest.split():
                    if v.startswith("0x"):
                        out.append(int(v, 16))
    return out


PAT_ID = {"z": 0, "r": 1, "e": 2, "b": 3, "m": 4}


def emit_rust(rows):
    L = []
    L.append("    #[test]")
    L.append("    fn vendor_entropy_search_matches() {")
    L.append("        // Generated by `tools/validate_entropy/entropy_probe.py`: vendor")
    L.append("        // AxEntropySearch outputs observed under qemu. Folded patterns:")
    L.append("        // z=0, r=i%19, e=19+(i%10), b=(i%7)<<20, m=i%23.")
    L.append("        fn pat(p: u8, i: usize) -> i32 {")
    L.append("            match p {")
    L.append("                0 => 0,")
    L.append("                1 => (i % 19) as i32,")
    L.append("                2 => (19 + (i % 10)) as i32,")
    L.append("                3 => ((i % 7) << 20) as i32,")
    L.append("                _ => (i % 23) as i32,")
    L.append("            }")
    L.append("        }")
    L.append("        let mut folded = [0i32; 257];")
    L.append("        // (count, pat, out4, out8, max_k, k_per_block[16])")
    L.append("        for &(count, p, o4, o8, oc, kexp) in &[")
    for (count, name, o4, o8, oc, kb) in rows:
        kb16 = list(kb) + [-1] * (16 - len(kb))
        kb_repr = "[" + ", ".join(str(x) for x in kb16) + "]"
        L.append(f"            // count={count} pat={name}")
        L.append(
            f"            ({count}i32, {PAT_ID[name]}u8, {o4}i32, {o8}i32,"
            f" {oc}i32, {kb_repr}),"
        )
    L.append("        ] {")
    L.append("            for (i, slot) in folded.iter_mut().enumerate() {")
    L.append("                *slot = pat(p, i);")
    L.append("            }")
    L.append("            let mut kbuf = [0xFFu8; 16];")
    L.append("            let n = count.max(0) as usize;")
    L.append("            let r = entropy_search(&mut kbuf, &folded[..n], count).unwrap();")
    L.append("            assert_eq!(r.out4, o4, \"count={count}\");")
    L.append("            assert_eq!(r.out8, o8, \"count={count}\");")
    L.append("            assert_eq!(r.max_k, oc, \"count={count}\");")
    L.append("            for (i, &expected) in kexp.iter().enumerate().take(r.blocks) {")
    L.append("                assert_eq!(kbuf[i] as i32, expected, \"count={count} kb[{i}]\");")
    L.append("            }")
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
    for (count, name), words in zip(cases(), results):
        # Words are little-endian; the out struct is byte-addressed.
        raw = b"".join(w.to_bytes(4, "little") for w in words)
        o4 = raw[4]
        o8 = int.from_bytes(raw[8:12], "little")
        oc = raw[12]
        nblocks = min((max(count, 0) + 63) // 64, 16) if count > 0 else 0
        kbytes = list(raw[13 : 13 + nblocks])
        folded = [PATTERNS[name](i) for i in range(max(count, 0))]
        m4, m8, mc, mkb = model(count, folded)
        ok = (o4 == m4 and o8 == m8 and oc == mc and kbytes == mkb)
        bad += not ok
        tag = "OK  " if ok else "DIFF"
        detail = "" if ok else f"  model=({m4},{m8},{mc},{mkb})"
        print(
            f"{tag} count={count:4d} pat={name} o4={o4:#x} o8={o8:#010x} "
            f"oc={oc:#x} kb={[hex(b) for b in kbytes]}{detail}"
        )
        if ok:
            matched.append((count, name, o4, o8, oc, kbytes))
    print(f"\n{len(cases()) - bad}/{len(cases())} cases match the model")
    if not bad:
        print("\n// ---- paste into crates/aptx-r3/src/entropy.rs (mod vendor_cmp) ----\n")
        print(emit_rust(matched))
    return 1 if bad else 0


if __name__ == "__main__":
    main(sys.argv)