#!/usr/bin/env python3
"""Vendor AxR3Quantizer_Run validation probe.

Builds a flat Hexagon image around the *user-supplied* library, runs it
under qemu-system-hexagon, and prints the quantizer outputs so they can be
diffed against the reference mirror in crates/aptx-r3.

Nothing proprietary is stored here: the vendor code bytes are extracted at
run time from the library the user points at, and the test vectors are
synthetic. See README.md.

Usage:
    r3_probe.py probe <libaptXAdaptiveEnc3.so> [inc1 L_old scale0 residual B]
        Single vector. Defaults reproduce the committed regression vector
        (B=2, inc=5, L_old=0, scale=2^20, residual=5000 -> code 0,
        recon 33554432, scale 1, L 5).

    r3_probe.py sweep <libaptXAdaptiveEnc3.so>
        Runs the fixed cross-B / edge-residual battery and prints a
        paste-ready Rust test function for crates/aptx-r3 (see
        vendor_r3_sweep_matches in quant.rs).

Requires: qemu-system-hexagon, and the LLVM tools llvm-nm / llvm-objdump /
llvm-readelf / llvm-mc / llvm-objcopy on PATH (or via the env vars below).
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

# Bit widths swept by `sweep`: the 2..9 range boundary cases plus B=10,
# which exercises the >9 path (9-bit table reuse, extra bisection rounds,
# extra_shift = B - 9, max_l = ((25-B)<<8)-1).
SWEEP_WIDTHS = [2, 3, 5, 9, 10]

# inc1 for every sweep vector; inc diversity is covered separately by
# vendor_r3_l_update_formula.
SWEEP_INC1 = 5


def _tool(name):
    return os.path.join(LLVM, name) if LLVM else name


def sh(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


def s32(v):
    """Normalise an unsigned 32-bit monitor reading to signed."""
    if v is None:
        return None
    return v - (1 << 32) if v >= (1 << 31) else v


_sym_cache = {}


def sym_info(so):
    """Cached (run_addr, run_bytes, cr_addr, cr_bytes, stub_addr, got_nu)."""
    if so in _sym_cache:
        return _sym_cache[so]
    run_addr, run_size = nm_func(so, "AxR3Quantizer_Run")
    cr_addr, cr_size = nm_func(so, "AxConvergentRoundS32")
    stub_addr = call_target_of_run(so, run_addr, run_size)
    got_nu = nu_log_got_slot(so)
    info = (
        run_addr,
        read_text(so, run_addr, run_size),
        cr_addr,
        read_text(so, cr_addr, cr_size),
        stub_addr,
        got_nu,
    )
    _sym_cache[so] = info
    return info


def nm_func(so, name):
    """Return (vaddr, size) for a global function symbol."""
    out = sh([_tool("llvm-nm"), "-S", so]).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] == "T" and parts[3] == name:
            return int(parts[0], 16), int(parts[1], 16)
    raise SystemExit(f"symbol {name} not found in {so}")


def read_text(so, vaddr, size):
    """Read `size` bytes at `vaddr` from the ELF (assumes a loaded segment
    where file offset == vaddr, true for this library's .text/.plt)."""
    with open(so, "rb") as f:
        f.seek(vaddr)
        return f.read(size)


def call_target_of_run(so, run_addr, run_size):
    """Disassemble Run and return the target of its call into the
    ConvergentRound PLT stub."""
    out = sh([
        _tool("llvm-objdump"), "-d",
        f"--start-address={run_addr}", f"--stop-address={run_addr + run_size}", so,
    ]).stdout
    m = re.search(r"call\s+0x([0-9a-f]+)\s+<AxConvergentRoundS32@plt>", out)
    if not m:
        raise SystemExit("could not find the ConvergentRound call in Run")
    return int(m.group(1), 16)


def nu_log_got_slot(so):
    """Find the .got slot holding nu_logTable (R_HEX_GLOB_DAT)."""
    out = sh([_tool("llvm-readelf"), "-r", so]).stdout
    for line in out.splitlines():
        if "nu_logTable" in line and "GLOB_DAT" in line:
            return int(line.split()[0], 16)
    raise SystemExit("nu_logTable GOT relocation not found")


def by(b, per=8):
    return "\n".join(
        "    .byte " + ",".join(f"0x{x:02x}" for x in b[i : i + per])
        for i in range(0, len(b), per)
    )


def gen_vectors(B, inc1):
    """Synthetic decision/increment/log tables for a given bit width.

    dq has 2^(tb-1)+1 monotone entries with dq[0] == -dq[1], where tb is
    the *table* width (min(B, 9): the vendor reuses the 9-bit tables for
    B > 9). Level spacing M = 2^(26-tb) keeps the largest entry inside
    i32 for every width; for B=2 this reproduces the committed regression
    vector exactly (dq = [-2^24, 2^24, 3*2^24], incr = [0, inc1, -3]).
    Mirrored by synth_tables() in the emitted Rust test so probe and
    regression tests agree exactly.
    """
    tb = min(B, 9)
    n = (1 << (tb - 1)) + 1
    M = 1 << (26 - tb)
    dq = [-M] + [M * (2 * i - 1) for i in range(1, n)]
    incr = [0] * n
    if n > 1:
        incr[1] = inc1
    for i in range(2, n):
        incr[i] = ((i * 2) % 8) - 7
    log = [(1 << 22) + i * 0x10000 for i in range(32)]
    return dq, incr, log


def battery(B):
    """Residual battery for one bit width: (label, value) pairs."""
    dq, _, _ = gen_vectors(B, SWEEP_INC1)
    n = len(dq)
    return [
        ("0", 0),
        ("1", 1),
        ("-1", -1),
        ("5000", 5000),
        ("-5000", -5000),
        ("dq[n//2]", dq[n // 2]),
        ("-dq[n//2]", -dq[n // 2]),
        ("dq[n-1]", dq[n - 1]),
        ("-dq[n-1]", -dq[n - 1]),
        ("dq[1]", dq[1]),
        ("1<<30", 1 << 30),
        ("i32::MIN", -2147483648),
        ("i32::MAX", 2147483647),
    ]


def build_image(so, inc1, L_old, scale0, residual, B):
    run_addr, run, cr_addr, cr, stub_addr, got_nu = sym_info(so)
    dq, incr, log = gen_vectors(B, inc1)
    ctx8 = B - 27
    maxl = ((24 - B) << 8) | 0xFF if B <= 9 else ((25 - B) << 8) - 1
    exshift = 0 if B <= 9 else B - 9

    # Data layout: state at 0x2000, ctx at 0x2040, then the (variable
    # size) tables after 0x2100, residual last — all below the 0x3000
    # stack. The 9-bit table (B >= 9) is 257 words, so fixed offsets
    # would collide; compute them from the table sizes.
    a_incr = 0x2100 + ((4 * len(dq) + 15) & ~15)
    a_log = a_incr + ((2 * len(incr) + 15) & ~15)
    a_res = a_log + 128
    assert a_res + 4 <= 0x3000, "data overflows into the stack"

    # The custom stub sits where Run's call lands and simply jumps to
    # ConvergentRound (no vendor PLT/GOT needed).
    return f""".text
.globl _start
_start:
    r29 = #0x3000
    r30 = #0x3000
    r0 = #0x2000
    r1 = #0x2040
    r2 = #{B}
    r3 = #{a_res:#x}
    call RUN
spin:
    jump spin
.org 0x2000
    .word {L_old}
    .word {scale0}
.org 0x2040
    .word 0x2100
    .word {a_incr:#x}
    .word {ctx8}
    .word {maxl}
    .word {exshift}
.org 0x2100
""" + "\n".join("    .word " + str(x) for x in dq) + f"""
.org {a_incr:#x}
""" + "\n".join("    .short " + str(x) for x in incr) + f"""
.org {a_log:#x}
""" + "\n".join("    .word " + str(x) for x in log) + f"""
.org {a_res:#x}
    .word {residual}
.org {stub_addr:#x}
STUB:
    jump CR
.org {cr_addr:#x}
CR:
{by(cr)}
.org {run_addr:#x}
RUN:
{by(run)}
.org {got_nu:#x}
    .word {a_log:#x}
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


def run_probe(so, inc1, L_old, scale0, residual, B):
    asm = build_image(so, inc1, L_old, scale0, residual, B)
    # Mirror build_image's layout to find where the residual lives.
    n_dq = (1 << (min(B, 9) - 1)) + 1
    a_res = 0x2100 + ((4 * n_dq + 15) & ~15) + ((2 * n_dq + 15) & ~15) + 128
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
            regs = monitor_cmd(sock, "info registers")
            st = monitor_cmd(sock, "xp/2xw 0x2000")
            res = monitor_cmd(sock, f"xp/1xw {a_res:#x}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()

    def reg(name):
        for line in regs.splitlines():
            line = line.strip()
            if line.startswith(name + " ="):
                return int(line.split("=")[1].strip(), 16)
        return None

    def word(txt, idx):
        for line in txt.splitlines():
            if ":" in line and line.split(":")[0].strip().startswith("0000"):
                vals = line.split(":", 1)[1].split()
                if idx < len(vals):
                    return int(vals[idx], 16)
        return None

    return {
        "code": s32(reg("r0")),
        "recon": s32(word(res, 0)),
        "L": s32(word(st, 0)),
        "scale": s32(word(st, 1)),
    }


def emit_rust(rows):
    """Emit the vendor_r3_sweep_matches test from (B, label, residual, out)
    rows, where out is the run_probe result dict."""
    L = []
    L.append("    #[test]")
    L.append("    fn vendor_r3_sweep_matches() {")
    L.append(
        "        // Generated by `r3_probe.py sweep <so>`: vendor outputs"
    )
    L.append(
        "        // observed under qemu for the synthetic tables below"
    )
    L.append(
        f"        // (B in {SWEEP_WIDTHS}, inc1 = {SWEEP_INC1}, L_old = 0,"
    )
    L.append("        // scale0 = 2^20). Synth tables mirror gen_vectors().")
    L.append("        const MAXN: usize = 257;")
    L.append("        fn synth_tables(bits: u32) -> ([i32; MAXN], [i16; MAXN], usize) {")
    L.append("            let tb = bits.min(9) as usize;")
    L.append("            let n = (1usize << (tb - 1)) + 1;")
    L.append("            let m = 1i64 << (26 - tb);")
    L.append("            let mut dq = [0i32; MAXN];")
    L.append("            dq[0] = -(m as i32);")
    L.append("            for (i, slot) in dq.iter_mut().enumerate().skip(1).take(n - 1) {")
    L.append("                *slot = (m * (2 * i as i64 - 1)) as i32;")
    L.append("            }")
    L.append("            let mut incr = [0i16; MAXN];")
    L.append("            incr[1] = 5;")
    L.append("            for (i, slot) in incr.iter_mut().enumerate().skip(2).take(n - 2) {")
    L.append("                *slot = ((i as i32 * 2) % 8 - 7) as i16;")
    L.append("            }")
    L.append("            (dq, incr, n)")
    L.append("        }")
    L.append("        let mut log = [0u32; 32];")
    L.append("        for (i, s) in log.iter_mut().enumerate() {")
    L.append("            *s = (1u32 << 22) + (i as u32) * 0x10000;")
    L.append("        }")
    L.append("        // (B, residual, code, recon, L, scale)")
    L.append("        for &(b, residual, code, recon, l, scale) in &[")
    for b, label, residual, r in rows:
        L.append(
            f"            // B={b} x={label}"
        )
        L.append(
            f"            ({b}u32, {residual}i32, {r['code']}i32,"
            f" {r['recon']}i32, {r['L']}i32, {r['scale']}i32),"
        )
    L.append("        ] {")
    L.append("            let (dq, incr, n) = synth_tables(b);")
    L.append("            let q = R3Quantizer::new(")
    L.append("                QuantTables {")
    L.append("                    dq: &dq[..n],")
    L.append("                    incr: &incr[..n],")
    L.append("                    log_table: &log,")
    L.append("                },")
    L.append("                b,")
    L.append("            )")
    L.append("            .unwrap();")
    L.append("            let mut state = QuantState {")
    L.append("                l: 0,")
    L.append("                scale: 1 << 20,")
    L.append("            };")
    L.append("            let mut res = residual;")
    L.append("            let c = q.run(&mut state, &mut res);")
    L.append('            assert_eq!(c, code, "B={b} x={residual} code");')
    L.append('            assert_eq!(res, recon, "B={b} x={residual} recon");')
    L.append('            assert_eq!(state.l, l, "B={b} x={residual} L");')
    L.append('            assert_eq!(state.scale, scale, "B={b} x={residual} scale");')
    L.append("        }")
    L.append("    }")
    return "\n".join(L)


def cmd_probe(so, args):
    # args = everything after the .so path.
    inc1 = int(args[0]) if len(args) > 0 else 5
    L_old = int(args[1]) if len(args) > 1 else 0
    scale0 = int(args[2]) if len(args) > 2 else (1 << 20)
    residual = int(args[3]) if len(args) > 3 else 5000
    B = int(args[4]) if len(args) > 4 else 2
    r = run_probe(so, inc1, L_old, scale0, residual, B)
    print(
        f"inc1={inc1} L_old={L_old} B={B} x={residual} -> "
        f"code={r['code']} recon={r['recon']} L={r['L']} scale={r['scale']}"
    )


def cmd_sweep(so, _argv):
    rows = []
    for B in SWEEP_WIDTHS:
        for label, residual in battery(B):
            r = run_probe(so, SWEEP_INC1, 0, 1 << 20, residual, B)
            print(
                f"B={B} x={label}={residual} -> code={r['code']} "
                f"recon={r['recon']} L={r['L']} scale={r['scale']}",
                flush=True,
            )
            rows.append((B, label, residual, r))
    print("\n// ---- paste into crates/aptx-r3/src/quant.rs (mod vendor_cmp) ----\n")
    print(emit_rust(rows))


def main(argv):
    if len(argv) < 3 or argv[1] not in ("probe", "sweep"):
        raise SystemExit(__doc__)
    so = argv[2]
    if argv[1] == "probe":
        cmd_probe(so, argv[3:])
    else:
        cmd_sweep(so, argv)


if __name__ == "__main__":
    main(sys.argv)