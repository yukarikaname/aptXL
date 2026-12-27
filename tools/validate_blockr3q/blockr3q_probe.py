#!/usr/bin/env python3
"""Vendor AxBlockR3Q validation probe.

Runs the *user-supplied* library's AxBlockR3Q (0x7ee8, the per-band DPCM
quantisation loop shared by the LPC and FIX front-end strategies) under
qemu-system-hexagon with the real AxConvergentRoundS32 and
AxR3Quantizer_Run (placed at their original addresses), and capture
stubs on both PLT slots:

  * the ConvergentRound stub records the 64-bit round argument
    (r0 = v_low, r1 = v_high) per sample, then tail-jumps to the real
    ConvergentRound (so the pipeline runs at full fidelity);
  * the Run stub records the residual (``*r3``) per call, then
    tail-jumps to the real Run.

Read back per run: the recon/code queues, the recon history write-back,
the out-struct stats (0x14/0x18/0x1c/0x20/0x24), the quantiser state
(out+0x26c8 L / out+0x26cc scale / out+0x26d0 ctx8), the scratch pair at
``elem + 8k + 0xa4`` and every captured (v, residual) pair.

Open questions the variants answer (see README.md):
  base      reference fixture (order=3, N=4, B=2, history = distinct
            powers of two, B-region constant 1) -> MAC pairing + round
            argument packing (hypothesis H1).
  r20set    incoming r20 = 0x7fffffff: does the overflow accumulator
            start from the incoming value (the ``r20 = #0`` at 0x7f60 is
            statically unreachable: the entry jump at 0x7f5c skips it)?
  stacksent stack pre-filled with 0xDEADBEEF instead of the descriptor:
            proves whether the loop-count reload at 0x80ac really reads
            the never-written ``memw(r29+#0xc)`` slot.
  order0/1/2/4   tap-count edges (0 = bypass, 1 = the pointer-times-value
            path, 2 = zero-trip loop0, 4 = multi-trip).
  bpat      B-region = distinct powers of two: pins the coefficient
            stream indexing (it slides with the sample index).
  n0/n1    count edges (0 = whole-block skip, 1 = single sample).

Nothing proprietary is stored here: the vendor code bytes are extracted
at run time from the library the user points at; the fixtures are
synthetic.

Usage:
    blockr3q_probe.py probe <libaptXAdaptiveEnc3.so> [variant]

Requires: qemu-system-hexagon and llvm-nm / llvm-objdump / llvm-readelf /
llvm-mc / llvm-objcopy (via LLVM_BIN).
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

# ---- fixed memory map (all immediates stay < 0x8000) -------------------
HARNESS = 0x0000
OUT = 0x0200            # 0x2700 bytes; out+0x26d0 is the last touched word
RECON_Q = OUT + 0x30    # queue written per sample
CODE_Q = OUT + 0x1030
STATE = OUT + 0x26C8    # {L, scale}; STATE+8 = ctx8 copy
PBUF = 0x2900           # 20 words
DESC = 0x2960           # {sample ptr, count, stride}
A_DQ = 0x2980
A_INCR = 0x2990
A_LOG = 0x2A00
A_HIST = 0x2A80         # initial history; PBUF[12] = A_HIST + 4*order
A_B = 0x2AC0            # coefficient-stream region (16 words)
A_SAMP = 0x2B00         # samples
A_CONST = 0x2B10        # [0] = r20 init, [1] = stack fill value
A_ELEM = 0x2B20         # scratch at A_ELEM + 0xa4 / + 0xa8 (k = 0)
SCRATCH = A_ELEM + 0xA4
# CR captures carry the caller identity (r31): BlockR3Q's call returns to
# 0x8010, Run's internal call to 0x64f4. 3 words per call.
CAP_BASE = 0x2BD0       # [ptr] -> captured (r0, r1, r31) triples
CAP_DATA = 0x2BD4       # no gap word: records start right after the ptr
RUNCAP_BASE = 0x2C40    # [ptr] -> captured residuals
RUNCAP_DATA = 0x2C44
STACK = 0x3000          # r29 = r30; harness pre-fills 0x2d00..0x3000
FILL_START = 0x2D00

SENT_Q = 0xAAAAAAAA     # queue pre-fill
SENT_H = 0xCCCCCCCC     # history write-region pre-fill
SENT_S = 0x5A5A5A5A     # scratch pre-fill (vendor zeroes at entry)
SENT_STACK = 0xDEADBEEF

# Quantiser tables for B = 2 (mirrors validate_r3 gen_vectors(2, 5)).
B_BITS = 2
DQ = [-16777216, 16777216, 50331648]
INCR = [0, 5, -3]
LOG = [(1 << 22) + i * 0x10000 for i in range(32)]
CTX8 = B_BITS - 27                      # -25
MAX_L = ((24 - B_BITS) << 8) | 0xFF     # 0x56ff
EXSHIFT = 0
L0, SCALE0 = 0, 1 << 20

SAMPLES = [4096, -4096, 8192, -2048]


def variant_params(name):
    """Fixture parameters per variant."""
    p = {
        "order": 3,
        "n": 4,
        "stride": 1,
        "samples": SAMPLES[:4],
        "hist": [1 << (8 * (k + 1)) for k in range(3)],  # 2^8, 2^16, 2^24
        "bpat": [1] * 16,
        "r20": 0,
        "stack_fill": DESC,
        "l0": L0,
    }
    if name == "base":
        pass
    elif name == "r20set":
        p["r20"] = 0x7FFFFFFF
    elif name == "stacksent":
        p["stack_fill"] = SENT_STACK
    elif name in ("order0", "order1", "order2", "order4"):
        p["order"] = int(name[5:])
        # 4-bit spacing keeps every tap inside i32 for order <= 7.
        p["hist"] = [1 << (4 * (k + 1)) for k in range(p["order"])]
    elif name == "bpat":
        p["bpat"] = [1 << (8 + 4 * (j % 6)) for j in range(16)]
    elif name == "n0":
        p["n"] = 0
        p["samples"] = []
    elif name == "n1":
        p["n"] = 1
        p["samples"] = SAMPLES[:1]
    elif name == "l100":
        # initial L = 100: Run's exit r5 = (L_new>>3)&0x1f = (105>>3)&0x1f
        # = 13, distinct from |residual| = 0x1000 -- pins what the 0x8058
        # scratch store really writes.
        p["l0"] = 100
    elif name == "q3":
        # q = 3 != 0 so residual != sample: |residual| = 0xFFFD,
        # Run-exit r5 = (105>>3)&0x1f = 0xD, |sample| = 0x1000 -- the
        # scratch[0] store source becomes unambiguous.
        p["l0"] = 100
        p["n"] = 1
        p["samples"] = [4096]
        p["hist"] = [1 << 27, 1 << 27, 1 << 27]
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


def plt_slots(so, blk_addr, blk_size):
    """PLT stub addresses BlockR3Q calls, keyed by symbol name."""
    out = sh([
        _tool("llvm-objdump"), "-d",
        f"--start-address={blk_addr:#x}", f"--stop-address={blk_addr + blk_size:#x}", so,
    ]).stdout
    slots = {}
    for m in re.finditer(r"call\s+0x([0-9a-f]+)\s+<([A-Za-z0-9_]+)@plt>", out):
        slots[m.group(2)] = int(m.group(1), 16)
    for want in ("AxConvergentRoundS32", "AxR3Quantizer_Run"):
        if want not in slots:
            raise SystemExit(f"PLT slot for {want} not found in AxBlockR3Q")
    return slots


def nu_log_got_slot(so):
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


def build_image(so, p):
    blk_addr, blk_size = nm_func(so, "AxBlockR3Q")
    cr_addr, cr_size = nm_func(so, "AxConvergentRoundS32")
    run_addr, run_size = nm_func(so, "AxR3Quantizer_Run")
    slots = plt_slots(so, blk_addr, blk_size)
    cr_plt, run_plt = slots["AxConvergentRoundS32"], slots["AxR3Quantizer_Run"]
    got_nu = nu_log_got_slot(so)

    order, n = p["order"], p["n"]
    hist_ptr = A_HIST + 4 * order
    samples = p["samples"]
    # sentinel covers history words [order, 16); the write region
    # [order, order+n) must fit inside it.
    assert order + max(n, 1) <= 16, "history write region overflows sentinels"
    assert A_B + 0x40 <= A_SAMP, "B region overflows"

    # Quantiser context lives at PBUF+4: {dq, incr, ctx8, max_l, exshift}.
    pbuf = [
        0,            # [0] unused
        A_DQ,         # [1] ctx[0] dq
        A_INCR,       # [2] ctx[1] incr
        CTX8,         # [3] ctx[2] ctx8  (also copied to out[0x26d0])
        MAX_L,        # [4] ctx[3] max L
        EXSHIFT,      # [5] ctx[4] extra shift
        0, 0,         # [6],[7] extra mask / magnitude mask (Run ignores)
        B_BITS,       # [8]  bits
        0, 0,         # [9],[10] unused
        order,        # [11] tap count
        hist_ptr,     # [12] recon history base
        0,            # [13] unused
        A_B,          # [14] coefficient-stream base
        0, 0, 0, 0, 0,  # [15..19] unused
    ]
    desc = [A_SAMP, n, p["stride"]]

    hist_words = "\n".join(f"    .word {h}" for h in p["hist"])
    sent_h_count = 16 - order  # sentinel words covering the write region
    b_words = "\n".join(f"    .word {b}" for b in p["bpat"])
    samp_words = "\n".join(f"    .word {s & 0xFFFFFFFF:#x}" for s in samples)
    dq_words = "\n".join(f"    .word {d & 0xFFFFFFFF:#x}" for d in DQ)
    incr_words = "\n".join(f"    .short {i & 0xFFFF:#x}" for i in INCR)
    log_words = "\n".join(f"    .word {l:#x}" for l in LOG)

    # The stack pre-fill and the variant constants are emitted directly
    # into the image (the harness stays branch-free: llvm-mc rejects the
    # compound cmp+jump forms this would otherwise need, and the vendor
    # bytes below carry their own control flow).
    fill_words = "\n".join(
        "    .word " + f"{p['stack_fill'] & 0xFFFFFFFF:#x}"
        for _ in range((STACK - FILL_START) // 4)
    )
    return f""".text
.globl _start
_start:
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    // variant constant: incoming r20 (overflow accumulator seed)
    r0 = #{A_CONST:#x}
    r20 = memw(r0)
    // capture base pointers
    r0 = #{CAP_DATA:#x}
    r2 = #{CAP_BASE:#x}
    memw(r2) = r0
    r0 = #{RUNCAP_DATA:#x}
    r2 = #{RUNCAP_BASE:#x}
    memw(r2) = r0
    // AxBlockR3Q(r0=unused, r1=PBUF, r2=DESC, r3=ELEM, r4=OUT, r5=k)
    r0 = #0x0
    r1 = #{PBUF:#x}
    r2 = #{DESC:#x}
    r3 = #{A_ELEM:#x}
    r4 = #{OUT:#x}
    r5 = #0x0
    call BLOCK
spin:
    jump spin

.org {OUT + 0x30:#x}
""" + "\n".join("    .word " + f"{SENT_Q:#x}" for _ in range(8)) + f"""
.org {CODE_Q:#x}
""" + "\n".join("    .word " + f"{SENT_Q:#x}" for _ in range(8)) + f"""
.org {STATE:#x}
    .word {p["l0"]}
    .word {SCALE0}
.org {PBUF:#x}
""" + "\n".join(f"    .word {w:#x}" for w in pbuf) + f"""
.org {DESC:#x}
""" + "\n".join(f"    .word {d:#x}" for d in desc) + f"""
.org {A_DQ:#x}
{dq_words}
.org {A_INCR:#x}
{incr_words}
.org {A_LOG:#x}
{log_words}
.org {A_HIST:#x}
{hist_words}
.org {hist_ptr:#x}
""" + "\n".join("    .word " + f"{SENT_H:#x}" for _ in range(sent_h_count)) + f"""
.org {A_B:#x}
{b_words}
.org {A_SAMP:#x}
{samp_words}
.org {A_CONST:#x}
    .word {p["r20"] & 0xFFFFFFFF:#x}
    .word {p["stack_fill"] & 0xFFFFFFFF:#x}
.org {SCRATCH:#x}
    .word {SENT_S:#x}
    .word {SENT_S:#x}
.org {CAP_BASE:#x}
    .word {CAP_DATA:#x}
.org {RUNCAP_BASE:#x}
    .word {RUNCAP_DATA:#x}
.org {FILL_START:#x}
{fill_words}
.org {cr_plt:#x}
CRSTUB:
    r2 = #{CAP_BASE:#x}
    r3 = memw(r2)
    memw(r3) = r0
    memw(r3+#0x4) = r1
    memw(r3+#0x8) = r31
    r2 = add(r3,#0xC)
    r3 = #{CAP_BASE:#x}
    memw(r3) = r2
    jump CRF
.org {run_plt:#x}
RUNSTUB:
    r6 = memw(r3)
    r7 = #{RUNCAP_BASE:#x}
    r8 = memw(r7)
    memw(r8) = r6
    r6 = add(r8,#0x4)
    r7 = #{RUNCAP_BASE:#x}
    memw(r7) = r6
    jump RUNF
.org {cr_addr:#x}
CRF:
{by(read_text(so, cr_addr, cr_size))}
.org {run_addr:#x}
RUNF:
{by(read_text(so, run_addr, run_size))}
.org {blk_addr:#x}
BLOCK:
{by(read_text(so, blk_addr, blk_size))}
.org {got_nu:#x}
    .word {A_LOG:#x}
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
    """Parse `xp/<n>xw <addr>` output into a list of ints (None-padded)."""
    vals = []
    for line in txt.splitlines():
        if ":" not in line:
            continue
        head, _, rest = line.partition(":")
        head = head.strip()
        if not re.match(r"^[0-9a-f]{8}$", head):
            continue
        for v in rest.split():
            try:
                vals.append(int(v, 16))
            except ValueError:
                pass
    return (vals + [0] * count)[:count]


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
            regs = {}
            obs = {}
            regions = {
                "stats": (OUT + 0x14, 5),      # 0x14 0x18 0x1c 0x20 0x24
                "state": (STATE, 3),           # L, scale, ctx8
                "reconq": (RECON_Q, 8),
                "codeq": (CODE_Q, 8),
                "hist": (A_HIST, 16),
                "scratch": (SCRATCH, 2),
                "cap": (CAP_BASE, 26),         # base ptr + 8 triples + slack
                "runcap": (RUNCAP_BASE, 10),   # base ptr + 8 residuals + slack
            }
            for key, (addr, count) in regions.items():
                obs[key] = words(monitor_cmd(sock, f"xp/{count}xw {addr:#x}"), count)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return p, obs


def decode_v(v_high, v_low):
    """Hypothesis H1: v = (v_high, v_low) 64-bit;
    v_low = acc_lo << 5; v_high = (acc_lo >> 5) & 0x7fffffff | (acc_hi << 5).
    Recover acc_lo = ((v_high >> 22) & 0x1f) << 27 | (v_low >> 5)."""
    acc_lo = (((v_high >> 22) & 0x1F) << 27) | (v_low >> 5)
    acc_lo -= 1 << 32 if acc_lo >= (1 << 31) else 0
    hi5 = (v_high >> 27) & 0x1F
    acc_hi = -1 if (hi5 & 0x10) else 0
    acc = (acc_hi << 32) | (acc_lo & 0xFFFF_FFFF_FFFF_FFFF & ((1 << 64) - 1))
    if acc >= (1 << 63):
        acc -= 1 << 64
    consistent = (v_high & 0x07FF_FFFF) == ((acc_lo >> 5) & 0x07FF_FFFF)
    return acc, consistent


def report(name, p, obs, blk_addr):
    order, n = p["order"], p["n"]
    print(f"== variant: {name} (order={order} N={n} B={B_BITS}) ==")

    rq = [s32(w) for w in obs["reconq"][:8]]
    cq = [s32(w) for w in obs["codeq"][:8]]
    rq_fill = sum(1 for w in obs["reconq"][:8] if w != SENT_Q)
    cq_fill = sum(1 for w in obs["codeq"][:8] if w != SENT_Q)
    hist = [s32(w) for w in obs["hist"]]
    recon = hist[order : order + max(n, 0)]

    runcap_base = obs["runcap"][0]
    nres = max(0, (runcap_base - RUNCAP_DATA) // 4) if runcap_base else 0
    res = [s32(obs["runcap"][1 + i]) for i in range(min(nres, 8))]
    qs = [s32(p["samples"][i] - res[i]) if i < len(res) else None for i in range(len(res))]
    print(f"  residuals: {res}")
    print(f"  rounded q (= sample - residual): {qs}")
    print(f"  recon queue (fill {rq_fill}): {rq[:max(rq_fill, 1)]}")
    print(f"  code  queue (fill {cq_fill}): {cq[:max(cq_fill, 1)]}")
    print(f"  history write-back: {recon}")

    # --- CR captures, tagged by caller (r31) ---
    # BlockR3Q's CR call returns to blk_addr+0x28 (the instruction after
    # the call); Run's internal CR call returns inside Run's range.
    cap_base = obs["cap"][0]
    ncap = max(0, (cap_base - CAP_DATA) // 12) if cap_base else 0
    run_lo, run_hi = 0x63D0, 0x6590  # AxR3Quantizer_Run extent
    hist_model = list(p["hist"]) + list(recon)
    block_i = 0
    print(f"  CR calls captured: {ncap}")
    for i in range(min(ncap, 8)):
        r0, r1, r31 = (obs["cap"][1 + 3 * i], obs["cap"][2 + 3 * i],
                       s32(obs["cap"][3 + 3 * i]))
        caller = "run" if run_lo <= (r31 & 0xFFFFFFFF) < run_hi else "block"
        if caller == "block":
            # Confirmed packing: v = acc << 5 (64-bit), v = r1:r0.
            v = ((r1 & 0xFFFFFFFF) << 32) | (r0 & 0xFFFFFFFF)
            if v >= (1 << 63):
                v -= 1 << 64
            acc = v >> 5  # arithmetic
            # expected diagonal MAC for this sample, from the observed
            # recon trajectory
            exp = None
            if 0 < order <= 8 and block_i + order <= len(hist_model):
                exp = sum(
                    hist_model[block_i + k]
                    * p["bpat"][(block_i + order - 1 + k) % 16]
                    for k in range(order)
                )
            note = ""
            if exp is not None:
                note = (
                    f" | acc={acc} exp diag MAC {exp}"
                    f" ({'MATCH' if acc == exp else 'MISMATCH'})"
                )
            print(
                f"  [{i}] {caller} r31={r31 & 0xFFFFFFFF:#x}: "
                f"v=({r1:#010x}:{r0:#010x}){note} (sample {block_i})"
            )
            block_i += 1
        else:
            print(
                f"  [{i}] {caller} r31={r31 & 0xFFFFFFFF:#x}: "
                f"r0={r0:#010x} r1={r1:#010x}"
            )

    st = [s32(w) for w in obs["state"]]
    print(f"  stats: 0x14={s32(obs['stats'][0]):#x} 0x18={s32(obs['stats'][1]):#x}"
          f" 0x1c={s32(obs['stats'][2]):#x} 0x20={s32(obs['stats'][3]):#x}"
          f" 0x24={s32(obs['stats'][4])}")
    print(f"  state: L={st[0]} scale={st[1]} ctx8={st[2]} (expect {CTX8})")
    print(f"  scratch: [{s32(obs['scratch'][0]):#x}, {s32(obs['scratch'][1]):#x}]")
    print()


EMIT_VARIANTS = [
    "base", "n1", "q3", "order0", "order1", "order2", "order4", "bpat",
    "l100", "n0",
]


def emit_rust(rows):
    """Emit the vendor_blockr3q_matches test from (name, p, obs) rows."""
    L = []
    L.append("#[cfg(test)]")
    L.append("mod vendor_cmp {")
    L.append("    use super::*;")
    L.append("    use crate::quant::QuantTables;")
    L.append("")
    L.append("    /// Synthetic B=2 quantiser tables (mirror the probe).")
    L.append("    const DQ2: [i32; 3] = [-16777216, 16777216, 50331648];")
    L.append("    const INCR2: [i16; 3] = [0, 5, -3];")
    L.append("    const fn log2() -> [u32; 32] {")
    L.append("        let mut t = [0u32; 32];")
    L.append("        let mut i = 0;")
    L.append("        while i < 32 {")
    L.append("            t[i] = (1u32 << 22) + (i as u32) * 0x10000;")
    L.append("            i += 1;")
    L.append("        }")
    L.append("        t")
    L.append("    }")
    L.append("    const LOG2: [u32; 32] = log2();")
    L.append("")
    L.append("    fn quant2() -> R3Quantizer<'static> {")
    L.append("        R3Quantizer::new(")
    L.append("            QuantTables { dq: &DQ2, incr: &INCR2, log_table: &LOG2 }, 2,")
    L.append("        )")
    L.append('        .expect("valid")')
    L.append("    }")
    L.append("")
    L.append("    #[test]")
    L.append("    fn vendor_blockr3q_matches() {")
    L.append("        // Generated by `blockr3q_probe.py emit <so>`: vendor")
    L.append("        // outputs observed under qemu for the fixtures below")
    L.append("        // (B=2 tables, scale0 = 2^20). hist = initial history")
    L.append("        // words; coef = the coefficient window (tap k reads")
    L.append("        // coef[order-1-k]).")
    for name, p, obs in rows:
        order, n = p["order"], p["n"]
        l0 = p["l0"]
        hist0 = p["hist"]
        coef = p["bpat"][:order] if order > 0 else []
        samples = p["samples"]
        codes = [s32(w) for w in obs["codeq"][:n]]
        recons = [s32(w) for w in obs["reconq"][:n]]
        st = [s32(w) for w in obs["stats"][:5]]
        state_l = s32(obs["state"][0])
        state_scale = s32(obs["state"][1])
        scratch = [s32(w) for w in obs["scratch"][:2]]

        L.append(f"        // == {name}: order={order} N={n} L0={l0} ==")
        L.append("        {")
        L.append("            let q = quant2();")
        L.append(f"            let mut state = QuantState {{ l: {l0}, scale: 1 << 20 }};")
        if name == "n0":
            # skip path: stats must survive untouched, overflow forced 0.
            L.append("            let mut stats = BandStats { energy: 0x1234, ..Default::default() };")
        else:
            L.append("            let mut stats = BandStats::default();")
        hist_init = hist0 + [0] * max(n, 0)
        if not hist_init:
            hist_init = [0]
        hist_lit = ", ".join(f"{h}i32" for h in hist_init)
        L.append(f"            let mut hist = [{hist_lit}];")
        coef_lit = ", ".join(f"{c}i32" for c in coef) if coef else "0i32"
        L.append(f"            let coef = [{coef_lit}];")
        if samples:
            samp_lit = ", ".join(f"{s}i32" for s in samples)
            L.append(f"            let samples = [{samp_lit}];")
        else:
            L.append("            let samples: [i32; 0] = [];")
        L.append(f"            let mut codes = [0i32; {n}];")
        L.append(f"            let mut recons = [0i32; {n}];")
        L.append("            let mut scratch = [0i32; 2];")
        L.append(
            "            run_block_r3q(&q, &mut state, &mut stats, &mut hist, &coef,"
        )
        L.append(
            "                          &samples, &mut codes, &mut recons,"
        )
        L.append(f"                          {order}, &mut scratch);")
        if n == 0:
            L.append("            assert_eq!(codes, []);")
            L.append("            assert_eq!(recons, []);")
            # Skip path: the accumulator survives untouched (the test
            # seeds it), overflow is forced to 0.
            L.append("            assert_eq!(stats.energy, 0x1234);")
        else:
            L.append(f"            assert_eq!(codes, [{', '.join(str(c) for c in codes)}]);")
            L.append(f"            assert_eq!(recons, [{', '.join(str(r) for r in recons)}]);")
            L.append(f"            assert_eq!(stats.energy, {st[0]});")
        L.append(f"            assert_eq!(stats.energy_or, {st[1]});")
        L.append(f"            assert_eq!(stats.sample_peak, {st[2]});")
        L.append(f"            assert_eq!(stats.scale_sum, {st[3]});")
        L.append(f"            assert_eq!(stats.overflow, {st[4]});")
        L.append(f"            assert_eq!(state.l, {state_l});")
        L.append(f"            assert_eq!(state.scale, {state_scale});")
        L.append(f"            assert_eq!(scratch, [{scratch[0]}, {scratch[1]}]);")
        L.append("        }")
    L.append("    }")
    L.append("}")
    return "\n".join(L)


def cmd_emit(so, _argv):
    rows = []
    for v in EMIT_VARIANTS:
        p, obs = run_probe(so, v)
        rq = [s32(w) for w in obs["reconq"][: p["n"]]]
        cq = [s32(w) for w in obs["codeq"][: p["n"]]]
        print(
            f"{v}: order={p['order']} N={p['n']} codes={cq} recons={rq}",
            flush=True,
        )
        rows.append((v, p, obs))
    print("\n// ---- paste into crates/aptx-r3/src/blockr3q.rs ----\n")
    print(emit_rust(rows))


def main(argv):
    if len(argv) < 3 or argv[1] not in ("probe", "emit"):
        raise SystemExit(__doc__)
    so = argv[2]
    if argv[1] == "emit":
        cmd_emit(so, argv[3:])
        return
    variant = argv[3] if len(argv) > 3 else "base"
    p, obs = run_probe(so, variant)
    blk_addr, _ = nm_func(so, "AxBlockR3Q")
    report(variant, p, obs, blk_addr)


if __name__ == "__main__":
    main(sys.argv)