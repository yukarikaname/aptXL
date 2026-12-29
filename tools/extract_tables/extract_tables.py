#!/usr/bin/env python3
"""Extract the R3 quantiser tables from the vendor encoder .so (point 33).

The tables live in the library's .rodata with FULL SYMBOL NAMES
(`llvm-readelf -s`): the quantiser's decision-level / delta-log /
scale-log arrays. The extraction is documented tooling — the tables
themselves are NEVER committed (the repo rule: numeric tables are
caller-injected); the output lands in the gitignored `.scratch/`.

# The format discovery (the milestone)

`nu_dq{B}bit16` is stored as i16 PAIRS that reinterpreted as i32-LE
are the quantiser's decision levels: the i32 view is monotone with
`dq[0] == -dq[1]` and exactly `2^(B-1)+1` entries — the mirror's
`QuantTables.dq` contract, verified for B=2..9. `nu_q{B}incr16` are
directly the signed-i16 delta-log increments (`2^(B-1)+1` entries,
leading 0). `nu_logTable` is 32 u32 Q22 entries (geometric ratio
~2^(1/32) — the scale-log ladder `nu_logTable[(L>>3)&0x1f]`).

Symbol addresses are version-specific to
`libaptXAdaptiveEnc3.so` (the v3 Lossless build the oracle drives);
the tool re-derives them from the symbol table when the addresses
shift, and fails loudly on a mismatch.

Usage:
    python3 tools/extract_tables/extract_tables.py <libaptXAdaptiveEnc3.so>

Outputs (gitignored):
    .scratch/tables/extracted.json   — {name: {off, size, bytes-hex}}
    .scratch/tables/tables.txt       — flat `name hexbytes` lines (the
                                       gated Rust test's input)
"""

import json
import re
import struct
import subprocess
import sys

# The symbol table (name → (address, size)) transcribed from
# `llvm-readelf -s libaptXAdaptiveEnc3.so` (2026-12-30). The tool
# re-reads the live symbol table and cross-checks.
SYMBOLS = {
    "nu_logTable": (0xDB10, 128),
    "nu_q2incr16": (0xDB90, 6),
    "nu_q3incr16": (0xDB98, 10),
    "nu_q4incr16": (0xDBA8, 18),
    "nu_q5incr16": (0xDBC0, 34),
    "nu_q6incr16": (0xDBE8, 66),
    "nu_q7incr16": (0xDC30, 130),
    "nu_q8incr16": (0xDCB8, 258),
    "nu_q9incr16": (0xDDC0, 514),
    "nu_dq2bit16": (0xDFC8, 12),
    "nu_dq3bit16": (0xDFD8, 20),
    "nu_dq4bit16": (0xDFF0, 36),
    "nu_dq5bit16": (0xE018, 68),
    "nu_dq6bit16": (0xE060, 132),
    "nu_dq7bit16": (0xE0E8, 260),
    "nu_dq8bit16": (0xE1F0, 516),
    "nu_dq9bit16": (0xE3F8, 1028),
}


def live_symbols(so_path):
    """Re-derive the table symbols from the live ELF (the addresses
    must match the transcription — a mismatch means a new build)."""
    out = subprocess.run(
        ["llvm-readelf", "-s", so_path],
        capture_output=True, text=True, check=True,
    ).stdout
    live = {}
    for line in out.splitlines():
        # `Num: Value Size Type Bind Vis Ndx Name` — the name is LAST.
        m = re.search(
            r"^\s*\d+:\s+([0-9a-f]{8})\s+(\d+)\s+OBJECT\s+\S+\s+\S+\s+\d+\s+(\w+)",
            line,
        )
        if m and m.group(3) in SYMBOLS:
            live[m.group(3)] = (int(m.group(1), 16), int(m.group(2)))
    return live


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    so = sys.argv[1]
    data = open(so, "rb").read()

    live = live_symbols(so)
    for name, (addr, size) in SYMBOLS.items():
        got = live.get(name)
        if got is None:
            sys.exit(f"symbol {name} missing from {so}")
        if got != (addr, size):
            sys.exit(f"symbol {name} moved: {got} != {(addr, size)} — "
                     "re-transcribe SYMBOLS")

    tables = {}
    for name, (off, size) in sorted(SYMBOLS.items()):
        raw = data[off:off + size]
        if len(raw) != size:
            sys.exit(f"{name}: truncated at {off:#x}")
        tables[name] = {"off": off, "size": size, "bytes": raw.hex()}

        # The format verification (the milestone's contract).
        if "incr" in name:
            n = size // 2
            vals = struct.unpack(f"<{n}h", raw)
            assert vals[0] == 0, f"{name}: incr[0] != 0"
            assert n == 2 ** (int(name[4]) - 1) + 1, f"{name}: entry count"
        elif "dq" in name:
            n = size // 4
            vals = struct.unpack(f"<{n}i", raw)
            assert vals[0] == -vals[1], f"{name}: dq[0] != -dq[1]"
            assert all(vals[i] <= vals[i + 1] for i in range(n - 1)), \
                f"{name}: dq not monotone (i32 pair view)"
            b = int(name[5])
            assert n == 2 ** (b - 1) + 1, f"{name}: entry count"
        else:  # nu_logTable
            vals = struct.unpack(f"<{size // 4}I", raw)
            assert len(vals) == 32, f"{name}: not 32 entries"
            assert vals[0] == 1 << 22, f"{name}: not Q22-seeded"

    import os
    os.makedirs(".scratch/tables", exist_ok=True)
    with open(".scratch/tables/extracted.json", "w") as f:
        json.dump(tables, f, indent=1)
    with open(".scratch/tables/tables.txt", "w") as f:
        for name, t in tables.items():
            f.write(f"{name} {t['bytes']}\n")
    print(f"extracted {len(tables)} tables → .scratch/tables/ "
          "(gitignored; all format assertions passed)")


if __name__ == "__main__":
    main()