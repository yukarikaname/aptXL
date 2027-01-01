#!/usr/bin/env python3
"""QEMU full-encoder oracle — run the WHOLE vendor libaptXAdaptiveEnc3.so
under qemu-system-hexagon as a reference for the reference mirrors.

Load model (pinned from the ELF):

* The library is ET_DYN with vaddr == file offset for every loadable
  section — the whole raw file maps onto address space [0, ~0x11425]
  (bss zero-fills past EOF).
* The PLT slots are indirect: `r14 = pc + ##; r28 = memw(r14); jumpr
  r28` — each reads its `.got.plt` entry. So the oracle never touches
  `.plt`: baking the relocation targets into `.got.plt` / `.got` /
  `.data` at build time is enough.
* Relocations: `.rela.dyn` (73: R_HEX_RELATIVE / GLOB_DAT / 32) +
  `.rela.plt` (87 JMP_SLOTs — internal symbols AND the 11 imports).
  Internal symbols resolve to their vaddr (base 0); imports resolve to
  stub addresses in the driver image (0x12000+).
* Imports needing real bodies: memcpy / memset / the aligned-memcpy
  variant. vsnprintf / __cxa_finalize / __register_frame_info_bases are
  no-ops. The six hexagon div/mod helpers + divsf3 are TRAP stubs
  (write a unique code to TRAP_LOG, then loop) until an encode-path run
  shows they are needed — then they get real bodies.

QEMU reset contract (empirically pinned, 2026-12-23):

* The `virt` machine's reset PC is 0x0 (marker-store bisect: code at
  0x0 runs; a second marker at 0x14 never fires when the 0x0 path
  jumps away).
* The FIRST instructions must initialise r29/r30 (stack pointers):
  without them NOTHING commits — a bare store+spin never writes,
  silently (r29-only and r30-only both suffice; beprobe drivers all
  start this way, which is why they worked).
* The image's offset 0 is the ELF header — non-instruction bytes that
  trip the translator (`tb->size != 0` assert in setjmp_gen_code) when
  they end up under the reset path. The merge therefore OVERWRITES
  [0, 0x70) with the driver's `_start` (r29/r30 init + `jump START`);
  nothing at runtime references the ELF header (the relocations were
  baked from the original file).
* One flat binary is loaded at addr=0x0 (the proven beprobe model —
  llvm-mc sections start at VMA 0, so absolute `.org` values need a
  separate load to place the stub region; merging avoids that).

Smoke test (this file's `smoke` mode): call `_init`, then
`SizeofAptX3Encode` (expect 0x3df8) and `SizeofAptX3Scratch` (expect
0x60d8) through the baked PLT/GOT — proving the load model before the
Create/Encode ABI work.

Nothing proprietary is stored here: the library bytes are read at run
time from the user-supplied path; the driver/fixtures are synthetic.

Usage:
    oracle_probe.py smoke  <libaptXAdaptiveEnc3.so>
    oracle_probe.py create <libaptXAdaptiveEnc3.so> [tag=<v>]
"""
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

LLVM = os.environ.get("LLVM_BIN", "")
QEMU = os.environ.get("QEMU_HEXAGON", "qemu-system-hexagon")

# ---- oracle memory map --------------------------------------------------
STUB_BASE = 0x12000      # import/trap stubs (0x100-spaced)
TRAP_LOG = 0x13000       # trap codes land here
RESULT = 0x13100         # smoke results
START = 0x14000          # driver entry
STACK = 0x30000          # r29/r30 (grows down)
HEAP = 0x40000           # reserved for later Create/Encode buffers

# Trap stubs (unique codes 1..6) — NOT part of the real import set:
# they log a code to TRAP_LOG then spin, so any unexpected helper
# call is visible. Kept separate from STUBS because the aligned-memcpy
# import also starts with "__hexagon_" (a naive prefix filter would
# treat it as a trap — it got its own real stub at 0x12200).
TRAP_STUBS = {
    "__hexagon_divdi3": 0x12800,
    "__hexagon_moddi3": 0x12900,
    "__hexagon_divsf3": 0x12b00,
}
# Real division stubs (clang-verified C ABI: r0/r1 -> r0 quotient),
# packed after the aligned-memcpy jump and before the no-op slots
# (the assembly .org order must stay monotonic).
DIVSI3_ADDR = 0x12210      # ~0x74 bytes
UDIVSI3_ADDR = 0x12290     # ~0x50 bytes
UMODSI3_ADDR = 0x12c00     # ~0x4c bytes — the DSP path needs it
TRAP_CODES = {name: i + 1 for i, name in enumerate(TRAP_STUBS)}

STUBS = {
    "memcpy": 0x12000,
    "memset": 0x12100,
    "__hexagon_memcpy_likely_aligned_min32bytes_mult8bytes": 0x12200,
    "vsnprintf": 0x12300,
    "__cxa_finalize": 0x12400,
    "__register_frame_info_bases": 0x12500,
    "__hexagon_divsi3": DIVSI3_ADDR,
    "__hexagon_udivsi3": UDIVSI3_ADDR,
    "__hexagon_umodsi3": UMODSI3_ADDR,
    **TRAP_STUBS,
}

_INIT = 0x30E0
_SIZEOF_ENCODE = 0x4880
_SIZEOF_SCRATCH = 0x48A0
_CREATE = 0x48E0
_APTX3INIT = 0x4D00
_ENCODE = 0x3F38

# create-mode workspace layout (one zeroed 0x20000 region at HEAP).
# ABI pinned empirically 2026-12-23 (see README): Create(arg1 handle,
# arg2 client, arg3 capX, arg4 STATE, arg5 tag) — the STATE struct is
# arg4 (SizeofAptX3Encode = 0x3df8), NOT arg1.
WS_HANDLE = HEAP         # arg1: handle buf (Create stores state ptr at [0])
WS_STATE = HEAP + 0x4000  # arg4: the encoder state (0x3df8)
WS_CLIENT = HEAP + 0x10000
WS_CAPX = HEAP + 0x11000


def _tool(name):
    return os.path.join(LLVM, name) if LLVM else name


def sh(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, **kw)


# QEMU hexagon stale-write quirk (vendor-verified 2026-12-23, session 3):
# 0xB-major ALU-imm words with bit15=0 commit their destination write only
# at TB END in QEMU 11.1.4 (homebrew) — plain reads of the register within
# the SAME TB see the STALE value (real hardware commits per packet; .new
# reads see it fine). Evidence chain: aptX3Encode_Create 0x492c
# `r20 = add(r18,#0x8e8)` (word 0xb0925d14) -> the store at 0x4938
# (`memw(r18+0x3308) = r20`, plain read) wrote the stale 0 -> the composer
# pointer at state[0x3308] (= composer[0x2a20], C08Run's band-structure
# base) stayed NULL -> C08Run's 10-band loop dereferenced memw(0+8) ->
# fault-address freeze at pc=0x8/0xc. Patching 0x492c to the bit15=1
# encoding (0xb092dd14, disassembly-identical) made the store stick.
# Systematic fix: flip bit15 on ALL such words in .text. Verified
# mnemonic-identical for 462/472 candidates via objdump before/after;
# 10 excluded below — 3 genuinely change meaning (bit15 is an operand bit
# there: store bundles inside AxBitWr_Write/AxBitBufferMove) and 7 only
# shift a :endloop0 label (safe either way, excluded conservatively).
QEMU_STALE_WRITE_EXCLUDE = frozenset((
    # bit15 is an operand bit in these store bundles — flipping CHANGES
    # the instruction (objdump-verified)
    0x76A8, 0x77D4, 0x792C,
    # :endloop0 label shifts (mnemonically identical; excluded conservatively)
    0x53B8, 0x54FC, 0x5518, 0x55E0, 0x5854, 0x5918, 0x59F4,
    # decoder-toxic: flipping crashes QEMU's decode_fill_newvalue_regno
    # assertion (bisect-verified, session 3). NOTE 0x4940 (the desc-store
    # setup `r2 = add(r18,#0x33c0)`) stays bit15=0 — its consumer at 0x494c
    # reads r2.new, which sees bit15=0 writes fine.
    0x422C, 0x4234, 0x423C, 0x4244, 0x4940, 0x4AF4, 0x4E60, 0x4E68,
    0x62B8, 0x7704, 0x7708, 0x7724, 0x78B0, 0x7C14, 0xB0A4, 0xC764,
    # SEMANTICALLY toxic: `r0 = add(r0,#0x8e8)` shares a bundle with the
    # axCompressorSetCompression call — hardware reads the OLD r0 (the
    # state argument); the bit15 flip makes it read the call's pending
    # return instead and SetCompression breaks (pc=0x4c40 freeze).
    # Not a quirk victim: r0 is committed cross-TB by the caller.
    0x4C3C,
))
# Packet-parse-bit conflict (vendor-verified 2026-12-24, session 5):
# bits[15:14] of every word are the Hexagon PACKET PARSE bits — QEMU's
# is_packet_end() (target/hexagon/cpu_bits.h, upstream) treats PP==0b00
# (duplex) or PP==0b11 as packet terminators. The bit15 flip above turns a
# PP=0b01 (mid-packet) word into PP=0b11 (packet END), splitting the
# vendor's 4-slot packet; a jump in the SAME original packet then computes
# its target from the sub-packet base and lands +4/+8/+12 bytes past the
# real target (repro-verified: bit15=0 lands exact, bit15=1 lands +4, with
# the jump's target = packet_base + field*2). The frame-2 death was
# exactly this: the flip at 0xc4d0 (`r22 = add(r22,#0x4c)`) split the
# packet [0xc4d0..0xc4dc], the gate jump at 0xc4dc landed at 0xc524
# instead of 0xc520, skipping `r0 = r16` — MonoMusic was called with
# r0=0x10 (leftover clrbit value) instead of the composer.
# Fix: do NOT flip the 99 words below (restore the vendor PP structure).
# Safety-verified per site: between the word and the jump (packet end for
# cond jumps; packet end past the jump for uncond jumps) NO plain (non-.new)
# read of the word's destination register exists — the deferred commit is
# unobservable inside the TB, and cross-TB reads are fresh anyway. The
# vendor consumes same-packet values via .new reads (fresh under the quirk).
QEMU_JUMP_PACKET_UNFLIPS = frozenset((
    # 0x8F38/0x8F3C (round 26h cont.11): the TRUK_LPC loop-back packet
    # [0x8f38 `r21 = addasl(r21,r3,#2)`, 0x8f3c `if (p0) jump 0x8e20`].
    # The flips split the packet and misplace the jump target (+4, the
    # documented parse-bit hazard) — the loop re-enters mid-packet and
    # the encode spins in endless (acc=0) rounds: AxBlockR3Q's rounds
    # (r31=0x8010) never appeared in 200k observations and the flow
    # never reached the coef computation. The flip is UNNECESSARY
    # here: the r21 write's next plain read is the loop body — a
    # cross-packet (fresh) read; the stale-write quirk is only
    # observable for same-packet plain reads. 0x8F00 (the loop-tail
    # `r24 = add(r24,#4)`) is unflipped for the same packet-split
    # reason.
    0x8F38, 0x8F3C, 0x8F00,
    # Round 26h cont.13: the QUANTISER-REGION unflips — the AxR3
    # Quantizer_Run internal search loop spins forever with constant
    # round args (0x2a000000/0x4f32, 30k+ identical hits) in the
    # current environment; the region's 31 flips (0x5384..0x671c,
    # incl. 0x6400/0x640c/0x6410 inside the Run loop head — the r8
    # loop-bound driver at 0x640c) are unflipped wholesale pending
    # the per-site necessity audit (same-packet plain reads only).
    0x5384, 0x5388, 0x53BC, 0x54D0, 0x54D4, 0x55A8, 0x55E4, 0x5600,
    0x5670, 0x5690, 0x56A4, 0x56C8, 0x56CC, 0x56F8, 0x5818, 0x5858,
    0x5A7C, 0x5B2C, 0x5B50, 0x5B54, 0x5B74, 0x5B78, 0x6038, 0x61E0,
    0x6328, 0x63A4, 0x6400, 0x640C, 0x6410, 0x668C, 0x671C,
    0x3934, 0x3FE8, 0x4144, 0x4AFC, 0x55F4, 0x5638, 0x5644, 0x5694,
    0x56C0, 0x56E8, 0x586C, 0x5960, 0x5A3C, 0x5A48, 0x5A94, 0x5AE0,
    0x5B48, 0x5BF8, 0x5C24, 0x5C48, 0x65FC, 0x692C, 0x7050, 0x72DC,
    0x77E0, 0x7938, 0x7C48, 0x7C58, 0x7C60, 0x7CE8, 0x7CF8, 0x7D00,
    0x7D84, 0x7D94, 0x7D9C, 0x7E90, 0x7FAC, 0x8110, 0x8168, 0x8384,
    0x862C, 0x8634, 0x8ABC, 0x8AC4, 0x8BAC, 0x8D04, 0x9058, 0x9060,
    0x9238, 0x9240, 0x93A8, 0x96B8, 0x96C0, 0x9840, 0x9A04, 0x9A38,
    0x9C34, 0x9E64, 0x9F00, 0x9F64, 0xA290, 0xA2F4, 0xA564, 0xA570,
    0xA634, 0xABC4, 0xABDC, 0xAD54, 0xAE00, 0xAF20, 0xAF40, 0xB23C,
    0xB334, 0xB344, 0xB66C, 0xB6CC, 0xC2CC, 0xC4D0, 0xC8C4, 0xC8D4,
    0xC920, 0xC934, 0xC950, 0xC9A8, 0xC9B4, 0xCA28, 0xCA38, 0xCA64,
    0xCAF4, 0xCB60, 0xCB74, 0xCBF8, 0xCC4C,
    0xCCA4, 0xCD44, 0xCDE8, 0xCE0C, 0xCF40, 0xCF54,
    # 0x4138/0x4140/0x4148 (session 6, found via the zero-output
    # investigation): the packet [0x4138..0x414c] ends with the
    # conditional jump at 0x414c (`if (r23.new==0) jump 0x41a0`) —
    # encode's compression-setup block entry (computes N
    # = [state+0x32b4] = [C+0x29cc], the packet count every
    # Huff/Rice consumer reads, and sets up BPA/ComprRun). Flipping
    # any of the three splits the packet: (a) the jump's target
    # shifts +0x14 (lands mid-block at 0x41b4), and (b) 0x4148's
    # plain r0 read (r23 = r0) would see 0x4138's fresh r29+0x34
    # instead of the hardware packet-start value = Packet_alignment's
    # return. With the vendor PP preserved, r23 = the alignment
    # return; when 0 the jump fires and N gets computed. With the
    # flips (pre-session-6) the jump could NEVER fire: N stayed 0,
    # the entropy coders wrote no packets, and 4 frames produced
    # ~12 bytes (header + 2 words) instead of a stream.
    0x4138, 0x4140, 0x4148,
    # 0xa318 (session 6, found via the desc-zeroing watchpoint): a NEW
    # hazard class — CALL-PACKET newvalue splits. The call at 0xa314
    # (C08Run normal path's buffer export memcpy) carries newvalue slots
    # 0xa318 (r1 = src fix) and 0xa31c (r2 = #0x40, the length); call-
    # packet semantics commit them BEFORE the callee. Flipping 0xa318
    # (bit15 0->1, PP 01->11) splits the packet after 0xa318: the callee
    # then sees the OLD r2 = memw(r23+8) — a pointer used as LENGTH
    # (0x38040 = 229KB in the C4_R23 config) — and the memcpy sweeps
    # 229KB from C+0x2928 across desc/framer/handleB/data/ENC_OUT,
    # destroying the workspace (observed: desc[0]/[4]/[0x10] zeroed ->
    # 0x8002 entry rejections on frames 2+; the earlier "285KB memcpy,
    # address-as-length" runaway signature was the same bug with r23=C).
    # The 99+3-word scan missed this class (it checked .new reads and
    # jump targets, not call-packet slot commits).
    0xA318,
))
# Packet-start-read conflict (M8b-verified 2026-12-24, session 5):
# QEMU's DEFAULT same-packet semantics are hardware-faithful — a plain read
# (including a store data/address operand) in slot N sees the value at PACKET
# START; writes commit at packet end (repro M8b: one 3-word packet
# [r18=r2; r21=add(r17,#c); memd-store] -> store saves the OLD r18/r21
# sentinels; same words with the middle word's PP flipped to 11 -> the store
# lands in the next packet and saves the NEW values). The bit15 flip above
# splits the packet at the flipped word, so every slot AFTER the flip runs as
# the next packet and sees all pre-split writes as fresh. Hardware sees
# packet-start (old) values there. The 8 words below are exactly the flips
# where a LATER slot of the same original packet plain-reads a register
# written by an EARLIER slot (scan-verified, all CROSS, none SELF): the flip
# corrupts the read. Seven are function prologues whose save-store captures
# the slot-0 move's NEW value instead of the caller's register (callee-saved
# corruption on return); 0xa104 is C08Run's descriptor-init block where the
# old-value stores at 0xa108 must keep the packet-start r0/r1 (r18+0x658 /
# r18+0x24, committed from the previous packet) — the fresh r0/r1 computed
# at 0xa100/0xa104 feed the NEXT packet's stores 0xa10c/0xa110. Flipping
# makes stack[4]/stack[0x20] receive the same pointers as stack[0x1c]/
# stack[0x18] (duplicated descriptor fields feeding C08Run's later
# dereferences — silent corruption, not an immediate crash). Fix: leave
# these 8 at the vendor encoding.
QEMU_SAME_PACKET_UNFLIPS = frozenset((
    0x9AD0,   # RunQuantStrategy+0x50: [r2=add(r21,#-1); store r2; store r2]
              # in one vendor packet — the plain stores must see stale r2=0
              # (hardware packet-start); flipping splits the packet and stores
              # strategy-1 instead (verified with QEMU: unflipped gives 0/0).
    0x3E0C,   # Flush+0xc:    save r19:18/r21:20 reads r18 (slot0 r18=add(r16,#0x8e8))
    0x6F3C,   # Begain+0xc:   save reads r18 (slot0 r18=r2)
    0x97A4,   # +0x97a0 fn:   save reads r20 (slot0 r20=r4)
    0x992C,   # +0x9928 fn:   save reads r20 (slot0 r20=#0x29e4)
    0xA104,   # C08Run+0x154: desc-init stores read packet-start r1/r0
    0xAADC,   # GRiceWrite+:  save reads r21 (slot0 r21=add(r16,#0x231c))
    0xB8B8,   # SetCfg+0x4:   save r17:16 reads r16 (slot0 r16=r0) — the
             # create_ret=0x448e8 leak: the corrupted save stored the
             # composer arg and the restore round-tripped it out.
    0xC1EC,   # Process+0xc:  save reads r21 (slot0 r21=#0x12a5)
))
# .new-read packet-split conflicts (QEMU translate.h ctx_log_reg_read_new
# g_assert, source-verified v11.2.0): QEMU clears regs_written per PACKET
# (clear_pkt_ctx) and analyze_packet marks all packet writes BEFORE gen —
# so a `.new` read is legal iff its producer is written SOMEWHERE in the
# same packet (order-independent). The bit15 flip splits packets; a split
# that separates a `.new` consumer from its producer aborts QEMU. An
# exhaustive scan (patched-boundary walk, packet-level write sets) found
# 35 such violations — ALL flip-induced, ZERO genuine vendor cross-packet
# .new reads (llvm-mc itself rejects "New value register consumer has no
# producer"). The 40 flipper words below split a packet containing such a
# read; unflipping them restores the vendor packet. First caught live:
# 0xA36C/0xA370 splitting [0xa368 r2=or ... 0xa374 store r2.new] in
# C08Run's band-loop tail (the framer[2]=1 / SetProfileMode flow).
QEMU_NEW_READ_UNFLIPS = frozenset((
    0x5630, 0x56E0, 0x5730, 0x5978, 0x5A34, 0x5AD8, 0x5B60, 0x5B64,
    0x5BB0, 0x72E8, 0x72F4, 0x74E8, 0x75A4, 0x7814, 0x7824, 0x7828,
    0x782C, 0x7848, 0x796C, 0x7980, 0x7984, 0x7988, 0x79A4, 0x7A7C,
    0x7AB0, 0x836C, 0x97E0, 0x9954, 0x9D1C, 0x9D20, 0x9EC0, 0xA36C,
    0xA370, 0xB6D4, 0xB6EC, 0xC2D4, 0xC2EC, 0xCB94, 0xCBC8, 0xCF60,
))
QEMU_TEXT_RANGE = (0x3700, 0xD31C)   # .text vaddr == file offset here


def patch_qemu_stale_writes(image):
    """Flip bit15 on 0xB-major bit15=0 ALU-imm words (QEMU stale-write fix).

    Words in QEMU_JUMP_PACKET_UNFLIPS are left at the vendor encoding:
    flipping them would split their packet (parse bits) and misplace the
    target of a jump sharing the packet. Words in QEMU_SAME_PACKET_UNFLIPS
    are left at the vendor encoding: the split would make a later slot of
    the same packet see fresh values where hardware's packet-start
    semantics require the old ones (M8b-verified).
    """
    out = bytearray(image)
    lo, hi = QEMU_TEXT_RANGE
    n = 0
    skipped_packet = 0
    skipped_samepkt = 0
    skipped_newread = 0
    for off in range(lo, hi, 4):
        w = struct.unpack_from("<I", out, off)[0]
        if (w >> 28) != 0xB or (w & 0x8000):
            continue
        if off in QEMU_STALE_WRITE_EXCLUDE:
            continue
        if off in QEMU_JUMP_PACKET_UNFLIPS:
            skipped_packet += 1
            continue
        if off in QEMU_SAME_PACKET_UNFLIPS:
            skipped_samepkt += 1
            continue
        if off in QEMU_NEW_READ_UNFLIPS:
            skipped_newread += 1
            continue
        struct.pack_into("<I", out, off, w | 0x8000)
        n += 1
    print(f"  stale-write flips: {n} (+{skipped_packet} jump-packet, "
          f"+{skipped_samepkt} same-packet-read, +{skipped_newread} "
          f".new-read words at vendor encoding)")
    return bytes(out), n


# ---- state-artifact workarounds (NOT QEMU quirks) ------------------------
# Vendor code that faults under the oracle's synthetic state; the producer's
# real flow must differ in a way not yet observable offline (library version,
# N, or type-word gating). Each patch is documented at its site. Streams
# produced under a workaround are NOT bit-exact until producer parity is
# proven. Applied after relocations, before the driver merge.
#
# 0xa500 — AxLpcComputeAutocorrelation_32bFixPt (called via
# axComputeLpCoefficientsBack 0x98c0 from C08Run 0xa3fc, per type-active
# band). Vendor: R15 = memw(R10+R0) with R10 = count-lag-1 and
# R0 = stride*4*(lag-1) — an ABSOLUTE low-address read (~24-39). stride
# (desc[8]) = 1 hardcoded by both callers; count = desc[4] = N slot. With
# N>=2 the address count+3*lag_post-1 is ODD on the second accumulate
# iteration (25 for N=8) → HEX_CAUSE_MISALIGNED_LOAD (0x20) on any
# conforming Hexagon (PRM: "Any unaligned memory access causes a
# memory-alignment exception"). Evidence: gdbstub single-step (fault at
# the a500 load, PC-attr a4f8 packet) + `-d int` (exactly ONE misaligned-
# load exception, then the EVB=0 vector storm at PC=8, 2M+ exceptions).
# The shipped product cannot fault here, so the producer's device flow
# must differ — unresolvable offline. Patch: reuse the base-relative
# addressing the same function's inner loop already uses at 0xa514
# (memw(R19+R0), word 0x3a93c00a; R19 = base+stride*4, committed in the
# preceding packet) → aligned, in-buffer read.
STATE_ARTIFACT_WORKAROUNDS = {
    0xA500: 0x3A93C00A,  # memw(R10+R0) -> memw(R19+R0) (0xa514 encoding)
}


def apply_state_artifact_workarounds(image):
    out = bytearray(image)
    for off, word in sorted(STATE_ARTIFACT_WORKAROUNDS.items()):
        cur = struct.unpack_from("<I", out, off)[0]
        struct.pack_into("<I", out, off, word)
        print(f"  artifact workaround @{off:#07x}: {cur:#010x} -> "
              f"{word:#010x}")
    return bytes(out)


def build_image(so_path):
    """Read the .so, apply all relocations, return the patched image bytes."""
    data = bytearray(open(so_path, "rb").read())

    # Section layout (for the image extent).
    sec = sh([_tool("llvm-readelf"), "-S", "-W", so_path]).stdout
    max_end = 0
    for line in sec.splitlines():
        m = re.search(r"\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+"
                      r"([0-9a-f]+)", line)
        if m and m.group(2) != "NOBITS":
            vaddr, off, size = (int(m.group(3), 16), int(m.group(4), 16),
                                int(m.group(5), 16))
            if vaddr + size > max_end:
                max_end = vaddr + size
    image = bytearray(max_end)
    # Copy every PROGBITS section (vaddr == file offset for this .so).
    for line in sec.splitlines():
        m = re.search(r"\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+"
                      r"([0-9a-f]+)", line)
        if not m:
            continue
        name, stype = m.group(1), m.group(2)
        vaddr, off, size = (int(m.group(3), 16), int(m.group(4), 16),
                            int(m.group(5), 16))
        if stype == "PROGBITS" and size:
            image[vaddr:vaddr + size] = data[off:off + size]

    # Relocations. Readelf -W column layout:
    #   offset  info  TYPE [value  symbol + addend]
    # R_HEX_RELATIVE carries its addend in the VALUE column (no
    # symbol); the symbol types carry "value symbol + addend".
    rel = sh([_tool("llvm-readelf"), "-r", "-W", so_path]).stdout
    n_applied = 0
    for line in rel.splitlines():
        m = re.match(r"([0-9a-f]{8})\s+[0-9a-f]+\s+(\S+)\s+(.*)$", line)
        if not m:
            continue
        off = int(m.group(1), 16)
        rtype = m.group(2)
        rest = m.group(3).strip()
        if rtype == "R_HEX_RELATIVE":
            addend = int(rest, 16) if rest else 0
            struct.pack_into("<I", image, off, addend & 0xFFFFFFFF)
            n_applied += 1
            continue
        # GLOB_DAT / 32 / JMP_SLOT: "value  symbol + addend"
        nm = re.match(r"([0-9a-f]{8})\s+(.*\S)\s*\+\s*([0-9a-f]+)$", rest)
        if not nm:
            raise SystemExit(f"unparsed relocation line: {line!r}")
        symval = int(nm.group(1), 16)
        name = nm.group(2).strip()
        addend = int(nm.group(3), 16)
        if symval > 0:
            target = symval + addend
        elif name in STUBS:
            target = STUBS[name] + addend
        else:
            raise SystemExit(f"unresolved import in relocations: {name!r}")
        struct.pack_into("<I", image, off, target & 0xFFFFFFFF)
        n_applied += 1
    image, n_quirk = patch_qemu_stale_writes(bytes(image))
    image = apply_state_artifact_workarounds(image)
    print(f"image: {len(image):#x} bytes, {n_applied} relocations applied, "
          f"{n_quirk} QEMU stale-write quirk patches")
    return image


def build_driver(body):
    """The stub + driver assembly (placed at 0x12000+)."""
    # Trap stubs, in address order (.org directives must be monotonic).
    trap_names = sorted(TRAP_STUBS, key=lambda k: TRAP_STUBS[k])
    traps = []
    for i, name in enumerate(trap_names):
        addr = STUBS[name]
        traps.append(f""".org {addr:#x}
S_TRAP_{i}:
    r3 = #{TRAP_LOG:#x}
    r4 = #{TRAP_CODES[name]:#x}
    memw(r3) = r4
s_trap_loop_{i}:
    jump s_trap_loop_{i}""")

    return f""".text
// _start at 0x0 (over the ELF header): the reset contract — r29/r30
// init FIRST (nothing commits without it), then jump to the driver.
.org 0x0
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    jump {START:#x}

.org {STUB_BASE:#x}
S_MEMCPY:
    r3 = r0
    r5 = r2
    r6 = #0x1
    p0 = cmp.eq(r5, #0x0)
    if (p0) jump s_mc_done
s_mc_loop:
    r4 = memb(r1)
    memb(r3) = r4
    r3 = add(r3, r6)
    r1 = add(r1, r6)
    r5 = sub(r5, r6)
    p0 = cmp.eq(r5, #0x0)
    if (!p0) jump s_mc_loop
s_mc_done:
    jumpr r31

.org {STUBS["memset"]:#x}
S_MEMSET:
    r3 = r0
    r5 = r2
    r6 = #0x1
    p0 = cmp.eq(r5, #0x0)
    if (p0) jump s_ms_done
s_ms_loop:
    memb(r3) = r1
    r3 = add(r3, r6)
    r5 = sub(r5, r6)
    p0 = cmp.eq(r5, #0x0)
    if (!p0) jump s_ms_loop
s_ms_done:
    jumpr r31

.org {STUBS["__hexagon_memcpy_likely_aligned_min32bytes_mult8bytes"]:#x}
    jump S_MEMCPY

// __hexagon_divsi3(r0 = a, r1 = b) -> r0 = quotient (plain C ABI,
// clang-verified: `a / b` lowers to a tail jump with args in place).
// Shift-subtract restoring division; b == 0 is UB (the vendor never
// divides by zero once the config path runs); INT_MIN edges are out
// of scope for the encoder's usage (small positive operands).
.org {STUBS["__hexagon_divsi3"]:#x}
S_DIVSI3:
    r2 = asr(r0, #0x1f)
    r3 = asr(r1, #0x1f)
    r0 = xor(r0, r2)
    r0 = sub(r0, r2)
    r1 = xor(r1, r3)
    r1 = sub(r1, r3)
    r4 = #0x0
    r5 = #0x1f
    r6 = #0x0
    r8 = #0x20
div_bit:
    r6 = asl(r6, #0x1)
    r7 = asr(r0, r5)
    r7 = and(r7, #0x1)
    r6 = or(r6, r7)
    p0 = cmp.gt(r1, r6)
    if (p0) jump div_next
    r6 = sub(r6, r1)
    r7 = #0x1
    r7 = lsl(r7, r5)
    r4 = or(r4, r7)
div_next:
    r5 = add(r5, #-0x1)
    r8 = add(r8, #-0x1)
    p1 = cmp.eq(r8, #0x0)
    if (!p1) jump div_bit
    r0 = xor(r4, r2)
    r0 = sub(r0, r2)
    r0 = xor(r0, r3)
    r0 = sub(r0, r3)
    jumpr r31

// __hexagon_udivsi3(r0 = a, r1 = b) -> r0 = quotient (unsigned).
.org {STUBS["__hexagon_udivsi3"]:#x}
S_UDIVSI3:
    r4 = #0x0
    r5 = #0x1f
    r6 = #0x0
    r8 = #0x20
udiv_bit:
    r6 = asl(r6, #0x1)
    r7 = asr(r0, r5)
    r7 = and(r7, #0x1)
    r6 = or(r6, r7)
    p0 = cmp.gt(r1, r6)
    if (p0) jump udiv_next
    r6 = sub(r6, r1)
    r7 = #0x1
    r7 = lsl(r7, r5)
    r4 = or(r4, r7)
udiv_next:
    r5 = add(r5, #-0x1)
    r8 = add(r8, #-0x1)
    p1 = cmp.eq(r8, #0x0)
    if (!p1) jump udiv_bit
    r0 = r4
    jumpr r31

.org {STUBS["vsnprintf"]:#x}
    r0 = #0x0
    jumpr r31

.org {STUBS["__cxa_finalize"]:#x}
    jumpr r31

.org {STUBS["__register_frame_info_bases"]:#x}
    jumpr r31

{chr(10).join(traps)}

// __hexagon_umodsi3(r0 = a, r1 = b) -> r0 = a % b (unsigned;
// clang-verified C ABI). Shift-subtract, remainder only.
.org {UMODSI3_ADDR:#x}
S_UMODSI3:
    r4 = #0x0
    r5 = #0x1f
    r6 = #0x0
    r8 = #0x20
umod_bit:
    r6 = asl(r6, #0x1)
    r7 = asr(r0, r5)
    r7 = and(r7, #0x1)
    r6 = or(r6, r7)
    p0 = cmp.gt(r1, r6)
    if (p0) jump umod_next
    r6 = sub(r6, r1)
umod_next:
    r5 = add(r5, #-0x1)
    r8 = add(r8, #-0x1)
    p1 = cmp.eq(r8, #0x0)
    if (!p1) jump umod_bit
    r0 = r6
    jumpr r31

.org {START:#x}
.globl _start
_start:
    // DOUBLE r29/r30 init: QEMU 11.2.0 drops the immext-form `r29 = ##imm`
    // write inside the FIRST init block (0x14000/0x14004) — r29 (the
    // architectural SP, HEX_REG_SP=29) reads back 0 at body entry while
    // r30 (FP) commits fine, and the identical sequence one packet later
    // (0x14010/0x14014) commits fine. Empirically position-dependent for
    // r29 only (T4/T17/T24, 2026-12-24). With r29=0 every vendor
    // allocframe lands at 0xffffff80+ and encode's stack[0x34..0x50]
    // framer-desc struct becomes garbage. Two init copies cover both
    // plausible head-jump targets (0x14000 vs 0x14010).
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
    r29 = #{STACK:#x}
    r30 = #{STACK:#x}
{body}spin:
    jump spin
"""


def _smoke_body():
    return f"""    // _init (EH frame registration; stubs no-op it)
    r3 = #{_INIT:#x}
    callr r3
    // SizeofAptX3Encode
    r3 = #{_SIZEOF_ENCODE:#x}
    callr r3
    r4 = #{RESULT:#x}
    memw(r4+#0x0) = r0
    // SizeofAptX3Scratch
    r3 = #{_SIZEOF_SCRATCH:#x}
    callr r3
    memw(r4+#0x4) = r0
"""


def _create_body(tag=0):
    """Boot sequence, ABI pinned empirically 2026-12-23 (see README):

      aptX3Init()                       — one-time global init
                                          (axOnce -> AxCoreInit), ret 0.
      aptX3Encode_Create(handle, client, capX, STATE, tag)
        handle[0] must be 0 (fresh; Create stores the STATE ptr there),
        client is dereferenced: byte[0] -> STATE[0x34], byte[2] ->
        STATE[0x2c], word[4] -> STATE[0x30]; capX (zeroed OK) and
        tag (-> STATE[0x33b8]) ride along; ret 0 = success,
        0x8002 = bad args. Internally: axCapExchange_Process(STATE+0x44,
        capX) + encodeConfigCtrl_SelectConfig(client, STATE+0x44).

    The client fixture carries marker bytes 0xa1/0xa2 so the RESULT
    readback verifies the copies. RESULT: init status, create ret,
    handle[0], STATE[0x2c]&0xff, STATE[0x34]&0xff, STATE[0x33b8].
    """
    return f"""    // _init (ELF init: EH frame registration; stubs no-op it)
    r3 = #{_INIT:#x}
    callr r3
    // zero the whole workspace [HEAP, HEAP+0x20000)
    r0 = #{HEAP:#x}
    r1 = #0x0
    r2 = #0x20000
    r3 = #{STUBS["memset"]:#x}
    callr r3
    // aptX3Init() — one-time global init
    r8 = #{_APTX3INIT:#x}
    callr r8
    r4 = #{RESULT:#x}
    memw(r4+#0x00) = r0
    // client fixture: byte[0]=0xa1, byte[2]=0xa2
    r5 = #{WS_CLIENT:#x}
    r6 = #0xa1
    memb(r5+#0x0) = r6
    r6 = #0xa2
    memb(r5+#0x2) = r6
    // Create(handle, client, capX, STATE, tag)
    r0 = #{WS_HANDLE:#x}
    r1 = #{WS_CLIENT:#x}
    r2 = #{WS_CAPX:#x}
    r3 = #{WS_STATE:#x}
    r4 = #{tag:#x}
    r8 = #{_CREATE:#x}
    callr r8
    // reload RESULT (r4 was the tag arg, and r4+ are caller-saved)
    r4 = #{RESULT:#x}
    memw(r4+#0x04) = r0
    // readback: handle[0], STATE[0x2c], STATE[0x34], STATE[0x33b8]
    r5 = #{WS_HANDLE:#x}
    r6 = memw(r5+#0x0)
    memw(r4+#0x08) = r6
    r5 = #{WS_STATE:#x}
    r6 = memb(r5+#0x2c)
    memw(r4+#0x0c) = r6
    r6 = memb(r5+#0x34)
    memw(r4+#0x10) = r6
    r6 = memw(r5+#0x33b8)
    memw(r4+#0x14) = r6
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


def merge_image_driver(image, drv_path):
    """One flat binary at 0x0 (the proven beprobe load model — qemu's
    hexagon `virt` reset PC is 0x0).

    The driver is assembled with ABSOLUTE .org values; its head (the
    `_start` at .org 0x0: r29/r30 init + jump START, then zeros up to
    STUB_BASE) OVERWRITES the image's ELF header — non-instruction
    bytes that would trip the translator if left under the reset path,
    and dead weight at runtime anyway (relocations were baked from the
    original file). The driver's tail carries on from len(image).
    """
    drv = open(drv_path, "rb").read()
    assert len(drv) >= STUB_BASE, "driver missing the stub region"
    merged = bytearray(image) + drv[len(image):]
    head_len = min(len(drv), 0x70)  # ELF header extent
    merged[0:head_len] = drv[0:head_len]
    return bytes(merged)


def run_driver(so_path, body, read_cmds, sleep=2.0):
    """Build, merge, boot and read back: run `body` under the driver,
    then fetch each monitor command's words. Returns (all_words, trap).
    `sleep` = boot-to-readback delay (real DSP work needs more).
    """
    image = build_image(so_path)
    driver = build_driver(body)
    with tempfile.TemporaryDirectory() as td:
        ip = os.path.join(td, "image.bin")
        sp = os.path.join(td, "drv.s")
        op = os.path.join(td, "drv.o")
        dp = os.path.join(td, "drv.bin")
        sock = os.path.join(td, "mon.sock")
        open(sp, "w").write(driver)
        sh([_tool("llvm-mc"), "-triple=hexagon", "-filetype=obj", sp, "-o", op])
        sh([_tool("llvm-objcopy"), "-O", "binary", op, dp])
        flat = merge_image_driver(image, dp)
        open(ip, "wb").write(flat)
        proc = subprocess.Popen(
            [QEMU, "-machine", "virt",
             "-device", f"loader,file={ip},addr=0x0",
             "-display", "none",
             "-monitor", f"unix:{sock},server,nowait"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(sleep)
        try:
            all_words = []
            for addr, count in read_cmds:
                all_words += words(monitor_cmd(sock, f"xp/{count}xw {addr:#x}"),
                                   count)
            trap = words(monitor_cmd(sock, f"xp/1xw {TRAP_LOG:#x}"), 1)[0]
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
    return all_words, trap


def run_smoke(so_path):
    res, trap = run_driver(so_path, _smoke_body(), [(RESULT, 2)])
    return res, trap


CREATE_FIELDS = ["init", "create_ret", "handle[0]", "STATE[0x2c]",
                 "STATE[0x34]", "STATE[0x33b8]"]


def run_create(so_path, tag=0):
    res, trap = run_driver(so_path, _create_body(tag), [(RESULT, 6)])
    return dict(zip(CREATE_FIELDS, res)), trap


# ---- encode mode (verified driver loop; see README "encode path") ----
# Workspace additions inside the zeroed 0x20000 region:
ENC_DESC = HEAP + 0xC000    # the 5-word OUTPUT-BUFFER descriptor
ENC_IO = HEAP + 0xE000      # io descriptor (see below)
ENC_PCM = HEAP + 0xF000     # synthetic s16 PCM ramp
ENC_RING = HEAP + 0x12000   # ring struct: ring[0xc] must exceed io[8]
ENC_OUT = HEAP + 0x1E000    # the output buffer (descriptor[0] points here)
# io descriptor (AxConvDataToBuf, 0xd200 — a pure descriptor
# translation — pins the layout):
#   io[0x00] read offset, io[0x04] written offset, io[0x08] limit,
#   io[0x10] ring pointer (out[0xc] = memw(ring + 0xc) - io[0]),
#   io[0x18] bytes per block (AxEncodeSetupInputAudioBlockQueued's
#   divisor). The encode gate at 0x4120 needs out[0xc] > out[8],
#   i.e. ring[0xc] > io[8] — then state[0x24] = client[2] << 2.
# The 5-word descriptor's entry validation (all empirically pinned):
#   f0 <= f4 <= f8 <= fc <= f10, all non-zero, and
#   f0 == f8, fc - f0 > 0xb, f10 - fc > 0x3f  -> else 0xf014/0xf016.
# **f0 is the OUTPUT BUFFER ADDRESS** (not a rate!): the encoder writes
# its header word there (verified: f0=44100 -> writes at 0xac44,
# f0=48000 -> 0xbb80, f0=ENC_OUT -> ENC_OUT). The encoder then mutates
# f8 <- fc (a write-cursor advance); a second call without restoring
# f8 makes f8 == fc and the entry check returns 0xf016 — the driver
# loop restores it per frame.
#
# DSP gating: state[8] == 1 arms BitPoolAdjust + AxCompressorRun
# (0x4244 gate; the else-branch at 0x4660 bails on the chunk-threshold
# compare with a fresh state). state[8] = 1 comes from
# **SetProfileMode(profile, 0)** — the enable==0 path (0x4b5c ->
# 0x4b10) — and the encode consumes it (back to 0). enable!=0 takes
# the immediate SetCfg path instead.
ENC_DESC_W = None  # computed below (depends on ENC_OUT)
ENC_CLIENT_CH = 2           # client byte[2] = channels (state[0x24] = ch<<2)
ENC_FRAME_BYTES = 0x780     # 896 s16 samples per frame step
ENC_NFRAMES = 4
ENC_PROFILE = 6             # SetProfileMode profile (ULL per the dwarf note)
ENC_DESC_W = (ENC_OUT, ENC_OUT, ENC_OUT,
              ENC_OUT + 0x800, ENC_OUT + 0x1000)


def _encode_body():
    rl = "\n".join(
        f"    r6 = #{w:#x}\n    memw(r5+#{i * 4:#x}) = r6"
        for i, w in enumerate(ENC_DESC_W))
    # per-frame step: arm, restore desc[2], advance io, plant PCM, encode
    steps = []
    for i in range(ENC_NFRAMES):
        steps.append(f"""    // --- frame {i}: SetProfileMode({ENC_PROFILE}, 0) arms state[8] ---
    r0 = #{WS_STATE:#x}
    r1 = #{ENC_PROFILE:#x}
    r2 = #0x0
    r8 = #{0x4A60:#x}
    callr r8
    // restore the encoder-clobbered desc[2] (write-cursor advance)
    r5 = #{ENC_DESC:#x}
    r6 = #{ENC_OUT:#x}
    memw(r5+#0x8) = r6
    // advance io: read = old limit, limit += frame
    r5 = #{ENC_IO:#x}
    r6 = memw(r5+#0x8)
    memw(r5+#0x0) = r6
    r7 = add(r6, #{ENC_FRAME_BYTES:#x})
    memw(r5+#0x8) = r7
    // plant the frame's PCM at ring + old limit
    r10 = #{ENC_RING:#x}
    r10 = add(r10, r6)
    r11 = #0x0
pcm_s{i}:
    r6 = mpyi(r11, #0x61)
    memh(r10+#0x0) = r6
    r11 = add(r11, #0x1)
    r10 = add(r10, #0x2)
    p0 = cmp.gt(r11, #{ENC_FRAME_BYTES // 2 - 1:#x})
    if (!p0) jump pcm_s{i}
    r0 = #{WS_STATE:#x}
    r1 = #{ENC_IO:#x}
    r2 = #{ENC_DESC:#x}
    r8 = #{_ENCODE:#x}
    callr r8
    r4 = #{RESULT:#x}
    memw(r4+#{i * 4:#x}) = r0""")
    return f"""    // _init + workspace zero + aptX3Init
    r3 = #{_INIT:#x}
    callr r3
    r0 = #{HEAP:#x}
    r1 = #0x0
    r2 = #0x20000
    r3 = #{STUBS["memset"]:#x}
    callr r3
    r8 = #{_APTX3INIT:#x}
    callr r8
    // client fixture: byte[0]=1 (profile), byte[2]=channels
    r5 = #{WS_CLIENT:#x}
    r6 = #{ENC_CLIENT_CH:#x}
    memb(r5+#0x2) = r6
    r6 = #0x1
    memb(r5+#0x0) = r6
    // Create(handle, client, capX, STATE, tag=0)
    r0 = #{WS_HANDLE:#x}
    r1 = #{WS_CLIENT:#x}
    r2 = #{WS_CAPX:#x}
    r3 = #{WS_STATE:#x}
    r4 = #0x0
    r8 = #{_CREATE:#x}
    callr r8
    // SetBitRate(STATE, 380928) — verified: STATE[4] = rate,
    // STATE[0] += 1 on change, ret 0.
    r0 = #{WS_STATE:#x}
    r1 = #0x5d000
    r8 = #{0x4C08:#x}
    callr r8
    // output-buffer descriptor (f0 = the buffer ADDRESS)
    r5 = #{ENC_DESC:#x}
{rl}
    // ring struct: ring[0xc] must exceed io[8] (the 0x4120 gate)
    r5 = #{ENC_RING:#x}
    r6 = #0x10000
    memw(r5+#0xc) = r6
    // io descriptor: consumed = io[8] - io[0]; ring + block size
    r5 = #{ENC_IO:#x}
    r6 = #{ENC_FRAME_BYTES:#x}
    memw(r5+#0x8) = r6
    r6 = #{ENC_RING:#x}
    memw(r5+#0x10) = r6
    r6 = #{ENC_FRAME_BYTES:#x}
    memw(r5+#0x18) = r6
{chr(10).join(steps)}
    r4 = #{RESULT:#x}
    r6 = #0xdeadbeef
    memw(r4+#0x10) = r6
"""


def run_encode(so_path):
    res, trap = run_driver(
        so_path, _encode_body(), [(RESULT, ENC_NFRAMES + 1)])
    return res[:ENC_NFRAMES], res[ENC_NFRAMES], trap


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    so, mode = argv[2], argv[1]
    if mode == "smoke":
        res, trap = run_smoke(so)
        enc, scr = res
        print(f"SizeofAptX3Encode  = {enc:#x} (expect 0x3df8)"
              f" {'OK' if enc == 0x3DF8 else 'MISMATCH'}")
        print(f"SizeofAptX3Scratch = {scr:#x} (expect 0x60d8)"
              f" {'OK' if scr == 0x60D8 else 'MISMATCH'}")
        print(f"trap log = {trap:#x} (0 = no trap stub hit)")
    elif mode == "create":
        # optional: create tag=<v>
        tag = 0
        for kv in argv[3:]:
            k, _, v = kv.partition("=")
            if k == "tag":
                tag = int(v, 0)
            else:
                raise SystemExit(f"unknown create option {k!r}")
        res, trap = run_create(so, tag)
        for k in CREATE_FIELDS:
            print(f"{k:>11} = {res[k]:#x}")
        # (Hexagon `memb` sign-extends; mask the byte reads.)
        # create_ret: was 0x448e8 (the composer) before the same-packet
        # unflip fix — SetCfg's prologue save (0xb8bc, reads r16 written by
        # 0xb8b4 in the same packet) was corrupted by the bit15 packet
        # split, storing the composer arg instead of the caller's r16; the
        # epilogue restore round-tripped it out through Create's return.
        # With 0xB8B8 unflipped (QEMU_SAME_PACKET_UNFLIPS) the save sees
        # the packet-start r16 again — QEMU's default same-packet semantics
        # are hardware-faithful (M8b-verified), there was never a QEMU
        # commit-order divergence. create_ret = 0 is re-verified as an
        # INDEPENDENT success status (planting r16=0xBEEF before the call
        # leaves it 0 — no r16 passthrough), so the strict check is back.
        ok = (res["init"] == 0 and res["create_ret"] == 0
              and res["handle[0]"] == WS_STATE
              and res["STATE[0x2c]"] & 0xFF == 0xA2
              and res["STATE[0x34]"] & 0xFF == 0xA1
              and res["STATE[0x33b8]"] == tag)
        print(f"trap log = {trap:#x} (0 = no trap stub hit)")
        print("boot sequence:", "OK" if ok else "MISMATCH")
    elif mode == "encode":
        rets, canary, trap = run_encode(so)
        print("frame rets: " + " ".join(f"{r & 0xffffffff:#x}" for r in rets))
        print(f"canary = {canary & 0xffffffff:#x} "
              f"({'RETURNED' if canary & 0xFFFFFFFF == 0xDEADBEEF else 'HUNG'})")
        print(f"trap log = {trap:#x} (0 = clean; 1..4 = div/mod helpers)")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv)