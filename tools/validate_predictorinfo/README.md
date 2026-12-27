# validate_predictorinfo — vendor predictor-info header probe

Runs the vendor `AxComposerWritePredictorInfo` from a **user-supplied**
`libaptXAdaptiveEnc3.so` under `qemu-system-hexagon` for a matrix of
synthetic composer states, and records the logical operation sequence it
emits:

* `op 0` — `AxBitWr_Write(handle, value, width)`
* `op 1` — `AxWriteUExGRK(handle, value, k)`
* `op 2` — `AxWriteExGRK(handle, value, k)`

The two Exp-Golomb helpers are intercepted with **op-tagged recorder
stubs** (they are already mirrored as `write_ue_k` / `write_se_k` in
`crates/aptx-r3`), so the probe pins PredictorInfo's own logic — including
the packet-level argument bindings of its residual-register call sites —
without needing the writers' internal bit patterns. Each record also
captures `r31` (the call's return address) so every emitted op maps to an
exact call site.

Nothing proprietary is stored here: the vendor code bytes and the strategy
jump table (rodata at `0xf248`) are extracted at run time from the library
the user points at; the composer states are synthetic.

## Key facts the probe pinned

* **Call semantics are post-packet.** A `call` sees the register state
  *after* its packet's writes commit (a same-packet *read* still sees the
  old value). Pinned by the tail write at `0xacdc`
  (`{call; r1 = !cmp.eq(r2,#0); r2 = #1}`), which emits `(w22dc != 0, 1)`,
  not the incoming `r1`.
* **The phase-1 gate mask gets a bit only for strategies `{3,4,5,8,9}`.**
  The tentative `setbit` at `0xab34` is overwritten with the *old* mask for
  `{2,7}` (`0xab54`) and for every other strategy outside `{3,4,5,8,9}`
  (`0xab68`/`0xab70`).
* **Phase-2 dispatch** (jump table at `0xf248`): strategies 2/7 → one
  write `(w2324[band] − 1, 3)`; 3/6/8 → none; 4/5/9 → a record loop of
  `composer[0x21b4]` iterations.

## Usage

```sh
LLVM_BIN=/path/to/llvm/bin \
QEMU_HEXAGON=qemu-system-hexagon \
python3 predictorinfo_probe.py /path/to/libaptXAdaptiveEnc3.so
```

Runs 11 cases (empty, no-gate, per-strategy phase-1/2 behavior, the
record loop, and the three phase-3 write kinds). On a full match it prints
a paste-ready `vendor_predictor_info_matches` test for
`crates/aptx-r3/src/predictorinfo.rs` (`mod vendor_cmp`).
