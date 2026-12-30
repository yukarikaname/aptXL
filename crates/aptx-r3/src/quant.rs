//! R3 (aptX Adaptive 3.0 / Lossless) quantiser.
//!
//! This is a reference mirror of the vendor routines
//! `AxR3Quantizer_Setup` / `AxR3Quantizer_Run` / `AxConvergentRoundS32`
//! from `libaptXAdaptiveEnc3.so`, decoded instruction-by-instruction (see
//! `docs/ARCHITECTURE.md` §5 and the research dumps). No vendor numeric
//! tables live here: the caller injects the `dq` / `incr` / `nu_logTable`
//! arrays decoded from a user-owned copy of the library.
//!
//! Hexagon semantics that the mirror relies on (all verified against
//! `clang --target=hexagon` and the QEMU translator):
//!
//! * A register read in the same packet as a write to that register, without
//!   `.new`, observes the **old** value. This is what makes the search-loop
//!   trip count `r13 = sub(#0, r8)` at `0x6420` read the pre-packet `r8`
//!   (`1 - min(B, 9)`) and therefore equal `min(B, 9) - 1`, and what makes
//!   the bisection candidate `sxth(r8)` at `0x6448` observe the un-halved
//!   step.
//! * `sub(#imm, Rs)` computes `imm - Rs`; `lsl(#1, Rs)` computes `1 << Rs`.
//! * `asr(Rs, #n):rnd` adds `1 << (n - 1)` before the arithmetic shift
//!   (round half up); the encoder then applies an explicit tie-to-even
//!   correction.
//! * `if (cond) jump:t/:nt <target>` branches when `cond` is true.
//!
//! Field offsets used below (quantiser context `ctx`, per-band state):
//!
//! ```text
//! ctx + 0x00  dq table pointer        ctx + 0x10  extra_shift (B > 9 ? B-9 : 0)
//! ctx + 0x04  incr table pointer      ctx + 0x14  extra_mask
//! ctx + 0x08  B - 27                  ctx + 0x18  magnitude mask
//! ctx + 0x0c  max L                   state + 0x00  L (delta log)
//!                                     state + 0x04  scale
//! ```

/// Numeric tables injected by the caller (never committed to this repo).
///
/// For `bits <= 9` these are the `nu_dq{B}bit16` / `nu_q{B}incr16` arrays
/// for that `B`. For `bits > 9` the vendor reuses the 9-bit arrays, so the
/// caller must pass `nu_dq9bit16` / `nu_q9incr16` here.
#[derive(Debug, Clone, Copy)]
pub struct QuantTables<'a> {
    /// Monotone decision levels, `2^(bits-1) + 1` entries (9-bit array for
    /// `bits > 9`). `dq[0] == -dq[1]`.
    pub dq: &'a [i32],
    /// Per-index delta-log increments, `2^(bits-1) + 1` signed 16-bit
    /// entries (the `nu_q{B}incr16` array).
    pub incr: &'a [i16],
    /// `nu_logTable`: 32 unsigned 32-bit Q22 entries used to derive the
    /// scale from `L`.
    pub log_table: &'a [u32; 32],
}

/// Per-band quantiser state (`AxR3Quantizer_Run` state registers).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuantState {
    /// `state[0]`: delta-log integrator `L`.
    pub l: i32,
    /// `state[4]`: current scale (Q format matched by `log_table`).
    pub scale: i32,
}

/// Per-band delta state used by the warm-up / band-change helpers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeltaState {
    /// `delta[0]`: running `L`.
    pub d0: i32,
    /// `delta[1]`: last warm-up magnitude (`|sample| >> (B + 2)`).
    pub d1: i32,
    /// `delta[2]`: band descriptor `L` was last derived from (`-1` = unset).
    pub d2: i32,
}

/// Errors returned when constructing an [`R3Quantizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantError {
    /// `bits` outside the supported `2..=24` range.
    InvalidBits,
    /// An injected table is shorter than the bit width requires.
    TableTooSmall,
}

impl core::fmt::Display for QuantError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidBits => f.write_str("quantiser bit width out of range"),
            Self::TableTooSmall => f.write_str("quantiser table too small for bit width"),
        }
    }
}

impl core::error::Error for QuantError {}

/// Configured R3 quantiser for one bit width.
#[derive(Debug, Clone, Copy)]
pub struct R3Quantizer<'a> {
    tables: QuantTables<'a>,
    bits: u32,
    /// `ctx[0x10]`: `0` for `bits <= 9`, else `bits - 9`.
    extra_shift: u32,
    /// `ctx[0x08]`: `bits - 27`.
    ctx8: i32,
    /// `ctx[0x0c]`: clamp for `L`.
    max_l: i32,
}

impl<'a> R3Quantizer<'a> {
    /// Build a quantiser for `bits` samples, mirroring
    /// `AxR3Quantizer_Setup` (`0x668c`).
    ///
    /// `tables.dq` / `tables.incr` must be the arrays for `bits` (or the
    /// 9-bit arrays when `bits > 9`); `tables.log_table` is `nu_logTable`.
    pub fn new(tables: QuantTables<'a>, bits: u32) -> Result<Self, QuantError> {
        if !(2..=24).contains(&bits) {
            return Err(QuantError::InvalidBits);
        }
        let levels = 1u32 << (bits.min(9) - 1);
        if tables.dq.len() < levels as usize + 1 || tables.incr.len() < levels as usize + 1 {
            return Err(QuantError::TableTooSmall);
        }

        let (extra_shift, max_l) = if bits > 9 {
            // 0x66f4: extra_shift = B - 9; extra_mask = (1 << (B-9)) - 1;
            // mask = 511; max_l = ((25 - B) << 8) - 1  (r2 starts at -1).
            (bits - 9, (((25 - bits) as i32) << 8) - 1)
        } else {
            // 0x66b0 + per-B handler: extra_shift = 0; mask = (1 << B) - 1;
            // max_l = ((24 - B) << 8) | 0xff.
            (0, (((24 - bits) as i32) << 8) | 0xff)
        };

        Ok(Self {
            tables,
            bits,
            extra_shift,
            ctx8: bits as i32 - 27,
            max_l,
        })
    }

    /// Quantise one residual sample, mirroring `AxR3Quantizer_Run`
    /// (`0x63d0`).
    ///
    /// `state` is updated in place (`L` and `scale`), `residual` is
    /// overwritten with the reconstructed (de-quantised) residual, and the
    /// signed code is returned.
    pub fn run(&self, state: &mut QuantState, residual: &mut i32) -> i32 {
        let x = *residual;
        let bits = self.bits;
        let scale = state.scale;
        let dq = self.tables.dq;
        let incr = self.tables.incr;

        // 0x63d4/0x63e0/0x6400: r9 = (B > 9) ? 7 : B - 2. The loop trip
        // count r13 (0x6420) reads the pre-packet r8 = max(1 - B, -8), so
        // trips = min(B, 9) - 1 ... which for B > 9 is 8.
        let (step_exp, trips) = if bits > 9 {
            (7, 8)
        } else {
            (bits - 2, bits - 1)
        };

        // 0x63fc/0x6408/0x6418: r7 = abs(x):sat, r7:6 = |x| << 19.
        let abs_x: i32 = if x == i32::MIN { i32::MAX } else { x.abs() };
        let thresh19: i64 = (abs_x as i64) << 19;

        // ---- bisection over the dq table (0x6428 .. 0x6454) ----
        // Finds the largest idx with dq[idx] * scale <= |x| << 19.
        let mut idx: i32 = 0;
        let mut step: i32 = 1i32 << step_exp;
        for _ in 0..trips {
            let q = dq[(idx + step) as usize];
            // p1 = (|x|<<19 - q*scale >= 0); candidate = sxth(step) == step.
            if (q as i64) * (scale as i64) <= thresh19 {
                idx += step;
            }
            step >>= 1;
        }
        let mut lo = dq[idx as usize];
        // 0x646c always executes (it shares the packet with the skip
        // branches), so hi is always dq[idx + 1].
        let mut hi = dq[(idx + 1) as usize];

        // ---- extra bisection for B > 9 (0x6470 .. 0x64ac) ----
        if bits > 9 {
            for _ in 0..(bits - 9) {
                // mid = lo + asr(hi - lo, 1); product is the signed 64-bit
                // mid * scale (the vendor's mpyu + two mpyi corrections).
                let mid = lo.wrapping_add(hi.wrapping_sub(lo) >> 1);
                let prod = (mid as i64) * (scale as i64);
                let idx2 = idx.wrapping_mul(2);
                // p0 = (mid * scale > |x| << 19).
                if prod > thresh19 {
                    hi = mid;
                    idx = idx2; // append bit 0
                } else {
                    lo = mid;
                    idx = idx2 + 1; // append bit 1
                }
            }
        }

        // ---- round to the nearer bracket endpoint (0x64b0 .. 0x64e0) ----
        let thresh20: i64 = (abs_x as i64) << 20;
        // r6 = hi + lo is a 32-bit (wrapping) add. The vendor forms the
        // product with mpyu + a single mpyi(sign(scale)) correction, which
        // equals the signed product for the hi + lo >= 0 guaranteed by the
        // table shape on the main path; reproduce that bit pattern exactly.
        let sum = hi.wrapping_add(lo);
        let prod = vendor_signed_product(sum, scale);
        // p0 = (sum * scale > |x| << 20); !p0 selects hi.
        let pick_hi = !(prod > thresh20);
        let chosen = if pick_hi { hi } else { lo };
        // r6 = mux(p0, -1, 0): picking lo decrements the index.
        let code_adj: i32 = if pick_hi { 0 } else { -1 };

        // 0x64d4/0x64dc: apply the sign of x to the chosen level.
        let signed_dq = if x < 0 { chosen.wrapping_neg() } else { chosen };

        // 0x64e4/0x64f0: reconstruction = ConvergentRound((scale * dq) << 13).
        // The `asl(r1:0, #0xd)` at 0x64f0 shares the packet with the call, so
        // per Hexagon "all ops before branch" semantics ConvergentRound sees
        // the shifted product, not the raw one (verified against the vendor
        // under qemu: input 2^44 -> recon 2^25, not 2^12).
        let recon = convergent_round(((scale as i64) * (signed_dq as i64)).wrapping_shl(13));
        *residual = recon;

        // 0x64ec/0x6558: signed code = (idx + adj) ^ sign(x).
        let sign_mask = if x < 0 { -1i32 } else { 0 };
        let code = idx.wrapping_add(code_adj) ^ sign_mask;

        // ---- delta-log L update (0x64f8 .. 0x655c) ----
        // r20 = (idx + adj) >> extra_shift indexes incr[r20 + 1].
        let r20 = idx.wrapping_add(code_adj) >> self.extra_shift;
        let inc = incr[(r20.wrapping_add(1)) as usize];
        let l_old = state.l;
        // v = (incr << 23) + L * 0x7f6c00.
        let v = ((inc as i64) << 23) + (l_old as i64) * 0x007f_6c00;
        // The vendor's `asr(v, #22):rnd` behaves as `(v + 2^22) >> 23` — a
        // round-to-nearest over 2^23, NOT over 2^22. Verified against the
        // vendor harness: inc=5,L=0 -> 5 (not 10); inc=0,L_old=1000 -> 995
        // (= 1000*0x7f6c00 / 2^23), not 1991. ct0 == 22 marks an exact tie
        // (v = odd*2^22) and the vendor's clrbit rounds it to even.
        let mut q32 = ((v + (1i64 << 22)) >> 23) as i32;
        if v.trailing_zeros() == 22 {
            q32 &= !1;
        }
        // asl(#8):sat / asr(#8) clamps to the signed 24-bit range, then
        // max(0) and min(max_l).
        let clamped24 = ((q32 as i64) << 8).clamp(i32::MIN as i64, i32::MAX as i64) as i32 >> 8;
        let l_new = clamped24.max(0).min(self.max_l);
        state.l = l_new;

        // ---- scale update (0x6560 .. 0x6580) ----
        // scale = nu_logTable[(L >> 3) & 0x1f] >> (24 - B - (L >> 8)).
        let log_idx = ((l_new >> 3) & 0x1f) as usize;
        let shift = 24 - bits as i32 - (l_new >> 8);
        state.scale = (self.tables.log_table[log_idx] as i32) >> shift;

        code
    }

    /// Mirror of `AxR3Quantizer_DeltaWarmup` (`0x6910`): derive an initial
    /// delta-log `L` from one sample and install it into `delta`.
    ///
    /// `v = |sample| >> (bits + 2)` is stored in `delta.d1`. The leading bit
    /// of `v` is located (`r = 23 - bitlen(v)`, or `23` when `v == 0`), `v`
    /// is normalised so its MSB sits at bit 22, and the first `nu_logTable`
    /// entry at or above it is found (`i`). Then
    /// `L = ((24 - bits - r) << 8) | (i << 3)`, clamped to `[0, max_l]` (and
    /// forced to 0 when the high part is negative). `L` is written to both
    /// `delta.d0` and `delta.d2` and returned.
    pub fn delta_warmup(&self, delta: &mut DeltaState, sample: i32) -> i32 {
        let bits = self.bits;
        // 0x6910: v = abs(sample) >> (B + 2); delta[1] = v. The vendor uses
        // a non-saturating abs; i32::MIN is an unreachable audio edge.
        let abs_sample = sample.wrapping_abs();
        let v = abs_sample >> (bits + 2);
        delta.d1 = v;

        // 0x6920: r = 23 - bitlen(v) when v > 0, else 23.
        let r: i32 = if v > 0 {
            23 - (32 - (v as u32).leading_zeros()) as i32
        } else {
            23
        };

        // 0x6950: normalise v so its MSB sits at bit 22 (< 2^23 by
        // construction, so the i32 cast is exact).
        let v_norm = if r >= 0 {
            ((v as i64) << r) as i32
        } else {
            ((v as i64) >> (-r)) as i32
        };

        // 0x6968: first index with nu_logTable[i] >= v_norm (signed 32-bit
        // compare, matching the vendor's cmp.gt).
        let mut i = 0usize;
        while i < 32 && v_norm > self.tables.log_table[i] as i32 {
            i += 1;
        }

        // 0x6978: L = ((24 - B - r) << 8) | (i << 3), clamped to [0, max_l].
        let hi = 24 - bits as i32 - r;
        let l = if hi < 0 {
            0
        } else {
            let candidate = (hi << 8) | ((i as i32) << 3);
            if candidate < 0 {
                0
            } else {
                candidate.min(self.max_l)
            }
        };

        // 0x69a8: delta[0] = delta[2] = L (the store shares the return
        // packet, so it runs on every path).
        delta.d0 = l;
        delta.d2 = l;
        l
    }

    /// Bit width this quantiser was configured for.
    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// Context field `ctx[0x08]` (`bits - 27`), the band descriptor passed
    /// to [`DeltaState::delta_update`].
    pub fn ctx8(&self) -> i32 {
        self.ctx8
    }

    /// The decision-level array entry `idx` — the scaling chain's
    /// table read (`axBlock_R3_FIX`'s clamp/shift chain indexes the
    /// injected dq window; point 28's flagged table source).
    pub fn dq_at(&self, idx: usize) -> Option<i32> {
        self.tables.dq.get(idx).copied()
    }
}

/// Mirror of `AxConvergentRoundS32` (`0x5020`): round a 64-bit value to the
/// nearest 32-bit integer (ties to even), saturating.
///
/// The vendor computes `round(v):sat` (round half up) and then, when
/// `ct0(v) == 31` (an exact tie) and the integer part is even, clears the
/// low bit — i.e. convergent / round-half-to-even rounding.
///
/// The vendor's exit state also matters to `AxBlockR3Q` (it OR-s the exit
/// `r2` into its overflow accumulator); see `crate::blockr3q`.
pub(crate) fn convergent_round(v: i64) -> i32 {
    // i128 keeps the `+ 2^31` bias exact even for extreme inputs; the
    // vendor product is always far inside this range in practice.
    let wide = v as i128;
    let rounded = ((wide + (1i128 << 31)) >> 32).clamp(i32::MIN as i128, i32::MAX as i128) as i32;
    if v.trailing_zeros() == 31 && (v >> 32) & 1 == 0 {
        rounded.wrapping_sub(1)
    } else {
        rounded
    }
}

/// Reproduce the vendor's `mpyu(sum, scale)` + single
/// `mpyi(sum, sign(scale))` high-word correction used for the round-to-
/// nearest comparison (`0x64c0 .. 0x64c8`). Equals the signed product
/// whenever `sum >= 0`, which the dq table shape guarantees on the main
/// path.
fn vendor_signed_product(sum: i32, scale: i32) -> i64 {
    let low = (sum as u32 as u64).wrapping_mul(scale as u32 as u64);
    let sign_scale = scale >> 31; // 0 or -1
    let corr = sum.wrapping_mul(sign_scale) as u32;
    let high = ((low >> 32) as u32).wrapping_add(corr);
    (((high as u64) << 32) | (low & 0xffff_ffff)) as i64
}

impl DeltaState {
    /// Mirror of `AxR3Quantizer_DeltaUpdate` (`0x68e0`): when the band
    /// descriptor changes, step `L` toward the new descriptor.
    ///
    /// `ctx8` is the quantiser context field `B - 27`.
    pub fn delta_update(&mut self, ctx8: i32) {
        if self.d2 == -1 || ctx8 == self.d2 {
            return;
        }
        let diff = ctx8 - self.d2;
        self.d0 = (self.d0 - (diff << 8)).max(0);
        self.d2 = ctx8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Largest table size exercised by the tests (`2^(9-1) + 1`).
    const MAXN: usize = 257;

    /// Reference round-half-to-even of `v / 2^32`, saturated to i32.
    fn ref_round(v: i64) -> i32 {
        let q = v >> 32;
        let r = v & 0xffff_ffff;
        let half = 1i64 << 31;
        // Round up when above the half, or exactly on the half with an odd
        // integer part (ties-to-even); otherwise keep the floor.
        let mut result = if r > half || (r == half && q & 1 == 1) {
            q + 1
        } else {
            q
        };
        result = result.clamp(i32::MIN as i64, i32::MAX as i64);
        result as i32
    }

    #[test]
    fn convergent_round_matches_reference() {
        let cases = [
            0i64,
            1,
            -1,
            1i64 << 31,
            (1i64 << 31) - 1,
            (1i64 << 31) + 1,
            -(1i64 << 31),
            (1i64 << 32),
            (1i64 << 32) + (1i64 << 31),
            -(1i64 << 32) - (1i64 << 31),
            3 * (1i64 << 31),
            -3 * (1i64 << 31),
            i64::MAX,
            i64::MIN,
            1_234_567_890_123,
            -1_234_567_890_123,
        ];
        for &v in &cases {
            assert_eq!(convergent_round(v), ref_round(v), "v = {v}");
        }
        // A spread of deterministic pseudo-random values.
        let mut x = 0x1234_5678_i64;
        for _ in 0..1000 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let v = x >> 20;
            assert_eq!(convergent_round(v), ref_round(v), "v = {v}");
        }
    }

    /// Synthetic monotone dq table with `dq[0] == -dq[1]`; returns the full
    /// buffer plus the meaningful length. Growth is kept slow so the whole
    /// 9-bit table stays well inside `i32`.
    fn synth_dq(bits: u32) -> ([i32; MAXN], usize) {
        let mut v = [0i32; MAXN];
        let n = (1usize << (bits.min(9) - 1)) + 1;
        let mut level = 1000i64;
        for slot in v.iter_mut().take(n).skip(1) {
            *slot = level as i32;
            level += (level >> 5) + 1;
        }
        v[0] = -v[1];
        (v, n)
    }

    fn synth_incr(bits: u32) -> ([i16; MAXN], usize) {
        let mut v = [0i16; MAXN];
        let n = (1usize << (bits.min(9) - 1)) + 1;
        for (i, slot) in v.iter_mut().enumerate().take(n).skip(1) {
            *slot = (i as i32 % 17) as i16 - 8;
        }
        (v, n)
    }

    fn synth_log() -> [u32; 32] {
        let mut t = [0u32; 32];
        let mut val = 1u32 << 22;
        for slot in t.iter_mut() {
            *slot = val;
            val += val / 8 + 1;
        }
        t
    }

    #[test]
    fn run_code_follows_input_sign() {
        let bits = 5u32;
        let (dq, n) = synth_dq(bits);
        let (incr, _) = synth_incr(bits);
        let log = synth_log();
        let tables = QuantTables {
            dq: &dq[..n],
            incr: &incr[..n],
            log_table: &log,
        };
        let q = R3Quantizer::new(tables, bits).unwrap();
        let mut state = QuantState {
            l: 0,
            scale: (log[0] as i32) >> (24 - bits as i32),
        };

        for &x in &[
            0i32,
            1,
            -1,
            7,
            -7,
            512,
            -512,
            40_000,
            -40_000,
            1_000_000,
            -1_000_000,
            i32::MAX,
            i32::MIN,
        ] {
            let mut residual = x;
            let code = q.run(&mut state, &mut residual);
            if x > 0 {
                assert!(code >= 0, "x={x} produced negative code {code}");
            } else if x < 0 {
                assert!(code < 0, "x={x} produced non-negative code {code}");
            } else {
                assert_eq!(code, 0, "x=0 produced code {code}");
            }
        }
    }

    #[test]
    fn run_is_deterministic() {
        let bits = 9u32;
        let (dq, n) = synth_dq(bits);
        let (incr, _) = synth_incr(bits);
        let log = synth_log();
        let tables = QuantTables {
            dq: &dq[..n],
            incr: &incr[..n],
            log_table: &log,
        };
        let q = R3Quantizer::new(tables, bits).unwrap();
        let mut s1 = QuantState {
            l: 100,
            scale: (log[4] as i32) >> (24 - bits as i32),
        };
        let mut s2 = QuantState {
            l: 100,
            scale: (log[4] as i32) >> (24 - bits as i32),
        };
        let mut r1 = 123_456;
        let mut r2 = 123_456;
        let c1 = q.run(&mut s1, &mut r1);
        let c2 = q.run(&mut s2, &mut r2);
        assert_eq!(c1, c2);
        assert_eq!(r1, r2);
        assert_eq!(s1, s2);
    }

    #[test]
    fn delta_update_steps_toward_descriptor() {
        let mut d = DeltaState {
            d0: 1000,
            d1: 0,
            d2: -1,
        };
        // Unset descriptor: no-op.
        d.delta_update(5);
        assert_eq!(d.d0, 1000);
        assert_eq!(d.d2, -1);

        // First real update installs the descriptor.
        d.d2 = 3;
        d.delta_update(5);
        // d0 = max(0, 1000 - ((5 - 3) << 8)) = 1000 - 512 = 488.
        assert_eq!(d.d0, 488);
        assert_eq!(d.d2, 5);

        // Same descriptor: no-op.
        d.delta_update(5);
        assert_eq!(d.d0, 488);
    }

    #[test]
    fn delta_warmup_small_sample_gives_zero() {
        let (dq, n) = synth_dq(9);
        let (incr, _) = synth_incr(9);
        let log = synth_log();
        let q = R3Quantizer::new(
            QuantTables {
                dq: &dq[..n],
                incr: &incr[..n],
                log_table: &log,
            },
            9,
        )
        .unwrap();
        let mut d = DeltaState::default();
        // |sample| < 2^(B+2) = 2^11  ->  v = 0  ->  L = 0.
        let l = q.delta_warmup(&mut d, 1000);
        assert_eq!(d.d1, 0);
        assert_eq!(l, 0);
        assert_eq!(d.d0, 0);
        assert_eq!(d.d2, 0);
    }

    #[test]
    fn delta_warmup_exact_hand_computed_case() {
        let (dq, n) = synth_dq(9);
        let (incr, _) = synth_incr(9);
        let log = synth_log();
        let q = R3Quantizer::new(
            QuantTables {
                dq: &dq[..n],
                incr: &incr[..n],
                log_table: &log,
            },
            9,
        )
        .unwrap();
        let mut d = DeltaState::default();
        // sample = 264192, B = 9:
        //   v = 264192 >> 11 = 129, bitlen = 8, r = 15
        //   v_norm = 129 << 15 = 4227072
        //   log[0] = 4194304 (< v_norm), log[1] = 4718593 (>= v_norm) -> i = 1
        //   hi = 24 - 9 - 15 = 0, candidate = (0 << 8) | (1 << 3) = 8
        //   L = min(8, max_l) = 8
        let l = q.delta_warmup(&mut d, 264_192);
        assert_eq!(d.d1, 129);
        assert_eq!(l, 8);
        assert_eq!(d.d0, 8);
        assert_eq!(d.d2, 8);
    }

    #[test]
    fn delta_warmup_l_stays_in_range_and_state_consistent() {
        let (dq, n) = synth_dq(9);
        let (incr, _) = synth_incr(9);
        let log = synth_log();
        let q = R3Quantizer::new(
            QuantTables {
                dq: &dq[..n],
                incr: &incr[..n],
                log_table: &log,
            },
            9,
        )
        .unwrap();
        let mut d = DeltaState::default();
        for &sample in &[
            0i32,
            1,
            -1,
            64,
            -64,
            131_072,
            -131_072,
            264_192,
            1_000_000,
            -1_000_000,
            8_388_608,
            i32::MAX,
            i32::MIN,
        ] {
            d.d0 = -12_345;
            d.d1 = -999;
            d.d2 = -777;
            let l = q.delta_warmup(&mut d, sample);
            assert_eq!(d.d1, sample.wrapping_abs() >> 11);
            assert_eq!(d.d0, l);
            assert_eq!(d.d2, l);
            assert!(
                (0..=q.max_l).contains(&l),
                "sample={sample} L={l} out of range"
            );
        }
    }

    #[test]
    fn rejects_bad_width_and_tables() {
        let (dq, n4) = synth_dq(4);
        let (incr, _) = synth_incr(4);
        let log = synth_log();
        let tables = QuantTables {
            dq: &dq[..n4],
            incr: &incr[..n4],
            log_table: &log,
        };
        assert_eq!(
            R3Quantizer::new(tables, 1).err(),
            Some(QuantError::InvalidBits)
        );
        assert_eq!(
            R3Quantizer::new(tables, 25).err(),
            Some(QuantError::InvalidBits)
        );
        // 4-bit tables are too small for B = 6.
        assert_eq!(
            R3Quantizer::new(tables, 6).err(),
            Some(QuantError::TableTooSmall)
        );
    }
}

#[cfg(test)]
mod vendor_cmp {
    use super::*;

    /// The op-regime validation (point 33): the B=2 REAL tables
    /// (nu_dq2bit16 / nu_q2incr16) + the ramp residual + the state
    /// seed (244, 8) — the exact operating point's quantiser regime
    /// the synthetic-table unit validations never covered. The codes
    /// `[0, 1×7]` and the l-integrator evolution
    /// (210/345/479/613/746/879/1011/1142) match the vendor's Run
    /// entry capture (`.scratch/op480_run_entry2.log`) word for word —
    /// the run() mirror is CORRECT in the op regime.
    #[test]
    fn vendor_r3_op_regime_b2_matches() {
        let dq = [-24842240i32, 24842240, 113991936];
        let incr = [0i16, -33, 136];
        let log = [1u32 << 22; 32];
        let q = R3Quantizer::new(
            QuantTables {
                dq: &dq,
                incr: &incr,
                log_table: &log,
            },
            2,
        )
        .unwrap();
        let mut state = QuantState { l: 244, scale: 8 };
        let ramp: i32 = 0x308000;
        // The vendor's Run-entry capture: the l evolution per sample.
        let vendor_l: [i32; 8] = [210, 345, 479, 613, 746, 879, 1011, 1142];
        for (i, &want_l) in vendor_l.iter().enumerate() {
            let mut residual = i as i32 * ramp;
            let code = q.run(&mut state, &mut residual);
            // The codes: the head 0, then the saturated 1 (the
            // vendor's wsA+0x1030 R3Q row [0, 1×7]).
            let want_code = if i == 0 { 0 } else { 1 };
            assert_eq!(code, want_code, "sample {i} code");
            assert_eq!(state.l, want_l, "sample {i} l evolution");
        }
        // The full 480-sample block: does the state evolution keep the
        // codes at [0, 1×7], or does it diverge (the witness's phase-4
        // second R3Q reads the post-evolution state)? The first
        // divergence sample is the state-evolution limit.
        let mut state2 = QuantState { l: 244, scale: 8 };
        let mut first_div: Option<usize> = None;
        let mut codes_seen: [i32; 8] = [0; 8];
        for i in 0..480usize {
            let mut res = i as i32 * ramp;
            let c = q.run(&mut state2, &mut res);
            if let Some(slot) = codes_seen.get_mut(i) {
                *slot = c;
            }
            let want = if i == 0 { 0 } else { 1 };
            if c != want && first_div.is_none() {
                first_div = Some(i);
            }
        }
        assert_eq!(
            codes_seen,
            [0, 1, 1, 1, 1, 1, 1, 1],
            "the first 8 codes of the full block"
        );
        // The first-divergence sample (informational — the witness's
        // phase-4 divergence tracks it): assert the block STARTS
        // vendor-exact even if it later diverges.
        assert!(
            first_div.is_none_or(|d| d >= 8),
            "the block starts vendor-exact (first divergence at {first_div:?})"
        );

        // The decisive experiment: the witness's phase-4 second R3Q
        // runs the SAME ramp on the state evolved through the first
        // R3Q's 480 samples. The evolved state (scale grown through
        // 480 ramp samples) saturates the quantiser to ALL-ZERO codes
        // — NOT the witness's [0, 1, 1, -2, -1, -1, 0, 1]. The
        // witness's phase-4 output matches NEITHER the fresh-state
        // pass ([0, 1×7]) NOR the fully-evolved-state pass
        // ([0×8]) — so the witness's run_block_r3q phase-4 state is
        // PARTIALLY evolved (or re-seeded), a run_block_r3q
        // state-handling question distinct from the (verified
        // correct) run() mirror. The phase-4 state source is the next
        // decode (point 33).
        let mut second = [0i32; 8];
        for (i, slot) in second.iter_mut().enumerate() {
            let mut res = i as i32 * ramp;
            *slot = q.run(&mut state2, &mut res);
        }
        assert_eq!(
            second,
            [0, 0, 0, 0, 0, 0, 0, 0],
            "the fully-evolved state saturates to zero codes"
        );
    }

    #[test]
    fn vendor_r3_b2_matches() {
        // Exact inputs used by the qemu vendor harness (B=2).
        let dq = [-16777216i32, 16777216, 50331648];
        let incr = [0i16, 5, -3];
        let mut log = [0u32; 32];
        for (i, s) in log.iter_mut().enumerate() {
            *s = (1u32 << 22) + (i as u32) * 0x10000;
        }
        let q = R3Quantizer::new(
            QuantTables {
                dq: &dq,
                incr: &incr,
                log_table: &log,
            },
            2,
        )
        .unwrap();
        let mut state = QuantState {
            l: 0,
            scale: 1 << 20,
        };
        let mut residual = 5000i32;
        let code = q.run(&mut state, &mut residual);
        // Values observed from the vendor AxR3Quantizer_Run under qemu for
        // these exact inputs (B=2, dq/incr/nu_logTable as above, L=0,
        // scale=2^20, residual=5000). All four fields now match.
        assert_eq!(code, 0, "code");
        assert_eq!(residual, 33_554_432, "recon");
        assert_eq!(state.scale, 1, "scale");
        assert_eq!(state.l, 5, "L");
    }

    #[test]
    fn vendor_r3_l_update_formula() {
        // Locks the L-update rounding inferred from the vendor harness:
        // L = round((inc<<23 + L_old*0x7f6c00) / 2^23), ties to even.
        // Probe data (inc, L_old) -> L: (5,0)->5 (10,0)->10 (0,100)->100
        // (0,1000)->995 (5,100)->105 (0,1)->1 (0,10)->10.
        let dq = [-16777216i32, 16777216, 50331648];
        let log = [(1u32 << 22); 32];
        for &(inc, l_old, expect) in &[
            (5i16, 0i32, 5i32),
            (10, 0, 10),
            (1, 0, 1),
            (2, 0, 2),
            (0, 100, 100),
            (0, 1000, 995),
            (5, 100, 105),
            (0, 1, 1),
            (0, 10, 10),
        ] {
            let incr = [0i16, inc, -3];
            let q = R3Quantizer::new(
                QuantTables {
                    dq: &dq,
                    incr: &incr,
                    log_table: &log,
                },
                2,
            )
            .unwrap();
            let mut state = QuantState {
                l: l_old,
                scale: 1 << 20,
            };
            let mut residual = 5000i32;
            q.run(&mut state, &mut residual);
            assert_eq!(state.l, expect, "inc={inc} L_old={l_old}");
        }
    }

    #[test]
    fn vendor_r3_sweep_matches() {
        // Generated by `r3_probe.py sweep <so>`: vendor outputs
        // observed under qemu for the synthetic tables below
        // (B in [2, 3, 5, 9, 10], inc1 = 5, L_old = 0,
        // scale0 = 2^20). Synth tables mirror gen_vectors().
        const MAXN: usize = 257;
        fn synth_tables(bits: u32) -> ([i32; MAXN], [i16; MAXN], usize) {
            let tb = bits.min(9) as usize;
            let n = (1usize << (tb - 1)) + 1;
            let m = 1i64 << (26 - tb);
            let mut dq = [0i32; MAXN];
            dq[0] = -(m as i32);
            for (i, slot) in dq.iter_mut().enumerate().skip(1).take(n - 1) {
                *slot = (m * (2 * i as i64 - 1)) as i32;
            }
            let mut incr = [0i16; MAXN];
            incr[1] = 5;
            for (i, slot) in incr.iter_mut().enumerate().skip(2).take(n - 2) {
                *slot = ((i as i32 * 2) % 8 - 7) as i16;
            }
            (dq, incr, n)
        }
        let mut log = [0u32; 32];
        for (i, s) in log.iter_mut().enumerate() {
            *s = (1u32 << 22) + (i as u32) * 0x10000;
        }
        // (B, residual, code, recon, L, scale)
        for &(b, residual, code, recon, l, scale) in &[
            // B=2 x=0
            (2u32, 0i32, 0i32, 33554432i32, 5i32, 1i32),
            // B=2 x=1
            (2u32, 1i32, 0i32, 33554432i32, 5i32, 1i32),
            // B=2 x=-1
            (2u32, -1i32, -1i32, -33554432i32, 5i32, 1i32),
            // B=2 x=5000
            (2u32, 5000i32, 0i32, 33554432i32, 5i32, 1i32),
            // B=2 x=-5000
            (2u32, -5000i32, -1i32, -33554432i32, 5i32, 1i32),
            // B=2 x=dq[n//2]
            (2u32, 16777216i32, 0i32, 33554432i32, 5i32, 1i32),
            // B=2 x=-dq[n//2]
            (2u32, -16777216i32, -1i32, -33554432i32, 5i32, 1i32),
            // B=2 x=dq[n-1]
            (2u32, 50331648i32, 0i32, 33554432i32, 5i32, 1i32),
            // B=2 x=-dq[n-1]
            (2u32, -50331648i32, -1i32, -33554432i32, 5i32, 1i32),
            // B=2 x=dq[1]
            (2u32, 16777216i32, 0i32, 33554432i32, 5i32, 1i32),
            // B=2 x=1<<30
            (2u32, 1073741824i32, 1i32, 100663296i32, 0i32, 1i32),
            // B=2 x=i32::MIN
            (2u32, -2147483648i32, -2i32, -100663296i32, 0i32, 1i32),
            // B=2 x=i32::MAX
            (2u32, 2147483647i32, 1i32, 100663296i32, 0i32, 1i32),
            // B=3 x=0
            (3u32, 0i32, 0i32, 16777216i32, 5i32, 2i32),
            // B=3 x=1
            (3u32, 1i32, 0i32, 16777216i32, 5i32, 2i32),
            // B=3 x=-1
            (3u32, -1i32, -1i32, -16777216i32, 5i32, 2i32),
            // B=3 x=5000
            (3u32, 5000i32, 0i32, 16777216i32, 5i32, 2i32),
            // B=3 x=-5000
            (3u32, -5000i32, -1i32, -16777216i32, 5i32, 2i32),
            // B=3 x=dq[n//2]
            (3u32, 25165824i32, 0i32, 16777216i32, 5i32, 2i32),
            // B=3 x=-dq[n//2]
            (3u32, -25165824i32, -1i32, -16777216i32, 5i32, 2i32),
            // B=3 x=dq[n-1]
            (3u32, 58720256i32, 1i32, 50331648i32, 0i32, 2i32),
            // B=3 x=-dq[n-1]
            (3u32, -58720256i32, -2i32, -50331648i32, 0i32, 2i32),
            // B=3 x=dq[1]
            (3u32, 8388608i32, 0i32, 16777216i32, 5i32, 2i32),
            // B=3 x=1<<30
            (3u32, 1073741824i32, 3i32, 117440512i32, 0i32, 2i32),
            // B=3 x=i32::MIN
            (3u32, -2147483648i32, -4i32, -117440512i32, 0i32, 2i32),
            // B=3 x=i32::MAX
            (3u32, 2147483647i32, 3i32, 117440512i32, 0i32, 2i32),
            // B=5 x=0
            (5u32, 0i32, 0i32, 4194304i32, 5i32, 8i32),
            // B=5 x=1
            (5u32, 1i32, 0i32, 4194304i32, 5i32, 8i32),
            // B=5 x=-1
            (5u32, -1i32, -1i32, -4194304i32, 5i32, 8i32),
            // B=5 x=5000
            (5u32, 5000i32, 0i32, 4194304i32, 5i32, 8i32),
            // B=5 x=-5000
            (5u32, -5000i32, -1i32, -4194304i32, 5i32, 8i32),
            // B=5 x=dq[n//2]
            (5u32, 31457280i32, 3i32, 29360128i32, 0i32, 8i32),
            // B=5 x=-dq[n//2]
            (5u32, -31457280i32, -4i32, -29360128i32, 0i32, 8i32),
            // B=5 x=dq[n-1]
            (5u32, 65011712i32, 7i32, 62914560i32, 0i32, 8i32),
            // B=5 x=-dq[n-1]
            (5u32, -65011712i32, -8i32, -62914560i32, 0i32, 8i32),
            // B=5 x=dq[1]
            (5u32, 2097152i32, 0i32, 4194304i32, 5i32, 8i32),
            // B=5 x=1<<30
            (5u32, 1073741824i32, 15i32, 130023424i32, 0i32, 8i32),
            // B=5 x=i32::MIN
            (5u32, -2147483648i32, -16i32, -130023424i32, 0i32, 8i32),
            // B=5 x=i32::MAX
            (5u32, 2147483647i32, 15i32, 130023424i32, 0i32, 8i32),
            // B=9 x=0
            (9u32, 0i32, 0i32, 262144i32, 5i32, 128i32),
            // B=9 x=1
            (9u32, 1i32, 0i32, 262144i32, 5i32, 128i32),
            // B=9 x=-1
            (9u32, -1i32, -1i32, -262144i32, 5i32, 128i32),
            // B=9 x=5000
            (9u32, 5000i32, 0i32, 262144i32, 5i32, 128i32),
            // B=9 x=-5000
            (9u32, -5000i32, -1i32, -262144i32, 5i32, 128i32),
            // B=9 x=dq[n//2]
            (9u32, 33423360i32, 63i32, 33292288i32, 0i32, 128i32),
            // B=9 x=-dq[n//2]
            (9u32, -33423360i32, -64i32, -33292288i32, 0i32, 128i32),
            // B=9 x=dq[n-1]
            (9u32, 66977792i32, 127i32, 66846720i32, 0i32, 128i32),
            // B=9 x=-dq[n-1]
            (9u32, -66977792i32, -128i32, -66846720i32, 0i32, 128i32),
            // B=9 x=dq[1]
            (9u32, 131072i32, 0i32, 262144i32, 5i32, 128i32),
            // B=9 x=1<<30
            (9u32, 1073741824i32, 255i32, 133955584i32, 0i32, 128i32),
            // B=9 x=i32::MIN
            (9u32, -2147483648i32, -256i32, -133955584i32, 0i32, 128i32),
            // B=9 x=i32::MAX
            (9u32, 2147483647i32, 255i32, 133955584i32, 0i32, 128i32),
            // B=10 x=0
            (10u32, 0i32, 0i32, 0i32, 5i32, 256i32),
            // B=10 x=1
            (10u32, 1i32, 0i32, 0i32, 5i32, 256i32),
            // B=10 x=-1
            (10u32, -1i32, -1i32, 0i32, 5i32, 256i32),
            // B=10 x=5000
            (10u32, 5000i32, 0i32, 0i32, 5i32, 256i32),
            // B=10 x=-5000
            (10u32, -5000i32, -1i32, 0i32, 5i32, 256i32),
            // B=10 x=dq[n//2]
            (10u32, 33423360i32, 128i32, 33554432i32, 0i32, 256i32),
            // B=10 x=-dq[n//2]
            (10u32, -33423360i32, -129i32, -33554432i32, 0i32, 256i32),
            // B=10 x=dq[n-1]
            (10u32, 66977792i32, 256i32, 67108864i32, 0i32, 256i32),
            // B=10 x=-dq[n-1]
            (10u32, -66977792i32, -257i32, -67108864i32, 0i32, 256i32),
            // B=10 x=dq[1]
            (10u32, 131072i32, 1i32, 262144i32, 5i32, 256i32),
            // B=10 x=1<<30
            (10u32, 1073741824i32, 511i32, 133955584i32, 0i32, 256i32),
            // B=10 x=i32::MIN
            (10u32, -2147483648i32, -512i32, -133955584i32, 0i32, 256i32),
            // B=10 x=i32::MAX
            (10u32, 2147483647i32, 511i32, 133955584i32, 0i32, 256i32),
        ] {
            let (dq, incr, n) = synth_tables(b);
            let q = R3Quantizer::new(
                QuantTables {
                    dq: &dq[..n],
                    incr: &incr[..n],
                    log_table: &log,
                },
                b,
            )
            .unwrap();
            let mut state = QuantState {
                l: 0,
                scale: 1 << 20,
            };
            let mut res = residual;
            let c = q.run(&mut state, &mut res);
            assert_eq!(c, code, "B={b} x={residual} code");
            assert_eq!(res, recon, "B={b} x={residual} recon");
            assert_eq!(state.l, l, "B={b} x={residual} L");
            assert_eq!(state.scale, scale, "B={b} x={residual} scale");
        }
    }
}
