//! Mirror of the Lossless predictor-info header writer
//! (`AxComposerWritePredictorInfo`, `0xaad0`).
//!
//! The routine writes the per-band predictor strategy header the composer
//! emits before the Rice payload. Decoded packet-by-packet and pinned by
//! `tools/validate_predictorinfo` (see `docs/ARCHITECTURE.md` §5.3); the
//! two facts that took observation to settle:
//!
//! * **call semantics are post-packet** — a `call` sees the register state
//!   after its packet's writes commit (a same-packet *read* still sees the
//!   old value). The tail write at `0xacdc`
//!   (`{call; r1 = !cmp.eq(r2,#0); r2 = #1}`) therefore emits
//!   `(w22dc != 0, 1)`, not the incoming `r1`.
//! * the phase-1 gate mask `r1` gets a bit **only** for strategies
//!   `{3,4,5,8,9}`. The tentative `setbit` at `0xab34` is overwritten with
//!   the *old* mask for `{2,7}` (`0xab54`) and for every other strategy
//!   outside `{3,4,5,8,9}` (`0xab68`/`0xab70`), so those bands contribute
//!   no gate bit even though they are gated.
//!
//! The emitted operations are:
//!
//! * `BitWr` — `AxBitWr_Write(handle, value, width)`,
//! * `UExGrK` — `AxWriteUExGRK(handle, value, k)` (mirrored by
//!   [`crate::write_ue_k`]),
//! * `ExGrK` — `AxWriteExGRK(handle, value, k)` (mirrored by
//!   [`crate::write_se_k`]).
//!
//! Composer inputs (offsets relative to the composer base): `[4]` band
//! count, `[0x21b4]` record-loop count, `+0x22d4`/`+0x22d8`/`+0x22dc`
//! header words, `+0x22f4` per-band gate words, `+0x231c` per-band strategy
//! bytes, `+0x2324` per-band words, `+0x2344` band records (stride `0xbc`
//! = 47 words; the routine reads words `4+j`/`24+j` in the phase-2 record
//! loop, word `44` (`0xb0`) for the phase-3 strategy write, and words `j`
//! in the phase-3 count loop). Out-of-range reads yield `0`, matching the
//! zero-filled composer.

/// One operation the routine emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredInfoOp {
    /// `AxBitWr_Write(handle, value, width)`.
    BitWr {
        /// Written value.
        value: i32,
        /// Written bit width.
        width: i32,
    },
    /// `AxWriteUExGRK(handle, value, k)`.
    UExGrK {
        /// Encoded value.
        value: i32,
        /// Rice/order parameter.
        k: i32,
    },
    /// `AxWriteExGRK(handle, value, k)`.
    ExGrK {
        /// Encoded (signed) value.
        value: i32,
        /// Rice/order parameter.
        k: i32,
    },
}

/// Logical inputs [`predictor_info`] reads (the composer fields the vendor
/// touches, abstracted away from composer offsets).
#[derive(Debug, Clone, Copy)]
pub struct PredInfoInputs<'a> {
    /// `composer[4]`: band count.
    pub n_bands: i32,
    /// `composer[0x21b4]`: phase-2 record-loop count.
    pub cnt_21b4: i32,
    /// `composer[+0x22d4]`: phase-3 per-band mask word.
    pub m22d4: u32,
    /// `composer[+0x22d8]`: phase-1 bit-0 source / phase-3 guard word.
    pub m22d8: u32,
    /// `composer[+0x22dc]`: tail write word.
    pub w22dc: i32,
    /// Gate words (`composer+0x22f4 + 4*band`); a non-zero gate admits the
    /// band to phase 1.
    pub gates: &'a [i32],
    /// Per-band strategy bytes (`composer+0x231c + band`).
    pub strats: &'a [u8],
    /// Per-band words (`composer+0x2324 + 4*band`).
    pub w2324: &'a [i32],
    /// Per-band records; each is the band's word array (the vendor's
    /// `0xbc`-byte block at `composer+0x2344 + 0xbc*band`).
    pub recs: &'a [&'a [i32]],
}

/// Errors returned when mirroring [`predictor_info`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredInfoError {
    /// The output write buffer is too small.
    WritesTooSmall,
}

impl core::fmt::Display for PredInfoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WritesTooSmall => f.write_str("predictor info: output buffer too small"),
        }
    }
}

impl core::error::Error for PredInfoError {}

fn gate_at(gates: &[i32], band: usize) -> i32 {
    if band < gates.len() { gates[band] } else { 0 }
}

fn strat_at(strats: &[u8], band: usize) -> u8 {
    if band < strats.len() { strats[band] } else { 0 }
}

fn w2324_at(w2324: &[i32], band: usize) -> i32 {
    if band < w2324.len() { w2324[band] } else { 0 }
}

/// Word `idx` of band `band`'s record (`0` when out of range).
fn rec_word(recs: &[&[i32]], band: usize, idx: usize) -> i32 {
    if band < recs.len() && idx < recs[band].len() {
        recs[band][idx]
    } else {
        0
    }
}

fn push(writes: &mut [PredInfoOp], w: &mut usize, op: PredInfoOp) -> Result<(), PredInfoError> {
    if *w >= writes.len() {
        return Err(PredInfoError::WritesTooSmall);
    }
    writes[*w] = op;
    *w += 1;
    Ok(())
}

/// Mirror of `AxComposerWritePredictorInfo`'s emitted operation sequence.
///
/// Fills `writes` with the operations the vendor emits, in order, and
/// returns their count.
pub fn predictor_info(
    inp: &PredInfoInputs<'_>,
    writes: &mut [PredInfoOp],
) -> Result<usize, PredInfoError> {
    let mut w = 0usize;
    if inp.n_bands <= 0 {
        // T1: the n <= 0 path falls straight through to the tail write.
        push(
            writes,
            &mut w,
            PredInfoOp::BitWr {
                value: if inp.w22dc != 0 { 1 } else { 0 },
                width: 1,
            },
        )?;
        return Ok(w);
    }
    let n = inp.n_bands as usize;

    // --- phase 1: mask build -------------------------------------------
    let mut r1: u32 = 0; // gate mask (bits for strategies {3,4,5,8,9})
    let mut r23: u32 = 0; // {4,5,9} class mask
    let mut r24: u32 = 0; // {2,7} class mask
    let mut r19m: u32 = 0; // m22d8-derived mask
    let mut r18: u32 = 0; // gated ordinal
    let mut m22d8s = inp.m22d8;
    for band in 0..n {
        if gate_at(inp.gates, band) != 0 {
            let st = strat_at(inp.strats, band);
            let bit = 1u32 << (r18 & 31);
            let mut r8 = r1 | bit; // tentative setbit (0xab34)
            if st > 9 {
                r8 = r1; // 0xab70: no gate bit
            } else if st == 4 || st == 5 || st == 9 {
                r23 |= bit; // 0xab48: keeps the setbit
            } else if st == 2 || st == 7 {
                r24 |= bit; // 0xab5c
                r8 = r1; // 0xab54: old mask
            } else if st == 3 || st == 8 {
                // 0xab68 (p0 true): keeps the setbit
            } else {
                r8 = r1; // 0xab68 (p0 false): old mask
            }
            r1 = r8; // 0xab78
            r19m |= (m22d8s & 1) << (r18 & 31); // 0xab7c
            r18 += 1; // 0xab80
        }
        m22d8s >>= 1; // 0xab84
    }

    if r18 == 0 {
        // No gated band: the 0xad08 path.
        if r19m != 0 {
            push(writes, &mut w, PredInfoOp::BitWr { value: 1, width: 1 })?; // T2
            return Ok(w);
        }
        push(
            writes,
            &mut w,
            PredInfoOp::BitWr {
                value: if inp.w22dc != 0 { 1 } else { 0 },
                width: 1,
            },
        )?; // T1
        return Ok(w);
    }

    push(
        writes,
        &mut w,
        PredInfoOp::BitWr {
            value: r1 as i32,
            width: r18 as i32,
        },
    )?; // WA
    push(
        writes,
        &mut w,
        PredInfoOp::BitWr {
            value: (r23 | r24) as i32,
            width: r18 as i32,
        },
    )?; // WB

    // --- phase 2: strategy dispatch ------------------------------------
    for band in 0..n {
        let st = strat_at(inp.strats, band);
        // The vendor dispatches on `(strat - 2)` as an unsigned value and
        // skips when it exceeds 7 (strategies outside 2..=9).
        if st.wrapping_sub(2) > 7 {
            continue;
        }
        if st == 2 || st == 7 {
            // 0xabf4: one write of (w2324[band] - 1, 3).
            push(
                writes,
                &mut w,
                PredInfoOp::BitWr {
                    value: w2324_at(inp.w2324, band).wrapping_sub(1),
                    width: 3,
                },
            )?;
        } else if st == 4 || st == 5 || st == 9 {
            // 0xac08 / 0xac5c (strategies 4, 5, 9): the record loop.
            // Strategies 3, 6, 8 dispatch to 0xaca4 (no write).
            let cnt = inp.cnt_21b4;
            for j in 0..cnt {
                let num = rec_word(inp.recs, band, 4 + j as usize);
                let den = rec_word(inp.recs, band, 24 + j as usize);
                let a = num >> (den & 31); // arithmetic shift (0xac2c)
                push(
                    writes,
                    &mut w,
                    PredInfoOp::BitWr {
                        value: a & 0xFF,
                        width: 8,
                    },
                )?; // P2BW (0xac30)
                push(
                    writes,
                    &mut w,
                    PredInfoOp::UExGrK {
                        value: den.wrapping_sub(10),
                        k: 2,
                    },
                )?; // P2UEK (0xac3c)
            }
        }
    }

    // --- tail -----------------------------------------------------------
    let mut reached_p3 = false;
    if r19m != 0 {
        push(writes, &mut w, PredInfoOp::BitWr { value: 1, width: 1 })?; // T2 (0xad30)
        push(
            writes,
            &mut w,
            PredInfoOp::BitWr {
                value: r19m as i32,
                width: r18 as i32,
            },
        )?; // T3 (0xad48)
        reached_p3 = true;
    } else {
        push(
            writes,
            &mut w,
            PredInfoOp::BitWr {
                value: if inp.w22dc != 0 { 1 } else { 0 },
                width: 1,
            },
        )?; // T1 (0xacdc)
        if inp.w22dc != 0 {
            push(
                writes,
                &mut w,
                PredInfoOp::BitWr {
                    value: 0,
                    width: r18 as i32,
                },
            )?; // T3 with r19 reset to 0 (0xad48)
            reached_p3 = true;
        }
    }

    // --- phase 3: record walk (reached only via T3) ---------------------
    if reached_p3 {
        let m22d8m1 = inp.m22d8.wrapping_sub(1);
        for band in 0..n {
            let guard = if band < 32 { (m22d8m1 >> band) & 1 } else { 0 };
            if guard != 0 {
                continue; // 0xad80: skip the band body
            }
            let st = strat_at(inp.strats, band);
            if st <= 9 {
                if st == 1 || st == 2 || st == 4 || st == 5 {
                    // 0xada8: (rec[0xb0] >> 1) & 0x3FFF at width 14.
                    let rb0 = rec_word(inp.recs, band, 44) as u32;
                    push(
                        writes,
                        &mut w,
                        PredInfoOp::BitWr {
                            value: ((rb0 >> 1) & 0x3FFF) as i32,
                            width: 14,
                        },
                    )?;
                } else if st == 7 || st == 9 {
                    // 0xadc4: WriteExGRK(rec[0xb0], 3).
                    push(
                        writes,
                        &mut w,
                        PredInfoOp::ExGrK {
                            value: rec_word(inp.recs, band, 44),
                            k: 3,
                        },
                    )?;
                }
            }
            let m22d4_bit = if band < 32 {
                (inp.m22d4 >> band) & 1
            } else {
                0
            };
            let cnt = if m22d4_bit != 0 {
                inp.cnt_21b4
            } else {
                w2324_at(inp.w2324, band)
            };
            if cnt > 0 {
                let lim = if cnt < 4 { cnt } else { 4 };
                for j in 0..lim {
                    // 0xadec: WriteExGRK(rec[j], 3).
                    push(
                        writes,
                        &mut w,
                        PredInfoOp::ExGrK {
                            value: rec_word(inp.recs, band, j as usize),
                            k: 3,
                        },
                    )?;
                }
            }
        }
    }

    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonpositive_band_count_emits_tail_only() {
        let inp = PredInfoInputs {
            n_bands: 0,
            cnt_21b4: 0,
            m22d4: 0,
            m22d8: 0,
            w22dc: 0,
            gates: &[],
            strats: &[],
            w2324: &[],
            recs: &[],
        };
        let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 8];
        let n = predictor_info(&inp, &mut buf).unwrap();
        assert_eq!(n, 1);
        assert_eq!(buf[0], PredInfoOp::BitWr { value: 0, width: 1 });
    }

    #[test]
    fn gated_strat2_sets_no_gate_bit() {
        // Strategy 2 is gated but contributes no gate-mask bit (0xab54).
        let inp = PredInfoInputs {
            n_bands: 1,
            cnt_21b4: 0,
            m22d4: 0,
            m22d8: 0,
            w22dc: 0,
            gates: &[1],
            strats: &[2],
            w2324: &[0x21],
            recs: &[],
        };
        let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 16];
        let n = predictor_info(&inp, &mut buf).unwrap();
        // WA=(0,1) [no gate bit], WB=(or(0,1)=1,1), P2s2=(0x20,3), T1=(0,1)
        assert_eq!(n, 4);
        assert_eq!(buf[0], PredInfoOp::BitWr { value: 0, width: 1 });
        assert_eq!(buf[1], PredInfoOp::BitWr { value: 1, width: 1 });
        assert_eq!(
            buf[2],
            PredInfoOp::BitWr {
                value: 0x20,
                width: 3
            }
        );
        assert_eq!(buf[3], PredInfoOp::BitWr { value: 0, width: 1 });
    }

    #[test]
    fn gated_strat3_sets_gate_bit() {
        // Strategy 3 keeps the setbit (0xab68 p0 true).
        let inp = PredInfoInputs {
            n_bands: 1,
            cnt_21b4: 0,
            m22d4: 0,
            m22d8: 0,
            w22dc: 0,
            gates: &[1],
            strats: &[3],
            w2324: &[],
            recs: &[],
        };
        let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 16];
        let n = predictor_info(&inp, &mut buf).unwrap();
        // WA=(1,1), WB=(0,1), T1=(0,1)
        assert_eq!(n, 3);
        assert_eq!(buf[0], PredInfoOp::BitWr { value: 1, width: 1 });
        assert_eq!(buf[1], PredInfoOp::BitWr { value: 0, width: 1 });
        assert_eq!(buf[2], PredInfoOp::BitWr { value: 0, width: 1 });
    }

    #[test]
    fn strat4_record_loop() {
        let mut rec0_buf = [0i32; 26];
        rec0_buf[4] = 0x111;
        rec0_buf[5] = 0x222;
        rec0_buf[24] = 3;
        rec0_buf[25] = 5;
        let rec0: &[i32] = &rec0_buf;
        let inp = PredInfoInputs {
            n_bands: 1,
            cnt_21b4: 2,
            m22d4: 0,
            m22d8: 0,
            w22dc: 0,
            gates: &[1],
            strats: &[4],
            w2324: &[],
            recs: &[rec0],
        };
        let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 32];
        let n = predictor_info(&inp, &mut buf).unwrap();
        // WA=(1,1), WB=(1,1), then 2x (P2BW, P2UEK), T1=(0,1)
        assert_eq!(n, 7);
        assert_eq!(
            buf[2],
            PredInfoOp::BitWr {
                value: 34,
                width: 8
            }
        );
        assert_eq!(buf[3], PredInfoOp::UExGrK { value: -7, k: 2 });
        assert_eq!(
            buf[4],
            PredInfoOp::BitWr {
                value: 17,
                width: 8
            }
        );
        assert_eq!(buf[5], PredInfoOp::UExGrK { value: -5, k: 2 });
        assert_eq!(buf[6], PredInfoOp::BitWr { value: 0, width: 1 });
    }

    #[test]
    fn phase3_b14_and_se_and_loop() {
        // m22d8=1 -> guard bit0 of (m22d8-1)=0 -> body runs.
        let mut rec0_buf = [0i32; 45];
        rec0_buf[44] = 0x8000; // P3B14 -> (0x8000>>1)&0x3FFF = 0
        rec0_buf[0] = 0xAA;
        rec0_buf[1] = 0xBB;
        let rec0: &[i32] = &rec0_buf;
        // strat 1 -> P3B14 (strat 1 skips phase 2); m22d4=1 -> cnt from
        // cnt_21b4=2 -> 2x P3LP.
        let inp = PredInfoInputs {
            n_bands: 1,
            cnt_21b4: 2,
            m22d4: 1,
            m22d8: 1,
            w22dc: 1,
            gates: &[1],
            strats: &[1],
            w2324: &[],
            recs: &[rec0],
        };
        let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 32];
        let n = predictor_info(&inp, &mut buf).unwrap();
        // WA=(0,1), WB=(0,1), T2=(1,1), T3=(1,1), P3B14=(0,14), P3LP, P3LP
        assert_eq!(n, 7);
        assert_eq!(
            buf[4],
            PredInfoOp::BitWr {
                value: 0,
                width: 14
            }
        );
        assert_eq!(buf[5], PredInfoOp::ExGrK { value: 0xAA, k: 3 });
        assert_eq!(buf[6], PredInfoOp::ExGrK { value: 0xBB, k: 3 });
    }
}

#[cfg(test)]
mod vendor_cmp {
    use super::*;

    #[test]
    fn vendor_predictor_info_matches() {
        // Generated by `tools/validate_predictorinfo/predictorinfo_probe.py`:
        // the operation sequence the vendor emits, per case.
        // n0
        {
            let inp = PredInfoInputs {
                n_bands: 0,
                cnt_21b4: 0,
                m22d4: 0,
                m22d8: 0,
                w22dc: 0,
                gates: &[],
                strats: &[],
                w2324: &[],
                recs: &[],
            };
            let want = [PredInfoOp::BitWr {
                value: 0i32,
                width: 1i32,
            }];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 1];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "n0 count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "n0 op {i}");
            }
        }
        // nogate
        {
            let inp = PredInfoInputs {
                n_bands: 2,
                cnt_21b4: 0,
                m22d4: 0,
                m22d8: 0,
                w22dc: 0,
                gates: &[0i32, 0i32],
                strats: &[0u8, 0u8],
                w2324: &[],
                recs: &[&[], &[]],
            };
            let want = [PredInfoOp::BitWr {
                value: 0i32,
                width: 1i32,
            }];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 1];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "nogate count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "nogate op {i}");
            }
        }
        // gate1 strat3
        {
            let inp = PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 0,
                m22d4: 0,
                m22d8: 0,
                w22dc: 0,
                gates: &[1i32],
                strats: &[3u8],
                w2324: &[],
                recs: &[&[]],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 3];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "gate1 strat3 count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "gate1 strat3 op {i}");
            }
        }
        // gate1 strat2
        {
            let inp = PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 0,
                m22d4: 0,
                m22d8: 0,
                w22dc: 0,
                gates: &[1i32],
                strats: &[2u8],
                w2324: &[33i32],
                recs: &[&[]],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 32i32,
                    width: 3i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "gate1 strat2 count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "gate1 strat2 op {i}");
            }
        }
        // gate1 strat4
        {
            let mut rec0_buf = [0i32; 26];
            rec0_buf[4] = 273i32;
            rec0_buf[5] = 546i32;
            rec0_buf[24] = 3i32;
            rec0_buf[25] = 5i32;
            let rec0: &[i32] = &rec0_buf;
            let inp = PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 2,
                m22d4: 0,
                m22d8: 0,
                w22dc: 0,
                gates: &[1i32],
                strats: &[4u8],
                w2324: &[],
                recs: &[rec0],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 34i32,
                    width: 8i32,
                },
                PredInfoOp::UExGrK {
                    value: -7i32,
                    k: 2i32,
                },
                PredInfoOp::BitWr {
                    value: 17i32,
                    width: 8i32,
                },
                PredInfoOp::UExGrK {
                    value: -5i32,
                    k: 2i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 7];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "gate1 strat4 count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "gate1 strat4 op {i}");
            }
        }
        // gate2 mix
        {
            let mut rec1_buf = [0i32; 25];
            rec1_buf[4] = 1092i32;
            rec1_buf[24] = 7i32;
            let rec1: &[i32] = &rec1_buf;
            let inp = PredInfoInputs {
                n_bands: 2,
                cnt_21b4: 0,
                m22d4: 0,
                m22d8: 0,
                w22dc: 0,
                gates: &[1i32, 1i32],
                strats: &[2u8, 4u8],
                w2324: &[49i32, 50i32],
                recs: &[&[], rec1],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 2i32,
                    width: 2i32,
                },
                PredInfoOp::BitWr {
                    value: 3i32,
                    width: 2i32,
                },
                PredInfoOp::BitWr {
                    value: 48i32,
                    width: 3i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "gate2 mix count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "gate2 mix op {i}");
            }
        }
        // m22d8 odd p3
        {
            let mut rec0_buf = [0i32; 45];
            rec0_buf[0] = 85i32;
            rec0_buf[44] = 102i32;
            let rec0: &[i32] = &rec0_buf;
            let inp = PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 0,
                m22d4: 1,
                m22d8: 1,
                w22dc: 0,
                gates: &[1i32],
                strats: &[3u8],
                w2324: &[],
                recs: &[rec0],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 4];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "m22d8 odd p3 count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "m22d8 odd p3 op {i}");
            }
        }
        // m22d8 even p3
        {
            let mut rec0_buf = [0i32; 45];
            rec0_buf[0] = 85i32;
            rec0_buf[44] = 102i32;
            let rec0: &[i32] = &rec0_buf;
            let inp = PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 0,
                m22d4: 1,
                m22d8: 2,
                w22dc: 0,
                gates: &[1i32],
                strats: &[3u8],
                w2324: &[],
                recs: &[rec0],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 3];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "m22d8 even p3 count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "m22d8 even p3 op {i}");
            }
        }
        // p3 b14
        {
            let mut rec0_buf = [0i32; 45];
            rec0_buf[44] = 32768i32;
            let rec0: &[i32] = &rec0_buf;
            let inp = PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 0,
                m22d4: 1,
                m22d8: 1,
                w22dc: 1,
                gates: &[1i32],
                strats: &[4u8],
                w2324: &[],
                recs: &[rec0],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 14i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 5];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "p3 b14 count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "p3 b14 op {i}");
            }
        }
        // p3 se
        {
            let mut rec0_buf = [0i32; 45];
            rec0_buf[44] = 4660i32;
            let rec0: &[i32] = &rec0_buf;
            let inp = PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 0,
                m22d4: 1,
                m22d8: 1,
                w22dc: 1,
                gates: &[1i32],
                strats: &[9u8],
                w2324: &[],
                recs: &[rec0],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::ExGrK {
                    value: 4660i32,
                    k: 3i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 5];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "p3 se count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "p3 se op {i}");
            }
        }
        // p3 loop
        {
            let mut rec0_buf = [0i32; 2];
            rec0_buf[0] = 170i32;
            rec0_buf[1] = 187i32;
            let rec0: &[i32] = &rec0_buf;
            let inp = PredInfoInputs {
                n_bands: 1,
                cnt_21b4: 2,
                m22d4: 1,
                m22d8: 1,
                w22dc: 1,
                gates: &[1i32],
                strats: &[3u8],
                w2324: &[],
                recs: &[rec0],
            };
            let want = [
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 0i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::BitWr {
                    value: 1i32,
                    width: 1i32,
                },
                PredInfoOp::ExGrK {
                    value: 170i32,
                    k: 3i32,
                },
                PredInfoOp::ExGrK {
                    value: 187i32,
                    k: 3i32,
                },
            ];
            let mut buf = [PredInfoOp::BitWr { value: 0, width: 0 }; 6];
            let got = predictor_info(&inp, &mut buf).unwrap();
            assert_eq!(got, want.len(), "p3 loop count");
            for (i, wv) in want.iter().enumerate() {
                assert_eq!(buf[i], *wv, "p3 loop op {i}");
            }
        }
    }
}
