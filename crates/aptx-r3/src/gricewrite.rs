//! Mirror of the Lossless payload writer (`AxEntropyComposerGRiceWrite`,
//! `0xb210`).
//!
//! The vendor routine consumes the composer state the front-end and the
//! entropy stages produce and emits the Rice-coded payload as a sequence
//! of `AxBitWr_Write(handle, value, width)` calls. Decoded packet-by-packet:
//!
//! * the outer loop runs `iter = 0, 1, 2, …` while `2*iter < count & ~1`
//!   (`count = comp[0x29cc]`);
//! * at every group boundary (`iter % 32 == 0`, i.e. `r22 & 0x3e == 0`)
//!   it refreshes `r19 = handle[0xd + iter/32]` (the per-group
//!   Rice-order `k` byte) and
//!   emits one **length field** write `(value = 1, width = handle[0xc] +
//!   1 - r19)` — the value is the constant `1` (the high half of
//!   `combine(#0x1, handle)`), the width carries `r19`;
//! * it then loops `comp[4]` symbols, reading the symbol-index bytes at
//!   `composer+0x22c8` **in reverse** (high to low). For each symbol `r4`
//!   with a non-zero gate `table[r4]` (`composer+0x22f4`):
//!
//!   ```text
//!   value1 = code[iter*2*comp0 + r4]
//!   value2 = code[iter*2*comp0 + comp0 + r4]
//!   ```
//!
//!   each encoded with `k = r19`, `r3_in = 1` (so escapes here always
//!   take path A), contributing **four** writes per symbol — `(word0,
//!   width0)` and `(word1, width1)` of each of the two
//!   `AxHist_GolombRiceEncode` results;
//! * the code-array base advances by `2*comp0` words per outer iteration
//!   (`r24 = r27 + comp0*4`, `r27 = r24 + comp0*4`).
//!
//! `comp0 = comp[0]` is the parallel-stream stride (1 for the single-band
//! Lossless path); `handle = ptr = composer+0x2280` (the routine's second
//! argument and its `r18` are the same address).
//!
//! Validated against the vendor under qemu by `tools/validate_gricewrite`
//! (see `docs/ARCHITECTURE.md` §5).

use crate::rice::encode_words;

/// One `AxBitWr_Write(handle, value, width)` call emitted by the routine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiceWrite {
    /// The written value.
    pub value: i32,
    /// The written bit width.
    pub width: i32,
}

/// Logical inputs [`grice_write`] reads (the composer fields the vendor
/// touches, abstracted away from composer offsets).
#[derive(Debug, Clone, Copy)]
pub struct GriceWriteInputs<'a> {
    /// `comp[0]` (byte): parallel-stream stride; 1 for the Lossless path.
    pub comp0: u8,
    /// `comp[4]`: symbols per outer iteration.
    pub nsym: i32,
    /// `comp[0x29cc]`: the outer loop runs while `2*iter < count & ~1`.
    pub count: i32,
    /// Code array (flat, word-indexed): `value1 = code[iter*2*comp0 + r4]`,
    /// `value2 = code[iter*2*comp0 + comp0 + r4]`.
    pub code: &'a [i32],
    /// Symbol-index bytes (`composer+0x22c8..`), read in reverse order.
    pub symbol_bytes: &'a [u8],
    /// Gate table (`composer+0x22f4`), word-indexed by the symbol byte;
    /// a zero entry skips the symbol.
    pub table: &'a [i32],
    /// `handle[0xc]` (`ptr[0xc]`): width parameter of the length field.
    pub len_width: u8,
    /// `handle[0xd..]` (`ptr[0xd..]`): the per-group Rice-order `k`
    /// byte (`r19`), one per 32 outer iterations. Escapes always use
    /// the constant `r3_in = 1` (path A); the field's earlier `r3`
    /// name came from a `combine` half-order misread (§5).
    pub k_bytes: &'a [u8],
}

/// Errors returned when mirroring [`grice_write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GriceWriteError {
    /// `symbol_bytes` is shorter than `nsym`.
    SymbolsTooSmall,
    /// A symbol byte indexes past `table`.
    TableTooSmall,
    /// `code` is too small for the iteration count.
    CodeTooSmall,
    /// `k_bytes` is too small for the group count.
    R3TooSmall,
    /// The output write buffer is too small.
    WritesTooSmall,
}

impl core::fmt::Display for GriceWriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SymbolsTooSmall => f.write_str("grice write: symbol bytes too small"),
            Self::TableTooSmall => f.write_str("grice write: table too small"),
            Self::CodeTooSmall => f.write_str("grice write: code array too small"),
            Self::R3TooSmall => f.write_str("grice write: r3 bytes too small"),
            Self::WritesTooSmall => f.write_str("grice write: output buffer too small"),
        }
    }
}

impl core::error::Error for GriceWriteError {}

/// Mirror of `AxEntropyComposerGRiceWrite`'s write sequence.
///
/// Fills `writes` with the `(value, width)` pairs the vendor emits, in
/// order, and returns their count. The caller sizes `writes` for the
/// expected payload (≈ `nsym*4` per symbol-active iteration plus one
/// length field per 32 iterations).
pub fn grice_write(
    inp: &GriceWriteInputs<'_>,
    writes: &mut [RiceWrite],
) -> Result<usize, GriceWriteError> {
    let count_eff = inp.count & !1;
    if count_eff <= 0 {
        return Ok(0);
    }
    let comp0 = inp.comp0 as i32;
    let nsym = inp.nsym;
    let mut w = 0usize;
    let mut iter: i32 = 0;
    let mut r19: i32 = 0;
    while 2 * iter < count_eff {
        let r22 = 2 * iter;
        // Group boundary: refresh the escape selector, emit the length field.
        if (r22 & 0x3e) == 0 {
            let g = (r22 >> 6) as usize;
            if g >= inp.k_bytes.len() {
                return Err(GriceWriteError::R3TooSmall);
            }
            r19 = inp.k_bytes[g] as i32;
            let width = inp.len_width as i32 + 1 - r19;
            push(writes, &mut w, 1, width)?;
        }
        // Symbol loop (symbol bytes read high-to-low).
        if nsym > 0 {
            for i in 0..nsym {
                let sb = (nsym - 1 - i) as usize;
                if sb >= inp.symbol_bytes.len() {
                    return Err(GriceWriteError::SymbolsTooSmall);
                }
                let r4 = inp.symbol_bytes[sb] as i32;
                if r4 as usize >= inp.table.len() {
                    return Err(GriceWriteError::TableTooSmall);
                }
                if inp.table[r4 as usize] == 0 {
                    continue;
                }
                let base = (iter * 2 * comp0) as usize;
                let idx1 = base + r4 as usize;
                let idx2 = base + comp0 as usize + r4 as usize;
                if idx2 >= inp.code.len() {
                    return Err(GriceWriteError::CodeTooSmall);
                }
                let e1 = encode_words(inp.code[idx1], r19 as u32, 1);
                let e2 = encode_words(inp.code[idx2], r19 as u32, 1);
                push(writes, &mut w, e1.word0, e1.width0)?;
                push(writes, &mut w, e1.word1, e1.width1)?;
                push(writes, &mut w, e2.word0, e2.width0)?;
                push(writes, &mut w, e2.word1, e2.width1)?;
            }
        }
        iter += 1;
    }
    Ok(w)
}

fn push(
    writes: &mut [RiceWrite],
    w: &mut usize,
    value: i32,
    width: i32,
) -> Result<(), GriceWriteError> {
    if *w >= writes.len() {
        return Err(GriceWriteError::WritesTooSmall);
    }
    writes[*w] = RiceWrite { value, width };
    *w += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonpositive_count_emits_nothing() {
        let inp = GriceWriteInputs {
            comp0: 1,
            nsym: 1,
            count: 0,
            code: &[0],
            symbol_bytes: &[0],
            table: &[1],
            len_width: 8,
            k_bytes: &[0],
        };
        let mut writes = [RiceWrite { value: 0, width: 0 }; 16];
        assert_eq!(grice_write(&inp, &mut writes).unwrap(), 0);
        let inp2 = GriceWriteInputs { count: -4, ..inp };
        assert_eq!(grice_write(&inp2, &mut writes).unwrap(), 0);
    }

    #[test]
    fn one_iteration_one_symbol_emits_length_plus_four() {
        // count=2 -> one outer iteration (2*0 < 2, 2*1 !< 2). comp0=1,
        // nsym=1, symbol byte 0, table[0]=1 (active). code[0]=code[1]=0,
        // k=r19=0, r3_in=1: each encode -> (1,1),(0,1) for value 0.
        let inp = GriceWriteInputs {
            comp0: 1,
            nsym: 1,
            count: 2,
            code: &[0, 0],
            symbol_bytes: &[0],
            table: &[1],
            len_width: 8,
            k_bytes: &[0],
        };
        let mut writes = [RiceWrite { value: 0, width: 0 }; 16];
        let n = grice_write(&inp, &mut writes).unwrap();
        // length field (value=1, width=8+1-0=9) + 4 Rice writes.
        assert_eq!(n, 5);
        assert_eq!(writes[0], RiceWrite { value: 1, width: 9 });
        assert_eq!(writes[1], RiceWrite { value: 1, width: 1 });
        assert_eq!(writes[2], RiceWrite { value: 0, width: 1 });
    }

    #[test]
    fn zero_gate_skips_the_symbol() {
        let inp = GriceWriteInputs {
            comp0: 1,
            nsym: 1,
            count: 2,
            code: &[0, 0],
            symbol_bytes: &[0],
            table: &[0], // gate closed
            len_width: 8,
            k_bytes: &[0],
        };
        let mut writes = [RiceWrite { value: 0, width: 0 }; 16];
        let n = grice_write(&inp, &mut writes).unwrap();
        assert_eq!(n, 1); // only the length field
    }

    #[test]
    fn group_boundary_refreshes_r19_every_32_iters() {
        // count = 66 -> 33 iterations (2*32 < 66). iter 0 and iter 32 are
        // group boundaries -> two length fields. k_bytes = [3, 5].
        let inp = GriceWriteInputs {
            comp0: 1,
            nsym: 0, // no symbols, isolate the length fields
            count: 66,
            code: &[0],
            symbol_bytes: &[],
            table: &[1],
            len_width: 8,
            k_bytes: &[3, 5],
        };
        let mut writes = [RiceWrite { value: 0, width: 0 }; 16];
        let n = grice_write(&inp, &mut writes).unwrap();
        assert_eq!(n, 2);
        // value is the constant 1; group 0: r19=3 -> width 8+1-3=6,
        // group 1: r19=5 -> width 8+1-5=4.
        assert_eq!(writes[0], RiceWrite { value: 1, width: 6 });
        assert_eq!(writes[1], RiceWrite { value: 1, width: 4 });
    }
}

#[cfg(test)]
mod vendor_cmp {
    use super::*;

    #[test]
    fn vendor_grice_write_matches() {
        // Generated by `tools/validate_gricewrite/gricewrite_probe.py`:
        // the (value, width) write sequence the vendor emits, per case.
        // basic 1sym
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: 2,
                code: &[0i32, 0i32],
                symbol_bytes: &[0],
                table: &[1i32],
                len_width: 8,
                k_bytes: &[0],
            };
            let want: [(i32, i32); 5] = [
                (1i32, 9i32),
                (1i32, 1i32),
                (0i32, 1i32),
                (1i32, 1i32),
                (0i32, 1i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // gate skip
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: 2,
                code: &[0i32, 0i32],
                symbol_bytes: &[0],
                table: &[0i32],
                len_width: 8,
                k_bytes: &[0],
            };
            let want: [(i32, i32); 1] = [(1i32, 9i32)];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // 2sym reverse
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 2,
                count: 2,
                code: &[5i32, 6i32, 7i32, 8i32],
                symbol_bytes: &[0, 1],
                table: &[1i32, 1i32],
                len_width: 8,
                k_bytes: &[0],
            };
            let want: [(i32, i32); 9] = [
                (1i32, 9i32),
                (1i32, 7i32),
                (0i32, 1i32),
                (1i32, 8i32),
                (0i32, 1i32),
                (1i32, 6i32),
                (0i32, 1i32),
                (1i32, 7i32),
                (0i32, 1i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // 3sym mixed gate
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 3,
                count: 2,
                code: &[1i32, 2i32, 3i32, 4i32, 5i32, 6i32],
                symbol_bytes: &[0, 1, 2],
                table: &[1i32, 0i32, 1i32],
                len_width: 8,
                k_bytes: &[0],
            };
            let want: [(i32, i32); 9] = [
                (1i32, 9i32),
                (1i32, 4i32),
                (0i32, 1i32),
                (1i32, 5i32),
                (0i32, 1i32),
                (1i32, 2i32),
                (0i32, 1i32),
                (1i32, 3i32),
                (0i32, 1i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // 4iters
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: 8,
                code: &[0i32, 1i32, 2i32, 3i32, 4i32, 5i32, 6i32, 7i32],
                symbol_bytes: &[0],
                table: &[1i32],
                len_width: 8,
                k_bytes: &[0],
            };
            let want: [(i32, i32); 17] = [
                (1i32, 9i32),
                (1i32, 1i32),
                (0i32, 1i32),
                (1i32, 2i32),
                (0i32, 1i32),
                (1i32, 3i32),
                (0i32, 1i32),
                (1i32, 4i32),
                (0i32, 1i32),
                (1i32, 5i32),
                (0i32, 1i32),
                (1i32, 6i32),
                (0i32, 1i32),
                (1i32, 7i32),
                (0i32, 1i32),
                (1i32, 8i32),
                (0i32, 1i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // group boundary
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 0,
                count: 66,
                code: &[0i32],
                symbol_bytes: &[],
                table: &[1i32],
                len_width: 8,
                k_bytes: &[3, 5],
            };
            let want: [(i32, i32); 2] = [(1i32, 6i32), (1i32, 4i32)];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // 3 groups
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 0,
                count: 130,
                code: &[0i32],
                symbol_bytes: &[],
                table: &[1i32],
                len_width: 8,
                k_bytes: &[1, 2, 3],
            };
            let want: [(i32, i32); 3] = [(1i32, 8i32), (1i32, 7i32), (1i32, 6i32)];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // escape k=0
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: 2,
                code: &[100i32, 200i32],
                symbol_bytes: &[0],
                table: &[1i32],
                len_width: 8,
                k_bytes: &[0],
            };
            let want: [(i32, i32); 5] = [
                (1i32, 9i32),
                (1i32, 20i32),
                (164i32, 14i32),
                (1i32, 20i32),
                (364i32, 16i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // escape k=1
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: 2,
                code: &[100i32, 200i32],
                symbol_bytes: &[0],
                table: &[1i32],
                len_width: 8,
                k_bytes: &[1],
            };
            let want: [(i32, i32); 5] = [
                (1i32, 8i32),
                (1i32, 20i32),
                (128i32, 13i32),
                (1i32, 20i32),
                (328i32, 15i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // comp0=2
        {
            let inp = GriceWriteInputs {
                comp0: 2,
                nsym: 1,
                count: 2,
                code: &[0i32, 0i32, 0i32, 0i32],
                symbol_bytes: &[0],
                table: &[1i32],
                len_width: 8,
                k_bytes: &[0],
            };
            let want: [(i32, i32); 5] = [
                (1i32, 9i32),
                (1i32, 1i32),
                (0i32, 1i32),
                (1i32, 1i32),
                (0i32, 1i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // r3 nonzero len
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: 2,
                code: &[3i32, 4i32],
                symbol_bytes: &[0],
                table: &[1i32],
                len_width: 12,
                k_bytes: &[7],
            };
            let want: [(i32, i32); 5] = [
                (1i32, 6i32),
                (1i32, 1i32),
                (6i32, 8i32),
                (1i32, 1i32),
                (8i32, 8i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
        // big code vals
        {
            let inp = GriceWriteInputs {
                comp0: 1,
                nsym: 1,
                count: 4,
                code: &[1048576i32, 1048577i32, 2097152i32, 2097153i32],
                symbol_bytes: &[0],
                table: &[1i32],
                len_width: 8,
                k_bytes: &[0],
            };
            let want: [(i32, i32); 9] = [
                (1i32, 9i32),
                (1i32, 20i32),
                (2097116i32, 40i32),
                (1i32, 20i32),
                (2097118i32, 40i32),
                (1i32, 20i32),
                (4194268i32, 42i32),
                (1i32, 20i32),
                (4194270i32, 42i32),
            ];
            let mut buf = [RiceWrite { value: 0, width: 0 }; 512];
            let n = grice_write(&inp, &mut buf).unwrap();
            assert_eq!(n, want.len(), "count");
            for (i, &(ev, ew)) in want.iter().enumerate() {
                assert_eq!(buf[i].value, ev, "write {i} value");
                assert_eq!(buf[i].width, ew, "write {i} width");
            }
        }
    }
}
