//! Vendor bit-buffer handle operations — mirrors of `AxBitBuffer_SetBuf`
//! (`0x760c`), `AxBitWr_Write` (`0x7658`), `AxBitBufferGetUnRead`
//! (`0x7a00`), `AxBitWr8BS1_PointerUpdate` (`0x7be0`) and
//! `AxBitWr8BS1_Flush` (`0x7bf4`).
//!
//! These are the bit-buffer primitives every framing writer and the
//! orchestration layer build on. Every rule below is vendor-verified
//! under qemu by `tools/validate_bitwrwrite` (the 19-variant entry-state
//! matrix) and the `AxFramerBegain` call-log runs in
//! `tools/validate_framerbegain` (see `docs/ARCHITECTURE.md` §5.3).
//!
//! Handle layout (the `framer+0x28` / `composer+0x2280` structs):
//!
//! * `[0x4]` bit offset — always 0 after [`BitBuffer::set_buf`];
//! * `[0x8]` `acc` — the byte being accumulated;
//! * `[0xc]` `bitpos` — the *free capacity* of `acc` (8 = fresh; the used
//!   high bits hold the partial byte);
//! * `[0x10]`/`[0x14]` read / write pointers;
//! * `[0x18]` spare pointer (`base + desc[3]`);
//! * `[0x1c]` the source descriptor.
//!
//! `handle[0x0]` and `handle[0x20]` (a GOT-loaded pointer) are written by
//! `SetBuf` but never read by any of the verified functions — left
//! unmodelled, like the vendor's other injected globals.
//!
//! # `AxBitWr_Write` packing (pinned by the matrix)
//!
//! The value's low `width` bits are appended to the stream **MSB-first**:
//! the first bit written occupies `acc` bit `bitpos-1`, descending. When
//! `acc` fills (8 used bits) it drains to `*write` and the pointer
//! advances; a final partial byte stays top-aligned in `acc`. The merge
//! is an **OR** into `acc` (verified with a dirty `acc`: the stale low
//! bits survive — `w5_ab_9`). `bitpos == 0` means the `acc` byte is full:
//! it drains first (`w0_20_9`). `width == 0` is a no-op in the mirror —
//! the vendor's internal `handle[0xc] = 2·bitpos` garbage is masked by
//! the caller's follow-up store on every observed path (the `AxFramerBegain`
//! long-path `0x7198` store).

/// The 28-byte source descriptor (the `r2` argument `AxFramerBegain`
/// copies to `framer+0xc`; words 4..6 are unused by the verified paths).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SrcDesc {
    /// `desc[0]`: buffer base address.
    pub base: i32,
    /// `desc[1]`: read-pointer offset from `base`.
    pub read_off: i32,
    /// `desc[2]`: write-pointer offset from `base` — `Flush` and
    /// `PointerUpdate` keep it synced with the write pointer.
    pub write_off: i32,
    /// `desc[3]`: spare pointer offset (`handle[0x18]`).
    pub x: i32,
}

/// A vendor bit-buffer handle (see the module docs for the layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitBuffer {
    /// `handle[0x0]` — the mailbox value: `AxBitBufferMove` consumes a
    /// pending `(word0, bitoff)` bit pair from the SOURCE handle (its
    /// width slot doubles as `bitoff`, read by `get_unread`). Zero
    /// after [`BitBuffer::set_buf`]; untouched by the other ops.
    pub word0: i32,
    /// `handle[0x4]` — bit offset (0 after [`BitBuffer::set_buf`]);
    /// doubles as the mailbox width for [`crate::framing::bit_buffer_move`].
    pub bitoff: i32,
    /// `handle[0x8]` — the accumulated (partial) byte.
    pub acc: u8,
    /// `handle[0xc]` — free capacity of `acc`; 8 = fresh.
    pub bitpos: u8,
    /// `handle[0x10]` — read pointer.
    pub read: i32,
    /// `handle[0x14]` — write pointer.
    pub write: i32,
    /// `handle[0x18]` — spare pointer (`base + desc.x`).
    pub spare: i32,
    /// `handle[0x1c]` — the source descriptor (the `framer+0xc` copy).
    pub desc: SrcDesc,
}

impl BitBuffer {
    /// Mirror of `AxBitBuffer_SetBuf`: initialise the handle from the
    /// descriptor (`acc = 0`, `bitpos = 8`, pointers = `base + offset`).
    pub fn set_buf(desc: &SrcDesc) -> Self {
        Self {
            word0: 0,
            bitoff: 0,
            acc: 0,
            bitpos: 8,
            read: desc.base.wrapping_add(desc.read_off),
            write: desc.base.wrapping_add(desc.write_off),
            spare: desc.base.wrapping_add(desc.x),
            desc: *desc,
        }
    }

    /// Mirror of `AxBitWr_Write(handle, value, width)`: append the low
    /// `width` bits of `value` MSB-first into `buf` (which spans
    /// `[desc.base, …)`), draining whole bytes at the write pointer.
    pub fn bitwr_write(&mut self, buf: &mut [u8], value: u32, width: u32) {
        if width == 0 {
            // No-op in the mirror (see the module docs).
            return;
        }
        let mut v = if width >= 32 {
            value
        } else {
            value & ((1u32 << width) - 1)
        };
        let mut rem = width;
        // 0x765c: bitpos == 0 → the acc byte is full: drain it first.
        if self.bitpos == 0 {
            self.drain_byte(buf);
        }
        // Round 16p NOTES (the width>=16 byte-loop model was tried and
        // REVERTED): a byte-loop model (drain + full bytes + tail) for
        // width>=16 fixed w8_5aa5_16 (width=16, empty acc → no drain)
        // but BROKE the true-seed bit budget (rest 60 vs the vendor's
        // 58 — cap/take matched 58). The (1,17) write's final
        // bitpos/write state cascades into the subsequent GW writes'
        // drain timing, so the byte-loop's state (bitpos=7/write+3)
        // diverges from cap/take's (bitpos=1/write+2) downstream.
        // cap/take's BIT BUDGET is vendor-correct (rest=58); the
        // byte-6+ divergence is therefore NOT the width>8 write's bit
        // placement — it is the (1,17) write's final STATE (bitpos/
        // write) feeding the cascade, OR the entry bitpos. The 16q
        // microprobe (vendor AxBitWr_Write(1,17) at each entry bitpos,
        // via tools/validate_bitwrwrite) gives the ground-truth table.
        // Verified facts: cap/take matches w5_20_9 (width=9) and
        // w8_5aa5_16 (width=16); the 16n doesn't-fit reinterpretation
        // stays refuted by w5_ab_5 (cap == width is a FIT).
        while rem > 0 {
            // `cap` free low bits in acc; `take` of them with the top
            // `take` bits of the remaining stream.
            let cap = self.bitpos as u32;
            let take = cap.min(rem);
            let chunk = v >> (rem - take);
            let placed = chunk << (cap - take);
            self.acc |= placed as u8;
            let nrem = rem - take;
            v = if nrem >= 32 {
                v
            } else {
                v & ((1u32 << nrem) - 1)
            };
            rem = nrem;
            let used = (8 - cap) + take;
            if used >= 8 {
                self.drain_byte(buf);
            } else {
                self.bitpos = (8 - used) as u8;
            }
        }
    }

    /// Mirror of `AxBitWr8BS1_Flush`: drain a partial `acc` byte (only
    /// when `bitpos != 8`), reset the accumulator, sync
    /// `desc.write_off = write - base` and return that offset.
    pub fn flush(&mut self, buf: &mut [u8]) -> i32 {
        if self.bitpos != 8 {
            self.drain_byte(buf);
        }
        self.desc.write_off = self.write.wrapping_sub(self.desc.base);
        self.desc.write_off
    }

    /// Mirror of `AxBitWr8BS1_PointerUpdate` (`0x7be0`) — the VALIDATOR-
    /// FIXTURE target variant. The vendor body is the unified formula
    /// `delta = write − *handle[0x1c]; *(handle[0x1c]+8) = delta` — the
    /// target is whatever the desc pointer addresses. In the drive
    /// validator's fixtures `handle[0x1c]` = BUFA (the buffer head
    /// doubles as the header), so `*desc_ptr` = buf[0..4] and the store
    /// lands at buf[8..12]: caseA `write−4` (the drained data word),
    /// caseB `write−2`, caseE `write−0x21`, fresh-handle `write−0`.
    ///
    /// In the REAL runs `handle[0x1c]` = the composer's desc struct
    /// (C+0x2264) — see [`BitBuffer::pointer_update_desc`] for that
    /// variant (the wo sync). Round 18 resolved the apparent
    /// discrepancy: the real runs' buf[8..12] zeros are NOT a
    /// disagreement — the real PointerUpdate never touches them.
    pub fn pointer_update(&mut self, buf: &mut [u8]) -> i32 {
        let header = if buf.len() >= 4 {
            i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])
        } else {
            0
        };
        let delta = self.write.wrapping_sub(header);
        if buf.len() >= 12 {
            buf[8..12].copy_from_slice(&delta.to_le_bytes());
        }
        delta
    }

    /// The REAL-RUN variant of the vendor's PointerUpdate formula
    /// (round 18): with `handle[0x1c]` → the composer desc struct,
    /// `*desc_ptr` = `desc.base` and the store at `desc_ptr+8` lands at
    /// `desc.write_off`:
    ///
    /// ```text
    /// delta = write − desc.base;  desc.write_off = delta
    /// ```
    ///
    /// **This is the wo sync**: it makes `desc wo = write − base` at
    /// every `AxFramerWr2Pkt` entry (the capture invariant — drive#1's
    /// exit write = base+6 → wo = 6 at the Wr2Pkt#1 entry), which is
    /// why the session/full-frame tests no longer need an explicit
    /// `comp_desc.write_off` assignment. `AxBitWr8BS1_Flush` carries
    /// the same unified formula (its tail at 0x7c1c-0x7c2c is the
    /// identical `write − *desc_ptr → *(desc_ptr+8)` store).
    pub fn pointer_update_desc(&mut self) -> i32 {
        let delta = self.write.wrapping_sub(self.desc.base);
        self.desc.write_off = delta;
        delta
    }

    /// Mirror of `AxBitBufferGetUnRead`:
    /// `bitoff + ((write - read) << 3) + (8 - bitpos)`.
    pub fn get_unread(&self) -> i32 {
        let span = self.write.wrapping_sub(self.read).wrapping_shl(3);
        self.bitoff
            .wrapping_add(span)
            .wrapping_add(8 - self.bitpos as i32)
    }

    /// Mirror of `AxBitBufferGetUnWrote` (`0x7bc0`):
    /// `bitpos + ((spare - write) << 3) - bitoff`.
    ///
    /// Vendor body: `r2 = handle[0x18] - handle[0x14]` (spare − write),
    /// `r2 = handle[0xc] + (r2 << 3)` (bitpos + span),
    /// `r0 = r2 - handle[0x4]` (− bitoff). GRice_C10 calls it four times
    /// per drive (u1..u4); `u1 - u4` is the bits-written delta that the
    /// `[C+0x2a10]` accumulator absorbs (see the composer drive).
    pub fn get_unwrote(&self) -> i32 {
        let span = self.spare.wrapping_sub(self.write).wrapping_shl(3);
        (self.bitpos as i32)
            .wrapping_add(span)
            .wrapping_sub(self.bitoff)
    }

    /// Store `acc` at the write pointer, advance it, reset the
    /// accumulator to the fresh state.
    fn drain_byte(&mut self, buf: &mut [u8]) {
        let off = self.write.wrapping_sub(self.desc.base);
        if off >= 0
            && let Some(b) = buf.get_mut(off as usize)
        {
            *b = self.acc;
        }
        // Out-of-range writes are skipped: the vendor would write through
        // the raw pointer; the caller must size `buf` (house contract).
        self.write = self.write.wrapping_add(1);
        self.acc = 0;
        self.bitpos = 8;
    }
}

#[cfg(test)]
mod vendor_bitbuf {
    use super::*;

    /// The vendor fixture's buffer base (BUF).
    const BUF: i32 = 0x2100;

    #[test]
    fn vendor_get_unwrote_formula() {
        // AxBitBufferGetUnWrote (0x7bc0): bitpos + ((spare - write) << 3)
        //                                 - bitoff.
        let bb = BitBuffer {
            word0: 0,
            bitoff: 3,
            acc: 0,
            bitpos: 5,
            read: BUF,
            write: BUF + 2,
            spare: BUF + 6,
            desc: SrcDesc {
                base: BUF,
                read_off: 0,
                write_off: 2,
                x: 6,
            },
        };
        // 5 + ((6 - 2) << 3) - 3 = 5 + 32 - 3 = 34
        assert_eq!(bb.get_unwrote(), 34);
        // Fresh handle: bitpos = 8, spare == write → 8 - bitoff(0) = 8.
        let fresh = BitBuffer::set_buf(&SrcDesc {
            base: BUF,
            read_off: 0,
            write_off: 0,
            x: 0,
        });
        assert_eq!(fresh.get_unwrote(), 8);
    }

    /// Round 18 — the wo-sync invariant: the real-run PointerUpdate
    /// (handle[0x1c] → the composer desc) stores
    /// `delta = write − desc.base` at `desc+8` = `desc.write_off`.
    /// Pinned by the capture: drive#1's exit write = base+6 → wo = 6 at
    /// the Wr2Pkt#1 entry — and the real runs' buf[8..12] stay zero
    /// (the fixture's delta word was the aliasing-layout artifact).
    #[test]
    fn vendor_pointer_update_desc_syncs_wo() {
        let mut bb = BitBuffer::set_buf(&SrcDesc {
            base: 0x473C0,
            read_off: 0,
            write_off: 0,
            x: 0xA38,
        });
        bb.write = 0x473C0 + 6;
        let delta = bb.pointer_update_desc();
        assert_eq!(delta, 6, "write − desc.base");
        assert_eq!(bb.desc.write_off, 6, "the store at desc+8 = wo");
        // The flush tail carries the same unified formula (0x7c1c-
        // 0x7c2c): the mirror's flush already synced desc.write_off.
        let mut bb2 = BitBuffer::set_buf(&SrcDesc {
            base: 0x473C0,
            read_off: 0,
            write_off: 0,
            x: 0xA38,
        });
        bb2.write = 0x473C0 + 5;
        bb2.acc = 0x48;
        bb2.bitpos = 1;
        let mut buf = [0u8; 16];
        bb2.flush(&mut buf);
        assert_eq!(buf[5], 0x48, "the drain byte at the write position");
        assert_eq!(bb2.desc.write_off, 6, "the flush wo sync");
    }

    #[test]
    fn vendor_bitwr_write_matches() {
        // Generated by `tools/validate_bitwrwrite/bitwr_probe.py emit <so>`:
        // vendor AxBitWr_Write + AxBitWr8BS1_Flush outputs for
        // the entry-state matrix (acc / bitpos / write-ptr /
        // value / width), including the dirty-acc OR-merge rules.
        // w5_20_9: entry bitpos=5 acc=0x00 value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 5,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 4, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0x2, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w8_20_9: entry bitpos=8 acc=0x00 value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 7, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0x10, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w8_1ff_9: entry bitpos=8 acc=0x00 value=0x1ff width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x1ff, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (128, 7, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0xff, 0x80, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w8_20_8: entry bitpos=8 acc=0x00 value=0x20 width=8
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 8);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 8, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 1, 1),
            );
            assert_eq!(
                buf,
                [
                    0x20, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w8_5aa5_16: entry bitpos=8 acc=0x00 value=0x5aa5 width=16
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x5aa5, 16);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 8, 2),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0x5a, 0xa5, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w0_20_9: entry bitpos=0 acc=0x00 value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 0,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 7, 2),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 3, 3),
            );
            assert_eq!(
                buf,
                [
                    0x0, 0x10, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w5_ab_9: entry bitpos=5 acc=0xab value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xab,
                bitpos: 5,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 4, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0xab, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w8_1_1: entry bitpos=8 acc=0x00 value=0x1 width=1
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x1, 1);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (128, 7, 0),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 1, 1),
            );
            assert_eq!(
                buf,
                [
                    0x80, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w3_7f_13: entry bitpos=3 acc=0x00 value=0x7f width=13
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 3,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x7f, 13);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (192, 6, 2),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 3, 3),
            );
            assert_eq!(
                buf,
                [
                    0x0, 0x1f, 0xc0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w8_1ffff_17: entry bitpos=8 acc=0x00 value=0x1ffff width=17
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x0,
                bitpos: 8,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x1ffff, 17);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (128, 7, 2),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 3, 3),
            );
            assert_eq!(
                buf,
                [
                    0xff, 0xff, 0x80, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w5_ab_8: entry bitpos=5 acc=0xab value=0x20 width=8
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xab,
                bitpos: 5,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 8);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 5, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0xaf, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w5_ff_9: entry bitpos=5 acc=0xff value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xff,
                bitpos: 5,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 4, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0xff, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w5_01_9: entry bitpos=5 acc=0x01 value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0x1,
                bitpos: 5,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 4, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0x3, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w4_ab_9: entry bitpos=4 acc=0xab value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xab,
                bitpos: 4,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 3, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0xab, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w5_ab_1: entry bitpos=5 acc=0xab value=0x1 width=1
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xab,
                bitpos: 5,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x1, 1);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (187, 4, 0),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 1, 1),
            );
            assert_eq!(
                buf,
                [
                    0xbb, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w5_ab_3: entry bitpos=5 acc=0xab value=0x7 width=3
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xab,
                bitpos: 5,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x7, 3);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (191, 2, 0),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 1, 1),
            );
            assert_eq!(
                buf,
                [
                    0xbf, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w5_ab_5: entry bitpos=5 acc=0xab value=0x1f width=5
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xab,
                bitpos: 5,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x1f, 5);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 8, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 1, 1),
            );
            assert_eq!(
                buf,
                [
                    0xbf, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w7_ab_9: entry bitpos=7 acc=0xab value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xab,
                bitpos: 7,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 6, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0xab, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
        // w6_ab_9: entry bitpos=6 acc=0xab value=0x20 width=9
        {
            let mut bb = BitBuffer {
                word0: 0,
                bitoff: 0,
                acc: 0xab,
                bitpos: 6,
                read: BUF,
                write: BUF,
                spare: BUF,
                desc: SrcDesc {
                    base: BUF,
                    read_off: 0,
                    write_off: 0,
                    x: 0,
                },
            };
            let mut buf = [0xCC_u8; 32];
            bb.bitwr_write(&mut buf, 0x20, 9);
            assert_eq!((bb.acc, bb.bitpos, bb.write - BUF), (0, 5, 1),);
            bb.flush(&mut buf);
            assert_eq!(
                (bb.acc, bb.bitpos, bb.write - BUF, bb.desc.write_off),
                (0, 8, 2, 2),
            );
            assert_eq!(
                buf,
                [
                    0xaf, 0x0, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
                    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc
                ],
            );
        }
    }
}
