//! Mirror of `AxPackerCfg04_WriterBitAllocation` (`0x73d4`) — the
//! FT=0x11 packer branch (point 30's decode, completed round 22).
//!
//! The function's two paths, from the disassembly:
//!
//! ```text
//! bands = C[4]            (the ledger's "composer[4]"; SetCfg collapses
//!                          modes 0x10/0x11 to bands=1)
//! bands == 1 → path A:
//!     words = GolombRiceEncode(out=stack, in=[C+0x22f4], k=2, r3=1)
//!     emit(handleA, words.word0, words.word0_width)
//!     emit(handleA, words.word1, words.word1_width)
//! bands odd && > 1 → path B: the multi-band packer loop (the FT-row
//!     rewrite + the rodata table walks at 0x7420-0x74cc) — NOT
//!     mirrored; never reached at the operating point (bands=1)
//! bands == 0 or even → inactive: no writes at all (the 0x7428/0x7434
//!     exits)
//! ```
//!
//! The encode is [`crate::rice::encode_words`] — the existing full
//! mirror of `AxHist_GolombRiceEncode` (`0xcdc0`, q>18 escapes
//! included); the entry constants k=2 / r3=1 are the `combine(#0x1,
//! #0x2)` register setup at `0x73e8` (r3 survives to the call — both
//! vendor call sites pass r3=1). The emit target is the composer
//! handle (`C+0x2280` — the GRice_C10 `b3e8`/`b448` argument); the
//! vendor reaches it through the r1 function-pointer chain
//! (ComprRun → Huff/WBA → `callr r16`), which the mirror replaces
//! with the direct [`crate::composer`] apply — the ledger's ring-writer
//! capture (WBA's tail call, `A.wp=+1`) pins the semantics, not the
//! indirection.
//!
//! The operating-point arithmetic: FT[0] = 0x11 → q = 17>>2 = 4,
//! r = 1 → the pairs (1, 5) + (2, 3) = 8 bits = ONE byte — the
//! ledger's "a couple of bytes (A.wp=+1)".

use crate::rice::{RiceWords, encode_words};

/// `C[0x4]` — the band count (the ledger's "composer[4]").
pub const C_BANDS: usize = 0x4;
/// `C+0x22f4` — the FT[0] word (the path-A encode input).
pub const C_FT0: usize = 0x22F4;
/// The path-A Rice order (the `combine(#0x1,#0x2)` r2 at 0x73e8).
pub const WBA_K: u32 = 2;
/// The path-A escape selector (the surviving r3 = 1).
pub const WBA_R3_IN: i32 = 1;

/// One `axPackerCfg04_WriterBitAllocation` run's observables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WbaReport {
    /// Whether the packer emitted (bands == 1).
    pub active: bool,
    /// The band count that drove the branch.
    pub bands: i32,
    /// The two `(value, width)` pairs (path A only).
    pub words: Option<RiceWords>,
}

/// A `axPackerCfg04_WriterBitAllocation` failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WbaError {
    /// The odd multi-band path B (0x7420-0x74cc) — not mirrored; the
    /// operating point (bands=1) never reaches it.
    MultiBandUnsupported,
}

/// Mirror of the `axPackerCfg04_WriterBitAllocation` branch decision
/// and the path-A emit.
///
/// `bands` is `C[0x4]`; `ft0` is the `C+0x22f4` word. The caller
/// applies the report's pairs to the composer handle (the vendor's
/// `BitWr_Write(handleA, value, width)` chain).
pub fn writer_bit_allocation(bands: i32, ft0: i32) -> Result<WbaReport, WbaError> {
    if bands == 1 {
        let words = encode_words(ft0, WBA_K, WBA_R3_IN);
        Ok(WbaReport {
            active: true,
            bands,
            words: Some(words),
        })
    } else if bands > 0 && (bands & 1) == 1 {
        // Path B — the multi-band packer loop; unmirrored (the
        // operating point collapses to bands=1).
        Err(WbaError::MultiBandUnsupported)
    } else {
        // bands == 0 or even: the 0x7428 (tstbit) / 0x7434 (cmp.gt)
        // exits — no writes.
        Ok(WbaReport {
            active: false,
            bands,
            words: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operating-point emit: FT[0] = 0x11, k=2 → (1,5)+(2,3) —
    /// 8 bits, the ledger's one-byte ring write.
    #[test]
    fn path_a_op_point() {
        let rep = writer_bit_allocation(1, 0x11).expect("bands=1");
        assert!(rep.active);
        let w = rep.words.expect("words");
        assert_eq!((w.word0, w.width0), (1, 5));
        assert_eq!((w.word1, w.width1), (2, 3));
    }

    /// FT[0] = 0x10 → q = 4, r = 0 → (1,5)+(0,3).
    #[test]
    fn path_a_ft10() {
        let rep = writer_bit_allocation(1, 0x10).expect("bands=1");
        let w = rep.words.expect("words");
        assert_eq!((w.word0, w.width0), (1, 5));
        assert_eq!((w.word1, w.width1), (0, 3));
    }

    /// A large FT[0] crosses the q>18 escape (q = 0x7f>>2 = 31):
    /// the r3=1 escape path (word0 = 1, width0 = 20).
    #[test]
    fn path_a_escape() {
        let rep = writer_bit_allocation(1, 0x7f).expect("bands=1");
        let w = rep.words.expect("words");
        assert_eq!((w.word0, w.width0), (1, 20));
    }

    /// bands == 0 / even → inactive; odd > 1 → the unmirrored path B.
    #[test]
    fn branch_gates() {
        assert!(!writer_bit_allocation(0, 0x11).expect("0").active);
        assert!(!writer_bit_allocation(2, 0x11).expect("2").active);
        assert!(!writer_bit_allocation(8, 0x11).expect("8").active);
        assert_eq!(
            writer_bit_allocation(3, 0x11),
            Err(WbaError::MultiBandUnsupported)
        );
        assert_eq!(
            writer_bit_allocation(7, 0x11),
            Err(WbaError::MultiBandUnsupported)
        );
    }
}
