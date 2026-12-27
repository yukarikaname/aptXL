use crate::BitError;

/// MSB-first bit writer.
///
/// This matches the packing observed in `AxBitWr_Write`: the first bit
/// written occupies bit 7 of the first byte, and a partial byte is flushed
/// with its unwritten low bits zero. The buffer is supplied by the caller,
/// so no allocation is required.
#[derive(Debug)]
pub struct BitWriter<'a> {
    buf: &'a mut [u8],
    byte_pos: usize,
    /// Bits already used in `buf[byte_pos]`, counted from the MSB.
    bit_pos: u8,
    total_bits: usize,
}

impl<'a> BitWriter<'a> {
    /// Create a writer over `buf`.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            byte_pos: 0,
            bit_pos: 0,
            total_bits: 0,
        }
    }

    /// Number of bits written so far.
    pub fn bits_written(&self) -> usize {
        self.total_bits
    }

    /// Number of bytes touched so far, including a partial final byte.
    pub fn bytes_written(&self) -> usize {
        self.total_bits.div_ceil(8)
    }

    /// The written bytes, including a partial final byte.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.bytes_written()]
    }

    /// Consume the writer and return the backing buffer and bytes written.
    ///
    /// Bytes that were never written are left untouched.
    pub fn finish(self) -> (&'a mut [u8], usize) {
        let n = self.bytes_written();
        (self.buf, n)
    }

    /// Write the low `nbits` bits of `value`, MSB first.
    pub fn write_bits(&mut self, value: u32, nbits: u32) -> Result<(), BitError> {
        if nbits > 32 {
            return Err(BitError::InvalidWidth);
        }
        self.write_bits_u64(u64::from(value), nbits)
    }

    /// Write the low `nbits` bits of `value`, MSB first (up to 64 bits).
    pub fn write_bits_u64(&mut self, value: u64, nbits: u32) -> Result<(), BitError> {
        if nbits > 64 {
            return Err(BitError::InvalidWidth);
        }
        if nbits == 0 {
            return Ok(());
        }

        let total_bits = self
            .total_bits
            .checked_add(nbits as usize)
            .ok_or(BitError::NoSpace)?;
        if total_bits > self.buf.len().saturating_mul(8) {
            return Err(BitError::NoSpace);
        }

        let masked = if nbits == 64 {
            value
        } else {
            value & ((1u64 << nbits) - 1)
        };
        let mut remaining = nbits;
        while remaining > 0 {
            let free = 8 - u32::from(self.bit_pos);
            let take = remaining.min(free);
            let shift = remaining - take;
            let bits = ((masked >> shift) & ((1u64 << take) - 1)) as u8;
            if self.bit_pos == 0 {
                self.buf[self.byte_pos] = 0;
            }
            self.buf[self.byte_pos] |= bits << (free - take);
            self.bit_pos += take as u8;
            self.total_bits += take as usize;
            remaining -= take;
            if self.bit_pos == 8 {
                self.bit_pos = 0;
                self.byte_pos += 1;
            }
        }
        Ok(())
    }

    /// Write a single bit.
    pub fn write_bit(&mut self, bit: bool) -> Result<(), BitError> {
        self.write_bits_u64(u64::from(bit), 1)
    }

    /// Write `nbits` zero bits.
    pub fn write_zeros(&mut self, nbits: u32) -> Result<(), BitError> {
        if nbits > 64 {
            return Err(BitError::InvalidWidth);
        }
        self.write_bits_u64(0, nbits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BitError;

    /// Read `n` bits back MSB-first from `bytes`.
    fn read_bits(bytes: &[u8], n: usize) -> u32 {
        let mut v = 0u32;
        for i in 0..n {
            v = (v << 1) | u32::from((bytes[i / 8] >> (7 - (i % 8))) & 1);
        }
        v
    }

    #[test]
    fn packs_msb_first_within_and_across_bytes() {
        let mut buf = [0u8; 4];
        {
            let mut bw = BitWriter::new(&mut buf);
            bw.write_bits(0b101, 3).unwrap();
            bw.write_bits(0b10, 2).unwrap();
            bw.write_bits(0xFF, 8).unwrap();
            assert_eq!(bw.bits_written(), 13);
            assert_eq!(bw.bytes_written(), 2);
        }
        // 101 10 11111111 -> byte0 = 10110111, byte1 = 11111000.
        assert_eq!(buf[0], 0b1011_0111);
        assert_eq!(buf[1], 0b1111_1000);
        assert_eq!(read_bits(&buf, 13), 0b1_0110_1111_1111);
    }

    #[test]
    fn partial_final_byte_is_zero_filled() {
        let mut buf = [0xAAu8; 2];
        {
            let mut bw = BitWriter::new(&mut buf);
            bw.write_bit(true).unwrap();
            assert_eq!(bw.bytes_written(), 1);
        }
        // Only bit 7 touched; the rest of byte 0 must be zeroed.
        assert_eq!(buf[0], 0x80);
        assert_eq!(buf[1], 0xAA);
    }

    #[test]
    fn rejects_oversized_and_overfull_writes() {
        let mut buf = [0u8; 1];
        let mut bw = BitWriter::new(&mut buf);
        assert_eq!(bw.write_bits(0, 33), Err(BitError::InvalidWidth));
        assert_eq!(bw.write_bits(0, 9), Err(BitError::NoSpace));
        // A write that fits exactly is fine.
        assert_eq!(bw.write_bits(0x1, 8), Ok(()));
        assert_eq!(buf[0], 0x01);
    }

    #[test]
    fn zeros_and_u64_widths() {
        let mut buf = [0u8; 16];
        {
            let mut bw = BitWriter::new(&mut buf);
            bw.write_zeros(8).unwrap(); // byte-align the 64-bit field
            bw.write_bits_u64(0xDEAD_BEEF_CAFE_F00D, 64).unwrap();
            assert_eq!(bw.bits_written(), 72);
        }
        assert_eq!(read_bits(&buf, 8), 0);
        assert_eq!(read_bits(&buf[1..5], 32), 0xDEAD_BEEF);
        assert_eq!(read_bits(&buf[5..9], 32), 0xCAFE_F00D);
    }
}
