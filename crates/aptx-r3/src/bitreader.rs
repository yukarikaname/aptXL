use crate::BitError;

/// MSB-first bit reader — the inverse of [`crate::BitWriter`].
///
/// Bits are consumed from the most significant bit of each byte, matching
/// the packing [`crate::BitWriter`] produces, so a stream written by the
/// writer reads back identically. The buffer is supplied by the caller, so
/// no allocation is required.
#[derive(Debug)]
pub struct BitReader<'a> {
    buf: &'a [u8],
    byte_pos: usize,
    /// Bits already consumed from `buf[byte_pos]`, counted from the MSB.
    bit_pos: u8,
    total_bits: usize,
}

impl<'a> BitReader<'a> {
    /// Create a reader over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            byte_pos: 0,
            bit_pos: 0,
            total_bits: 0,
        }
    }

    /// Number of bits consumed so far.
    pub fn bits_read(&self) -> usize {
        self.total_bits
    }

    /// Number of bits still available.
    pub fn bits_remaining(&self) -> usize {
        self.buf
            .len()
            .saturating_mul(8)
            .saturating_sub(self.total_bits)
    }

    /// Read the next `nbits` bits, MSB-first, as a `u32`.
    pub fn read_bits(&mut self, nbits: u32) -> Result<u32, BitError> {
        Ok(self.read_bits_wide(nbits)? as u32)
    }

    /// Read the next `nbits` bits, MSB-first, as a `u64`.
    pub fn read_bits_u64(&mut self, nbits: u32) -> Result<u64, BitError> {
        self.read_bits_wide(nbits)
    }

    /// Read a single bit, MSB-first.
    pub fn read_bit(&mut self) -> Result<bool, BitError> {
        Ok(self.read_bits_wide(1)? == 1)
    }

    fn read_bits_wide(&mut self, nbits: u32) -> Result<u64, BitError> {
        if nbits > 64 {
            return Err(BitError::InvalidWidth);
        }
        if nbits == 0 {
            return Ok(0);
        }
        if self.total_bits + nbits as usize > self.buf.len().saturating_mul(8) {
            return Err(BitError::NoSpace);
        }
        let mut val = 0u64;
        for _ in 0..nbits {
            let byte = self.buf[self.byte_pos];
            let bit = u64::from((byte >> (7 - self.bit_pos)) & 1);
            val = (val << 1) | bit;
            self.bit_pos += 1;
            self.total_bits += 1;
            if self.bit_pos == 8 {
                self.bit_pos = 0;
                self.byte_pos += 1;
            }
        }
        Ok(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BitWriter;

    #[test]
    fn round_trips_with_the_writer() {
        let mut buf = [0u8; 16]; // 5 + 1 + 64 + 2 = 72 bits
        {
            let mut bw = BitWriter::new(&mut buf);
            bw.write_bits(0b10110, 5).unwrap();
            bw.write_bits(0x1, 1).unwrap();
            bw.write_bits_u64(0xDEAD_BEEF_CAFE_F00D, 64).unwrap();
            bw.write_bits(0b11, 2).unwrap();
            assert_eq!(bw.bits_written(), 72);
        }
        let mut br = BitReader::new(&buf);
        assert_eq!(br.read_bits(5).unwrap(), 0b10110);
        assert!(br.read_bit().unwrap());
        assert_eq!(br.read_bits_u64(64).unwrap(), 0xDEAD_BEEF_CAFE_F00D);
        assert_eq!(br.read_bits(2).unwrap(), 0b11);
        assert_eq!(br.bits_read(), 72);
        assert_eq!(br.bits_remaining(), 128 - 72);
    }

    #[test]
    fn reads_msb_first_within_a_byte() {
        // byte 0b1011_0001: bits come out 1,0,1,1,0,0,0,1.
        let buf = [0b1011_0001];
        let mut br = BitReader::new(&buf);
        let mut v = 0u32;
        for expected in [1u32, 0, 1, 1, 0, 0, 0, 1] {
            assert_eq!(br.read_bit().unwrap(), expected == 1);
            v = (v << 1) | expected;
        }
        assert_eq!(v, 0b10110001);
    }

    #[test]
    fn zero_width_and_overread() {
        let buf = [0xFF; 2]; // 16 bits
        let mut br = BitReader::new(&buf);
        assert_eq!(br.read_bits(0).unwrap(), 0);
        assert_eq!(br.read_bits(16).unwrap(), 0xFFFF); // exactly fits
        assert_eq!(br.read_bits(1), Err(BitError::NoSpace)); // nothing left
        assert_eq!(br.read_bits(65), Err(BitError::InvalidWidth));
    }

    #[test]
    fn partial_final_byte_reads_its_set_bits() {
        // Writer emits a single 1 in a 13-bit stream; reader sees 0...01.
        let mut buf = [0u8; 4];
        {
            let mut bw = BitWriter::new(&mut buf);
            bw.write_bits(1, 13).unwrap();
        }
        let mut br = BitReader::new(&buf);
        assert_eq!(br.read_bits(12).unwrap(), 0);
        assert!(br.read_bit().unwrap());
        assert_eq!(br.bits_read(), 13);
    }
}
