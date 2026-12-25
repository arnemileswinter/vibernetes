//! Byte layout shared by the log on disk, the transport and snapshot files:
//! little-endian integers, `u32` length prefixes, CRC-32C over records.

use bytes::Bytes;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("input ends inside a field")]
    Truncated,
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("checksum mismatch")]
    Checksum,
}

#[derive(Default)]
pub(crate) struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    pub fn array<const N: usize>(&mut self, v: &[u8; N]) {
        self.0.extend_from_slice(v);
    }

    pub fn bytes(&mut self, v: &[u8]) {
        self.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(v);
    }
}

/// Reads fields off the front of a buffer; byte fields share its allocation.
pub(crate) struct Reader(pub Bytes);

impl Reader {
    fn take(&mut self, n: usize) -> Result<Bytes, WireError> {
        if self.0.len() < n {
            return Err(WireError::Truncated);
        }
        Ok(self.0.split_to(n))
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let mut raw = [0; 4];
        raw.copy_from_slice(&self.take(4)?);
        Ok(u32::from_le_bytes(raw))
    }

    pub fn u64(&mut self) -> Result<u64, WireError> {
        let mut raw = [0; 8];
        raw.copy_from_slice(&self.take(8)?);
        Ok(u64::from_le_bytes(raw))
    }

    pub fn bool(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::Invalid("flag")),
        }
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut raw = [0; N];
        raw.copy_from_slice(&self.take(N)?);
        Ok(raw)
    }

    pub fn bytes(&mut self) -> Result<Bytes, WireError> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub fn end(&self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::Invalid("trailing bytes"))
        }
    }
}

const fn crc_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1;
    while t < 8 {
        let mut i = 0;
        while i < 256 {
            let prev = tables[t - 1][i];
            tables[t][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            i += 1;
        }
        t += 1;
    }
    tables
}

static CRC: [[u32; 256]; 8] = crc_tables();

/// CRC-32C (Castagnoli), continuing from `seed` (0 to start).
pub(crate) fn crc32c(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    let (words, rest) = data.as_chunks::<8>();
    for word in words {
        let low = crc ^ u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        crc = CRC[7][(low & 0xFF) as usize]
            ^ CRC[6][((low >> 8) & 0xFF) as usize]
            ^ CRC[5][((low >> 16) & 0xFF) as usize]
            ^ CRC[4][(low >> 24) as usize]
            ^ CRC[3][word[4] as usize]
            ^ CRC[2][word[5] as usize]
            ^ CRC[1][word[6] as usize]
            ^ CRC[0][word[7] as usize];
    }
    for byte in rest {
        crc = (crc >> 8) ^ CRC[0][((crc ^ u32::from(*byte)) & 0xFF) as usize];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_the_reference_vectors() {
        assert_eq!(crc32c(0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(0, &[0; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(0, &[0xFF; 32]), 0x62A8_AB43);
        let split = crc32c(crc32c(0, b"1234"), b"56789");
        assert_eq!(split, 0xE306_9283);
    }

    #[test]
    fn reader_rejects_short_input() {
        let mut w = Writer::default();
        w.bytes(b"abc");
        let mut r = Reader(Bytes::from(w.0).slice(..5));
        assert_eq!(r.bytes(), Err(WireError::Truncated));
    }
}
