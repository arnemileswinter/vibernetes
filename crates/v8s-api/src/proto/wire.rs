//! The protobuf wire primitives: keys, varints, length-delimited runs.

use super::DecodeError;

pub(super) const VARINT: u8 = 0;
pub(super) const FIXED64: u8 = 1;
pub(super) const LEN: u8 = 2;
pub(super) const FIXED32: u8 = 5;

pub(super) fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub(super) fn put_key(out: &mut Vec<u8>, number: u8, wire_type: u8) {
    put_varint(out, u64::from(number) << 3 | u64::from(wire_type));
}

pub(super) fn put_bytes(out: &mut Vec<u8>, number: u8, bytes: &[u8]) {
    put_key(out, number, LEN);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

pub(super) fn put_uint(out: &mut Vec<u8>, number: u8, value: u64) {
    put_key(out, number, VARINT);
    put_varint(out, value);
}

/// A cursor over untrusted input. Every length is checked against what is
/// left before anything is read or allocated.
pub(super) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(super) fn varint(&mut self) -> Result<u64, DecodeError> {
        let mut value = 0;
        for (at, byte) in self.buf.iter().enumerate() {
            if at == 10 {
                return Err(DecodeError::Overflow);
            }
            value |= u64::from(byte & 0x7f) << (7 * at);
            if *byte < 0x80 {
                self.buf = &self.buf[at + 1..];
                return Ok(value);
            }
        }
        Err(DecodeError::Truncated)
    }

    /// The next field number and wire type.
    pub(super) fn key(&mut self) -> Result<(u64, u8), DecodeError> {
        let key = self.varint()?;
        let number = key >> 3;
        if number == 0 || number > u64::from(u32::MAX >> 3) {
            return Err(DecodeError::IllegalTag(number));
        }
        Ok((number, (key & 7) as u8))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self
            .buf
            .split_at_checked(len)
            .ok_or(DecodeError::Truncated)?;
        self.buf = tail;
        Ok(head)
    }

    pub(super) fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.varint()?;
        self.take(usize::try_from(len).map_err(|_| DecodeError::Truncated)?)
    }

    pub(super) fn fixed64(&mut self) -> Result<u64, DecodeError> {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(bytes))
    }

    pub(super) fn fixed32(&mut self) -> Result<u32, DecodeError> {
        let mut bytes = [0; 4];
        bytes.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(bytes))
    }

    pub(super) fn skip(&mut self, wire_type: u8) -> Result<(), DecodeError> {
        match wire_type {
            VARINT => self.varint().map(drop),
            FIXED64 => self.take(8).map(drop),
            LEN => self.bytes().map(drop),
            FIXED32 => self.take(4).map(drop),
            other => Err(DecodeError::IllegalWireType(other)),
        }
    }
}

/// Size of a length-delimited field with a one-byte key.
pub(super) fn bytes_len(len: usize) -> usize {
    let mut size = 2 + len;
    let mut rest = len >> 7;
    while rest != 0 {
        size += 1;
        rest >>= 7;
    }
    size
}

/// Starts a length-delimited run of unknown length; [`close`] ends it.
///
/// One byte is reserved for the length and the content is moved only if the
/// length needs more, which few messages do. The alternative, a sizing pass
/// before the writing pass, would walk every value twice.
pub(super) fn open(out: &mut Vec<u8>) -> usize {
    out.push(0);
    out.len() - 1
}

pub(super) fn close(out: &mut Vec<u8>, at: usize) {
    let len = out.len() - at - 1;
    if len < 0x80 {
        out[at] = len as u8;
    } else {
        let mut varint = [0; 10];
        let mut size = 0;
        let mut rest = len;
        while rest >= 0x80 {
            varint[size] = rest as u8 | 0x80;
            rest >>= 7;
            size += 1;
        }
        varint[size] = rest as u8;
        out.splice(at..=at, varint[..=size].iter().copied());
    }
}

pub(super) fn nested<E>(
    out: &mut Vec<u8>,
    write: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
) -> Result<(), E> {
    let at = open(out);
    write(out)?;
    close(out, at);
    Ok(())
}
