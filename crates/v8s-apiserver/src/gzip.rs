//! The gzip container around raw deflate. Also compiled into the build script, which
//! compresses the documents the binary embeds.

/// Deflate effort: close to the best ratio at a fraction of the cost of the top levels.
pub(crate) const LEVEL: u8 = 6;

/// The checksum of what was seen so far with `data` after it; starts from `!0` and is
/// complemented at the end.
pub(crate) fn crc32_step(crc: u32, data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(!crc);
    hasher.update(data);
    !hasher.finalize()
}

fn crc32(data: &[u8]) -> u32 {
    !crc32_step(!0, data)
}

/// `data` as a gzip member.
#[must_use]
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(data, LEVEL);
    let mut out = Vec::with_capacity(deflated.len() + 18);
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    // The length field is modulo 2^32 by definition.
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn crc_matches_the_reference_value() {
        assert_eq!(super::crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn a_checksum_taken_in_steps_is_the_checksum_of_the_whole() {
        let stepped = super::crc32_step(super::crc32_step(!0, b"12345"), b"6789");
        assert_eq!(!stepped, 0xcbf4_3926);
        assert_eq!(super::crc32_step(!0, b""), !0);
    }
}
