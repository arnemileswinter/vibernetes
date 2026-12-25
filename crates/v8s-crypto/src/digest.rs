//! Plain digests: those a protocol prescribes and that protect nothing, and the one
//! that stands in for a random secret.

/// SHA-1, for the WebSocket opening handshake (RFC 6455 section 4.2.2).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    crate::provider::sha1(data)
}

/// SHA-256, for names derived from content, as CSI derives the name of a VolumeAttachment.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    crate::provider::sha256(data)
}

/// SHA-384, to keep in place of a random secret of full length what proves
/// knowledge of it. Not for anything a person chose.
#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    crate::provider::sha384(data)
}

#[cfg(test)]
mod tests {
    #[test]
    fn sha256_of_abc() {
        let hex: String = super::sha256(b"abc")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha1_of_abc() {
        assert_eq!(
            super::sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
    }
}
