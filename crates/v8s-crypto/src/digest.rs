//! Digests that a protocol prescribes and that protect nothing.

/// SHA-1, for the WebSocket opening handshake (RFC 6455 section 4.2.2).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    crate::provider::sha1(data)
}

#[cfg(test)]
mod tests {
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
