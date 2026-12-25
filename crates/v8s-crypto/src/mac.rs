//! Message authentication with a secret both sides hold.

/// The HMAC-SHA-384 of `parts` in this order, under `secret`: a random secret of full
/// length, not one a person chose. Parts are told apart, so that moving a byte from one
/// to the next changes the result. Compare with [`crate::ct::eq`].
#[must_use]
pub fn tag(secret: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let mut message = Vec::new();
    for part in parts {
        message.extend_from_slice(&(part.len() as u64).to_le_bytes());
        message.extend_from_slice(part);
    }
    crate::provider::hmac_sha384(secret, &message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_hmac_sha384() {
        // RFC 4231, test case 2.
        let tag = crate::provider::hmac_sha384(b"Jefe", b"what do ya want for nothing?");
        let hex: String = tag.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
             8e2240ca5e69e2c78b3239ecfab21649"
        );
    }

    #[test]
    fn secret_and_every_part_count() {
        let whole = tag(b"secret", &[b"ab", b"c"]);
        assert_eq!(whole, tag(b"secret", &[b"ab", b"c"]));
        assert_ne!(whole, tag(b"secreT", &[b"ab", b"c"]));
        assert_ne!(whole, tag(b"secret", &[b"a", b"bc"]));
        assert_ne!(whole, tag(b"secret", &[b"abc"]));
    }
}
