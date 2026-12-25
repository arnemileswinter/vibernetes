//! Message authentication with a secret, in which parts are told apart: moving a byte
//! from one to the next changes the result.

use crate::provider;
use crate::random::{self, RandomError};

fn framed(parts: &[&[u8]]) -> Vec<u8> {
    let mut message = Vec::with_capacity(parts.iter().map(|part| part.len() + 8).sum());
    for part in parts {
        message.extend_from_slice(&(part.len() as u64).to_le_bytes());
        message.extend_from_slice(part);
    }
    message
}

/// The HMAC-SHA-384 of `parts` in this order, under `secret`, which both sides hold: a
/// random secret of full length, not one a person chose. Compare with [`crate::ct::eq`].
#[must_use]
pub fn tag(secret: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    provider::hmac_sha384(secret, &framed(parts))
}

/// HMAC-SHA-256 with a random key that exists as long as this value. Its digests stand in
/// for secrets as keys of an in-memory cache: the cache holds no secret, and who chooses
/// the input cannot steer where it lands.
pub struct Fingerprints([u8; 32]);

impl Fingerprints {
    /// # Errors
    /// When there is no randomness for the key.
    pub fn new() -> Result<Self, RandomError> {
        random::bytes().map(Self)
    }

    /// The digest of a sequence of parts.
    #[must_use]
    pub fn of(&self, parts: &[&[u8]]) -> [u8; 32] {
        provider::hmac_sha256(&self.0, &framed(parts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn rfc_4231_case_2() {
        let (key, data) = (b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&provider::hmac_sha256(key, data)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&provider::hmac_sha384(key, data)),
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

    #[test]
    fn parts_and_keys_of_fingerprints_count() {
        let fingerprints = Fingerprints::new().unwrap();
        assert_eq!(
            fingerprints.of(&[b"ab", b"c"]),
            fingerprints.of(&[b"ab", b"c"])
        );
        assert_ne!(
            fingerprints.of(&[b"ab", b"c"]),
            fingerprints.of(&[b"a", b"bc"])
        );
        assert_ne!(
            fingerprints.of(&[b"ab"]),
            Fingerprints::new().unwrap().of(&[b"ab"])
        );
    }
}
