//! WireGuard key material: Curve25519 key pairs and preshared keys per pair of peers.
//!
//! WireGuard fixes its primitives, so keys here are the 32 bytes the protocol defines and
//! travel in its base64 text form.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::provider;

pub const KEY_LEN: usize = 32;

const PRESHARED_KEY_SALT: &[u8] = b"vibernetes wireguard preshared key v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WireguardError {
    #[error("not a base64 encoded 32 byte key")]
    Malformed,
    #[error("key operation failed")]
    Failed,
}

/// A peer's public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey([u8; KEY_LEN]);

impl PublicKey {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn from_base64(text: &str) -> Result<Self, WireguardError> {
        decode(text).map(Self)
    }

    #[must_use]
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_base64())
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_base64())
    }
}

/// An interface's private key. It has no `Debug` and is compared in constant time.
#[derive(Clone)]
pub struct PrivateKey([u8; KEY_LEN]);

impl PrivateKey {
    pub fn generate() -> Result<Self, WireguardError> {
        let mut bytes = [0u8; KEY_LEN];
        provider::random(&mut bytes).map_err(|_| WireguardError::Failed)?;
        // The clamping every implementation applies, done here so that the stored key is
        // the one in use.
        bytes[0] &= 248;
        bytes[31] = (bytes[31] & 127) | 64;
        Ok(Self(bytes))
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn from_base64(text: &str) -> Result<Self, WireguardError> {
        decode(text).map(Self)
    }

    /// For owner-only persistence.
    #[must_use]
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.0)
    }

    pub fn public_key(&self) -> Result<PublicKey, WireguardError> {
        provider::x25519_public(&self.0)
            .map(PublicKey)
            .map_err(|_| WireguardError::Failed)
    }

    #[must_use]
    pub fn matches(&self, bytes: &[u8]) -> bool {
        crate::ct::eq(&self.0, bytes)
    }
}

/// A symmetric key mixed into the handshake of one pair of peers.
#[derive(Clone)]
pub struct PresharedKey([u8; KEY_LEN]);

impl PresharedKey {
    /// The key of the pair `a`, `b`, derived from a secret both hold. The same for either
    /// order of the two, different for every pair.
    pub fn derive(secret: &[u8], a: &PublicKey, b: &PublicKey) -> Result<Self, WireguardError> {
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        provider::hkdf_sha256(secret, PRESHARED_KEY_SALT, &[&low.0, &high.0])
            .map(Self)
            .map_err(|_| WireguardError::Failed)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    #[must_use]
    pub fn matches(&self, bytes: &[u8]) -> bool {
        crate::ct::eq(&self.0, bytes)
    }
}

fn decode(text: &str) -> Result<[u8; KEY_LEN], WireguardError> {
    let mut bytes = [0u8; KEY_LEN];
    // 44 characters decode to at most 33 bytes; the estimate must fit the buffer.
    let mut buffer = [0u8; KEY_LEN + 1];
    let written = STANDARD
        .decode_slice(text.trim_end(), &mut buffer)
        .map_err(|_| WireguardError::Malformed)?;
    if written != KEY_LEN {
        return Err(WireguardError::Malformed);
    }
    bytes.copy_from_slice(&buffer[..KEY_LEN]);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> [u8; 32] {
        let bytes: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    #[test]
    fn public_key_matches_rfc_7748() {
        let private = PrivateKey::from_bytes(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        assert_eq!(
            private.public_key().unwrap().as_bytes(),
            &hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
    }

    #[test]
    fn generated_keys_are_clamped_distinct_and_round_trip() {
        let a = PrivateKey::generate().unwrap();
        let b = PrivateKey::generate().unwrap();
        assert!(!a.matches(b.as_bytes()));
        assert_eq!(a.as_bytes()[0] & 7, 0);
        assert_eq!(a.as_bytes()[31] & 0xc0, 0x40);
        let text = a.to_base64();
        assert_eq!(text.len(), 44);
        let again = PrivateKey::from_base64(&format!("{text}\n")).unwrap();
        assert!(again.matches(a.as_bytes()));
        let public = a.public_key().unwrap();
        assert_eq!(PublicKey::from_base64(&public.to_base64()).unwrap(), public);
    }

    #[test]
    fn malformed_keys_are_rejected() {
        for text in [
            "",
            "AAAA",
            "not base64 at all!",
            &"A".repeat(43),
            &"A".repeat(48),
        ] {
            assert_eq!(
                PublicKey::from_base64(text),
                Err(WireguardError::Malformed),
                "{text}"
            );
        }
    }

    #[test]
    fn preshared_key_is_symmetric_and_specific_to_the_pair_and_secret() {
        let key = |byte| PublicKey::from_bytes([byte; 32]);
        let ab = PresharedKey::derive(b"secret", &key(1), &key(2)).unwrap();
        let ba = PresharedKey::derive(b"secret", &key(2), &key(1)).unwrap();
        let ac = PresharedKey::derive(b"secret", &key(1), &key(3)).unwrap();
        let other = PresharedKey::derive(b"other", &key(1), &key(2)).unwrap();
        assert!(ab.matches(ba.as_bytes()));
        assert!(!ab.matches(ac.as_bytes()));
        assert!(!ab.matches(other.as_bytes()));
    }
}
