//! Sealing of values at rest.
//!
//! A sealed value is a self-describing envelope:
//!
//! ```text
//! version (1) | algorithm id length (1) | algorithm id | key id length (1) | key id | nonce | ciphertext and tag
//! ```
//!
//! The algorithm id is the one from [`crate::alg::Aead`]. The path of the value
//! is bound as associated data, so an envelope cannot be moved to another path.
//! A [`Keyring`] seals with its active key and opens with whichever key the
//! envelope names, which lets keys and algorithms rotate one value at a time.
//!
//! A [`DataKey`] is one that something else keeps wrapped, a key management service for
//! instance. Its envelopes carry the wrapped key in place of a key id:
//!
//! ```text
//! version (2) | algorithm id length (1) | algorithm id | wrapped key length (4, big endian) | wrapped key | nonce | ciphertext and tag
//! ```

use chacha20poly1305::aead::{Aead as _, Generate, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::alg::Aead;
use crate::provider;

const VERSION: u8 = 1;
const WRAPPED_VERSION: u8 = 2;
/// Separates the keys derived here from any other use of the secret they come from.
const DERIVED_KEY_SALT: &[u8] = b"vibernetes sealing key";

/// How a stored value is sealed, as its first byte tells. Neither first byte begins a
/// text, so a value stored in the clear is told apart as long as it is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sealed {
    /// By a key of a [`Keyring`].
    Named,
    /// By a [`DataKey`].
    Wrapped,
}

impl Sealed {
    #[must_use]
    pub fn of(stored: &[u8]) -> Option<Self> {
        match stored.first() {
            Some(&VERSION) => Some(Self::Named),
            Some(&WRAPPED_VERSION) => Some(Self::Wrapped),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    #[error("key id must be 1 to 255 bytes")]
    KeyId,
    #[error("key has the wrong length for its algorithm")]
    KeyLength,
    #[error("key id is already in the keyring")]
    DuplicateKey,
    #[error("no random nonce available")]
    Random,
    #[error("value too large to seal")]
    TooLarge,
    #[error("malformed envelope")]
    Malformed,
    #[error("envelope format version is not supported")]
    Version,
    #[error("envelope names an unknown algorithm")]
    Algorithm,
    #[error("envelope names a key that is not in the keyring")]
    UnknownKey,
    /// Wrong key, wrong path, or modified envelope.
    #[error("envelope is not authentic")]
    Unauthentic,
}

/// A cipher keyed and ready. Its key is wiped when it is dropped.
enum Cipher {
    XChaCha20Poly1305(Box<XChaCha20Poly1305>),
}

impl Cipher {
    fn new(algorithm: Aead, secret: &[u8]) -> Result<Self, SealError> {
        match algorithm {
            Aead::XChaCha20Poly1305 => XChaCha20Poly1305::new_from_slice(secret)
                .map(|cipher| Self::XChaCha20Poly1305(Box::new(cipher)))
                .map_err(|_| SealError::KeyLength),
        }
    }

    fn algorithm(&self) -> Aead {
        match self {
            Self::XChaCha20Poly1305(_) => Aead::XChaCha20Poly1305,
        }
    }

    /// Appends a fresh nonce and the ciphertext to `envelope`.
    fn seal(&self, payload: Payload<'_, '_>, envelope: &mut Vec<u8>) -> Result<(), SealError> {
        match self {
            Self::XChaCha20Poly1305(cipher) => {
                let nonce = XNonce::try_generate().map_err(|_| SealError::Random)?;
                let sealed = cipher
                    .encrypt(&nonce, payload)
                    .map_err(|_| SealError::TooLarge)?;
                envelope.extend_from_slice(&nonce);
                envelope.extend_from_slice(&sealed);
            }
        }
        Ok(())
    }

    /// Opens what [`Cipher::seal`] appended.
    fn open(&self, body: &[u8], path: &[u8]) -> Result<Vec<u8>, SealError> {
        match self {
            Self::XChaCha20Poly1305(cipher) => {
                let (nonce, msg) = body
                    .split_at_checked(size_of::<XNonce>())
                    .ok_or(SealError::Malformed)?;
                let nonce = XNonce::try_from(nonce).map_err(|_| SealError::Malformed)?;
                cipher
                    .decrypt(&nonce, Payload { msg, aad: path })
                    .map_err(|_| SealError::Unauthentic)
            }
        }
    }
}

/// A named sealing key.
pub struct SealingKey {
    id: Vec<u8>,
    cipher: Cipher,
}

impl SealingKey {
    /// `id` names the key in every envelope it seals and must stay unique
    /// for as long as such envelopes exist. The caller wipes `secret`.
    pub fn new(id: &str, algorithm: Aead, secret: &[u8]) -> Result<Self, SealError> {
        if id.is_empty() || id.len() > usize::from(u8::MAX) {
            return Err(SealError::KeyId);
        }
        Ok(Self {
            id: id.as_bytes().to_vec(),
            cipher: Cipher::new(algorithm, secret)?,
        })
    }

    /// A key made from `secret`, which may have any length a cipher asks for and must be
    /// random. The same secret gives another key for every `purpose`.
    pub fn derived(id: &str, purpose: &str, secret: &[u8]) -> Result<Self, SealError> {
        if secret.len() < 16 {
            return Err(SealError::KeyLength);
        }
        let key = provider::hkdf_sha256(secret, DERIVED_KEY_SALT, &[purpose.as_bytes()])
            .map_err(|_| SealError::KeyLength)?;
        Self::new(id, Aead::XChaCha20Poly1305, &key)
    }
}

/// A key that travels, wrapped by somebody else, in every envelope it seals. Nonces are
/// random and long enough for one key to seal any number of values.
pub struct DataKey {
    wrapped: Vec<u8>,
    cipher: Cipher,
}

impl DataKey {
    /// `wrapped` is what the 32 bytes of `secret` are recovered from later.
    pub fn new(secret: &[u8], wrapped: Vec<u8>) -> Result<Self, SealError> {
        if u32::try_from(wrapped.len()).is_err() {
            return Err(SealError::TooLarge);
        }
        Ok(Self {
            wrapped,
            cipher: Cipher::new(Aead::XChaCha20Poly1305, secret)?,
        })
    }

    /// What the key is recovered from.
    #[must_use]
    pub fn wrapped(&self) -> &[u8] {
        &self.wrapped
    }

    pub fn seal(&self, path: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        let algorithm = self.cipher.algorithm().id().as_bytes();
        let len = 6 + algorithm.len() + self.wrapped.len() + 40 + plaintext.len();
        let mut envelope = Vec::with_capacity(len);
        envelope.push(WRAPPED_VERSION);
        envelope.push(u8::try_from(algorithm.len()).map_err(|_| SealError::Algorithm)?);
        envelope.extend_from_slice(algorithm);
        let len = u32::try_from(self.wrapped.len()).map_err(|_| SealError::TooLarge)?;
        envelope.extend_from_slice(&len.to_be_bytes());
        envelope.extend_from_slice(&self.wrapped);
        let payload = Payload {
            msg: plaintext,
            aad: path,
        };
        self.cipher.seal(payload, &mut envelope)?;
        Ok(envelope)
    }

    /// Opens an envelope that carries this key: see [`wrapped_key`].
    pub fn open(&self, path: &[u8], envelope: &[u8]) -> Result<Vec<u8>, SealError> {
        let envelope = Wrapped::parse(envelope)?;
        if envelope.algorithm != self.cipher.algorithm().id().as_bytes() {
            return Err(SealError::Algorithm);
        }
        if envelope.key != self.wrapped {
            return Err(SealError::UnknownKey);
        }
        self.cipher.open(envelope.body, path)
    }
}

/// The wrapped key an envelope of a [`DataKey`] carries.
pub fn wrapped_key(envelope: &[u8]) -> Result<&[u8], SealError> {
    Wrapped::parse(envelope).map(|envelope| envelope.key)
}

/// The id of the key an envelope of a [`Keyring`] was sealed with.
#[must_use]
pub fn key_id(envelope: &[u8]) -> Option<&str> {
    std::str::from_utf8(Envelope::parse(envelope).ok()?.key_id).ok()
}

struct Wrapped<'a> {
    algorithm: &'a [u8],
    key: &'a [u8],
    /// The nonce with what follows it.
    body: &'a [u8],
}

impl<'a> Wrapped<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, SealError> {
        let (version, rest) = bytes.split_first().ok_or(SealError::Malformed)?;
        if *version != WRAPPED_VERSION {
            return Err(SealError::Version);
        }
        let (algorithm, rest) = field(rest)?;
        let (len, rest) = rest.split_first_chunk::<4>().ok_or(SealError::Malformed)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| SealError::Malformed)?;
        let (key, body) = rest.split_at_checked(len).ok_or(SealError::Malformed)?;
        Ok(Self {
            algorithm,
            key,
            body,
        })
    }
}

/// Splits off what one length byte announces.
fn field(bytes: &[u8]) -> Result<(&[u8], &[u8]), SealError> {
    let (len, rest) = bytes.split_first().ok_or(SealError::Malformed)?;
    rest.split_at_checked(usize::from(*len))
        .ok_or(SealError::Malformed)
}

/// One active key that seals, and older keys that can still open.
pub struct Keyring {
    active: SealingKey,
    retired: Vec<SealingKey>,
}

struct Envelope<'a> {
    algorithm: &'a [u8],
    key_id: &'a [u8],
    body: &'a [u8],
}

impl<'a> Envelope<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, SealError> {
        let (version, rest) = bytes.split_first().ok_or(SealError::Malformed)?;
        if *version != VERSION {
            return Err(SealError::Version);
        }
        let (algorithm, rest) = field(rest)?;
        let (key_id, body) = field(rest)?;
        Ok(Self {
            algorithm,
            key_id,
            body,
        })
    }
}

impl Keyring {
    #[must_use]
    pub fn new(active: SealingKey) -> Self {
        Self {
            active,
            retired: Vec::new(),
        }
    }

    /// Adds a key that opens envelopes sealed while it was active.
    pub fn with_retired(mut self, key: SealingKey) -> Result<Self, SealError> {
        if self.keys().any(|k| k.id == key.id) {
            return Err(SealError::DuplicateKey);
        }
        self.retired.push(key);
        Ok(self)
    }

    fn keys(&self) -> impl Iterator<Item = &SealingKey> {
        std::iter::once(&self.active).chain(&self.retired)
    }

    pub fn seal(&self, path: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        let SealingKey { id, cipher } = &self.active;
        let algorithm = cipher.algorithm().id().as_bytes();
        let mut envelope =
            Vec::with_capacity(3 + algorithm.len() + id.len() + 40 + plaintext.len());
        envelope.push(VERSION);
        for field in [algorithm, id] {
            // Both lengths fit a byte: ids are short constants, key ids are checked on creation.
            envelope.push(u8::try_from(field.len()).map_err(|_| SealError::KeyId)?);
            envelope.extend_from_slice(field);
        }
        cipher.seal(
            Payload {
                msg: plaintext,
                aad: path,
            },
            &mut envelope,
        )?;
        Ok(envelope)
    }

    pub fn open(&self, path: &[u8], envelope: &[u8]) -> Result<Vec<u8>, SealError> {
        let envelope = Envelope::parse(envelope)?;
        let algorithm = std::str::from_utf8(envelope.algorithm)
            .ok()
            .and_then(|id| id.parse::<Aead>().ok())
            .ok_or(SealError::Algorithm)?;
        let key = self
            .keys()
            .find(|k| k.id == envelope.key_id && k.cipher.algorithm() == algorithm)
            .ok_or(SealError::UnknownKey)?;
        key.cipher.open(envelope.body, path)
    }

    /// Whether `envelope` should be sealed again: anything not sealed with
    /// the active key, its algorithm and the current format.
    #[must_use]
    pub fn needs_reseal(&self, envelope: &[u8]) -> bool {
        Envelope::parse(envelope).map_or(true, |e| {
            e.key_id != self.active.id
                || e.algorithm != self.active.cipher.algorithm().id().as_bytes()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: &str, fill: u8) -> SealingKey {
        SealingKey::new(id, Aead::XChaCha20Poly1305, &[fill; 32]).unwrap()
    }

    #[test]
    fn round_trip() {
        let ring = Keyring::new(key("k1", 1));
        for plaintext in [&b""[..], b"hunter2", &[7u8; 20_000]] {
            let envelope = ring.seal(b"/secrets/ns/a", plaintext).unwrap();
            assert_eq!(ring.open(b"/secrets/ns/a", &envelope).unwrap(), plaintext);
            assert!(!ring.needs_reseal(&envelope));
        }
    }

    #[test]
    fn envelope_layout_is_stable() {
        let ring = Keyring::new(key("k1", 1));
        let envelope = ring.seal(b"p", b"hello").unwrap();
        let header = b"\x01\x12xchacha20-poly1305\x02k1";
        assert_eq!(&envelope[..header.len()], header);
        assert_eq!(envelope.len(), header.len() + 24 + 5 + 16);

        // An envelope sealed earlier with key bytes 1..=32 and a fixed nonce.
        let secret: Vec<u8> = (1..=32).collect();
        let ring = Keyring::new(SealingKey::new("k1", Aead::XChaCha20Poly1305, &secret).unwrap());
        let cipher = XChaCha20Poly1305::new_from_slice(&secret).unwrap();
        let nonce = XNonce::from([9u8; 24]);
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: b"hello",
                    aad: b"p",
                },
            )
            .unwrap();
        let fixed = [&header[..], &[9u8; 24], &sealed].concat();
        assert_eq!(ring.open(b"p", &fixed).unwrap(), b"hello");
    }

    #[test]
    fn nonces_differ() {
        let ring = Keyring::new(key("k1", 1));
        assert_ne!(
            ring.seal(b"p", b"same").unwrap(),
            ring.seal(b"p", b"same").unwrap()
        );
    }

    #[test]
    fn tampering_is_detected() {
        let ring = Keyring::new(key("k1", 1));
        let envelope = ring.seal(b"/secrets/a", b"hunter2").unwrap();
        assert_eq!(
            ring.open(b"/secrets/b", &envelope),
            Err(SealError::Unauthentic)
        );
        let header = 3 + "xchacha20-poly1305".len() + 2;
        for position in header..envelope.len() {
            let mut bad = envelope.clone();
            bad[position] ^= 1;
            assert_eq!(ring.open(b"/secrets/a", &bad), Err(SealError::Unauthentic));
        }
        for len in 0..envelope.len() {
            assert!(ring.open(b"/secrets/a", &envelope[..len]).is_err());
        }
    }

    #[test]
    fn malformed_headers_are_typed() {
        let ring = Keyring::new(key("k1", 1));
        let mut envelope = ring.seal(b"p", b"x").unwrap();
        assert_eq!(ring.open(b"p", &[]), Err(SealError::Malformed));
        assert_eq!(ring.open(b"p", b"\x01\x05abc"), Err(SealError::Malformed));
        envelope[0] = 2;
        assert_eq!(ring.open(b"p", &envelope), Err(SealError::Version));
        assert!(ring.needs_reseal(&envelope));
        envelope[0] = 1;
        envelope[2] = b'X';
        assert_eq!(ring.open(b"p", &envelope), Err(SealError::Algorithm));
        assert!(ring.needs_reseal(&envelope));
    }

    #[test]
    fn rotation_opens_old_envelopes_and_flags_them() {
        let old = Keyring::new(key("2026", 1)).seal(b"p", b"value").unwrap();

        let rotated = Keyring::new(key("2027", 2))
            .with_retired(key("2026", 1))
            .unwrap();
        assert_eq!(rotated.open(b"p", &old).unwrap(), b"value");
        assert!(rotated.needs_reseal(&old));
        let fresh = rotated.seal(b"p", b"value").unwrap();
        assert!(!rotated.needs_reseal(&fresh));

        // Once the old key is dropped, only resealed values open.
        let dropped = Keyring::new(key("2027", 2));
        assert_eq!(dropped.open(b"p", &old), Err(SealError::UnknownKey));
        assert_eq!(dropped.open(b"p", &fresh).unwrap(), b"value");
        // The same id with other key material does not open it either.
        let wrong = Keyring::new(key("2027", 3));
        assert_eq!(wrong.open(b"p", &fresh), Err(SealError::Unauthentic));
    }

    #[test]
    fn a_derived_key_depends_on_secret_and_purpose() {
        let derived = |purpose: &str, secret: &[u8]| {
            Keyring::new(SealingKey::derived("k", purpose, secret).unwrap())
        };
        let envelope = derived("aesgcm", &[1; 16]).seal(b"p", b"value").unwrap();
        let open = |ring: Keyring| ring.open(b"p", &envelope);
        assert_eq!(open(derived("aesgcm", &[1; 16])).unwrap(), b"value");
        for other in [
            derived("aescbc", &[1; 16]),
            derived("aesgcm", &[2; 16]),
            derived("aesgcm", &[1; 24]),
        ] {
            assert_eq!(open(other), Err(SealError::Unauthentic));
        }
        let short = SealingKey::derived("k", "aesgcm", &[1; 15]).err();
        assert_eq!(short, Some(SealError::KeyLength));
    }

    #[test]
    fn a_data_key_travels_wrapped() {
        let key = DataKey::new(&[3; 32], b"wrapped by the service".to_vec()).unwrap();
        let envelope = key.seal(b"/secrets/a", b"hunter2").unwrap();
        assert_eq!(Sealed::of(&envelope), Some(Sealed::Wrapped));
        assert_eq!(wrapped_key(&envelope).unwrap(), b"wrapped by the service");
        assert_eq!(key.open(b"/secrets/a", &envelope).unwrap(), b"hunter2");
        assert_eq!(
            key.open(b"/secrets/b", &envelope),
            Err(SealError::Unauthentic)
        );
        let wrong = DataKey::new(&[4; 32], b"wrapped by the service".to_vec()).unwrap();
        assert_eq!(
            wrong.open(b"/secrets/a", &envelope),
            Err(SealError::Unauthentic)
        );
        let other = DataKey::new(&[3; 32], b"another".to_vec()).unwrap();
        assert_eq!(
            other.open(b"/secrets/a", &envelope),
            Err(SealError::UnknownKey)
        );
        for len in 0..envelope.len() {
            assert!(key.open(b"/secrets/a", &envelope[..len]).is_err());
        }
        assert!(DataKey::new(&[3; 31], Vec::new()).is_err());
    }

    #[test]
    fn values_in_the_clear_are_told_apart() {
        let named = Keyring::new(key("k1", 1)).seal(b"p", b"x").unwrap();
        assert_eq!(Sealed::of(&named), Some(Sealed::Named));
        assert_eq!(wrapped_key(&named), Err(SealError::Version));
        assert_eq!(key_id(&named), Some("k1"));
        assert_eq!(key_id(b"{}"), None);
        for clear in [&b""[..], b"{}", b"k8s\0", b"7"] {
            assert_eq!(Sealed::of(clear), None);
        }
    }

    #[test]
    fn keys_are_validated() {
        let new = |id: &str, len| SealingKey::new(id, Aead::XChaCha20Poly1305, &vec![0; len]).err();
        assert_eq!(new("", 32), Some(SealError::KeyId));
        assert_eq!(new(&"k".repeat(256), 32), Some(SealError::KeyId));
        assert_eq!(new("k", 31), Some(SealError::KeyLength));
        assert_eq!(new("k", 32), None);
        let duplicate = Keyring::new(key("a", 1)).with_retired(key("a", 2)).err();
        assert_eq!(duplicate, Some(SealError::DuplicateKey));
    }
}
