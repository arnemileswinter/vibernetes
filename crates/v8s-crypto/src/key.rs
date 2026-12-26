//! Asymmetric keys: generation, signing, and verification over key sets.
//!
//! A key always travels with its [`KeyType`]; a signature with its
//! [`SignatureAlgorithm`]. Signatures use the JOSE encodings (RFC 7518):
//! fixed-width `r || s` for ECDSA, raw for Ed25519, PKCS#1 v1.5 for RSA.
//! Keys and signatures are byte strings of whatever length the algorithm
//! produces; nothing here assumes a size.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::alg::{KeyType, SignatureAlgorithm};
use crate::der::{self, Reader};
use crate::provider::{self, Signer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("not a PEM private key, as PKCS#8, PKCS#1 (RSA) or SEC1 (EC)")]
    NotPem,
    #[error("malformed key encoding")]
    Malformed,
    #[error("key algorithm is not supported")]
    UnsupportedAlgorithm,
    #[error("keys of type {0} cannot be used yet")]
    Unsupported(KeyType),
    #[error("key rejected")]
    Rejected,
    #[error("signing failed")]
    Sign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("unknown signature algorithm")]
    UnknownAlgorithm,
    #[error("no key in the set verifies the signature")]
    NoMatchingKey,
}

/// A private key with the algorithm it belongs to.
pub struct PrivateKey {
    signer: Signer,
    pkcs8: PrivatePkcs8KeyDer<'static>,
    public: PublicKey,
}

impl PrivateKey {
    pub fn generate(key_type: KeyType) -> Result<Self, KeyError> {
        let pkcs8 = provider::generate(key_type).map_err(|_| KeyError::Unsupported(key_type))?;
        Self::from_pkcs8(&pkcs8)
    }

    /// Loads a PKCS#8 key; its type is read from the encoding.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, KeyError> {
        let (algorithm, _) = der::parse_pkcs8(der).map_err(|_| KeyError::Malformed)?;
        let key_type = key_type_of(algorithm)?;
        let (signer, bits) = provider::load(key_type, der).map_err(|_| KeyError::Rejected)?;
        Ok(Self {
            signer,
            pkcs8: PrivatePkcs8KeyDer::from(der.to_vec()),
            public: PublicKey::from_parts(key_type, algorithm, &bits),
        })
    }

    /// Loads the first private key of a PEM document, in any of the encodings that
    /// Kubernetes' own tools and OpenSSL write.
    pub fn from_pem(pem: &[u8]) -> Result<Self, KeyError> {
        let der = PrivateKeyDer::from_pem_slice(pem).map_err(|_| KeyError::NotPem)?;
        Self::from_der(&der)
    }

    /// Loads all private keys of a PEM document, as [`PrivateKey::from_pem`] does the first.
    pub fn all_from_pem(pem: &[u8]) -> Result<Vec<Self>, KeyError> {
        PrivateKeyDer::pem_slice_iter(pem)
            .map(|der| Self::from_der(&der.map_err(|_| KeyError::NotPem)?))
            .collect()
    }

    fn from_der(der: &PrivateKeyDer<'_>) -> Result<Self, KeyError> {
        Self::from_pkcs8(&provider::to_pkcs8(der).map_err(|_| KeyError::Rejected)?)
    }

    pub fn key_type(&self) -> KeyType {
        self.public.key_type
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The PKCS#8 encoding, for owner-only persistence.
    pub fn pkcs8(&self) -> &PrivatePkcs8KeyDer<'static> {
        &self.pkcs8
    }

    /// Signs with the key type's algorithm, see [`KeyType::signature_algorithm`].
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.signer.sign(message).map_err(|_| KeyError::Sign)
    }
}

/// A public key with its type, as a DER `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    key_type: KeyType,
    spki: Vec<u8>,
    /// Offset of the key bits inside `spki`.
    bits_at: usize,
}

/// The parameters of a public key as a JSON Web Key carries them (RFC 7517/7518/8037).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Jwk<'a> {
    /// `kty: "EC"`
    Ec {
        crv: &'static str,
        x: &'a [u8],
        y: &'a [u8],
    },
    /// `kty: "OKP"`
    Okp { crv: &'static str, x: &'a [u8] },
    /// `kty: "RSA"`
    Rsa { n: &'a [u8], e: &'a [u8] },
}

/// `AlgorithmIdentifier` bodies of the key types, as they appear in
/// `SubjectPublicKeyInfo` and PKCS#8.
const ALGORITHMS: &[(KeyType, &[u8])] = &[
    (
        KeyType::EcdsaP384,
        &[
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
            0x00, 0x22,
        ],
    ),
    (
        KeyType::EcdsaP256,
        &[
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
            0xce, 0x3d, 0x03, 0x01, 0x07,
        ],
    ),
    (KeyType::Ed25519, &[0x06, 0x03, 0x2b, 0x65, 0x70]),
    (
        KeyType::Rsa2048,
        &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
        ],
    ),
    (
        KeyType::MlDsa65,
        &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ],
    ),
    (
        KeyType::MlDsa87,
        &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        ],
    ),
];

fn key_type_of(algorithm: &[u8]) -> Result<KeyType, KeyError> {
    ALGORITHMS
        .iter()
        .find(|(_, der)| *der == algorithm)
        .map(|(key_type, _)| *key_type)
        .ok_or(KeyError::UnsupportedAlgorithm)
}

impl PublicKey {
    fn from_parts(key_type: KeyType, algorithm: &[u8], bits: &[u8]) -> Self {
        let mut body = der::encode(der::SEQUENCE, algorithm);
        let mut bit_string = Vec::with_capacity(bits.len() + 1);
        bit_string.push(0);
        bit_string.extend_from_slice(bits);
        body.extend(der::encode(der::BIT_STRING, &bit_string));
        let spki = der::encode(der::SEQUENCE, &body);
        Self {
            key_type,
            bits_at: spki.len() - bits.len(),
            spki,
        }
    }

    /// Reads a DER `SubjectPublicKeyInfo`.
    pub fn from_spki(spki: &[u8]) -> Result<Self, KeyError> {
        let (algorithm, bits) = der::parse_spki_der(spki).map_err(|_| KeyError::Malformed)?;
        let key_type = key_type_of(algorithm)?;
        let well_formed = match key_type {
            KeyType::EcdsaP384 => bits.len() == 97 && bits[0] == 4,
            KeyType::EcdsaP256 => bits.len() == 65 && bits[0] == 4,
            KeyType::Ed25519 => bits.len() == 32,
            KeyType::Rsa2048 => rsa_parameters(bits).is_some(),
            KeyType::MlDsa65 | KeyType::MlDsa87 => return Err(KeyError::Unsupported(key_type)),
        };
        if !well_formed {
            return Err(KeyError::Malformed);
        }
        Ok(Self::from_parts(key_type, algorithm, bits))
    }

    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// The content of the `subjectPublicKey` bit string.
    pub(crate) fn bits(&self) -> &[u8] {
        &self.spki[self.bits_at..]
    }

    /// A stable identifier of the key: the unpadded URL-safe base64 of the
    /// SHA-256 of its `SubjectPublicKeyInfo`. Used as JWT `kid`.
    pub fn id(&self) -> String {
        URL_SAFE_NO_PAD.encode(provider::sha256(&self.spki))
    }

    /// The SHA-384 of the `SubjectPublicKeyInfo`; what [`crate::cert::key_pin`]
    /// says of a certificate for this key.
    #[must_use]
    pub fn pin(&self) -> [u8; 48] {
        provider::sha384(&self.spki)
    }

    /// The JSON Web Key parameters; `None` for key types JOSE does not define here.
    pub fn jwk(&self) -> Option<Jwk<'_>> {
        let bits = self.bits();
        // An uncompressed point is `04 || x || y`.
        let ec = |crv| {
            let (x, y) = bits.get(1..)?.split_at_checked(bits.len() / 2)?;
            Some(Jwk::Ec { crv, x, y })
        };
        match self.key_type {
            KeyType::EcdsaP384 => ec("P-384"),
            KeyType::EcdsaP256 => ec("P-256"),
            KeyType::Ed25519 => Some(Jwk::Okp {
                crv: "Ed25519",
                x: bits,
            }),
            KeyType::Rsa2048 => rsa_parameters(bits).map(|(n, e)| Jwk::Rsa { n, e }),
            KeyType::MlDsa65 | KeyType::MlDsa87 => None,
        }
    }

    /// Verifies `signature` over `message` made with this key's algorithm.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        provider::verify(self.key_type, self.bits(), message, signature)
    }
}

/// Modulus and exponent of a DER `RSAPublicKey`, without leading zero octets.
pub(crate) fn rsa_parameters(bits: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut outer = Reader::new(bits);
    let mut key = Reader::new(outer.expect(der::SEQUENCE).ok()?);
    let unsigned = |int: &'_ [u8]| -> usize { usize::from(int.first() == Some(&0)) };
    let n = key.expect(der::INTEGER).ok()?;
    let e = key.expect(der::INTEGER).ok()?;
    let (n, e) = (&n[unsigned(n)..], &e[unsigned(e)..]);
    (outer.is_empty() && key.is_empty() && !n.is_empty() && !e.is_empty()).then_some((n, e))
}

/// The public keys accepted for one purpose. Rotation adds the new key
/// before it signs and removes the old one after its signatures have expired.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySet {
    keys: Vec<PublicKey>,
}

impl KeySet {
    pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Self {
        let mut set = Self::default();
        for key in keys {
            if !set.keys.contains(&key) {
                set.keys.push(key);
            }
        }
        set
    }

    pub fn iter(&self) -> impl Iterator<Item = &PublicKey> {
        self.keys.iter()
    }

    /// The signature algorithms of the keys in the set, without duplicates.
    pub fn algorithms(&self) -> Vec<SignatureAlgorithm> {
        let mut algorithms = Vec::new();
        for key in &self.keys {
            let algorithm = key.key_type.signature_algorithm();
            if !algorithms.contains(&algorithm) {
                algorithms.push(algorithm);
            }
        }
        algorithms
    }

    /// Finds the key that made `signature` over `message`.
    ///
    /// `algorithm` is the identifier the signature came with; only keys of
    /// that algorithm are tried, so a signature can never be reinterpreted
    /// under another one. With a `key_id` only keys with that
    /// [`PublicKey::id`] are tried.
    pub fn verify(
        &self,
        algorithm: &str,
        key_id: Option<&str>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<&PublicKey, VerifyError> {
        let algorithm: SignatureAlgorithm = algorithm
            .parse()
            .map_err(|_| VerifyError::UnknownAlgorithm)?;
        self.keys
            .iter()
            .filter(|key| key.key_type.signature_algorithm() == algorithm)
            .filter(|key| key_id.is_none_or(|id| key.id() == id))
            .find(|key| key.verify(message, signature))
            .ok_or(VerifyError::NoMatchingKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENERATED: [KeyType; 3] = [KeyType::EcdsaP384, KeyType::EcdsaP256, KeyType::Ed25519];

    #[test]
    fn generated_keys_sign_and_verify() {
        for key_type in GENERATED {
            let key = PrivateKey::generate(key_type).unwrap();
            assert_eq!(key.key_type(), key_type);
            let signature = key.sign(b"message").unwrap();
            assert!(key.public_key().verify(b"message", &signature));
            assert!(!key.public_key().verify(b"other", &signature));

            let reloaded = PrivateKey::from_pkcs8(key.pkcs8().secret_pkcs8_der()).unwrap();
            assert_eq!(reloaded.key_type(), key_type);
            assert_eq!(reloaded.public_key(), key.public_key());
            let parsed = PublicKey::from_spki(key.public_key().spki()).unwrap();
            assert_eq!(&parsed, key.public_key());
            assert_eq!(parsed.id(), key.public_key().id());
            assert_eq!(parsed.id().len(), 43);
        }
    }

    #[test]
    fn rsa_keys_generate_sign_and_publish_their_parameters() {
        let key = PrivateKey::generate(KeyType::Rsa2048).unwrap();
        let signature = key.sign(b"message").unwrap();
        assert_eq!(signature.len(), 256);
        assert!(key.public_key().verify(b"message", &signature));
        assert!(!key.public_key().verify(b"other", &signature));
        let Some(Jwk::Rsa { n, e }) = key.public_key().jwk() else {
            panic!("not RSA")
        };
        assert_eq!((n.len(), e), (256, &[1u8, 0, 1][..]));
        assert_eq!(
            PublicKey::from_spki(key.public_key().spki()).unwrap(),
            *key.public_key()
        );
    }

    #[test]
    fn reserved_key_types_are_named_but_unusable() {
        for key_type in [KeyType::MlDsa65, KeyType::MlDsa87] {
            assert_eq!(
                PrivateKey::generate(key_type).err(),
                Some(KeyError::Unsupported(key_type))
            );
            let (_, algorithm) = ALGORITHMS.iter().find(|(k, _)| *k == key_type).unwrap();
            // An ML-DSA public key is about two kilobytes; nothing rejects it for its size.
            let spki = PublicKey::from_parts(key_type, algorithm, &[0u8; 1952]);
            assert_eq!(
                PublicKey::from_spki(spki.spki()).err(),
                Some(KeyError::Unsupported(key_type))
            );
            assert!(!spki.verify(b"m", &[0u8; 3309]));
            assert_eq!(spki.jwk(), None);
        }
        assert_eq!(ALGORITHMS.len(), KeyType::ALL.len());
    }

    #[test]
    fn jose_encodings() {
        let p384 = PrivateKey::generate(KeyType::EcdsaP384).unwrap();
        assert_eq!(p384.sign(b"m").unwrap().len(), 96);
        let Some(Jwk::Ec { crv, x, y }) = p384.public_key().jwk() else {
            panic!("not EC")
        };
        assert_eq!((crv, x.len(), y.len()), ("P-384", 48, 48));

        let p256 = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        assert_eq!(p256.sign(b"m").unwrap().len(), 64);
        let Some(Jwk::Ec { crv, x, y }) = p256.public_key().jwk() else {
            panic!("not EC")
        };
        assert_eq!((crv, x.len(), y.len()), ("P-256", 32, 32));

        let ed = PrivateKey::generate(KeyType::Ed25519).unwrap();
        assert_eq!(ed.sign(b"m").unwrap().len(), 64);
        assert!(
            matches!(ed.public_key().jwk(), Some(Jwk::Okp { crv: "Ed25519", x }) if x.len() == 32)
        );
    }

    fn pem(label: &str, der: &[u8]) -> String {
        let text = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<_> = text.as_bytes().chunks(64).map(str::from_utf8).collect();
        let lines: Vec<_> = lines.into_iter().map(Result::unwrap).collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn keys_are_read_in_each_encoding() {
        let key = |key_type| PrivateKey::generate(key_type).unwrap();
        let (rsa, p256, p384) = (
            key(KeyType::Rsa2048),
            key(KeyType::EcdsaP256),
            key(KeyType::EcdsaP384),
        );
        let same = |text: &str, key: &PrivateKey| {
            let read = PrivateKey::from_pem(text.as_bytes()).unwrap();
            assert_eq!(read.public_key(), key.public_key());
            let signature = read.sign(b"message").unwrap();
            assert!(key.public_key().verify(b"message", &signature));
        };
        let mut all = String::new();
        for (key, label) in [
            (&rsa, "RSA PRIVATE KEY"),
            (&p256, "EC PRIVATE KEY"),
            (&p384, "EC PRIVATE KEY"),
        ] {
            let pkcs8 = key.pkcs8().secret_pkcs8_der();
            same(&pem("PRIVATE KEY", pkcs8), key);
            // PKCS#8 wraps what the older encodings hold.
            let (algorithm, inner) = der::parse_pkcs8(pkcs8).unwrap();
            same(&pem(label, inner), key);
            all += &pem(label, inner);
            if label == "EC PRIVATE KEY" {
                // As OpenSSL writes it: after its parameters, and with the curve inside.
                let mut fields = Reader::new(inner);
                let body = fields.expect(der::SEQUENCE).unwrap();
                let (_, curve) = algorithm.split_at(9);
                let scalar_ends = 3 + 2 + usize::from(body[4]);
                let (scalar, public) = body.split_at(scalar_ends);
                // With neither the curve nor the public key.
                same(&pem(label, &der::encode(der::SEQUENCE, scalar)), key);
                let named = [scalar, &der::encode(0xa0, curve), public].concat();
                let named = pem(label, &der::encode(der::SEQUENCE, &named));
                same(&(pem("EC PARAMETERS", curve) + &named), key);
            }
        }
        let read = PrivateKey::all_from_pem(all.as_bytes()).unwrap();
        let types: Vec<_> = read.iter().map(PrivateKey::key_type).collect();
        assert_eq!(
            types,
            [KeyType::Rsa2048, KeyType::EcdsaP256, KeyType::EcdsaP384]
        );
    }

    #[test]
    fn what_is_no_usable_key_in_pem_is_refused() {
        let refused = |text: &str| PrivateKey::from_pem(text.as_bytes()).err();
        assert_eq!(refused(""), Some(KeyError::NotPem));
        assert_eq!(refused(&pem("CERTIFICATE", b"x")), Some(KeyError::NotPem));
        let encrypted = pem("ENCRYPTED PRIVATE KEY", b"x");
        assert_eq!(refused(&encrypted), Some(KeyError::NotPem));
        for label in ["RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            assert_eq!(refused(&pem(label, b"x")), Some(KeyError::Rejected));
        }
        assert!(PrivateKey::all_from_pem(b"").unwrap().is_empty());
    }

    #[test]
    fn malformed_keys_are_rejected() {
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let pkcs8 = key.pkcs8().secret_pkcs8_der();
        assert_eq!(
            PrivateKey::from_pkcs8(&pkcs8[1..]).err(),
            Some(KeyError::Malformed)
        );
        let (_, p256) = ALGORITHMS[1];
        let mut wrong_curve = pkcs8.to_vec();
        let at = wrong_curve
            .windows(p256.len())
            .position(|w| w == p256)
            .unwrap();
        wrong_curve[at + p256.len() - 1] ^= 0x40;
        assert_eq!(
            PrivateKey::from_pkcs8(&wrong_curve).err(),
            Some(KeyError::UnsupportedAlgorithm)
        );
        // The embedded public key no longer belongs to the private key.
        let mut inconsistent = pkcs8.to_vec();
        let last = inconsistent.len() - 1;
        inconsistent[last] ^= 1;
        assert_eq!(
            PrivateKey::from_pkcs8(&inconsistent).err(),
            Some(KeyError::Rejected)
        );

        let spki = key.public_key().spki();
        assert_eq!(
            PublicKey::from_spki(&spki[..spki.len() - 1]).err(),
            Some(KeyError::Malformed)
        );
        let mut compressed = spki.to_vec();
        let at = compressed.len() - 65;
        compressed[at] = 2;
        assert_eq!(
            PublicKey::from_spki(&compressed).err(),
            Some(KeyError::Malformed)
        );
    }

    #[test]
    fn key_set_verifies_across_rotation_and_never_across_algorithms() {
        let old = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let new = PrivateKey::generate(KeyType::EcdsaP384).unwrap();
        let peer = PrivateKey::generate(KeyType::EcdsaP384).unwrap();
        let set = KeySet::new([
            new.public_key().clone(),
            old.public_key().clone(),
            peer.public_key().clone(),
            old.public_key().clone(),
        ]);
        assert_eq!(set.iter().count(), 3);
        assert_eq!(
            set.algorithms(),
            [SignatureAlgorithm::Es384, SignatureAlgorithm::Es256]
        );

        let by_old = old.sign(b"token").unwrap();
        let by_new = new.sign(b"token").unwrap();
        let by_peer = peer.sign(b"token").unwrap();
        assert_eq!(
            set.verify("ES256", None, b"token", &by_old),
            Ok(old.public_key())
        );
        assert_eq!(
            set.verify("ES384", None, b"token", &by_new),
            Ok(new.public_key())
        );
        assert_eq!(
            set.verify("ES384", None, b"token", &by_peer),
            Ok(peer.public_key())
        );
        let new_id = new.public_key().id();
        assert_eq!(
            set.verify("ES384", Some(&new_id), b"token", &by_new),
            Ok(new.public_key())
        );
        // A key id that names another key does not let the signature pass.
        assert_eq!(
            set.verify("ES384", Some(&new_id), b"token", &by_peer),
            Err(VerifyError::NoMatchingKey)
        );
        assert_eq!(
            set.verify("ES384", Some("gone"), b"token", &by_new),
            Err(VerifyError::NoMatchingKey)
        );

        assert_eq!(
            set.verify("ES384", None, b"token", &by_old),
            Err(VerifyError::NoMatchingKey)
        );
        assert_eq!(
            set.verify("ES256", None, b"token", &by_new),
            Err(VerifyError::NoMatchingKey)
        );
        assert_eq!(
            set.verify("ES256", None, b"other", &by_old),
            Err(VerifyError::NoMatchingKey)
        );
        assert_eq!(
            set.verify("ML-DSA-65", None, b"token", &by_new),
            Err(VerifyError::NoMatchingKey)
        );
        assert_eq!(
            set.verify("none", None, b"token", &[]),
            Err(VerifyError::UnknownAlgorithm)
        );
        assert_eq!(
            set.verify("HS256", None, b"token", &by_old),
            Err(VerifyError::UnknownAlgorithm)
        );
        let empty = KeySet::default();
        assert_eq!(
            empty.verify("ES256", None, b"token", &by_old),
            Err(VerifyError::NoMatchingKey)
        );
    }
}
