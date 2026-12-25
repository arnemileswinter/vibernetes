//! The key a workload asks a signer to certify, and the proof that the workload holds it.

use rustls_pki_types::CertificateDer;

use crate::alg::RequestKeyType;
use crate::der;
use crate::provider;

/// Why a public key is not one a workload may ask a certificate for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyRefusal {
    #[error("not a DER SubjectPublicKeyInfo")]
    Malformed,
    #[error("unknown public key type")]
    UnknownType,
    #[error("an elliptic curve other than P-256, P-384 and P-521")]
    Curve,
    #[error("an RSA key with a {0}-bit modulus")]
    RsaModulus(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StubRequestError {
    #[error("malformed certificate request")]
    Malformed,
    #[error(transparent)]
    Key(#[from] KeyRefusal),
    #[error("certificate request is not signed by its own key")]
    BadSignature,
}

const ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
const RSA: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];
const ML_DSA: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

fn key_type(algorithm: &[u8], bits: &[u8]) -> Result<RequestKeyType, KeyRefusal> {
    if algorithm == ED25519 {
        return Ok(RequestKeyType::Ed25519);
    }
    if let Some(curve) = algorithm.strip_prefix(EC_PUBLIC_KEY) {
        return if curve == P256 {
            Ok(RequestKeyType::EcdsaP256)
        } else if curve == P384 {
            Ok(RequestKeyType::EcdsaP384)
        } else if curve == P521 {
            Ok(RequestKeyType::EcdsaP521)
        } else {
            Err(KeyRefusal::Curve)
        };
    }
    if algorithm == RSA {
        let (modulus, _) = crate::key::rsa_parameters(bits).ok_or(KeyRefusal::Malformed)?;
        return match modulus.len() * 8 {
            3072 => Ok(RequestKeyType::Rsa3072),
            4096 => Ok(RequestKeyType::Rsa4096),
            other => Err(KeyRefusal::RsaModulus(other)),
        };
    }
    match algorithm.strip_prefix(ML_DSA) {
        Some([0x11]) => Ok(RequestKeyType::MlDsa44),
        Some([0x12]) => Ok(RequestKeyType::MlDsa65),
        Some([0x13]) => Ok(RequestKeyType::MlDsa87),
        _ => Err(KeyRefusal::UnknownType),
    }
}

/// A public key of a kind a workload may ask a certificate for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedKey {
    key_type: RequestKeyType,
    spki: Vec<u8>,
}

impl RequestedKey {
    /// Reads a DER `SubjectPublicKeyInfo`.
    pub fn from_spki(spki: &[u8]) -> Result<Self, KeyRefusal> {
        let (algorithm, bits) = der::parse_spki_der(spki).map_err(|_| KeyRefusal::Malformed)?;
        Ok(Self {
            key_type: key_type(algorithm, bits)?,
            spki: spki.to_vec(),
        })
    }

    /// Reads the key of a DER certification request and verifies that its holder signed
    /// the request. What the request asks for is not looked at.
    pub fn from_stub_request(request: &[u8]) -> Result<Self, StubRequestError> {
        let fields = der::parse_request(request).map_err(|_| StubRequestError::Malformed)?;
        let key = Self::from_spki(fields.spki).map_err(|refusal| match refusal {
            KeyRefusal::Malformed => StubRequestError::Malformed,
            other => StubRequestError::Key(other),
        })?;
        let signed = provider::verify_request(
            key.key_type,
            &key.spki,
            fields.signature_algorithm,
            fields.info,
            fields.signature,
        );
        if signed {
            Ok(key)
        } else {
            Err(StubRequestError::BadSignature)
        }
    }

    #[must_use]
    pub fn key_type(&self) -> RequestKeyType {
        self.key_type
    }

    /// Whether `proof` is this key's bare signature of `message`: Ed25519 as it is,
    /// ECDSA in ASN.1 form and RSA-PSS each over SHA-256. ML-DSA keys prove possession
    /// only by a certification request.
    #[must_use]
    pub fn signed(&self, message: &[u8], proof: &[u8]) -> bool {
        provider::verify_possession(self.key_type, &self.spki, message, proof)
    }

    /// Whether the certificate certifies exactly this key.
    #[must_use]
    pub fn certified_by(&self, certificate: &CertificateDer<'_>) -> bool {
        der::parse_certificate(certificate).is_ok_and(|fields| fields.spki == self.spki)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csr::generate;

    #[test]
    fn every_request_key_type_proves_possession_by_its_stub_request() {
        for key_type in RequestKeyType::ALL {
            let generated = generate(*key_type).unwrap();
            let key = RequestedKey::from_stub_request(&generated.request).unwrap();
            assert_eq!(key.key_type(), *key_type);

            let mut forged = generated.request.clone();
            let last = forged.len() - 1;
            forged[last] ^= 1;
            assert_eq!(
                RequestedKey::from_stub_request(&forged),
                Err(StubRequestError::BadSignature),
                "{key_type}"
            );
        }
    }

    #[test]
    fn a_request_signed_by_another_key_is_refused() {
        let first = generate(RequestKeyType::Ed25519).unwrap().request;
        let second = generate(RequestKeyType::Ed25519).unwrap().request;
        // The signature is the last 64 octets of an Ed25519 request.
        let cut = first.len() - 64;
        let spliced = [&first[..cut], &second[cut..]].concat();
        assert_eq!(
            RequestedKey::from_stub_request(&spliced),
            Err(StubRequestError::BadSignature)
        );
        assert_eq!(
            RequestedKey::from_stub_request(b"junk"),
            Err(StubRequestError::Malformed)
        );
    }

    #[test]
    fn keys_outside_the_allowed_kinds_are_named() {
        use crate::alg::KeyType;
        use crate::key::PrivateKey;

        let small = PrivateKey::generate(KeyType::Rsa2048).unwrap();
        assert_eq!(
            RequestedKey::from_spki(small.public_key().spki()),
            Err(KeyRefusal::RsaModulus(2048))
        );
        let p256 = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let key = RequestedKey::from_spki(p256.public_key().spki()).unwrap();
        assert_eq!(key.key_type(), RequestKeyType::EcdsaP256);
        assert_eq!(RequestedKey::from_spki(b"junk"), Err(KeyRefusal::Malformed));
        // X25519 is a key, but not one that signs.
        let x25519 = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00, 1, 2, 3, 4, 5,
            6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
            29, 30, 31, 32,
        ];
        assert_eq!(
            RequestedKey::from_spki(&x25519),
            Err(KeyRefusal::UnknownType)
        );
    }

    #[test]
    fn a_bare_signature_proves_possession() {
        use crate::alg::KeyType;
        use crate::key::PrivateKey;

        let private = PrivateKey::generate(KeyType::Ed25519).unwrap();
        let key = RequestedKey::from_spki(private.public_key().spki()).unwrap();
        let proof = private.sign(b"pod-uid").unwrap();
        assert!(key.signed(b"pod-uid", &proof));
        assert!(!key.signed(b"other-uid", &proof));
        assert!(!key.signed(b"pod-uid", b""));

        let ml_dsa = generate(RequestKeyType::MlDsa44).unwrap();
        let key = RequestedKey::from_stub_request(&ml_dsa.request).unwrap();
        assert!(!key.signed(b"pod-uid", b"anything"));
    }
}
