//! Proof that the requester of a certificate holds the key it asks for: a PKCS#10
//! certification request (RFC 2986) that names no subject and asks for nothing, signed
//! with a key generated for the purpose.

mod possession;
mod request;

pub use self::possession::{KeyRefusal, RequestedKey, StubRequestError};
pub use self::request::{
    CertificateRequest, CsrError, ExtendedKeyUsage, KeyUsage, RequestSubject, create,
};

use crate::alg::RequestKeyType;
use crate::der::{self, BIT_STRING, SEQUENCE};
use crate::provider;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("generating a {0} key failed")]
pub struct RequestError(RequestKeyType);

/// A new private key and the empty certification request it signed.
pub struct KeyAndRequest {
    /// The private key in PKCS#8.
    pub pkcs8: Vec<u8>,
    /// The certification request in DER.
    pub request: Vec<u8>,
}

// version 0, an empty subject; then the public key follows.
const INFO_HEAD: &[u8] = &[0x02, 0x01, 0x00, 0x30, 0x00];
// No attributes.
const INFO_TAIL: &[u8] = &[0xa0, 0x00];

/// The `AlgorithmIdentifier` of the signature a key of `key_type` puts on a request.
const fn signature_algorithm(key_type: RequestKeyType) -> &'static [u8] {
    match key_type {
        RequestKeyType::Ed25519 => &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70],
        RequestKeyType::EcdsaP256 => &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ],
        RequestKeyType::EcdsaP384 => &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
        ],
        RequestKeyType::EcdsaP521 => &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04,
        ],
        RequestKeyType::Rsa3072 | RequestKeyType::Rsa4096 => &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
            0x00,
        ],
        RequestKeyType::MlDsa44 => &[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
        ],
        RequestKeyType::MlDsa65 => &[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ],
        RequestKeyType::MlDsa87 => &[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        ],
    }
}

fn request_info(spki: &[u8]) -> Vec<u8> {
    der::encode(SEQUENCE, &[INFO_HEAD, spki, INFO_TAIL].concat())
}

/// Generates a key of `key_type` and the empty certification request that proves its
/// possession.
pub fn generate(key_type: RequestKeyType) -> Result<KeyAndRequest, RequestError> {
    let key = provider::generate_request_key(key_type, &request_info)
        .map_err(|_| RequestError(key_type))?;
    let mut signature = vec![0];
    signature.extend_from_slice(&key.signature);
    let request = der::encode(
        SEQUENCE,
        &[
            request_info(&key.spki),
            signature_algorithm(key_type).to_vec(),
            der::encode(BIT_STRING, &signature),
        ]
        .concat(),
    );
    Ok(KeyAndRequest {
        pkcs8: key.pkcs8,
        request,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::Reader;

    #[test]
    fn every_key_type_signs_an_empty_request() {
        for key_type in RequestKeyType::ALL {
            let generated = generate(*key_type).unwrap();

            let mut outer = Reader::new(&generated.request);
            let mut request = Reader::new(outer.expect(SEQUENCE).unwrap());
            assert!(outer.is_empty(), "{key_type}");
            let info = request.expect(SEQUENCE).unwrap();
            let algorithm = request.expect(SEQUENCE).unwrap();
            let signature = request.expect(BIT_STRING).unwrap();
            assert!(request.is_empty(), "{key_type}");
            assert_eq!(
                der::encode(SEQUENCE, algorithm),
                signature_algorithm(*key_type)
            );
            assert_eq!(signature[0], 0, "{key_type}: no unused bits");

            let spki = info
                .strip_prefix(INFO_HEAD)
                .and_then(|rest| rest.strip_suffix(INFO_TAIL))
                .unwrap();
            let signed = der::encode(SEQUENCE, info);
            assert!(
                provider::verify_request_key(*key_type, spki, &signed, &signature[1..]),
                "{key_type}: the request is signed by its own key"
            );
            assert!(
                !provider::verify_request_key(*key_type, spki, b"other", &signature[1..]),
                "{key_type}"
            );

            // The private key is PKCS#8 and belongs to the same algorithm as the request.
            let (key_algorithm, _) = der::parse_pkcs8(&generated.pkcs8).unwrap();
            let (spki_algorithm, _) = der::parse_spki_der(spki).unwrap();
            assert_eq!(key_algorithm, spki_algorithm, "{key_type}");
        }
    }

    #[test]
    fn keys_differ_between_requests() {
        let first = generate(RequestKeyType::Ed25519).unwrap();
        let second = generate(RequestKeyType::Ed25519).unwrap();
        assert_ne!(first.pkcs8, second.pkcs8);
        assert_ne!(first.request, second.request);
    }
}
