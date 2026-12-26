//! The cryptographic library behind this crate. Nothing outside this file
//! names it: replacing the library, or reordering what TLS offers, is a
//! change to this file, the dependency features in `Cargo.toml` and the
//! wrapper lists in `deny.toml`.

use std::sync::Arc;

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1,
    ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING, ED25519, EcdsaKeyPair,
    EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING,
    ML_DSA_87_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_SHA256, RsaKeyPair,
    UnparsedPublicKey, VerificationAlgorithm,
};
use aws_lc_rs::{agreement, digest, hkdf, hmac, rsa};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls_pki_types::PrivateKeyDer;

use crate::alg::{KeyExchange, KeyType, RequestKeyType, TokenAlgorithm};
use crate::der::{self, DerError, Reader};

/// The operation failed, or the library cannot handle the key type.
pub(crate) struct Failed;

pub(crate) fn random(buf: &mut [u8]) -> Result<(), Failed> {
    SystemRandom::new().fill(buf).map_err(|_| Failed)
}

pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
    let mut out = [0; 20];
    out.copy_from_slice(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref());
    out
}

pub(crate) fn sha384(data: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    out.copy_from_slice(digest::digest(&digest::SHA384, data).as_ref());
    out
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut out = [0u8; 32];
    out.copy_from_slice(hmac::sign(&key, data).as_ref());
    out
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

pub(crate) fn hmac_sha384(secret: &[u8], message: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let key = hmac::Key::new(hmac::HMAC_SHA384, secret);
    out.copy_from_slice(hmac::sign(&key, message).as_ref());
    out
}

/// The X25519 public key of a private scalar.
pub(crate) fn x25519_public(private: &[u8; 32]) -> Result<[u8; 32], Failed> {
    let key =
        agreement::PrivateKey::from_private_key(&agreement::X25519, private).map_err(|_| Failed)?;
    let public = key.compute_public_key().map_err(|_| Failed)?;
    public.as_ref().try_into().map_err(|_| Failed)
}

/// HKDF with SHA-256 (RFC 5869), 32 bytes of output.
pub(crate) fn hkdf_sha256(secret: &[u8], salt: &[u8], info: &[&[u8]]) -> Result<[u8; 32], Failed> {
    let mut out = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(secret)
        .expand(info, hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| Failed)?;
    Ok(out)
}

/// A loaded private key.
pub(crate) enum Signer {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

/// Generates a key and returns it as PKCS#8.
pub(crate) fn generate(key_type: KeyType) -> Result<Vec<u8>, Failed> {
    let rng = SystemRandom::new();
    let pkcs8 = match key_type {
        KeyType::EcdsaP384 => EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
            .map(|d| d.as_ref().to_vec()),
        KeyType::EcdsaP256 => EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map(|d| d.as_ref().to_vec()),
        KeyType::Ed25519 => Ed25519KeyPair::generate_pkcs8(&rng).map(|d| d.as_ref().to_vec()),
        KeyType::Rsa2048 => RsaKeyPair::generate(rsa::KeySize::Rsa2048).and_then(|pair| {
            let der: Pkcs8V1Der<'_> = pair.as_der()?;
            Ok(der.as_ref().to_vec())
        }),
        KeyType::MlDsa65 | KeyType::MlDsa87 => return Err(Failed),
    };
    pkcs8.map_err(|_| Failed)
}

/// A key as PKCS#8, whichever of the encodings it is in. SEC1 may leave out the curve, and
/// the library takes a scalar of any length for any curve: the length tells which it is.
pub(crate) fn to_pkcs8(key: &PrivateKeyDer<'_>) -> Result<Vec<u8>, Failed> {
    match key {
        PrivateKeyDer::Pkcs8(key) => Ok(key.secret_pkcs8_der().to_vec()),
        PrivateKeyDer::Pkcs1(key) => {
            let pair = RsaKeyPair::from_der(key.secret_pkcs1_der()).map_err(|_| Failed)?;
            let der: Pkcs8V1Der<'_> = pair.as_der().map_err(|_| Failed)?;
            Ok(der.as_ref().to_vec())
        }
        PrivateKeyDer::Sec1(key) => {
            let der = key.secret_sec1_der();
            let curve = match sec1_scalar(der).map_err(|_| Failed)?.len() {
                ..=32 => &ECDSA_P256_SHA256_FIXED_SIGNING,
                _ => &ECDSA_P384_SHA384_FIXED_SIGNING,
            };
            let pair = EcdsaKeyPair::from_private_key_der(curve, der).map_err(|_| Failed)?;
            let pkcs8 = pair.to_pkcs8v1().map_err(|_| Failed)?;
            Ok(pkcs8.as_ref().to_vec())
        }
        _ => Err(Failed),
    }
}

fn sec1_scalar(der: &[u8]) -> Result<&[u8], DerError> {
    let mut fields = Reader::new(Reader::new(der).expect(der::SEQUENCE)?);
    fields.expect(der::INTEGER)?;
    fields.expect(der::OCTET_STRING)
}

/// Loads a PKCS#8 key of `key_type`; returns it with its public key bits,
/// the content of the `subjectPublicKey` bit string.
pub(crate) fn load(key_type: KeyType, pkcs8: &[u8]) -> Result<(Signer, Vec<u8>), Failed> {
    let ecdsa = |algorithm| {
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, pkcs8).map_err(|_| Failed)?;
        let bits = pair.public_key().as_ref().to_vec();
        Ok((Signer::Ecdsa(pair), bits))
    };
    match key_type {
        KeyType::EcdsaP384 => ecdsa(&ECDSA_P384_SHA384_FIXED_SIGNING),
        KeyType::EcdsaP256 => ecdsa(&ECDSA_P256_SHA256_FIXED_SIGNING),
        KeyType::Ed25519 => {
            let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8).map_err(|_| Failed)?;
            let bits = pair.public_key().as_ref().to_vec();
            Ok((Signer::Ed25519(pair), bits))
        }
        KeyType::Rsa2048 => {
            let pair = RsaKeyPair::from_pkcs8(pkcs8).map_err(|_| Failed)?;
            let bits = pair.public_key().as_ref().to_vec();
            Ok((Signer::Rsa(pair), bits))
        }
        KeyType::MlDsa65 | KeyType::MlDsa87 => Err(Failed),
    }
}

impl Signer {
    /// Signs in the JOSE encoding of the key's algorithm.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Failed> {
        let rng = SystemRandom::new();
        match self {
            Self::Ecdsa(pair) => pair
                .sign(&rng, message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| Failed),
            Self::Ed25519(pair) => Ok(pair.sign(message).as_ref().to_vec()),
            Self::Rsa(pair) => {
                let mut signature = vec![0u8; pair.public_modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature)
                    .map_err(|_| Failed)?;
                Ok(signature)
            }
        }
    }
}

pub(crate) fn verify(key_type: KeyType, bits: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match key_type {
        KeyType::EcdsaP384 => {
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, bits).verify(message, signature)
        }
        KeyType::EcdsaP256 => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, bits).verify(message, signature)
        }
        KeyType::Ed25519 => UnparsedPublicKey::new(&ED25519, bits).verify(message, signature),
        KeyType::Rsa2048 => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, bits).verify(message, signature)
        }
        KeyType::MlDsa65 | KeyType::MlDsa87 => return false,
    }
    .is_ok()
}

/// A freshly generated request key: its PKCS#8 form, its `SubjectPublicKeyInfo`, and its
/// signature over what `to_sign` makes of that public key. ECDSA signs with the hash of
/// its curve's size and in ASN.1 form, RSA with PKCS#1 v1.5 and SHA-256.
pub(crate) struct RequestKey {
    pub pkcs8: Vec<u8>,
    pub spki: Vec<u8>,
    pub signature: Vec<u8>,
}

pub(crate) fn generate_request_key(
    key_type: RequestKeyType,
    to_sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Result<RequestKey, Failed> {
    let rng = SystemRandom::new();
    let spki_of =
        |key: &dyn AsDer<PublicKeyX509Der<'static>>| key.as_der().map(|der| der.as_ref().to_vec());
    let ecdsa = |algorithm: &'static EcdsaSigningAlgorithm| {
        let pair = EcdsaKeyPair::generate(algorithm)?;
        let spki = spki_of(pair.public_key())?;
        let signature = pair.sign(&rng, &to_sign(&spki))?.as_ref().to_vec();
        Ok(RequestKey {
            pkcs8: pair.to_pkcs8v1()?.as_ref().to_vec(),
            spki,
            signature,
        })
    };
    let rsa = |size| {
        let pair = RsaKeyPair::generate(size)?;
        let spki = spki_of(pair.public_key())?;
        let mut signature = vec![0u8; pair.public_modulus_len()];
        pair.sign(&RSA_PKCS1_SHA256, &rng, &to_sign(&spki), &mut signature)?;
        let pkcs8: Pkcs8V1Der<'_> = pair.as_der()?;
        Ok(RequestKey {
            pkcs8: pkcs8.as_ref().to_vec(),
            spki,
            signature,
        })
    };
    let ml_dsa = |algorithm: &'static PqdsaSigningAlgorithm| {
        let pair = PqdsaKeyPair::generate(algorithm)?;
        let spki = spki_of(pair.public_key())?;
        let mut signature = vec![0u8; algorithm.signature_len()];
        let len = pair.sign(&to_sign(&spki), &mut signature)?;
        signature.truncate(len);
        Ok(RequestKey {
            pkcs8: pair.to_pkcs8v1()?.as_ref().to_vec(),
            spki,
            signature,
        })
    };
    let generated: Result<RequestKey, aws_lc_rs::error::Unspecified> = match key_type {
        RequestKeyType::Ed25519 => (|| {
            let pair = Ed25519KeyPair::generate()?;
            let spki = spki_of(pair.public_key())?;
            let signature = pair.sign(&to_sign(&spki)).as_ref().to_vec();
            Ok(RequestKey {
                pkcs8: pair.to_pkcs8v1()?.as_ref().to_vec(),
                spki,
                signature,
            })
        })(),
        RequestKeyType::EcdsaP256 => ecdsa(&ECDSA_P256_SHA256_ASN1_SIGNING),
        RequestKeyType::EcdsaP384 => ecdsa(&ECDSA_P384_SHA384_ASN1_SIGNING),
        RequestKeyType::EcdsaP521 => ecdsa(&ECDSA_P521_SHA512_ASN1_SIGNING),
        RequestKeyType::Rsa3072 => rsa(rsa::KeySize::Rsa3072),
        RequestKeyType::Rsa4096 => rsa(rsa::KeySize::Rsa4096),
        RequestKeyType::MlDsa44 => ml_dsa(&ML_DSA_44_SIGNING),
        RequestKeyType::MlDsa65 => ml_dsa(&ML_DSA_65_SIGNING),
        RequestKeyType::MlDsa87 => ml_dsa(&ML_DSA_87_SIGNING),
    };
    generated.map_err(|_| Failed)
}

/// Whether `signature` is the request key's signature of `message`.
#[cfg(test)]
pub(crate) fn verify_request_key(
    key_type: RequestKeyType,
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ECDSA_P521_SHA512_ASN1, ML_DSA_44,
        ML_DSA_65, ML_DSA_87, RSA_PKCS1_2048_8192_SHA256 as RSA, VerificationAlgorithm,
    };
    let algorithm: &dyn VerificationAlgorithm = match key_type {
        RequestKeyType::Ed25519 => &ED25519,
        RequestKeyType::EcdsaP256 => &ECDSA_P256_SHA256_ASN1,
        RequestKeyType::EcdsaP384 => &ECDSA_P384_SHA384_ASN1,
        RequestKeyType::EcdsaP521 => &ECDSA_P521_SHA512_ASN1,
        RequestKeyType::Rsa3072 | RequestKeyType::Rsa4096 => &RSA,
        RequestKeyType::MlDsa44 => &ML_DSA_44,
        RequestKeyType::MlDsa65 => &ML_DSA_65,
        RequestKeyType::MlDsa87 => &ML_DSA_87,
    };
    UnparsedPublicKey::new(algorithm, spki)
        .verify(message, signature)
        .is_ok()
}

const OID_ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

/// Whether `signature` is the signature a certification request carries: made over
/// `message` by the key in `spki`, with the algorithm the request names by its object
/// identifier.
pub(crate) fn verify_request(
    key_type: RequestKeyType,
    spki: &[u8],
    algorithm: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    use RequestKeyType as Key;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA512_ASN1, ECDSA_P384_SHA512_ASN1, ECDSA_P521_SHA256_ASN1,
        ECDSA_P521_SHA384_ASN1, ECDSA_P521_SHA512_ASN1, ML_DSA_44, ML_DSA_65, ML_DSA_87,
    };
    let algorithm: &dyn VerificationAlgorithm = match (key_type, algorithm) {
        (Key::Ed25519, OID_ED25519) => &ED25519,
        (Key::EcdsaP256, OID_ECDSA_SHA256) => &ECDSA_P256_SHA256_ASN1,
        (Key::EcdsaP256, OID_ECDSA_SHA384) => &ECDSA_P256_SHA384_ASN1,
        (Key::EcdsaP256, OID_ECDSA_SHA512) => &ECDSA_P256_SHA512_ASN1,
        (Key::EcdsaP384, OID_ECDSA_SHA256) => &ECDSA_P384_SHA256_ASN1,
        (Key::EcdsaP384, OID_ECDSA_SHA384) => &ECDSA_P384_SHA384_ASN1,
        (Key::EcdsaP384, OID_ECDSA_SHA512) => &ECDSA_P384_SHA512_ASN1,
        (Key::EcdsaP521, OID_ECDSA_SHA256) => &ECDSA_P521_SHA256_ASN1,
        (Key::EcdsaP521, OID_ECDSA_SHA384) => &ECDSA_P521_SHA384_ASN1,
        (Key::EcdsaP521, OID_ECDSA_SHA512) => &ECDSA_P521_SHA512_ASN1,
        (Key::Rsa3072 | Key::Rsa4096, OID_RSA_SHA256) => &RSA_PKCS1_2048_8192_SHA256,
        (Key::Rsa3072 | Key::Rsa4096, OID_RSA_SHA384) => &RSA_PKCS1_2048_8192_SHA384,
        (Key::Rsa3072 | Key::Rsa4096, OID_RSA_SHA512) => &RSA_PKCS1_2048_8192_SHA512,
        (Key::MlDsa44, OID_ML_DSA_44) => &ML_DSA_44,
        (Key::MlDsa65, OID_ML_DSA_65) => &ML_DSA_65,
        (Key::MlDsa87, OID_ML_DSA_87) => &ML_DSA_87,
        _ => return false,
    };
    UnparsedPublicKey::new(algorithm, spki)
        .verify(message, signature)
        .is_ok()
}

/// Whether `signature` is a token's signature of `message` by the RSA key `n`, `e`.
pub(crate) fn verify_token_rsa(
    algorithm: TokenAlgorithm,
    n: &[u8],
    e: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    use aws_lc_rs::signature::{
        RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
        RsaPublicKeyComponents,
    };
    let parameters = match algorithm {
        TokenAlgorithm::Rs256 => &RSA_PKCS1_2048_8192_SHA256,
        TokenAlgorithm::Rs384 => &RSA_PKCS1_2048_8192_SHA384,
        TokenAlgorithm::Rs512 => &RSA_PKCS1_2048_8192_SHA512,
        TokenAlgorithm::Ps256 => &RSA_PSS_2048_8192_SHA256,
        TokenAlgorithm::Ps384 => &RSA_PSS_2048_8192_SHA384,
        TokenAlgorithm::Ps512 => &RSA_PSS_2048_8192_SHA512,
        _ => return false,
    };
    RsaPublicKeyComponents { n, e }
        .verify(parameters, message, signature)
        .is_ok()
}

/// Whether `signature` is a token's signature of `message` by a key that is not RSA: an
/// uncompressed point or a bare ML-DSA key.
pub(crate) fn verify_token(
    algorithm: TokenAlgorithm,
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    use aws_lc_rs::signature::{ECDSA_P521_SHA512_FIXED, ML_DSA_44, ML_DSA_65, ML_DSA_87};
    let algorithm: &dyn VerificationAlgorithm = match algorithm {
        TokenAlgorithm::Es256 => &ECDSA_P256_SHA256_FIXED,
        TokenAlgorithm::Es384 => &ECDSA_P384_SHA384_FIXED,
        TokenAlgorithm::Es512 => &ECDSA_P521_SHA512_FIXED,
        TokenAlgorithm::MlDsa44 => &ML_DSA_44,
        TokenAlgorithm::MlDsa65 => &ML_DSA_65,
        TokenAlgorithm::MlDsa87 => &ML_DSA_87,
        _ => return false,
    };
    UnparsedPublicKey::new(algorithm, key)
        .verify(message, signature)
        .is_ok()
}

/// Signatures of `message` with new keys, for the algorithms the tree does not sign with
/// itself: the public key (modulus and exponent for RSA) and the signature.
#[cfg(test)]
pub(crate) fn token_signatures(message: &[u8]) -> Vec<(TokenAlgorithm, Vec<Vec<u8>>, Vec<u8>)> {
    use aws_lc_rs::signature::{
        ECDSA_P521_SHA512_FIXED_SIGNING, ML_DSA_44_SIGNING, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
        RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RsaEncoding,
    };
    let rng = SystemRandom::new();
    let mut signatures = Vec::new();
    let pair = RsaKeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
    let (n, e) = crate::key::rsa_parameters(pair.public_key().as_ref()).unwrap();
    let encodings: [(TokenAlgorithm, &'static dyn RsaEncoding); 5] = [
        (TokenAlgorithm::Rs384, &RSA_PKCS1_SHA384),
        (TokenAlgorithm::Rs512, &RSA_PKCS1_SHA512),
        (TokenAlgorithm::Ps256, &RSA_PSS_SHA256),
        (TokenAlgorithm::Ps384, &RSA_PSS_SHA384),
        (TokenAlgorithm::Ps512, &RSA_PSS_SHA512),
    ];
    for (algorithm, encoding) in encodings {
        let mut signature = vec![0; pair.public_modulus_len()];
        pair.sign(encoding, &rng, message, &mut signature).unwrap();
        signatures.push((algorithm, vec![n.to_vec(), e.to_vec()], signature));
    }
    let pair = EcdsaKeyPair::generate(&ECDSA_P521_SHA512_FIXED_SIGNING).unwrap();
    let signature = pair.sign(&rng, message).unwrap();
    signatures.push((
        TokenAlgorithm::Es512,
        vec![pair.public_key().as_ref().to_vec()],
        signature.as_ref().to_vec(),
    ));
    let parameters: [(TokenAlgorithm, &'static PqdsaSigningAlgorithm); 3] = [
        (TokenAlgorithm::MlDsa44, &ML_DSA_44_SIGNING),
        (TokenAlgorithm::MlDsa65, &ML_DSA_65_SIGNING),
        (TokenAlgorithm::MlDsa87, &ML_DSA_87_SIGNING),
    ];
    for (algorithm, signing) in parameters {
        let pair = PqdsaKeyPair::generate(signing).unwrap();
        let mut signature = vec![0; signing.signature_len()];
        pair.sign(message, &mut signature).unwrap();
        let public = pair.public_key().as_ref().to_vec();
        signatures.push((algorithm, vec![public], signature));
    }
    signatures
}

/// Whether `signature` is the bare signature of `message` by the key in `spki`: Ed25519
/// as it is, ECDSA in ASN.1 form and RSA-PSS each over SHA-256.
pub(crate) fn verify_possession(
    key_type: RequestKeyType,
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    use aws_lc_rs::signature::{ECDSA_P521_SHA256_ASN1, RSA_PSS_2048_8192_SHA256};
    let algorithm: &dyn VerificationAlgorithm = match key_type {
        RequestKeyType::Ed25519 => &ED25519,
        RequestKeyType::EcdsaP256 => &ECDSA_P256_SHA256_ASN1,
        RequestKeyType::EcdsaP384 => &ECDSA_P384_SHA256_ASN1,
        RequestKeyType::EcdsaP521 => &ECDSA_P521_SHA256_ASN1,
        RequestKeyType::Rsa3072 | RequestKeyType::Rsa4096 => &RSA_PSS_2048_8192_SHA256,
        RequestKeyType::MlDsa44 | RequestKeyType::MlDsa65 | RequestKeyType::MlDsa87 => {
            return false;
        }
    };
    UnparsedPublicKey::new(algorithm, spki)
        .verify(message, signature)
        .is_ok()
}

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];

/// Verifies a signature as X.509 structures carry it: the algorithm named
/// by its object identifier, ECDSA signatures in their ASN.1 form.
pub(crate) fn verify_x509(
    key_type: KeyType,
    bits: &[u8],
    algorithm: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let algorithm: &dyn VerificationAlgorithm = match (key_type, algorithm) {
        (KeyType::EcdsaP256, OID_ECDSA_SHA256) => &ECDSA_P256_SHA256_ASN1,
        (KeyType::EcdsaP256, OID_ECDSA_SHA384) => &ECDSA_P256_SHA384_ASN1,
        (KeyType::EcdsaP384, OID_ECDSA_SHA256) => &ECDSA_P384_SHA256_ASN1,
        (KeyType::EcdsaP384, OID_ECDSA_SHA384) => &ECDSA_P384_SHA384_ASN1,
        (KeyType::Ed25519, OID_ED25519) => &ED25519,
        (KeyType::Rsa2048, OID_RSA_SHA256) => &RSA_PKCS1_2048_8192_SHA256,
        (KeyType::Rsa2048, OID_RSA_SHA384) => &RSA_PKCS1_2048_8192_SHA384,
        (KeyType::Rsa2048, OID_RSA_SHA512) => &RSA_PKCS1_2048_8192_SHA512,
        _ => return false,
    };
    UnparsedPublicKey::new(algorithm, bits)
        .verify(message, signature)
        .is_ok()
}

/// Key exchange groups offered and accepted in TLS, most preferred first.
pub(crate) const KEY_EXCHANGE: &[KeyExchange] = &[
    KeyExchange::X25519MlKem768,
    KeyExchange::X25519,
    KeyExchange::Secp384r1,
];

/// The rustls provider. ChaCha20-Poly1305 leads: the target CPUs have no
/// AES acceleration.
pub(crate) fn tls() -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = KEY_EXCHANGE
        .iter()
        .map(|group| match group {
            KeyExchange::X25519MlKem768 => kx_group::X25519MLKEM768,
            KeyExchange::X25519 => kx_group::X25519,
            KeyExchange::Secp384r1 => kx_group::SECP384R1,
        })
        .collect();
    Arc::new(provider)
}

/// What a client offers that talks to servers of any vintage and trusts none of them:
/// everything the library implements.
pub(crate) fn permissive_tls() -> Arc<CryptoProvider> {
    Arc::new(default_provider())
}
