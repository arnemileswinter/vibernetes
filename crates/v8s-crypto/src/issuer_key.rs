//! The public keys other issuers sign their tokens with, as JSON Web Keys (RFC 7517,
//! RFC 7518) publish them. Which algorithms a key can be used with follows from the key,
//! never from the token.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::alg::TokenAlgorithm;
use crate::provider;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Material {
    /// Modulus and exponent, big-endian without leading zeros.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// An uncompressed point and the one algorithm of its curve.
    Ec {
        algorithm: TokenAlgorithm,
        point: Vec<u8>,
    },
    MlDsa {
        algorithm: TokenAlgorithm,
        key: Vec<u8>,
    },
}

/// A public key for signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerKey {
    id: Option<String>,
    /// The only algorithm the issuer uses the key with, if it says so.
    algorithm: Option<TokenAlgorithm>,
    material: Material,
}

impl IssuerKey {
    /// The key with these members, each looked up by its name. `None` for a key that is
    /// malformed, not for signatures, or of a type or algorithm that is not supported.
    pub fn from_jwk<'a>(member: impl Fn(&str) -> Option<&'a str>) -> Option<Self> {
        if member("use").is_some_and(|purpose| purpose != "sig") {
            return None;
        }
        let algorithm = match member("alg") {
            None => None,
            Some(id) => Some(id.parse::<TokenAlgorithm>().ok()?),
        };
        let bytes = |name: &str| {
            let bytes = URL_SAFE_NO_PAD.decode(member(name)?).ok()?;
            (!bytes.is_empty()).then_some(bytes)
        };
        let unsigned = |name: &str| {
            let bytes = bytes(name)?;
            let start = bytes.iter().position(|byte| *byte != 0)?;
            Some(bytes[start..].to_vec())
        };
        let material = match member("kty")? {
            "RSA" => Material::Rsa {
                n: unsigned("n")?,
                e: unsigned("e")?,
            },
            "EC" => {
                let (algorithm, size) = match member("crv")? {
                    "P-256" => (TokenAlgorithm::Es256, 32),
                    "P-384" => (TokenAlgorithm::Es384, 48),
                    "P-521" => (TokenAlgorithm::Es512, 66),
                    _ => return None,
                };
                let (x, y) = (bytes("x")?, bytes("y")?);
                if x.len() != size || y.len() != size {
                    return None;
                }
                let point = [&[4][..], &x, &y].concat();
                Material::Ec { algorithm, point }
            }
            "AKP" => {
                let algorithm = algorithm?;
                let size = match algorithm {
                    TokenAlgorithm::MlDsa44 => 1312,
                    TokenAlgorithm::MlDsa65 => 1952,
                    TokenAlgorithm::MlDsa87 => 2592,
                    _ => return None,
                };
                let key = bytes("pub").filter(|key| key.len() == size)?;
                Material::MlDsa { algorithm, key }
            }
            _ => return None,
        };
        let key = Self {
            id: member("kid").map(str::to_owned),
            algorithm,
            material,
        };
        algorithm
            .is_none_or(|algorithm| key.fits(algorithm))
            .then_some(key)
    }

    /// The `kid`.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    fn fits(&self, algorithm: TokenAlgorithm) -> bool {
        use TokenAlgorithm as A;
        match &self.material {
            Material::Rsa { .. } => matches!(
                algorithm,
                A::Rs256 | A::Rs384 | A::Rs512 | A::Ps256 | A::Ps384 | A::Ps512
            ),
            Material::Ec { algorithm: own, .. } | Material::MlDsa { algorithm: own, .. } => {
                *own == algorithm
            }
        }
    }

    /// Whether `signature` is this key's signature of `message`, made with `algorithm`.
    /// False for an algorithm the key is not for.
    #[must_use]
    pub fn verify(&self, algorithm: TokenAlgorithm, message: &[u8], signature: &[u8]) -> bool {
        if self.algorithm.is_some_and(|own| own != algorithm) || !self.fits(algorithm) {
            return false;
        }
        match &self.material {
            Material::Rsa { n, e } => {
                provider::verify_token_rsa(algorithm, n, e, message, signature)
            }
            Material::Ec { point: key, .. } | Material::MlDsa { key, .. } => {
                provider::verify_token(algorithm, key, message, signature)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::alg::KeyType;
    use crate::key::{Jwk, PrivateKey};

    type Members = HashMap<&'static str, String>;

    fn parse(members: &Members) -> Option<IssuerKey> {
        IssuerKey::from_jwk(|name| members.get(name).map(String::as_str))
    }

    fn members(key: &PrivateKey) -> Members {
        let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        match key.public_key().jwk().unwrap() {
            Jwk::Ec { crv, x, y } => HashMap::from([
                ("kty", "EC".to_owned()),
                ("crv", crv.to_owned()),
                ("x", encode(x)),
                ("y", encode(y)),
            ]),
            Jwk::Rsa { n, e } => HashMap::from([
                ("kty", "RSA".to_owned()),
                ("n", encode(n)),
                ("e", encode(e)),
            ]),
            Jwk::Okp { crv, x } => HashMap::from([
                ("kty", "OKP".to_owned()),
                ("crv", crv.to_owned()),
                ("x", encode(x)),
            ]),
        }
    }

    #[test]
    fn a_key_verifies_with_its_algorithms_only() {
        for (key_type, own) in [
            (KeyType::EcdsaP256, TokenAlgorithm::Es256),
            (KeyType::EcdsaP384, TokenAlgorithm::Es384),
            (KeyType::Rsa2048, TokenAlgorithm::Rs256),
        ] {
            let key = PrivateKey::generate(key_type).unwrap();
            let signature = key.sign(b"message").unwrap();
            let public = parse(&members(&key)).unwrap();
            for algorithm in TokenAlgorithm::ALL {
                assert_eq!(
                    public.verify(*algorithm, b"message", &signature),
                    *algorithm == own,
                    "{key_type} {algorithm}"
                );
            }
            assert!(!public.verify(own, b"other", &signature));
            assert!(!public.verify(own, b"message", b""));
        }
    }

    #[test]
    fn the_algorithm_of_the_key_binds() {
        let key = PrivateKey::generate(KeyType::Rsa2048).unwrap();
        let signature = key.sign(b"message").unwrap();
        let mut named = members(&key);
        named.insert("alg", "PS256".to_owned());
        let public = parse(&named).unwrap();
        assert!(!public.verify(TokenAlgorithm::Rs256, b"message", &signature));
        for foreign in ["ES256", "HS256", "none", "EdDSA"] {
            named.insert("alg", foreign.to_owned());
            assert_eq!(parse(&named), None, "{foreign}");
        }
    }

    #[test]
    fn unusable_keys() {
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let good = members(&key);
        assert!(parse(&good).is_some());
        for (name, value) in [
            ("use", "enc"),
            ("kty", "oct"),
            ("crv", "P-384"),
            ("crv", "secp256k1"),
            ("x", ""),
            ("x", "AA"),
            ("y", "not base64!"),
        ] {
            let mut bad = good.clone();
            bad.insert(name, value.to_owned());
            assert_eq!(parse(&bad), None, "{name}={value}");
        }
        let edwards = PrivateKey::generate(KeyType::Ed25519).unwrap();
        assert_eq!(parse(&members(&edwards)), None);
        assert_eq!(parse(&Members::new()), None);
    }

    #[test]
    fn every_algorithm_round_trips() {
        for (algorithm, public, signature) in provider::token_signatures(b"message") {
            let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
            let mut jwk = Members::from([("alg", algorithm.id().to_owned())]);
            match public.as_slice() {
                [n, e] => {
                    jwk.extend([
                        ("kty", "RSA".to_owned()),
                        ("n", encode(n)),
                        ("e", encode(e)),
                    ]);
                }
                [key] if key.len() == 133 => jwk.extend([
                    ("kty", "EC".to_owned()),
                    ("crv", "P-521".to_owned()),
                    ("x", encode(&key[1..67])),
                    ("y", encode(&key[67..])),
                ]),
                keys => jwk.extend([("kty", "AKP".to_owned()), ("pub", encode(&keys[0]))]),
            }
            let key = parse(&jwk).unwrap();
            assert!(key.verify(algorithm, b"message", &signature), "{algorithm}");
            assert!(
                !key.verify(algorithm, b"massage", &signature),
                "{algorithm}"
            );
        }
    }
}
