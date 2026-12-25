//! Algorithm identifiers as data.
//!
//! Every stored or transmitted key, signature and sealed value carries one of
//! these ids, so old material stays readable after the default changes.

use std::fmt;
use std::str::FromStr;

/// An id that names no known algorithm.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {family} algorithm {id:?}")]
pub struct UnknownAlgorithm {
    family: &'static str,
    id: String,
}

macro_rules! algorithms {
    ($(#[$doc:meta])* $name:ident, $family:literal, { $($(#[$vdoc:meta])* $variant:ident => $id:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$vdoc])* $variant,)+
        }

        impl $name {
            /// Every algorithm of this family, in order of preference.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The stable id written next to keys, signatures and sealed data.
            #[must_use]
            pub const fn id(self) -> &'static str {
                match self {
                    $(Self::$variant => $id,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.id())
            }
        }

        impl FromStr for $name {
            type Err = UnknownAlgorithm;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($id => Ok(Self::$variant),)+
                    _ => Err(UnknownAlgorithm { family: $family, id: s.to_owned() }),
                }
            }
        }
    };
}

algorithms!(
    /// Signature algorithms, identified by their JOSE `alg` name.
    SignatureAlgorithm, "signature", {
        /// ECDSA over P-384 with SHA-384.
        Es384 => "ES384",
        /// ECDSA over P-256 with SHA-256.
        Es256 => "ES256",
        /// Ed25519.
        EdDsa => "EdDSA",
        /// RSASSA-PKCS1-v1_5 with SHA-256.
        Rs256 => "RS256",
        /// ML-DSA-65 (FIPS 204). Reserved: no key of this type can be used yet.
        MlDsa65 => "ML-DSA-65",
        /// ML-DSA-87 (FIPS 204). Reserved: no key of this type can be used yet.
        MlDsa87 => "ML-DSA-87",
    }
);

algorithms!(
    /// Signature algorithms of tokens other issuers sign, identified by their JOSE `alg`
    /// name. The tree only verifies with them. Symmetric algorithms and `none` are not
    /// among them.
    TokenAlgorithm, "token signature", {
        /// RSASSA-PKCS1-v1_5 with SHA-256.
        Rs256 => "RS256",
        /// RSASSA-PKCS1-v1_5 with SHA-384.
        Rs384 => "RS384",
        /// RSASSA-PKCS1-v1_5 with SHA-512.
        Rs512 => "RS512",
        /// ECDSA over P-256 with SHA-256.
        Es256 => "ES256",
        /// ECDSA over P-384 with SHA-384.
        Es384 => "ES384",
        /// ECDSA over P-521 with SHA-512.
        Es512 => "ES512",
        /// RSASSA-PSS with SHA-256.
        Ps256 => "PS256",
        /// RSASSA-PSS with SHA-384.
        Ps384 => "PS384",
        /// RSASSA-PSS with SHA-512.
        Ps512 => "PS512",
        /// ML-DSA-44 (FIPS 204).
        MlDsa44 => "ML-DSA-44",
        /// ML-DSA-65 (FIPS 204).
        MlDsa65 => "ML-DSA-65",
        /// ML-DSA-87 (FIPS 204).
        MlDsa87 => "ML-DSA-87",
    }
);

algorithms!(
    /// Asymmetric key types.
    KeyType, "key", {
        /// ECDSA over P-384.
        EcdsaP384 => "ecdsa-p384",
        /// ECDSA over P-256.
        EcdsaP256 => "ecdsa-p256",
        /// Ed25519.
        Ed25519 => "ed25519",
        /// RSA with a 2048-bit modulus.
        Rsa2048 => "rsa-2048",
        /// ML-DSA-65. Reserved.
        MlDsa65 => "ml-dsa-65",
        /// ML-DSA-87. Reserved.
        MlDsa87 => "ml-dsa-87",
    }
);

algorithms!(
    /// Key types generated on behalf of a workload that asks a signer for a certificate.
    /// The tree never signs or verifies its own artefacts with them.
    RequestKeyType, "request key", {
        /// Ed25519.
        Ed25519 => "ed25519",
        /// ECDSA over P-256.
        EcdsaP256 => "ecdsa-p256",
        /// ECDSA over P-384.
        EcdsaP384 => "ecdsa-p384",
        /// ECDSA over P-521.
        EcdsaP521 => "ecdsa-p521",
        /// RSA with a 3072-bit modulus.
        Rsa3072 => "rsa-3072",
        /// RSA with a 4096-bit modulus.
        Rsa4096 => "rsa-4096",
        /// ML-DSA-44 (FIPS 204).
        MlDsa44 => "ml-dsa-44",
        /// ML-DSA-65 (FIPS 204).
        MlDsa65 => "ml-dsa-65",
        /// ML-DSA-87 (FIPS 204).
        MlDsa87 => "ml-dsa-87",
    }
);

impl RequestKeyType {
    #[must_use]
    pub const fn is_ml_dsa(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }
}

algorithms!(
    /// TLS key exchange groups, identified by their IANA name.
    KeyExchange, "key exchange", {
        /// X25519 combined with ML-KEM-768.
        X25519MlKem768 => "X25519MLKEM768",
        /// X25519.
        X25519 => "x25519",
        /// ECDH over P-384.
        Secp384r1 => "secp384r1",
    }
);

algorithms!(
    /// Authenticated encryption algorithms.
    Aead, "AEAD", {
        /// XChaCha20-Poly1305 with a 192-bit nonce.
        XChaCha20Poly1305 => "xchacha20-poly1305",
    }
);

impl KeyType {
    /// The type of newly generated keys: certificate authorities, leaf
    /// certificates and token signing keys.
    pub const DEFAULT: Self = Self::EcdsaP384;

    /// The signature algorithm a key of this type signs with.
    #[must_use]
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::EcdsaP384 => SignatureAlgorithm::Es384,
            Self::EcdsaP256 => SignatureAlgorithm::Es256,
            Self::Ed25519 => SignatureAlgorithm::EdDsa,
            Self::Rsa2048 => SignatureAlgorithm::Rs256,
            Self::MlDsa65 => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87 => SignatureAlgorithm::MlDsa87,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip() {
        for alg in SignatureAlgorithm::ALL {
            assert_eq!(alg.id().parse::<SignatureAlgorithm>().unwrap(), *alg);
        }
        for key in KeyType::ALL {
            assert_eq!(key.to_string().parse::<KeyType>().unwrap(), *key);
        }
        for key in RequestKeyType::ALL {
            assert_eq!(key.id().parse::<RequestKeyType>().unwrap(), *key);
        }
        for group in KeyExchange::ALL {
            assert_eq!(group.id().parse::<KeyExchange>().unwrap(), *group);
        }
        for aead in Aead::ALL {
            assert_eq!(aead.id().parse::<Aead>().unwrap(), *aead);
        }
    }

    #[test]
    fn unknown_id_is_rejected_with_its_family() {
        let err = "HS256".parse::<SignatureAlgorithm>().unwrap_err();
        assert_eq!(err.to_string(), "unknown signature algorithm \"HS256\"");
    }

    #[test]
    fn every_key_type_has_its_own_signature_algorithm() {
        let algorithms: Vec<_> = KeyType::ALL
            .iter()
            .map(|k| k.signature_algorithm())
            .collect();
        assert_eq!(algorithms, SignatureAlgorithm::ALL);
        assert_eq!(KeyType::DEFAULT.signature_algorithm().id(), "ES384");
    }
}
