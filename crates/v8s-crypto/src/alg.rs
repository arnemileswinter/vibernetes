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
        /// Ed25519.
        EdDsa => "EdDSA",
        /// ECDSA over P-256 with SHA-256.
        Es256 => "ES256",
        /// RSASSA-PKCS1-v1_5 with SHA-256.
        Rs256 => "RS256",
    }
);

algorithms!(
    /// Asymmetric key types.
    KeyType, "key", {
        /// Ed25519.
        Ed25519 => "ed25519",
        /// ECDSA over P-256.
        EcdsaP256 => "ecdsa-p256",
        /// RSA with a 2048-bit modulus.
        Rsa2048 => "rsa-2048",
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
    /// The signature algorithm a key of this type signs with.
    #[must_use]
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519 => SignatureAlgorithm::EdDsa,
            Self::EcdsaP256 => SignatureAlgorithm::Es256,
            Self::Rsa2048 => SignatureAlgorithm::Rs256,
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
    fn key_types_map_to_their_signature_algorithm() {
        assert_eq!(
            KeyType::Ed25519.signature_algorithm(),
            SignatureAlgorithm::EdDsa
        );
        assert_eq!(
            KeyType::EcdsaP256.signature_algorithm(),
            SignatureAlgorithm::Es256
        );
    }
}
