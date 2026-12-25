//! X.509: certificate authorities, leaf issuance, trust bundles, and the
//! subject fields read from a verified certificate.
//!
//! Times are seconds since the Unix epoch; this crate reads no clock.

use std::net::IpAddr;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SerialNumber,
};
use rustls_pki_types::{CertificateDer, UnixTime};
use time::OffsetDateTime;
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::alg::KeyType;
use crate::key::{KeyError, PrivateKey, PublicKey};
use crate::{der, random};

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("malformed certificate")]
    Malformed,
    #[error("certificate does not belong to the private key")]
    KeyMismatch,
    #[error("certificate cannot act as an issuing authority here")]
    UnusableAuthority,
    #[error("validity lies outside the authority's lifetime")]
    AuthorityExpired,
    #[error("invalid DNS name {0:?}")]
    InvalidDnsName(String),
    #[error("certificate generation failed: {0}")]
    Generate(#[from] rcgen::Error),
    #[error("system random generator failed")]
    Random,
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("certificate does not chain to the trust bundle: {0}")]
    Untrusted(webpki::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    Client,
    Server,
}

/// The validity window of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub not_before: i64,
    pub not_after: i64,
}

/// What a leaf certificate asserts.
#[derive(Debug, Clone)]
pub struct LeafSpec<'a> {
    pub common_name: &'a str,
    pub organization: Option<&'a str>,
    pub usage: Usage,
    pub dns_names: &'a [String],
    pub ip_addresses: &'a [IpAddr],
}

/// The fields of a certificate the tree acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    pub common_name: Option<String>,
    pub organizations: Vec<String>,
    /// Values of the subject attribute that carries a user's UID.
    pub uids: Vec<String>,
    /// SHA-256 of the certificate.
    pub fingerprint: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
}

/// Reads subject and validity. This verifies nothing; use it on certificates
/// a [`TrustBundle`] has accepted.
pub fn inspect(certificate: &CertificateDer<'_>) -> Result<CertificateInfo, CertError> {
    let fields = der::parse_certificate(certificate).map_err(|_| CertError::Malformed)?;
    Ok(CertificateInfo {
        common_name: fields.common_name,
        organizations: fields.organizations,
        uids: fields.uids,
        fingerprint: crate::provider::sha256(certificate),
        not_before: fields.not_before,
        not_after: fields.not_after,
    })
}

/// A certificate authority able to issue.
pub struct CertificateAuthority {
    certificate: CertificateDer<'static>,
    key: KeyPair,
    common_name: String,
    not_after: i64,
}

impl CertificateAuthority {
    /// Creates a self-signed authority with a new key of `key_type`.
    /// The key is returned for the caller to persist.
    pub fn generate(
        key_type: KeyType,
        common_name: &str,
        validity: Validity,
    ) -> Result<(Self, PrivateKey), CertError> {
        let private_key = PrivateKey::generate(key_type)?;
        let key = KeyPair::try_from(private_key.pkcs8())?;
        let mut params = Self::params(common_name);
        params.serial_number = Some(serial()?);
        params.not_before = timestamp(validity.not_before)?;
        params.not_after = timestamp(validity.not_after)?;
        let certificate = params.self_signed(&key)?.der().clone();
        let authority = Self {
            certificate,
            key,
            common_name: common_name.to_owned(),
            not_after: validity.not_after,
        };
        Ok((authority, private_key))
    }

    /// Restores an authority from its certificate and key.
    pub fn new(certificate: CertificateDer<'static>, key: &PrivateKey) -> Result<Self, CertError> {
        let fields = der::parse_certificate(&certificate).map_err(|_| CertError::Malformed)?;
        if fields.key_bits != key.public_key().bits() {
            return Err(CertError::KeyMismatch);
        }
        let common_name = fields.common_name.ok_or(CertError::UnusableAuthority)?;
        let (not_before, not_after) = (fields.not_before, fields.not_after);
        let authority = Self {
            key: KeyPair::try_from(key.pkcs8())?,
            certificate,
            common_name,
            not_after,
        };

        // Issue once and verify the result, so that a certificate whose
        // subject or constraints this code cannot reproduce fails here and
        // not at the first client.
        let spec = LeafSpec {
            common_name: "self-test",
            organization: None,
            usage: Usage::Client,
            dns_names: &[],
            ip_addresses: &[],
        };
        let at = not_after.saturating_sub(1).max(not_before);
        let probe = authority.issue(
            &spec,
            key.public_key(),
            Validity {
                not_before,
                not_after,
            },
        )?;
        TrustBundle::new([authority.certificate.clone()])?
            .verify(&[probe], Usage::Client, at)
            .map_err(|_| CertError::UnusableAuthority)?;
        Ok(authority)
    }

    fn params(common_name: &str) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        params
    }

    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    pub fn not_after(&self) -> i64 {
        self.not_after
    }

    /// Issues a leaf certificate for `public_key`. The validity is cut to
    /// the authority's own; a window that starts after the authority has
    /// expired is an error.
    pub fn issue(
        &self,
        spec: &LeafSpec<'_>,
        public_key: &PublicKey,
        validity: Validity,
    ) -> Result<CertificateDer<'static>, CertError> {
        let not_after = validity.not_after.min(self.not_after);
        if validity.not_before >= not_after {
            return Err(CertError::AuthorityExpired);
        }
        let mut params = CertificateParams::default();
        params.serial_number = Some(serial()?);
        params.not_before = timestamp(validity.not_before)?;
        params.not_after = timestamp(not_after)?;
        params.distinguished_name = DistinguishedName::new();
        if let Some(organization) = spec.organization {
            params
                .distinguished_name
                .push(DnType::OrganizationName, organization);
        }
        params
            .distinguished_name
            .push(DnType::CommonName, spec.common_name);
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![match spec.usage {
            Usage::Client => ExtendedKeyUsagePurpose::ClientAuth,
            Usage::Server => ExtendedKeyUsagePurpose::ServerAuth,
        }];
        for name in spec.dns_names {
            let name = name
                .as_str()
                .try_into()
                .map_err(|_| CertError::InvalidDnsName(name.clone()))?;
            params.subject_alt_names.push(SanType::DnsName(name));
        }
        params
            .subject_alt_names
            .extend(spec.ip_addresses.iter().map(|ip| SanType::IpAddress(*ip)));
        let issuer = Issuer::new(Self::params(&self.common_name), &self.key);
        Ok(params
            .signed_by(&SubjectKey::new(public_key)?, &issuer)?
            .der()
            .clone())
    }
}

struct SubjectKey<'a> {
    key: &'a PublicKey,
    algorithm: &'static rcgen::SignatureAlgorithm,
}

impl<'a> SubjectKey<'a> {
    fn new(key: &'a PublicKey) -> Result<Self, CertError> {
        let algorithm = match key.key_type() {
            KeyType::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            KeyType::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            KeyType::Ed25519 => &rcgen::PKCS_ED25519,
            KeyType::Rsa2048 => &rcgen::PKCS_RSA_SHA256,
            key_type @ (KeyType::MlDsa65 | KeyType::MlDsa87) => {
                return Err(KeyError::Unsupported(key_type).into());
            }
        };
        Ok(Self { key, algorithm })
    }
}

impl PublicKeyData for SubjectKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.key.bits()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.algorithm
    }
}

fn timestamp(seconds: i64) -> Result<OffsetDateTime, CertError> {
    OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| CertError::AuthorityExpired)
}

fn serial() -> Result<SerialNumber, CertError> {
    let mut serial: [u8; 16] = random::bytes().map_err(|_| CertError::Random)?;
    // Positive and without a leading zero octet.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&serial))
}

/// The authorities trusted for one purpose. A bundle holds several while an
/// authority is being replaced.
#[derive(Debug, Clone)]
pub struct TrustBundle {
    roots: Vec<CertificateDer<'static>>,
}

impl TrustBundle {
    pub fn new(
        roots: impl IntoIterator<Item = CertificateDer<'static>>,
    ) -> Result<Self, CertError> {
        let roots: Vec<_> = roots.into_iter().collect();
        for root in &roots {
            anchor_from_trusted_cert(root).map_err(|_| CertError::Malformed)?;
        }
        Ok(Self { roots })
    }

    pub fn certificates(&self) -> &[CertificateDer<'static>] {
        &self.roots
    }

    /// Verifies that `chain` (leaf first) leads to an authority of the
    /// bundle, is valid at `now` and permits `usage`.
    pub fn verify(
        &self,
        chain: &[CertificateDer<'_>],
        usage: Usage,
        now: i64,
    ) -> Result<(), CertError> {
        let (leaf, intermediates) = chain.split_first().ok_or(CertError::Malformed)?;
        let end_entity = EndEntityCert::try_from(leaf).map_err(CertError::Untrusted)?;
        let anchors: Vec<_> = self
            .roots
            .iter()
            .filter_map(|root| anchor_from_trusted_cert(root).ok())
            .collect();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            u64::try_from(now).unwrap_or(0),
        ));
        let usage = match usage {
            Usage::Client => KeyUsage::client_auth(),
            Usage::Server => KeyUsage::server_auth(),
        };
        end_entity
            .verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &anchors,
                intermediates,
                now,
                usage,
                None,
                None,
            )
            .map(|_| ())
            .map_err(CertError::Untrusted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::ServerName;

    const NOW: i64 = 1_800_000_000;
    const YEAR: i64 = 365 * 86400;

    fn authority(key_type: KeyType, name: &str) -> (CertificateAuthority, PrivateKey) {
        let validity = Validity {
            not_before: NOW - 60,
            not_after: NOW + 10 * YEAR,
        };
        CertificateAuthority::generate(key_type, name, validity).unwrap()
    }

    fn bundle(authorities: &[&CertificateAuthority]) -> TrustBundle {
        TrustBundle::new(authorities.iter().map(|a| a.certificate().clone())).unwrap()
    }

    fn leaf(usage: Usage) -> LeafSpec<'static> {
        LeafSpec {
            common_name: "jane",
            organization: Some("devs"),
            usage,
            dns_names: &[],
            ip_addresses: &[],
        }
    }

    const DAY: Validity = Validity {
        not_before: NOW - 300,
        not_after: NOW + 86400,
    };

    #[test]
    fn every_ca_key_type_issues_for_every_subject_key_type() {
        for ca_type in [KeyType::EcdsaP384, KeyType::EcdsaP256, KeyType::Ed25519] {
            let (ca, _) = authority(ca_type, "test-ca");
            for subject_type in [KeyType::EcdsaP384, KeyType::EcdsaP256, KeyType::Ed25519] {
                let key = PrivateKey::generate(subject_type).unwrap();
                let cert = ca
                    .issue(&leaf(Usage::Client), key.public_key(), DAY)
                    .unwrap();
                bundle(&[&ca])
                    .verify(std::slice::from_ref(&cert), Usage::Client, NOW)
                    .unwrap();
                let info = inspect(&cert).unwrap();
                assert_eq!(info.common_name.as_deref(), Some("jane"));
                assert_eq!(info.organizations, ["devs"]);
                assert_eq!(
                    (info.not_before, info.not_after),
                    (DAY.not_before, DAY.not_after)
                );
            }
        }
    }

    #[test]
    fn usage_time_and_authority_are_enforced() {
        let (ca, _) = authority(KeyType::EcdsaP256, "test-ca");
        let (other, _) = authority(KeyType::EcdsaP256, "test-ca");
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let cert = [ca
            .issue(&leaf(Usage::Client), key.public_key(), DAY)
            .unwrap()];
        let trust = bundle(&[&ca]);
        trust.verify(&cert, Usage::Client, NOW).unwrap();
        assert!(trust.verify(&cert, Usage::Server, NOW).is_err());
        assert!(
            trust
                .verify(&cert, Usage::Client, DAY.not_after + 1)
                .is_err()
        );
        assert!(
            trust
                .verify(&cert, Usage::Client, DAY.not_before - 1)
                .is_err()
        );
        assert!(bundle(&[&other]).verify(&cert, Usage::Client, NOW).is_err());
        assert!(trust.verify(&[], Usage::Client, NOW).is_err());
        assert!(bundle(&[]).verify(&cert, Usage::Client, NOW).is_err());
    }

    #[test]
    fn bundle_with_old_and_new_authority_accepts_both() {
        let (old, _) = authority(KeyType::EcdsaP256, "ca");
        let (new, _) = authority(KeyType::Ed25519, "ca");
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let trust = bundle(&[&new, &old]);
        for ca in [&old, &new] {
            let cert = ca
                .issue(&leaf(Usage::Server), key.public_key(), DAY)
                .unwrap();
            trust.verify(&[cert], Usage::Server, NOW).unwrap();
        }
        assert_eq!(trust.certificates().len(), 2);
    }

    #[test]
    fn subject_alternative_names() {
        let (ca, _) = authority(KeyType::EcdsaP256, "test-ca");
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let dns = ["kubernetes.default.svc".to_owned()];
        let ips = ["10.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        let spec = LeafSpec {
            dns_names: &dns,
            ip_addresses: &ips,
            ..leaf(Usage::Server)
        };
        let cert = ca.issue(&spec, key.public_key(), DAY).unwrap();
        let ee = EndEntityCert::try_from(&cert).unwrap();
        for name in ["kubernetes.default.svc", "10.0.0.1", "::1"] {
            ee.verify_is_valid_for_subject_name(&ServerName::try_from(name).unwrap())
                .unwrap();
        }
        let other = ServerName::try_from("kubernetes.default").unwrap();
        assert!(ee.verify_is_valid_for_subject_name(&other).is_err());

        let bad = ["not a name\u{e9}".to_owned()];
        let spec = LeafSpec {
            dns_names: &bad,
            ..leaf(Usage::Server)
        };
        assert!(matches!(
            ca.issue(&spec, key.public_key(), DAY),
            Err(CertError::InvalidDnsName(_))
        ));
    }

    #[test]
    fn validity_is_cut_to_the_authority() {
        let (ca, _) = authority(KeyType::EcdsaP256, "test-ca");
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let long = Validity {
            not_before: NOW,
            not_after: NOW + 100 * YEAR,
        };
        let cert = ca
            .issue(&leaf(Usage::Client), key.public_key(), long)
            .unwrap();
        assert_eq!(inspect(&cert).unwrap().not_after, ca.not_after());
        let late = Validity {
            not_before: ca.not_after(),
            not_after: ca.not_after() + 10,
        };
        assert!(matches!(
            ca.issue(&leaf(Usage::Client), key.public_key(), late),
            Err(CertError::AuthorityExpired)
        ));
    }

    #[test]
    fn serial_numbers_differ() {
        let (ca, _) = authority(KeyType::EcdsaP256, "test-ca");
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let a = ca
            .issue(&leaf(Usage::Client), key.public_key(), DAY)
            .unwrap();
        let b = ca
            .issue(&leaf(Usage::Client), key.public_key(), DAY)
            .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn restored_authority_issues_like_the_original() {
        for key_type in [KeyType::EcdsaP384, KeyType::EcdsaP256, KeyType::Ed25519] {
            let (ca, ca_key) = authority(key_type, "test-ca");
            let restored = CertificateAuthority::new(ca.certificate().clone(), &ca_key).unwrap();
            let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
            let cert = restored
                .issue(&leaf(Usage::Client), key.public_key(), DAY)
                .unwrap();
            bundle(&[&ca]).verify(&[cert], Usage::Client, NOW).unwrap();
            assert_eq!(restored.not_after(), ca.not_after());
        }
    }

    #[test]
    fn authority_with_a_foreign_key_or_shape_is_refused() {
        let (ca, ca_key) = authority(KeyType::EcdsaP256, "test-ca");
        let (_, other_key) = authority(KeyType::EcdsaP256, "test-ca");
        assert!(matches!(
            CertificateAuthority::new(ca.certificate().clone(), &other_key),
            Err(CertError::KeyMismatch)
        ));
        // A leaf is no authority, even with its own key.
        let leaf_key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let cert = ca
            .issue(&leaf(Usage::Client), leaf_key.public_key(), DAY)
            .unwrap();
        assert!(matches!(
            CertificateAuthority::new(cert, &leaf_key),
            Err(CertError::UnusableAuthority)
        ));
        assert!(matches!(
            CertificateAuthority::new(CertificateDer::from(vec![1, 2, 3]), &ca_key),
            Err(CertError::Malformed)
        ));
        assert!(TrustBundle::new([CertificateDer::from(vec![1, 2, 3])]).is_err());
    }
}
