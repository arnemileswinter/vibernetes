//! X.509: certificate authorities, leaf issuance, trust bundles, and the
//! subject fields read from a verified certificate.
//!
//! Times are seconds since the Unix epoch; this crate reads no clock.

use std::net::IpAddr;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SerialNumber, SigningKey,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, UnixTime};
use time::OffsetDateTime;
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::alg::KeyType;
use crate::csr::{CertificateRequest, ExtendedKeyUsage, KeyUsage as KeyUsageBit};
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
    #[error("the system has no trusted certificate authorities")]
    NoSystemRoots,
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

/// The names a certificate gives its subject besides the subject name itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectNames {
    pub dns_names: Vec<String>,
    pub email_addresses: Vec<String>,
}

/// Reads the subject alternative names. This verifies nothing.
pub fn subject_names(certificate: &CertificateDer<'_>) -> Result<SubjectNames, CertError> {
    let fields = der::parse_certificate(certificate).map_err(|_| CertError::Malformed)?;
    let names = fields.names.ok_or(CertError::Malformed)?;
    Ok(SubjectNames {
        dns_names: names.dns_names,
        email_addresses: names.email_addresses,
    })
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
    /// How this authority appears in what it issues: the encodings of its
    /// signature algorithm, its name as issuer and the extension naming its key.
    signature_algorithm: Vec<u8>,
    issuer: Vec<u8>,
    authority_key_identifier: Option<Vec<u8>>,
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
        let mut authority = Self {
            certificate,
            key,
            common_name: common_name.to_owned(),
            not_after: validity.not_after,
            signature_algorithm: Vec::new(),
            issuer: Vec::new(),
            authority_key_identifier: None,
        };
        authority.probe(private_key.public_key(), validity)?;
        Ok((authority, private_key))
    }

    /// Issues once through the certificate library and keeps how the
    /// authority is encoded there, so that certificates assembled here for
    /// certification requests name it identically.
    fn probe(
        &mut self,
        public_key: &PublicKey,
        validity: Validity,
    ) -> Result<CertificateDer<'static>, CertError> {
        let spec = LeafSpec {
            common_name: "self-test",
            organization: None,
            usage: Usage::Client,
            dns_names: &[],
            ip_addresses: &[],
        };
        let probe = self.issue(&spec, public_key, validity)?;
        let fields = der::parse_certificate(&probe).map_err(|_| CertError::Malformed)?;
        self.signature_algorithm = fields.signature_algorithm.to_vec();
        self.issuer = fields.issuer.to_vec();
        self.authority_key_identifier = fields.authority_key_identifier.map(<[u8]>::to_vec);
        Ok(probe)
    }

    /// Restores an authority from its certificate and key.
    pub fn new(certificate: CertificateDer<'static>, key: &PrivateKey) -> Result<Self, CertError> {
        let fields = der::parse_certificate(&certificate).map_err(|_| CertError::Malformed)?;
        if fields.key_bits != key.public_key().bits() {
            return Err(CertError::KeyMismatch);
        }
        let common_name = fields.common_name.ok_or(CertError::UnusableAuthority)?;
        let (not_before, not_after) = (fields.not_before, fields.not_after);
        let mut authority = Self {
            key: KeyPair::try_from(key.pkcs8())?,
            certificate,
            common_name,
            not_after,
            signature_algorithm: Vec::new(),
            issuer: Vec::new(),
            authority_key_identifier: None,
        };

        // Verify the probe, so that a certificate whose subject or
        // constraints this code cannot reproduce fails here and not at the
        // first client.
        let at = not_after.saturating_sub(1).max(not_before);
        let probe = authority.probe(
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

impl CertificateAuthority {
    /// Issues a certificate for a certification request: its subject, public
    /// key and names exactly as requested, the usages as given. The validity
    /// is cut to the authority's own.
    pub fn issue_for_request(
        &self,
        request: &CertificateRequest,
        key_usages: &[KeyUsageBit],
        extended_key_usages: &[ExtendedKeyUsage],
        validity: Validity,
    ) -> Result<CertificateDer<'static>, CertError> {
        let not_after = validity.not_after.min(self.not_after);
        if validity.not_before >= not_after {
            return Err(CertError::AuthorityExpired);
        }
        let serial: [u8; 16] = random::bytes().map_err(|_| CertError::Random)?;
        let mut serial = serial;
        serial[0] = (serial[0] & 0x7f) | 0x40;

        let mut extensions = Vec::new();
        if !key_usages.is_empty() {
            let bits = key_usages
                .iter()
                .fold(0u16, |bits, usage| bits | (0x8000 >> (*usage as u16)));
            let [first, second] = bits.to_be_bytes();
            let value = if second == 0 {
                vec![first.trailing_zeros().min(7) as u8, first]
            } else {
                vec![second.trailing_zeros().min(7) as u8, first, second]
            };
            extensions.extend(extension(
                OID_KEY_USAGE,
                true,
                &der::encode(der::BIT_STRING, &value),
            ));
        }
        if !extended_key_usages.is_empty() {
            let purposes: Vec<u8> = extended_key_usages
                .iter()
                .flat_map(|usage| der::encode(der::OID, usage.oid()))
                .collect();
            extensions.extend(extension(
                OID_EXTENDED_KEY_USAGE,
                false,
                &der::encode(der::SEQUENCE, &purposes),
            ));
        }
        // Not an authority.
        extensions.extend(extension(
            OID_BASIC_CONSTRAINTS,
            true,
            &der::encode(der::SEQUENCE, &[]),
        ));
        if let Some(identifier) = &self.authority_key_identifier {
            extensions.extend_from_slice(identifier);
        }
        let mut names = Vec::new();
        for (tag, values) in [
            (0x81, &request.email_addresses),
            (0x82, &request.dns_names),
            (0x86, &request.uris),
        ] {
            for value in values {
                names.extend(der::encode(tag, value.as_bytes()));
            }
        }
        for address in &request.ip_addresses {
            names.extend(match address {
                IpAddr::V4(v4) => der::encode(0x87, &v4.octets()),
                IpAddr::V6(v6) => der::encode(0x87, &v6.octets()),
            });
        }
        if !names.is_empty() {
            extensions.extend(extension(
                der::OID_SUBJECT_ALT_NAME,
                false,
                &der::encode(der::SEQUENCE, &names),
            ));
        }

        let mut tbs = der::encode(0xa0, &der::encode(der::INTEGER, &[2]));
        tbs.extend(der::encode(der::INTEGER, &serial));
        tbs.extend_from_slice(&self.signature_algorithm);
        tbs.extend_from_slice(&self.issuer);
        let mut window = der::encode_time(validity.not_before).map_err(|_| CertError::Malformed)?;
        window.extend(der::encode_time(not_after).map_err(|_| CertError::Malformed)?);
        tbs.extend(der::encode(der::SEQUENCE, &window));
        tbs.extend_from_slice(request.subject());
        tbs.extend_from_slice(request.spki());
        tbs.extend(der::encode(0xa3, &der::encode(der::SEQUENCE, &extensions)));
        let tbs = der::encode(der::SEQUENCE, &tbs);

        let mut signature = vec![0];
        signature.extend(self.key.sign(&tbs)?);
        let mut certificate = tbs;
        certificate.extend_from_slice(&self.signature_algorithm);
        certificate.extend(der::encode(der::BIT_STRING, &signature));
        Ok(der::encode(der::SEQUENCE, &certificate).into())
    }
}

const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = der::encode(der::OID, oid);
    if critical {
        body.extend(der::encode(der::BOOLEAN, &[0xff]));
    }
    body.extend(der::encode(der::OCTET_STRING, value));
    der::encode(der::SEQUENCE, &body)
}

/// The digest a pin is made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinDigest {
    Sha256,
    Sha384,
}

/// Whether the certificate certifies exactly this public key.
#[must_use]
pub fn certifies(certificate: &CertificateDer<'_>, key: &crate::key::PublicKey) -> bool {
    der::parse_certificate(certificate).is_ok_and(|fields| fields.spki == key.spki())
}

/// The pin of the key a certificate certifies: the SHA-384 of its
/// `SubjectPublicKeyInfo`. A certificate for another key never has it,
/// whoever signed it.
pub fn key_pin(certificate: &CertificateDer<'_>) -> Result<[u8; 48], CertError> {
    let fields = der::parse_certificate(certificate).map_err(|_| CertError::Malformed)?;
    Ok(crate::provider::sha384(fields.spki))
}

/// The pin of a certificate authority: a digest of its public key, written
/// `sha384:<hex>`. It identifies the authority to someone who does not have
/// its certificate yet. `sha256:` pins are understood as well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaPin {
    digest: PinDigest,
    value: Vec<u8>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("a pin is sha384:<96 hex digits> or sha256:<64 hex digits>")]
pub struct InvalidPin;

impl CaPin {
    fn digest(digest: PinDigest, certificate: &CertificateDer<'_>) -> Result<Vec<u8>, CertError> {
        let fields = der::parse_certificate(certificate).map_err(|_| CertError::Malformed)?;
        Ok(match digest {
            PinDigest::Sha256 => crate::provider::sha256(fields.spki).to_vec(),
            PinDigest::Sha384 => crate::provider::sha384(fields.spki).to_vec(),
        })
    }

    /// The pin of the authority with this certificate.
    pub fn of(certificate: &CertificateDer<'_>) -> Result<Self, CertError> {
        Ok(Self {
            digest: PinDigest::Sha384,
            value: Self::digest(PinDigest::Sha384, certificate)?,
        })
    }

    /// Whether the certificate carries the pinned public key.
    pub fn matches(&self, certificate: &CertificateDer<'_>) -> bool {
        Self::digest(self.digest, certificate).is_ok_and(|value| crate::ct::eq(&value, &self.value))
    }
}

impl std::str::FromStr for CaPin {
    type Err = InvalidPin;

    fn from_str(text: &str) -> Result<Self, InvalidPin> {
        let (digest, hex) = match text.split_once(':') {
            Some(("sha384", hex)) if hex.len() == 96 => (PinDigest::Sha384, hex),
            Some(("sha256", hex)) if hex.len() == 64 => (PinDigest::Sha256, hex),
            _ => return Err(InvalidPin),
        };
        let nibble = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let value = hex
            .as_bytes()
            .chunks(2)
            .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
            .collect::<Option<Vec<u8>>>()
            .ok_or(InvalidPin)?;
        Ok(Self { digest, value })
    }
}

impl std::fmt::Display for CaPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.digest {
            PinDigest::Sha256 => "sha256:",
            PinDigest::Sha384 => "sha384:",
        })?;
        self.value
            .iter()
            .try_for_each(|byte| write!(f, "{byte:02x}"))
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

/// Where Linux distributions keep the bundle of authorities the system trusts.
const SYSTEM_BUNDLES: [&str; 6] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The value of the object identifier 1.3.6.1.5.5.7.3.1.
const ID_KP_SERVER_AUTH: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 1];
/// The value of the object identifier 1.3.6.1.5.5.7.3.2.
const ID_KP_CLIENT_AUTH: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 2];

/// The authorities trusted for one purpose. A bundle holds several while an
/// authority is being replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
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

    /// The authorities the system trusts: the first bundle file found, as other TLS
    /// stacks on Linux find it, or the one `SSL_CERT_FILE` names. Certificates of the
    /// bundle that cannot be trust anchors are left out.
    pub fn system() -> Result<Self, CertError> {
        let named = std::env::var_os("SSL_CERT_FILE").map(std::path::PathBuf::from);
        let files = named
            .into_iter()
            .chain(SYSTEM_BUNDLES.iter().map(std::path::PathBuf::from));
        for file in files {
            let Ok(pem) = std::fs::read(&file) else {
                continue;
            };
            let roots: Vec<_> = CertificateDer::pem_slice_iter(&pem)
                .filter_map(Result::ok)
                .filter(|root| anchor_from_trusted_cert(root).is_ok())
                .collect();
            if !roots.is_empty() {
                return Ok(Self { roots });
            }
        }
        Err(CertError::NoSystemRoots)
    }

    pub fn certificates(&self) -> &[CertificateDer<'static>] {
        &self.roots
    }

    /// Verifies that `chain` (leaf first) leads to an authority of the
    /// bundle, is valid at `now` and names `usage`. A certificate that names no
    /// usage at all is good for none here.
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
        let usage = KeyUsage::required(match usage {
            Usage::Client => ID_KP_CLIENT_AUTH,
            Usage::Server => ID_KP_SERVER_AUTH,
        });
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

    fn request(key: &PrivateKey, dns: &[String], ips: &[IpAddr]) -> CertificateRequest {
        let spec = LeafSpec {
            common_name: "system:node:n1",
            organization: Some("system:nodes"),
            usage: Usage::Server,
            dns_names: dns,
            ip_addresses: ips,
        };
        CertificateRequest::from_der(&crate::csr::create(&spec, key).unwrap()).unwrap()
    }

    #[test]
    fn a_request_is_issued_as_requested_and_verifies() {
        let window = Validity {
            not_before: NOW - 300,
            not_after: NOW + 3600,
        };
        let dns = ["n1".to_owned()];
        let ips: [IpAddr; 2] = ["10.0.0.7".parse().unwrap(), "fd00::7".parse().unwrap()];
        for ca_type in [
            KeyType::EcdsaP384,
            KeyType::EcdsaP256,
            KeyType::Ed25519,
            KeyType::Rsa2048,
        ] {
            let (ca, ca_key) = authority(ca_type, "cluster");
            // Restored authorities issue the same way.
            let restored = CertificateAuthority::new(ca.certificate().clone(), &ca_key).unwrap();
            let trust = TrustBundle::new([ca.certificate().clone()]).unwrap();
            for issuer in [&ca, &restored] {
                let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
                let serving = issuer
                    .issue_for_request(
                        &request(&key, &dns, &ips),
                        &[KeyUsageBit::DigitalSignature, KeyUsageBit::KeyEncipherment],
                        &[ExtendedKeyUsage::ServerAuth],
                        window,
                    )
                    .unwrap();
                trust
                    .verify(std::slice::from_ref(&serving), Usage::Server, NOW)
                    .unwrap();
                assert!(
                    trust
                        .verify(std::slice::from_ref(&serving), Usage::Client, NOW)
                        .is_err()
                );
                assert!(
                    trust
                        .verify(std::slice::from_ref(&serving), Usage::Server, NOW + 3601)
                        .is_err()
                );
                let info = inspect(&serving).unwrap();
                assert_eq!(info.common_name.as_deref(), Some("system:node:n1"));
                assert_eq!(info.organizations, ["system:nodes"]);
                assert_eq!((info.not_before, info.not_after), (NOW - 300, NOW + 3600));
                let names = subject_names(&serving).unwrap();
                assert_eq!(names.dns_names, dns);
                assert!(names.email_addresses.is_empty());
                let end_entity = EndEntityCert::try_from(&serving).unwrap();
                for name in ["n1", "10.0.0.7", "fd00::7"] {
                    let name = ServerName::try_from(name).unwrap();
                    end_entity.verify_is_valid_for_subject_name(&name).unwrap();
                }
                let other = ServerName::try_from("n2").unwrap();
                assert!(end_entity.verify_is_valid_for_subject_name(&other).is_err());

                let client = issuer
                    .issue_for_request(
                        &request(&key, &[], &[]),
                        &[KeyUsageBit::DigitalSignature],
                        &[ExtendedKeyUsage::ClientAuth],
                        window,
                    )
                    .unwrap();
                trust
                    .verify(std::slice::from_ref(&client), Usage::Client, NOW)
                    .unwrap();
                assert!(trust.verify(&[client], Usage::Server, NOW).is_err());

                // A certificate that names no usage is neither a client's nor a server's.
                let unnamed = issuer
                    .issue_for_request(
                        &request(&key, &[], &[]),
                        &[KeyUsageBit::DigitalSignature],
                        &[],
                        window,
                    )
                    .unwrap();
                for usage in [Usage::Client, Usage::Server] {
                    assert!(
                        trust
                            .verify(std::slice::from_ref(&unnamed), usage, NOW)
                            .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn a_request_is_not_issued_beyond_the_authority() {
        let (ca, _) = authority(KeyType::DEFAULT, "cluster");
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let request = request(&key, &[], &[]);
        let issue = |not_before, not_after| {
            ca.issue_for_request(
                &request,
                &[KeyUsageBit::DigitalSignature],
                &[ExtendedKeyUsage::ClientAuth],
                Validity {
                    not_before,
                    not_after,
                },
            )
        };
        let long = issue(NOW, ca.not_after() + YEAR).unwrap();
        assert_eq!(inspect(&long).unwrap().not_after, ca.not_after());
        assert!(matches!(
            issue(ca.not_after(), ca.not_after() + 1),
            Err(CertError::AuthorityExpired)
        ));
    }

    #[test]
    fn times_are_encoded_as_x509_wants_them() {
        for (seconds, expected) in [
            (0, "\x17\x0d700101000000Z"),
            (951_782_400, "\x17\x0d000229000000Z"),
            (1_800_000_000, "\x17\x0d270115080000Z"),
            (2_524_607_999, "\x17\x0d491231235959Z"),
            (2_524_608_000, "\x18\x0f20500101000000Z"),
        ] {
            assert_eq!(
                der::encode_time(seconds).unwrap(),
                expected.as_bytes(),
                "{seconds}"
            );
        }
    }

    #[test]
    fn a_pin_names_the_public_key_of_an_authority() {
        let (ca, _) = authority(KeyType::DEFAULT, "cluster");
        let (other, _) = authority(KeyType::DEFAULT, "cluster");
        let pin = CaPin::of(ca.certificate()).unwrap();
        let text = pin.to_string();
        assert!(text.starts_with("sha384:") && text.len() == 7 + 96);
        assert_eq!(text.parse::<CaPin>().unwrap(), pin);
        assert!(pin.matches(ca.certificate()));
        assert!(!pin.matches(other.certificate()));

        let sha256: String =
            crate::provider::sha256(der::parse_certificate(ca.certificate()).unwrap().spki)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
        let short: CaPin = format!("sha256:{sha256}").parse().unwrap();
        assert!(short.matches(ca.certificate()) && !short.matches(other.certificate()));

        for bad in [
            "",
            "sha384:",
            "sha512:00",
            "sha256:zz",
            &text[..50],
            &text.to_uppercase(),
        ] {
            assert_eq!(bad.parse::<CaPin>(), Err(InvalidPin), "{bad}");
        }
    }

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
    fn an_intermediate_in_a_bundle_is_an_authority_by_itself() {
        let window = |params: &mut CertificateParams| {
            params.serial_number = Some(serial().unwrap());
            params.not_before = timestamp(NOW - 60).unwrap();
            params.not_after = timestamp(NOW + YEAR).unwrap();
        };
        let root_key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let root_pair = KeyPair::try_from(root_key.pkcs8()).unwrap();
        let root_params = || {
            let mut params = CertificateAuthority::params("root");
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
        };
        let mut params = root_params();
        window(&mut params);
        let root = params.self_signed(&root_pair).unwrap().der().clone();

        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let mut params = CertificateAuthority::params("intermediate");
        window(&mut params);
        params.use_authority_key_identifier_extension = true;
        // What a client sends along needs the usage itself; what is in the bundle does not.
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let subject = SubjectKey::new(key.public_key()).unwrap();
        let issuer = Issuer::new(root_params(), &root_pair);
        let certificate = params.signed_by(&subject, &issuer).unwrap().der().clone();
        let intermediate = CertificateAuthority::new(certificate.clone(), &key).unwrap();

        let client = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let issued = intermediate
            .issue(&leaf(Usage::Client), client.public_key(), DAY)
            .unwrap();
        let alone = TrustBundle::new([certificate.clone()]).unwrap();
        let above = TrustBundle::new([root]).unwrap();
        alone
            .verify(std::slice::from_ref(&issued), Usage::Client, NOW)
            .unwrap();
        above
            .verify(&[issued.clone(), certificate], Usage::Client, NOW)
            .unwrap();
        // Without the intermediate nothing leads to the root.
        assert!(
            above
                .verify(std::slice::from_ref(&issued), Usage::Client, NOW)
                .is_err()
        );
        let (other, _) = authority(KeyType::EcdsaP256, "other");
        let foreign = other
            .issue(&leaf(Usage::Client), client.public_key(), DAY)
            .unwrap();
        assert!(alone.verify(&[foreign], Usage::Client, NOW).is_err());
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
