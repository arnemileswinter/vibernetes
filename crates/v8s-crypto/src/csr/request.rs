//! Certification requests that ask for something: made for a key and a subject, and read
//! with their proof of possession checked.

use std::net::IpAddr;

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};

use crate::cert::{CertError, LeafSpec};
use crate::der;
use crate::key::{PrivateKey, PublicKey};
use crate::provider;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CsrError {
    #[error("malformed certificate request")]
    Malformed,
    #[error("unsupported key or signature algorithm in certificate request")]
    Unsupported,
    #[error("certificate request is not signed by its own key")]
    BadSignature,
}

/// Creates a DER certification request for `key` asserting the subject and
/// names of `spec`. What the certificate may be used for is not part of the
/// request; the issuer decides it.
pub fn create(spec: &LeafSpec<'_>, key: &PrivateKey) -> Result<Vec<u8>, CertError> {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    if let Some(organization) = spec.organization {
        params
            .distinguished_name
            .push(DnType::OrganizationName, organization);
    }
    params
        .distinguished_name
        .push(DnType::CommonName, spec.common_name);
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
    let key = KeyPair::try_from(key.pkcs8())?;
    Ok(params.serialize_request(&key)?.der().to_vec())
}

/// A certification request whose signature has been verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRequest {
    pub common_name: Option<String>,
    pub organizations: Vec<String>,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    pub email_addresses: Vec<String>,
    pub uris: Vec<String>,
    subject: Vec<u8>,
    public_key: PublicKey,
}

/// Who a request asks a certificate for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestSubject {
    /// The last one, if the subject has several.
    pub common_name: Option<String>,
    pub organizations: Vec<String>,
}

impl RequestSubject {
    /// Reads the subject of a DER request as it is read from the certificate issued
    /// for it, whatever string type an attribute is encoded in. A subject with a string
    /// type no certificate is read with is malformed. Whether the holder of the
    /// private key made the request is not verified.
    pub fn from_der(der: &[u8]) -> Result<Self, CsrError> {
        let fields = der::parse_request(der).map_err(|_| CsrError::Malformed)?;
        Ok(Self {
            common_name: fields.common_name,
            organizations: fields.organizations,
        })
    }
}

impl CertificateRequest {
    /// Reads a DER request and verifies that the holder of the private key made it.
    pub fn from_der(der: &[u8]) -> Result<Self, CsrError> {
        let fields = der::parse_request(der).map_err(|_| CsrError::Malformed)?;
        let public_key = PublicKey::from_spki(fields.spki).map_err(|_| CsrError::Unsupported)?;
        let verified = provider::verify_x509(
            public_key.key_type(),
            public_key.bits(),
            fields.signature_algorithm,
            fields.info,
            fields.signature,
        );
        if !verified {
            return Err(CsrError::BadSignature);
        }
        Ok(Self {
            common_name: fields.common_name,
            organizations: fields.organizations,
            dns_names: fields.names.dns_names,
            ip_addresses: fields.names.ip_addresses,
            email_addresses: fields.names.email_addresses,
            uris: fields.names.uris,
            subject: fields.subject.to_vec(),
            public_key,
        })
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The DER subject name, exactly as requested.
    pub(crate) fn subject(&self) -> &[u8] {
        &self.subject
    }
}

/// The bits of the X.509 key usage extension, in their order there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyUsage {
    DigitalSignature,
    ContentCommitment,
    KeyEncipherment,
    DataEncipherment,
    KeyAgreement,
    CertSign,
    CrlSign,
    EncipherOnly,
    DecipherOnly,
}

/// The purposes of the X.509 extended key usage extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendedKeyUsage {
    Any,
    ServerAuth,
    ClientAuth,
    CodeSigning,
    EmailProtection,
    IpsecEndSystem,
    IpsecTunnel,
    IpsecUser,
    TimeStamping,
    OcspSigning,
    MicrosoftServerGatedCrypto,
    NetscapeServerGatedCrypto,
}

impl ExtendedKeyUsage {
    pub(crate) fn oid(self) -> &'static [u8] {
        const PKIX: [u8; 7] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03];
        const fn pkix(purpose: u8) -> [u8; 8] {
            let p = PKIX;
            [p[0], p[1], p[2], p[3], p[4], p[5], p[6], purpose]
        }
        match self {
            Self::Any => &[0x55, 0x1d, 0x25, 0x00],
            Self::ServerAuth => &const { pkix(1) },
            Self::ClientAuth => &const { pkix(2) },
            Self::CodeSigning => &const { pkix(3) },
            Self::EmailProtection => &const { pkix(4) },
            Self::IpsecEndSystem => &const { pkix(5) },
            Self::IpsecTunnel => &const { pkix(6) },
            Self::IpsecUser => &const { pkix(7) },
            Self::TimeStamping => &const { pkix(8) },
            Self::OcspSigning => &const { pkix(9) },
            Self::MicrosoftServerGatedCrypto => {
                &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0a, 0x03, 0x03]
            }
            Self::NetscapeServerGatedCrypto => {
                &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x04, 0x01]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg::KeyType;
    use crate::cert::Usage;

    fn spec<'a>(dns_names: &'a [String], ip_addresses: &'a [IpAddr]) -> LeafSpec<'a> {
        LeafSpec {
            common_name: "system:node:n1",
            organization: Some("system:nodes"),
            usage: Usage::Client,
            dns_names,
            ip_addresses,
        }
    }

    #[test]
    fn a_request_round_trips_for_every_key_type() {
        let dns = ["n1".to_owned(), "n1.example".to_owned()];
        let ips: [IpAddr; 2] = ["10.0.0.7".parse().unwrap(), "fd00::7".parse().unwrap()];
        for key_type in [
            KeyType::EcdsaP384,
            KeyType::EcdsaP256,
            KeyType::Ed25519,
            KeyType::Rsa2048,
        ] {
            let key = PrivateKey::generate(key_type).unwrap();
            let der = create(&spec(&dns, &ips), &key).unwrap();
            let request = CertificateRequest::from_der(&der).unwrap();
            assert_eq!(request.common_name.as_deref(), Some("system:node:n1"));
            assert_eq!(request.organizations, ["system:nodes"]);
            assert_eq!(request.dns_names, dns);
            assert_eq!(request.ip_addresses, ips);
            assert!(request.email_addresses.is_empty() && request.uris.is_empty());
            assert_eq!(request.public_key(), key.public_key());
        }
    }

    #[test]
    fn a_request_without_names_has_none() {
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let request = CertificateRequest::from_der(&create(&spec(&[], &[]), &key).unwrap());
        let request = request.unwrap();
        assert!(request.dns_names.is_empty() && request.ip_addresses.is_empty());
    }

    #[test]
    fn a_request_altered_after_signing_is_rejected() {
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let mut der = create(&spec(&[], &[]), &key).unwrap();
        let at = der
            .windows(b"system:node:n1".len())
            .position(|w| w == b"system:node:n1")
            .unwrap();
        der[at + 13] = b'2';
        assert_eq!(
            CertificateRequest::from_der(&der),
            Err(CsrError::BadSignature)
        );
        assert_eq!(
            CertificateRequest::from_der(&der[..der.len() - 1]),
            Err(CsrError::Malformed)
        );
        assert_eq!(CertificateRequest::from_der(b""), Err(CsrError::Malformed));
    }

    #[test]
    fn all_name_kinds_are_read() {
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, "jane");
        params.subject_alt_names = vec![
            SanType::DnsName("a.example".try_into().unwrap()),
            SanType::Rfc822Name("j@example.com".try_into().unwrap()),
            SanType::URI("spiffe://x/y".try_into().unwrap()),
            SanType::IpAddress("192.0.2.1".parse().unwrap()),
        ];
        let pair = KeyPair::try_from(key.pkcs8()).unwrap();
        let der = params.serialize_request(&pair).unwrap().der().to_vec();
        let request = CertificateRequest::from_der(&der).unwrap();
        assert_eq!(request.dns_names, ["a.example"]);
        assert_eq!(request.email_addresses, ["j@example.com"]);
        assert_eq!(request.uris, ["spiffe://x/y"]);
        assert_eq!(
            request.ip_addresses,
            ["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert!(request.organizations.is_empty());
    }
}
