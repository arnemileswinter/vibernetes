//! Certificate signing requests against the cluster's authorities: the PKI side of the
//! built-in signers of the certificates API.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateSigningRequestDer};
use thiserror::Error;
use v8s_crypto::cert::{CertError, Validity, inspect};
use v8s_crypto::csr::{CertificateRequest, CsrError, ExtendedKeyUsage, KeyUsage};

use super::{Authority, BACKDATE, Pki, pem_encode, unix};

/// Certificates living shorter than this are not cut short by the backdating.
const SHORT: Duration = Duration::from_secs(8 * 3600);

#[derive(Debug, Error)]
pub enum RequestError {
    #[error("PEM block type must be CERTIFICATE REQUEST")]
    NotPem,
    #[error(transparent)]
    Request(#[from] CsrError),
    #[error("unrecognized usage values: {0:?}")]
    Usages(Vec<String>),
    #[error(
        "usages must name exactly one of \"server auth\" and \"client auth\": a certificate \
         is signed either for serving or for a client"
    )]
    Role,
    #[error("the signer has expired")]
    AuthorityExpired,
    #[error("failed to sign certificate: {0}")]
    Sign(CertError),
}

/// The request in a PEM document. Whoever judges a request reads it with this, as the
/// signer does: two readings of one document could be of two requests.
pub(crate) fn request_der(
    pem: &[u8],
) -> Result<CertificateSigningRequestDer<'static>, RequestError> {
    CertificateSigningRequestDer::from_pem_slice(pem).map_err(|_| RequestError::NotPem)
}

/// Reads a PEM `CERTIFICATE REQUEST` and verifies its proof of possession.
pub fn inspect_request(pem: &[u8]) -> Result<CertificateRequest, RequestError> {
    Ok(CertificateRequest::from_der(&request_der(pem)?)?)
}

/// When the first certificate of a PEM document expires.
pub fn certificate_expiry(pem: &[u8]) -> Option<SystemTime> {
    let certificate = CertificateDer::from_pem_slice(pem).ok()?;
    let not_after = u64::try_from(inspect(&certificate).ok()?.not_after).ok()?;
    Some(UNIX_EPOCH + Duration::from_secs(not_after))
}

/// Translates usages from their names in the certificates API.
fn usages(names: &[String]) -> Result<(Vec<KeyUsage>, Vec<ExtendedKeyUsage>), RequestError> {
    let mut key_usages = Vec::new();
    let mut extended = Vec::new();
    let mut unrecognized = Vec::new();
    for name in names {
        let key_usage = match name.as_str() {
            "signing" | "digital signature" => Some(KeyUsage::DigitalSignature),
            "content commitment" => Some(KeyUsage::ContentCommitment),
            "key encipherment" => Some(KeyUsage::KeyEncipherment),
            "key agreement" => Some(KeyUsage::KeyAgreement),
            "data encipherment" => Some(KeyUsage::DataEncipherment),
            "cert sign" => Some(KeyUsage::CertSign),
            "crl sign" => Some(KeyUsage::CrlSign),
            "encipher only" => Some(KeyUsage::EncipherOnly),
            "decipher only" => Some(KeyUsage::DecipherOnly),
            _ => None,
        };
        let extended_usage = match name.as_str() {
            "any" => Some(ExtendedKeyUsage::Any),
            "server auth" => Some(ExtendedKeyUsage::ServerAuth),
            "client auth" => Some(ExtendedKeyUsage::ClientAuth),
            "code signing" => Some(ExtendedKeyUsage::CodeSigning),
            "email protection" | "s/mime" => Some(ExtendedKeyUsage::EmailProtection),
            "ipsec end system" => Some(ExtendedKeyUsage::IpsecEndSystem),
            "ipsec tunnel" => Some(ExtendedKeyUsage::IpsecTunnel),
            "ipsec user" => Some(ExtendedKeyUsage::IpsecUser),
            "timestamping" => Some(ExtendedKeyUsage::TimeStamping),
            "ocsp signing" => Some(ExtendedKeyUsage::OcspSigning),
            "microsoft sgc" => Some(ExtendedKeyUsage::MicrosoftServerGatedCrypto),
            "netscape sgc" => Some(ExtendedKeyUsage::NetscapeServerGatedCrypto),
            _ => None,
        };
        match (key_usage, extended_usage) {
            (Some(usage), _) if !key_usages.contains(&usage) => key_usages.push(usage),
            (None, Some(usage)) if !extended.contains(&usage) => extended.push(usage),
            (None, None) => unrecognized.push(name.clone()),
            _ => {}
        }
    }
    if !unrecognized.is_empty() {
        return Err(RequestError::Usages(unrecognized));
    }
    extended.sort_by_key(|usage| *usage as u8);
    Ok((key_usages, extended))
}

impl Authority {
    /// Issues the certificate a PEM request asks for and returns it as PEM: subject, key
    /// and names as requested, `usages` as named in the certificates API. It is valid from
    /// five minutes before `now` for `ttl`, and never beyond the authority.
    pub fn sign_request(
        &self,
        request: &[u8],
        usages_wanted: &[String],
        ttl: Duration,
        now: SystemTime,
    ) -> Result<String, RequestError> {
        let request = inspect_request(request)?;
        let (key_usages, extended) = usages(usages_wanted)?;
        let now = unix(now);
        let ttl_seconds = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        // A long-lived certificate ends `ttl` after it begins; a short one would lose a
        // noticeable part of its life that way.
        let not_after = if ttl < SHORT {
            now.saturating_add(ttl_seconds)
        } else {
            now.saturating_add(ttl_seconds) - BACKDATE
        };
        if now >= self.issuer.not_after() {
            return Err(RequestError::AuthorityExpired);
        }
        let validity = Validity {
            not_before: now - BACKDATE,
            not_after,
        };
        let certificate = self
            .issuer
            .issue_for_request(&request, &key_usages, &extended, validity)
            .map_err(|error| match error {
                CertError::AuthorityExpired => RequestError::AuthorityExpired,
                error => RequestError::Sign(error),
            })?;
        Ok(pem_encode("CERTIFICATE", &certificate))
    }
}

impl Pki {
    /// Signs a request with the authority of the role its usages name: the kubelet
    /// authority for `server auth`, the client authority for `client auth`. A request
    /// for both, or for neither, would pass in both roles and is refused. The server
    /// authority signs no request at all, whoever approved it.
    pub fn sign_request(
        &self,
        request: &[u8],
        usages_wanted: &[String],
        ttl: Duration,
        now: SystemTime,
    ) -> Result<String, RequestError> {
        let wants = |usage: &str| usages_wanted.iter().any(|wanted| wanted == usage);
        let authority = match (wants("server auth"), wants("client auth")) {
            (true, false) => self.kubelet_ca(),
            (false, true) => self.client_ca(),
            _ => return Err(RequestError::Role),
        };
        authority.sign_request(request, usages_wanted, ttl, now)
    }
}

#[cfg(test)]
mod tests {
    use v8s_crypto::alg::KeyType;
    use v8s_crypto::cert::{LeafSpec, Usage};
    use v8s_crypto::key::PrivateKey;

    use super::*;
    use crate::pki::tests::{TempDir, test_pki};

    fn request_pem(common_name: &str, dns_names: &[String]) -> Vec<u8> {
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let spec = LeafSpec {
            common_name,
            organization: Some("system:nodes"),
            usage: Usage::Client,
            dns_names,
            ip_addresses: &[],
        };
        let der = v8s_crypto::csr::create(&spec, &key).unwrap();
        pem_encode("CERTIFICATE REQUEST", &der).into_bytes()
    }

    fn names(usages: &[&str]) -> Vec<String> {
        usages.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_signed_request_verifies_for_its_usage_and_lifetime() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let ca = pki.client_ca();
        let now = SystemTime::now();
        let at = unix(now);

        let request = request_pem("system:node:n1", &[]);
        assert_eq!(
            inspect_request(&request).unwrap().common_name.as_deref(),
            Some("system:node:n1")
        );
        let client = names(&["digital signature", "client auth"]);
        for (ttl, lifetime) in [
            (600, 600),
            (8 * 3600, 8 * 3600 - 300),
            (90 * 86400, 90 * 86400 - 300),
        ] {
            let pem = ca
                .sign_request(&request, &client, Duration::from_secs(ttl), now)
                .unwrap();
            let certificate = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            ca.trust()
                .verify(std::slice::from_ref(&certificate), Usage::Client, at)
                .unwrap();
            assert!(
                ca.trust()
                    .verify(std::slice::from_ref(&certificate), Usage::Server, at)
                    .is_err()
            );
            let info = inspect(&certificate).unwrap();
            assert_eq!(info.not_before, at - 300);
            assert_eq!(info.not_after, at + i64::from(lifetime), "{ttl}");
            assert_eq!(
                certificate_expiry(pem.as_bytes()),
                Some(UNIX_EPOCH + Duration::from_secs(u64::try_from(info.not_after).unwrap()))
            );
        }

        let serving = request_pem("system:node:n1", &["n1".to_owned()]);
        let server = names(&["digital signature", "key encipherment", "server auth"]);
        let pem = pki
            .sign_request(&serving, &server, Duration::from_secs(3600), now)
            .unwrap();
        let certificate = [CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()];
        pki.kubelet_ca()
            .trust()
            .verify(&certificate, Usage::Server, at)
            .unwrap();
        for usage in [Usage::Server, Usage::Client] {
            assert!(ca.trust().verify(&certificate, usage, at).is_err());
            // Whatever names it holds, no client takes it for the API server's.
            let server = pki.server_ca().trust();
            assert!(server.verify(&certificate, usage, at).is_err());
        }

        // The usages choose the authority, and must choose one.
        let pem = pki
            .sign_request(&request, &client, Duration::from_secs(3600), now)
            .unwrap();
        let certificate = [CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()];
        ca.trust().verify(&certificate, Usage::Client, at).unwrap();
        for usage in [Usage::Server, Usage::Client] {
            let trust = pki.server_ca().trust();
            assert!(trust.verify(&certificate, usage, at).is_err());
        }
        for usages in [
            &["digital signature", "server auth", "client auth"][..],
            &["digital signature"],
            &[],
        ] {
            let refused = pki.sign_request(&request, &names(usages), Duration::from_secs(600), now);
            assert!(matches!(refused, Err(RequestError::Role)), "{usages:?}");
        }

        // Beyond the authority there is nothing to issue.
        let long = ca
            .sign_request(
                &request,
                &client,
                Duration::from_secs(100 * 365 * 86400),
                now,
            )
            .unwrap();
        let certificate = CertificateDer::from_pem_slice(long.as_bytes()).unwrap();
        assert_eq!(
            inspect(&certificate).unwrap().not_after,
            inspect(ca.certificate()).unwrap().not_after
        );
        let late = now + Duration::from_secs(11 * 365 * 86400);
        assert!(matches!(
            ca.sign_request(&request, &client, Duration::from_secs(600), late),
            Err(RequestError::AuthorityExpired)
        ));
    }

    #[test]
    fn usages_have_the_names_of_the_certificates_api() {
        let all = names(&[
            "signing",
            "digital signature",
            "content commitment",
            "key encipherment",
            "key agreement",
            "data encipherment",
            "cert sign",
            "crl sign",
            "encipher only",
            "decipher only",
            "any",
            "server auth",
            "client auth",
            "code signing",
            "email protection",
            "s/mime",
            "ipsec end system",
            "ipsec tunnel",
            "ipsec user",
            "timestamping",
            "ocsp signing",
            "microsoft sgc",
            "netscape sgc",
        ]);
        let (key_usages, extended) = usages(&all).unwrap();
        assert_eq!(key_usages.len(), 9);
        assert_eq!(extended.len(), 12);
        assert_eq!(
            extended[..3],
            [
                ExtendedKeyUsage::Any,
                ExtendedKeyUsage::ServerAuth,
                ExtendedKeyUsage::ClientAuth
            ]
        );
        assert!(matches!(
            usages(&names(&["client auth", "Client Auth", "x"])),
            Err(RequestError::Usages(unknown)) if unknown == ["Client Auth", "x"]
        ));
        assert!(usages(&[]).is_ok_and(|(k, e)| k.is_empty() && e.is_empty()));
    }

    #[test]
    fn what_is_not_a_request_is_refused() {
        assert!(matches!(
            inspect_request(b"nope"),
            Err(RequestError::NotPem)
        ));
        let certificate = pem_encode("CERTIFICATE", b"x");
        assert!(matches!(
            inspect_request(certificate.as_bytes()),
            Err(RequestError::NotPem)
        ));
        let garbage = pem_encode("CERTIFICATE REQUEST", b"x");
        assert!(matches!(
            inspect_request(garbage.as_bytes()),
            Err(RequestError::Request(CsrError::Malformed))
        ));
        assert_eq!(certificate_expiry(b"nope"), None);
    }
}
