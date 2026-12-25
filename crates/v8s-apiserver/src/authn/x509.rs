//! Client certificates of the cluster authority: the common name is the
//! user, the organizations are the groups.

use super::{Authenticator, AuthnError, CREDENTIAL_ID_KEY, Credentials, UserInfo};
use crate::tls::ClientAuthority;

pub struct X509;

impl Authenticator for X509 {
    fn authenticate(&self, credentials: &Credentials<'_>) -> Result<Option<UserInfo>, AuthnError> {
        let Some(certificate) = credentials.peer_certificate else {
            return Ok(None);
        };
        if certificate.authority != ClientAuthority::Cluster {
            return Err(AuthnError::UntrustedCertificate);
        }
        // The handshake checked validity once; the connection may have outlived it.
        if certificate.is_expired(credentials.now) {
            return Err(AuthnError::CertificateExpired);
        }
        let Some(name) = certificate
            .common_name
            .as_deref()
            .filter(|name| !name.is_empty())
        else {
            return Ok(None);
        };
        let uid = match certificate.uids.as_slice() {
            [] => String::new(),
            [uid] if uid.is_empty() => return Err(AuthnError::EmptyCertificateUid),
            [uid] => uid.clone(),
            uids => return Err(AuthnError::MultipleCertificateUids(uids.to_vec())),
        };
        let fingerprint: String = certificate
            .fingerprint
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Some(UserInfo {
            name: name.to_owned(),
            uid,
            groups: certificate.organizations.clone(),
            extra: [(
                CREDENTIAL_ID_KEY.to_owned(),
                vec![format!("X509SHA256={fingerprint}")],
            )]
            .into(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use http::HeaderMap;

    use super::*;
    use crate::tls::PeerCertificate;

    fn certificate() -> PeerCertificate {
        PeerCertificate {
            authority: ClientAuthority::Cluster,
            common_name: Some("jane".to_owned()),
            organizations: vec!["devs".to_owned(), "ops".to_owned()],
            uids: vec![],
            fingerprint: [0xab; 32],
            not_after: 1000,
        }
    }

    fn authenticate(
        certificate: Option<&PeerCertificate>,
        now: u64,
    ) -> Result<Option<UserInfo>, AuthnError> {
        X509.authenticate(&Credentials {
            peer_certificate: certificate,
            headers: &HeaderMap::new(),
            now: SystemTime::UNIX_EPOCH + Duration::from_secs(now),
        })
    }

    #[test]
    fn common_name_and_organizations_become_user_and_groups() {
        let user = authenticate(Some(&certificate()), 10).unwrap().unwrap();
        assert_eq!(user.name, "jane");
        assert_eq!(user.uid, "");
        assert_eq!(user.groups, ["devs", "ops"]);
        assert_eq!(
            user.extra["authentication.kubernetes.io/credential-id"],
            [format!("X509SHA256={}", "ab".repeat(32))]
        );
    }

    #[test]
    fn no_certificate_or_no_common_name_is_not_an_identity() {
        assert!(authenticate(None, 10).unwrap().is_none());
        for common_name in [None, Some(String::new())] {
            let certificate = PeerCertificate {
                common_name,
                ..certificate()
            };
            assert!(authenticate(Some(&certificate), 10).unwrap().is_none());
        }
    }

    #[test]
    fn other_authorities_and_expired_certificates_are_rejected() {
        let front_proxy = PeerCertificate {
            authority: ClientAuthority::FrontProxy,
            ..certificate()
        };
        assert!(matches!(
            authenticate(Some(&front_proxy), 10),
            Err(AuthnError::UntrustedCertificate)
        ));
        assert!(authenticate(Some(&certificate()), 1000).unwrap().is_some());
        assert!(matches!(
            authenticate(Some(&certificate()), 1001),
            Err(AuthnError::CertificateExpired)
        ));
    }

    #[test]
    fn uid_attribute() {
        let with = |uids: &[&str]| {
            let uids = uids.iter().map(|uid| (*uid).to_owned()).collect();
            authenticate(
                Some(&PeerCertificate {
                    uids,
                    ..certificate()
                }),
                10,
            )
        };
        assert_eq!(with(&["1234"]).unwrap().unwrap().uid, "1234");
        assert!(matches!(with(&[""]), Err(AuthnError::EmptyCertificateUid)));
        assert!(matches!(
            with(&["a", "b"]),
            Err(AuthnError::MultipleCertificateUids(_))
        ));
    }
}
