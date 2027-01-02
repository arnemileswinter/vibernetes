//! Client certificates of the cluster authority and of further ones: the common name is
//! the user, the organizations are the groups. The certificate of a node counts only while
//! its key is the node's. A further authority names nobody the cluster keeps for itself.

use super::{Authenticator, AuthnError, CREDENTIAL_ID_KEY, Credentials, LookupError, UserInfo};
use crate::registry::Registry;
use crate::registry::node_identity::{KeyRole, NODE_NETWORK_USER_PREFIX, NODE_USER_PREFIX};
use crate::tls::ClientAuthority;

/// Who a node name belongs to now.
pub trait NodeKeys: Send + Sync {
    /// Whether `pin`, the SHA-384 of a public key, is a key of `node` in that role.
    fn holds(&self, node: &str, role: KeyRole, pin: &[u8]) -> Result<bool, LookupError>;
}

impl NodeKeys for Registry {
    fn holds(&self, node: &str, role: KeyRole, pin: &[u8]) -> Result<bool, LookupError> {
        self.node_identities().holds(node, role, pin)
    }
}

pub struct X509<N> {
    nodes: N,
}

impl<N: NodeKeys> X509<N> {
    pub fn new(nodes: N) -> Self {
        Self { nodes }
    }
}

/// The node a common name says it is, and as what.
fn node_of(common_name: &str) -> Option<(&str, KeyRole)> {
    let client = common_name.strip_prefix(NODE_USER_PREFIX);
    let network = common_name.strip_prefix(NODE_NETWORK_USER_PREFIX);
    client
        .map(|node| (node, KeyRole::Client))
        .or(network.map(|node| (node, KeyRole::Network)))
}

/// Whether a user or group is of those only the cluster's own authority vouches for:
/// Kubernetes' and Vibernetes' own.
fn is_reserved(name: &str) -> bool {
    RESERVED_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

const RESERVED_PREFIXES: [&str; 2] = ["system:", "vibernetes:"];

impl<N: NodeKeys> Authenticator for X509<N> {
    fn authenticate(&self, credentials: &Credentials<'_>) -> Result<Option<UserInfo>, AuthnError> {
        let Some(certificate) = credentials.peer_certificate else {
            return Ok(None);
        };
        let further = match certificate.authority {
            ClientAuthority::Cluster => false,
            ClientAuthority::Further => true,
            ClientAuthority::FrontProxy => return Err(AuthnError::UntrustedCertificate),
        };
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
        if further {
            let names =
                std::iter::once(name).chain(certificate.organizations.iter().map(String::as_str));
            if let Some(reserved) = names.into_iter().find(|name| is_reserved(name)) {
                return Err(AuthnError::ReservedName(reserved.to_owned()));
            }
        }
        if let Some((node, role)) = node_of(name)
            && !self.nodes.holds(node, role, &certificate.key_pin)?
        {
            return Err(AuthnError::NotTheNode(node.to_owned()));
        }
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

    /// Node `n1` has the key [1; 48] as a client and [2; 48] as a network client.
    struct Bound;

    impl NodeKeys for Bound {
        fn holds(&self, node: &str, role: KeyRole, pin: &[u8]) -> Result<bool, LookupError> {
            if node == "unreadable" {
                return Err(LookupError("damaged".to_owned()));
            }
            let own = match role {
                KeyRole::Client => 1,
                KeyRole::Network => 2,
                KeyRole::Serving => return Ok(false),
            };
            Ok(node == "n1" && pin == [own; 48])
        }
    }

    fn certificate() -> PeerCertificate {
        PeerCertificate {
            authority: ClientAuthority::Cluster,
            common_name: Some("jane".to_owned()),
            organizations: vec!["devs".to_owned(), "ops".to_owned()],
            uids: vec![],
            fingerprint: [0xab; 32],
            key_pin: [1; 48],
            not_after: 1000,
        }
    }

    fn authenticate(
        certificate: Option<&PeerCertificate>,
        now: u64,
    ) -> Result<Option<UserInfo>, AuthnError> {
        X509::new(Bound).authenticate(&Credentials {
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
    fn a_further_authority_names_users_but_none_the_cluster_keeps_for_itself() {
        let further = |common_name: &str, organizations: &[&str]| {
            authenticate(
                Some(&PeerCertificate {
                    authority: ClientAuthority::Further,
                    common_name: Some(common_name.to_owned()),
                    organizations: organizations.iter().map(|&o| o.to_owned()).collect(),
                    ..certificate()
                }),
                10,
            )
        };
        let user = further("jane", &["devs", "ops"]).unwrap().unwrap();
        assert_eq!(user.name, "jane");
        assert_eq!(user.groups, ["devs", "ops"]);
        assert!(further("systems", &["vibernetes"]).unwrap().is_some());
        for (name, groups, reserved) in [
            ("system:admin", &["devs"][..], "system:admin"),
            ("system:node:n1", &[], "system:node:n1"),
            ("vibernetes:scheduler", &[], "vibernetes:scheduler"),
            ("jane", &["system:masters"], "system:masters"),
            ("jane", &["devs", "system:nodes"], "system:nodes"),
            ("jane", &["system:authenticated"], "system:authenticated"),
            (
                "jane",
                &["vibernetes:cluster-admins"],
                "vibernetes:cluster-admins",
            ),
        ] {
            assert!(
                matches!(further(name, groups), Err(AuthnError::ReservedName(found)) if found == reserved),
                "{name} {groups:?}"
            );
        }
        let expired = PeerCertificate {
            authority: ClientAuthority::Further,
            ..certificate()
        };
        assert!(matches!(
            authenticate(Some(&expired), 1001),
            Err(AuthnError::CertificateExpired)
        ));
    }

    #[test]
    fn a_node_certificate_counts_only_while_its_key_is_the_nodes() {
        let with = |common_name: &str, key: u8| {
            authenticate(
                Some(&PeerCertificate {
                    common_name: Some(common_name.to_owned()),
                    key_pin: [key; 48],
                    ..certificate()
                }),
                10,
            )
        };
        assert_eq!(
            with("system:node:n1", 1).unwrap().unwrap().name,
            "system:node:n1"
        );
        assert!(with("system:node-network:n1", 2).unwrap().is_some());
        for (name, key) in [
            ("system:node:n1", 2),
            ("system:node:n1", 3),
            ("system:node-network:n1", 1),
            ("system:node:n2", 1),
            ("system:node:", 1),
        ] {
            assert!(
                matches!(with(name, key), Err(AuthnError::NotTheNode(_))),
                "{name} {key}"
            );
        }
        assert!(matches!(
            with("system:node:unreadable", 1),
            Err(AuthnError::Lookup(_))
        ));
        assert!(with("jane", 9).unwrap().is_some());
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
