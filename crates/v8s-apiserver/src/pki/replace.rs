//! Replacing an authority in three steps, each a change of the files that a restart of
//! the servers puts into force. Nothing signed by the old authority stops being trusted
//! before the last step, and nothing is signed by the new one before everyone trusts it.
//!
//! 1. [`prepare`]: a successor is made. Its certificate joins the trusted ones; its key
//!    waits in `<authority>-next.key`.
//! 2. [`activate`]: the successor's key becomes the authority's. The old key is gone.
//! 3. [`retire`]: only the issuing authority's certificate stays trusted.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateAuthority, Validity};
use v8s_crypto::key::PrivateKey;

use super::{
    BACKDATE, CA_LIFETIME, CLIENT_CA, FRONT_PROXY_CA, PkiError, SERVER_CA, expiry, io_error,
    pem_encode, private_key_pem, read_keys, read_private, unix, write_private,
};

/// The authorities of a cluster that are replaced this way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
    FrontProxy,
}

impl Role {
    pub const ALL: [(&'static str, Self); 3] = [
        ("server", Self::Server),
        ("client", Self::Client),
        ("front-proxy", Self::FrontProxy),
    ];

    fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::Server => SERVER_CA,
            Self::Client => CLIENT_CA,
            Self::FrontProxy => FRONT_PROXY_CA,
        }
    }
}

struct Files {
    certificates: PathBuf,
    key: PathBuf,
    next_key: PathBuf,
}

impl Files {
    fn of(dir: &Path, role: Role) -> Self {
        let (stem, _) = role.names();
        Self {
            certificates: dir.join(format!("{stem}.crt")),
            key: dir.join(format!("{stem}.key")),
            next_key: dir.join(format!("{stem}-next.key")),
        }
    }

    fn trusted(&self) -> Result<Vec<CertificateDer<'static>>, PkiError> {
        let pem = read_private(&self.certificates)?
            .ok_or_else(|| PkiError::Incomplete(self.key.clone()))?;
        CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| PkiError::Invalid {
                path: self.certificates.clone(),
                reason: "not PEM certificates",
            })
    }

    fn key_at(path: &Path) -> Result<Option<PrivateKey>, PkiError> {
        let Some(pem) = read_private(path)? else {
            return Ok(None);
        };
        let mut keys = read_keys(path, &pem)?;
        if keys.len() != 1 {
            return Err(PkiError::Invalid {
                path: path.into(),
                reason: "expected exactly one private key",
            });
        }
        Ok(Some(keys.remove(0)))
    }

    /// Writes the trusted certificates, the one that belongs to `key` first.
    fn write_trusted(
        &self,
        key: &PrivateKey,
        certificates: Vec<CertificateDer<'static>>,
    ) -> Result<(), PkiError> {
        let belongs =
            |certificate: &CertificateDer<'static>| owns(certificate, key).unwrap_or(false);
        let (own, others): (Vec<_>, Vec<_>) = certificates.into_iter().partition(belongs);
        let pem: String = own
            .iter()
            .chain(&others)
            .map(|certificate| pem_encode("CERTIFICATE", certificate))
            .collect();
        write_private(&self.certificates, pem.as_bytes())
    }
}

/// Whether `certificate` is the authority certificate of `key`.
fn owns(certificate: &CertificateDer<'static>, key: &PrivateKey) -> Result<bool, PkiError> {
    match CertificateAuthority::new(certificate.clone(), key) {
        Ok(_) => Ok(true),
        Err(v8s_crypto::cert::CertError::KeyMismatch) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Makes the successor of an authority: trusted from the next start of the servers,
/// issuing nothing yet.
///
/// # Errors
/// When the directory holds no such authority, or a successor already waits.
pub fn prepare(dir: &Path, role: Role, key_type: KeyType, now: SystemTime) -> Result<(), PkiError> {
    let files = Files::of(dir, role);
    let key = Files::key_at(&files.key)?.ok_or_else(|| PkiError::Incomplete(files.key.clone()))?;
    if files
        .next_key
        .try_exists()
        .map_err(io_error(&files.next_key))?
    {
        return Err(PkiError::SuccessorWaits(files.next_key));
    }
    let mut trusted = files.trusted()?;
    let window = Validity {
        not_before: unix(now) - BACKDATE,
        not_after: expiry(now, CA_LIFETIME),
    };
    // Named apart from the one it follows: two authorities of one name are told apart
    // by their keys only, which not every client does well.
    let common_name = format!("{}-{}", role.names().1, unix(now));
    let (successor, successor_key) =
        CertificateAuthority::generate(key_type, &common_name, window)?;
    write_private(&files.next_key, private_key_pem(&successor_key).as_bytes())?;
    trusted.push(successor.certificate().clone());
    files.write_trusted(&key, trusted)
}

/// Hands the authority to its successor: from the next start of the servers every
/// certificate is signed by it. The old key is deleted; what it signed stays trusted.
///
/// # Errors
/// When no successor waits, or its certificate is not among the trusted ones.
pub fn activate(dir: &Path, role: Role) -> Result<(), PkiError> {
    let files = Files::of(dir, role);
    let successor = Files::key_at(&files.next_key)?
        .ok_or_else(|| PkiError::NoSuccessor(files.next_key.clone()))?;
    let trusted = files.trusted()?;
    let mut known = false;
    for certificate in &trusted {
        known |= owns(certificate, &successor)?;
    }
    if !known {
        return Err(PkiError::Invalid {
            path: files.certificates,
            reason: "no certificate belongs to the successor's key",
        });
    }
    // The certificates first: with either key the file names an authority of its own.
    files.write_trusted(&successor, trusted)?;
    fs::rename(&files.next_key, &files.key).map_err(io_error(&files.key))?;
    fs::File::open(dir)
        .and_then(|dir| dir.sync_all())
        .map_err(io_error(dir))
}

/// Ends the trust in every authority but the issuing one. What the others signed is
/// refused from the next start of the servers.
///
/// # Errors
/// When a successor still waits: it would lose its certificate.
pub fn retire(dir: &Path, role: Role) -> Result<(), PkiError> {
    let files = Files::of(dir, role);
    if files
        .next_key
        .try_exists()
        .map_err(io_error(&files.next_key))?
    {
        return Err(PkiError::SuccessorWaits(files.next_key));
    }
    let key = Files::key_at(&files.key)?.ok_or_else(|| PkiError::Incomplete(files.key.clone()))?;
    let mut kept = Vec::new();
    for certificate in files.trusted()? {
        if owns(&certificate, &key)? {
            kept.push(certificate);
        }
    }
    if kept.is_empty() {
        return Err(PkiError::Invalid {
            path: files.certificates,
            reason: "no certificate belongs to the private key",
        });
    }
    files.write_trusted(&key, kept)
}

#[cfg(test)]
mod tests {
    use v8s_crypto::cert::Usage;

    use super::super::tests::{TempDir, test_pki};
    use super::*;

    #[test]
    fn an_authority_is_replaced_without_a_moment_of_distrust() {
        for (name, role) in Role::ALL {
            let dir = TempDir::new();
            let pki_dir = dir.0.join("pki");
            let now = SystemTime::now();
            let at = unix(now);
            let authority = |pki: &super::super::Pki| {
                let authority = match role {
                    Role::Server => pki.server_ca(),
                    Role::Client => pki.client_ca(),
                    Role::FrontProxy => pki.front_proxy_ca(),
                };
                (authority.certificate().clone(), authority.trust().clone())
            };
            let leaf = |pki: &super::super::Pki| match role {
                Role::Server => (pki.issue_serving(now).unwrap().certificate, Usage::Server),
                Role::Client => (
                    pki.issue_kubelet_client(now).unwrap().certificate,
                    Usage::Client,
                ),
                Role::FrontProxy => (
                    pki.issue_front_proxy_client(now).unwrap().certificate,
                    Usage::Client,
                ),
            };

            let before = test_pki(&dir);
            let (old, old_trust) = authority(&before);
            let (old_leaf, usage) = leaf(&before);
            assert!(matches!(
                activate(&pki_dir, role),
                Err(PkiError::NoSuccessor(_))
            ));

            // Prepared: the old authority issues, both are trusted.
            prepare(&pki_dir, role, KeyType::Ed25519, now).unwrap();
            assert!(matches!(
                prepare(&pki_dir, role, KeyType::Ed25519, now),
                Err(PkiError::SuccessorWaits(_))
            ));
            assert!(matches!(
                retire(&pki_dir, role),
                Err(PkiError::SuccessorWaits(_))
            ));
            let prepared = test_pki(&dir);
            let (issuing, both) = authority(&prepared);
            assert_eq!(issuing, old, "{name}");
            assert_eq!(both.certificates().len(), 2);
            let (still_old, _) = leaf(&prepared);
            old_trust.verify(&[still_old], usage, at).unwrap();

            // Activated: the successor issues, and who trusts both accepts old and new.
            activate(&pki_dir, role).unwrap();
            assert!(
                !pki_dir
                    .join(format!("{}-next.key", role.names().0))
                    .exists()
            );
            let activated = test_pki(&dir);
            let (new, trust) = authority(&activated);
            assert_ne!(new, old);
            assert_eq!(trust.certificates().len(), 2);
            assert_eq!(trust.certificates()[0], new);
            let (new_leaf, _) = leaf(&activated);
            for certificate in [&old_leaf, &new_leaf] {
                both.verify(std::slice::from_ref(certificate), usage, at)
                    .unwrap();
            }
            assert!(
                old_trust
                    .verify(std::slice::from_ref(&new_leaf), usage, at)
                    .is_err()
            );

            // Retired: what the old authority signed is refused.
            retire(&pki_dir, role).unwrap();
            let retired = test_pki(&dir);
            let (still_new, only) = authority(&retired);
            assert_eq!(still_new, new);
            assert_eq!(only.certificates().len(), 1);
            only.verify(&[new_leaf], usage, at).unwrap();
            assert!(only.verify(&[old_leaf], usage, at).is_err());
            retire(&pki_dir, role).unwrap();
        }
    }

    #[test]
    fn a_successor_whose_certificate_is_gone_is_not_activated() {
        let dir = TempDir::new();
        let pki_dir = dir.0.join("pki");
        let before = test_pki(&dir);
        prepare(&pki_dir, Role::Client, KeyType::DEFAULT, SystemTime::now()).unwrap();
        write_private(
            &pki_dir.join("client-ca.crt"),
            before.client_ca().trust_pem().as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            activate(&pki_dir, Role::Client),
            Err(PkiError::Invalid { reason, .. }) if reason.contains("successor")
        ));
        // The old authority still stands.
        let after = test_pki(&dir);
        assert_eq!(
            after.client_ca().certificate(),
            before.client_ca().certificate()
        );
    }
}
