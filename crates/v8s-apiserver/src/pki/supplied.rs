//! A server authority that exists before the cluster does, so that machines can be told
//! its hash before the first server has started.

use std::path::Path;
use std::time::SystemTime;

use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CaPin, CertificateAuthority, Validity};
use v8s_crypto::key::PrivateKey;

use super::retired::{Retired, of_authority};
use super::{
    Authority, BACKDATE, CA_LIFETIME, PkiError, SERVER_CA, ensure_private_dir, expiry, io_error,
    pem_encode, private_key_pem, read_private, unix, write_private,
};

/// Makes a server authority: a PEM document of its certificate and its key, as
/// [`install`] takes it, and the hash nodes pin it by.
///
/// # Errors
/// When the key cannot be generated.
pub fn create(key_type: KeyType, now: SystemTime) -> Result<(String, CaPin), PkiError> {
    let window = Validity {
        not_before: unix(now) - BACKDATE,
        not_after: expiry(now, CA_LIFETIME),
    };
    let (authority, key) = CertificateAuthority::generate(key_type, SERVER_CA.1, window)?;
    let pin = CaPin::of(authority.certificate())?;
    let mut pem = pem_encode("CERTIFICATE", authority.certificate());
    pem.push_str(&private_key_pem(&key));
    Ok((pem, pin))
}

/// The authority in `file`, an owner-only PEM document of certificate and key.
///
/// # Errors
/// When the file is missing, open to others or holds no usable authority.
pub fn read(file: &Path, now: SystemTime) -> Result<(Authority, PrivateKey), PkiError> {
    let pem =
        read_private(file)?.ok_or_else(|| io_error(file)(std::io::ErrorKind::NotFound.into()))?;
    Authority::read((file, &pem), (file, &pem), now)
}

/// Whether the server authority of another server's PKI directory, whose files `received`
/// are by name, issues with the certificate of `supplied`. Holding the key as well is what
/// tells the cluster this authority was made for from one that only knows its certificate.
#[must_use]
pub fn is_issuer(
    supplied: &Authority,
    received: &dyn Fn(&str) -> Vec<u8>,
    now: SystemTime,
) -> bool {
    let (stem, _) = SERVER_CA;
    let (key, certificates) = (format!("{stem}.key"), format!("{stem}.crt"));
    let issuer = Authority::read(
        (Path::new(&key), &received(&key)),
        (Path::new(&certificates), &received(&certificates)),
        now,
    );
    issuer.is_ok_and(|(issuer, _)| issuer.certificate() == supplied.certificate())
}

/// Makes the authority in `file`, an owner-only PEM document of certificate and key, the
/// server authority of the PKI directory `dir` if that has none yet, and returns whether
/// the directory's authorities include it. One that is there is never replaced: the
/// cluster trusts it, and replacing it is [`super::replace`].
///
/// # Errors
/// When the file is missing, open to others, or holds no usable authority or a retired one.
pub fn install(dir: &Path, file: &Path, now: SystemTime) -> Result<bool, PkiError> {
    let (supplied, key) = read(file, now)?;
    Retired::read(dir)?.check(&of_authority(supplied.certificate())?, file)?;
    let (stem, _) = SERVER_CA;
    let key_path = dir.join(format!("{stem}.key"));
    let cert_path = dir.join(format!("{stem}.crt"));
    match (read_private(&key_path)?, read_private(&cert_path)?) {
        (None, None) => {
            ensure_private_dir(dir)?;
            write_private(&key_path, private_key_pem(&key).as_bytes())?;
            write_private(&cert_path, supplied.trust_pem().as_bytes())?;
            Ok(true)
        }
        (Some(held_key), Some(held)) => {
            let (held, _) = Authority::read((&key_path, &held_key), (&cert_path, &held), now)?;
            let certificates = held.trust().certificates();
            Ok(certificates.contains(supplied.certificate()))
        }
        (Some(_), None) => Err(PkiError::Incomplete(key_path)),
        (None, Some(_)) => Err(PkiError::Incomplete(cert_path)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::super::tests::{TempDir, config};
    use super::super::{Pki, write_private};
    use super::*;

    fn supplied(file: &Path, now: SystemTime) -> Authority {
        read(file, now).unwrap().0
    }

    #[test]
    fn a_supplied_authority_becomes_the_clusters_and_keeps_the_hash_told_before() {
        let dir = TempDir::new();
        let now = SystemTime::now();
        let config = config(&dir);
        let (pem, pin) = create(KeyType::DEFAULT, now).unwrap();
        let file = dir.0.join("supplied.pem");
        assert!(matches!(
            install(&config.dir, &file, now),
            Err(PkiError::Io { .. })
        ));
        write_private(&file, pem.as_bytes()).unwrap();
        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o640)).unwrap();
        assert!(matches!(
            install(&config.dir, &file, now),
            Err(PkiError::InsecurePermissions(_))
        ));
        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
        assert!(install(&config.dir, &file, now).unwrap());
        let pki = Pki::load_or_create(config.clone(), now).unwrap();
        assert!(pin.matches(pki.server_ca().certificate()));
        // The other authorities are the cluster's own.
        assert!(!pin.matches(pki.client_ca().certificate()));

        // One the cluster has retired is not taken, not even by an empty directory.
        for pki in [dir.0.join("anew"), config.dir.clone()] {
            let retired = of_authority(supplied(&file, now).certificate()).unwrap();
            Retired::write(&pki, [retired]).unwrap();
            let refused = install(&pki, &file, now);
            assert!(matches!(refused, Err(PkiError::Retired(path)) if path == file));
            Retired::write(&pki, []).unwrap();
        }

        // Later starts change nothing, whatever the file holds by then.
        assert!(install(&config.dir, &file, now).unwrap());
        let (other, _) = create(KeyType::DEFAULT, now).unwrap();
        write_private(&file, other.as_bytes()).unwrap();
        assert!(!install(&config.dir, &file, now).unwrap());
        let pki = Pki::load_or_create(config, now).unwrap();
        assert!(pin.matches(pki.server_ca().certificate()));
    }

    #[test]
    fn only_a_holder_of_the_key_passes_for_the_cluster_of_an_authority() {
        let dir = TempDir::new();
        let now = SystemTime::now();
        let made = [(); 2].map(|()| create(KeyType::DEFAULT, now).unwrap().0);
        let file = dir.0.join("supplied.pem");
        write_private(&file, made[0].as_bytes()).unwrap();
        let supplied = supplied(&file, now);
        let answers = |certificates: String, key: &str| {
            let received = |name: &str| match name {
                "server-ca.crt" => certificates.clone().into_bytes(),
                "server-ca.key" => key.as_bytes().to_vec(),
                _ => Vec::new(),
            };
            is_issuer(&supplied, &received, now)
        };
        let certificate = |pem: &str| pem.split("-----BEGIN PRIVATE").next().unwrap().to_owned();
        let [own, other] = &made;
        assert!(answers(certificate(own), own));
        assert!(!answers(certificate(other), other));
        // The right certificate beside, or in front of, a key that is not its own.
        assert!(!answers(certificate(own), other));
        assert!(!answers(certificate(own) + &certificate(other), other));
        assert!(!answers(String::new(), ""));
    }

    #[test]
    fn a_certificate_without_its_key_is_not_installed() {
        let dir = TempDir::new();
        let now = SystemTime::now();
        let pki = dir.0.join("pki");
        let (pem, _) = create(KeyType::DEFAULT, now).unwrap();
        let (other, _) = create(KeyType::DEFAULT, now).unwrap();
        let marker = "-----BEGIN PRIVATE KEY-----";
        let certificate = pem.split(marker).next().unwrap();
        let foreign = format!(
            "{certificate}{marker}{}",
            other.split(marker).nth(1).unwrap()
        );
        let file = dir.0.join("supplied.pem");
        for bad in ["", certificate, &foreign] {
            write_private(&file, bad.as_bytes()).unwrap();
            assert!(install(&pki, &file, now).is_err());
            assert!(!pki.exists());
        }
    }
}
