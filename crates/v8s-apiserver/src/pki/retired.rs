//! What a control plane that made every key anew never takes again: the server authorities
//! and the join tokens its predecessor had. They are in files that operators keep outside
//! the cluster and hand to every server, and whoever has a stolen server has them too. The
//! list is part of the PKI directory, so every server that joins gets it, and says of each
//! no more than its digest.

use std::collections::BTreeSet;
use std::path::Path;

use rustls_pki_types::CertificateDer;
use v8s_crypto::cert::CaPin;
use v8s_crypto::digest::sha384;

use super::{PkiError, ensure_private_dir, read_private, write_private};

const FILE: &str = "retired";

/// What stands for a random secret in the list.
#[must_use]
pub fn of_secret(secret: &[u8]) -> String {
    let hex: String = sha384(secret)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha384:{hex}")
}

/// What stands for an authority in the list: the hash nodes pin it by.
///
/// # Errors
/// When the certificate cannot be read.
pub fn of_authority(certificate: &CertificateDer<'_>) -> Result<String, PkiError> {
    Ok(CaPin::of(certificate)?.to_string())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Retired(BTreeSet<String>);

impl Retired {
    /// The list of the PKI directory `dir`; empty when there is none.
    ///
    /// # Errors
    /// When it is there and cannot be read or is damaged.
    pub fn read(dir: &Path) -> Result<Self, PkiError> {
        let path = dir.join(FILE);
        let Some(contents) = read_private(&path)? else {
            return Ok(Self::default());
        };
        let entries = std::str::from_utf8(&contents).ok().and_then(|text| {
            let entries = text.lines().map(str::to_owned);
            entries
                .map(|entry| entry.parse::<CaPin>().is_ok().then_some(entry))
                .collect()
        });
        entries.map(Self).ok_or(PkiError::Invalid {
            path,
            reason: "not a list of digests",
        })
    }

    /// Makes `entries` the list of the PKI directory `dir`.
    ///
    /// # Errors
    /// When it cannot be written.
    pub fn write(dir: &Path, entries: impl IntoIterator<Item = String>) -> Result<(), PkiError> {
        let entries: BTreeSet<String> = entries.into_iter().collect();
        let lines: String = entries.iter().map(|entry| format!("{entry}\n")).collect();
        ensure_private_dir(dir)?;
        write_private(&dir.join(FILE), lines.as_bytes())
    }

    /// Refuses what `entry` stands for when it is in the list.
    ///
    /// # Errors
    /// [`PkiError::Retired`], naming `file`, which it was read from.
    pub fn check(&self, entry: &str, file: &Path) -> Result<(), PkiError> {
        if self.0.contains(entry) {
            return Err(PkiError::Retired(file.into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::TempDir;
    use super::*;

    #[test]
    fn what_was_retired_is_refused_by_the_name_of_its_file() {
        let dir = TempDir::new();
        let pki = dir.0.join("pki");
        let file = Path::new("/run/secrets/token");
        assert_eq!(Retired::read(&pki).unwrap(), Retired::default());
        let (old, new) = (of_secret(b"old"), of_secret(b"new"));
        assert!(!old.contains("old"));
        Retired::write(&pki, [old.clone(), of_secret(b"older")]).unwrap();
        let retired = Retired::read(&pki).unwrap();
        retired.check(&new, file).unwrap();
        let refused = retired.check(&old, file).unwrap_err();
        assert!(matches!(refused, PkiError::Retired(ref path) if path == file));
        assert!(refused.to_string().contains("/run/secrets/token"));
        // Nothing passes because the list is damaged.
        write_private(&pki.join(FILE), &old.as_bytes()[..50]).unwrap();
        assert!(Retired::read(&pki).is_err());
    }
}
