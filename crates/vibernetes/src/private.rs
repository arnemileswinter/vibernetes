//! The data directory is its owner's alone: created that way, kept that way, and keys
//! that others on the machine can read are a reason not to start.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;

use tracing::warn;
use v8s_crypto::secret;

use crate::Error;

const OWNER_ONLY_DIR: u32 = 0o700;
const OWNER_ONLY_FILE: u32 = 0o600;
const OTHERS: u32 = 0o077;

fn mode(path: &Path) -> Option<u32> {
    Some(fs::metadata(path).ok()?.permissions().mode() & 0o7777)
}

/// Makes `dir` if it is not there, for its owner only, and closes one that is open to
/// others: what lies in it is protected by it.
///
/// # Errors
/// When the directory cannot be made or closed.
pub fn directory(dir: &Path) -> Result<(), Error> {
    let failed = |e: std::io::Error| format!("{}: {e}", dir.display());
    fs::DirBuilder::new()
        .recursive(true)
        .mode(OWNER_ONLY_DIR)
        .create(dir)
        .map_err(failed)?;
    if mode(dir).is_some_and(|mode| mode & OTHERS != 0) {
        warn!(dir = %dir.display(), "the data directory was open to others; closing it");
        fs::set_permissions(dir, fs::Permissions::from_mode(OWNER_ONLY_DIR)).map_err(failed)?;
    }
    Ok(())
}

/// The key files of `dir` that exist: the sealing key and every private key of the
/// authorities and of this server.
fn keys(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found: Vec<_> = ["sealing.key"]
        .into_iter()
        .map(|name| dir.join(name))
        .filter(|path| path.is_file())
        .collect();
    let (pki, peer) = (
        fs::read_dir(dir.join("pki")),
        fs::read_dir(dir.join("peer")),
    );
    for entry in pki.into_iter().chain(peer).flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "key") && path.is_file() {
            found.push(path);
        }
    }
    found
}

/// Refuses key material that group or others can reach, because whoever could read it may
/// have, and key material of another user, who can always read it.
///
/// # Errors
/// Naming the first such file and what to do about it.
pub fn keys_are_private(dir: &Path) -> Result<(), Error> {
    for path in keys(dir) {
        if let Some(mode) = mode(&path)
            && mode & OTHERS != 0
        {
            return Err(format!(
                "{} is accessible to others (mode {mode:o}); it must be the owner's alone: \
                 chmod 600 it if nobody else can have read it, and replace the key otherwise",
                path.display()
            )
            .into());
        }
        secret::check_file(&path)?;
    }
    Ok(())
}

/// Closes the databases of `dir` to everyone but their owner.
///
/// # Errors
/// When a mode cannot be set.
pub fn databases(dir: &Path) -> Result<(), Error> {
    for name in ["store.redb", "consensus.redb"] {
        let path = dir.join(name);
        if path.is_file() {
            fs::set_permissions(&path, fs::Permissions::from_mode(OWNER_ONLY_FILE))
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("v8s-private-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn the_directory_and_its_databases_are_the_owners_alone() {
        let dir = scratch("dir");
        directory(&dir).unwrap();
        assert_eq!(mode(&dir), Some(0o700));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        directory(&dir).unwrap();
        assert_eq!(mode(&dir), Some(0o700));

        fs::write(dir.join("store.redb"), b"x").unwrap();
        fs::set_permissions(dir.join("store.redb"), fs::Permissions::from_mode(0o644)).unwrap();
        databases(&dir).unwrap();
        assert_eq!(mode(&dir.join("store.redb")), Some(0o600));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keys_others_can_read_stop_the_start() {
        let dir = scratch("keys");
        directory(&dir.join("pki")).unwrap();
        keys_are_private(&dir).unwrap();
        for file in [
            "sealing.key",
            "pki/server-ca.key",
            "pki/kubelet-ca.key",
            "pki/client-ca.key",
        ] {
            let path = dir.join(file);
            fs::write(&path, b"x").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            keys_are_private(&dir).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
            let refused = keys_are_private(&dir).unwrap_err().to_string();
            assert!(
                refused.contains(file) && refused.contains("640"),
                "{refused}"
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        // A certificate is public.
        fs::write(dir.join("pki/server-ca.crt"), b"x").unwrap();
        fs::set_permissions(
            dir.join("pki/server-ca.crt"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        keys_are_private(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}
