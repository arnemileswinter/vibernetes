use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use v8s_crypto::wireguard::PrivateKey;

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

/// The node's WireGuard private key: read from `path`, or generated and stored there,
/// readable by the owner only, on the first start. A damaged file is an error, never
/// replaced: a new key would silently change the node's identity in the mesh.
pub(crate) fn load_or_generate(path: &Path) -> io::Result<PrivateKey> {
    match fs::read_to_string(path) {
        Ok(text) => PrivateKey::from_base64(&text).map_err(invalid),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = PrivateKey::generate().map_err(io::Error::other)?;
            let dir = path.parent().unwrap_or(Path::new("."));
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            let staging = path.with_extension("tmp");
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&staging)?;
            writeln!(file, "{}", key.to_base64())?;
            file.sync_all()?;
            fs::rename(&staging, path)?;
            fs::File::open(dir)?.sync_all()?;
            Ok(key)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn generates_once_and_keeps_the_key_private() {
        let dir = std::env::temp_dir().join(format!("v8s-wg-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("network/wireguard.key");
        let first = load_or_generate(&path).unwrap();
        let again = load_or_generate(&path).unwrap();
        assert!(first.matches(again.as_bytes()));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        fs::write(&path, "damaged").unwrap();
        assert_eq!(
            load_or_generate(&path).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "damaged");
        fs::remove_dir_all(dir).unwrap();
    }
}
