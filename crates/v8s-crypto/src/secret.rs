//! Files handed to the process: reading a secret only from where nobody else can, and what
//! else decides on the process only from where nobody else can change it. And telling the
//! secrets that somebody could guess.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const NIX_STORE: &str = "/nix/store";

#[derive(Debug, thiserror::Error)]
pub enum SecretFileError {
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
    #[error(
        "{path}: group or others have access to it; a file with a secret is its owner's alone \
         (mode 0600 or 0400): chmod 600 {path}",
        path = .0.display()
    )]
    Open(PathBuf),
    #[error(
        "{file}: it belongs to user {owner}; only what belongs to root or to the user this runs \
         as is taken: chown {user} {file}",
        file = path.display()
    )]
    Owner {
        path: PathBuf,
        owner: u32,
        user: u32,
    },
    #[error(
        "{}: it is in the Nix store, where everybody on the machine can read it, and in every \
         copy of the configuration; name a file that something outside the store puts there, \
         such as sops-nix or agenix",
        .0.display()
    )]
    NixStore(PathBuf),
    #[error(
        "{path}: group or others can change it, and with it what this does: chmod go-w {path}",
        path = .0.display()
    )]
    Writable(PathBuf),
}

fn named(path: &Path) -> impl Fn(io::Error) -> SecretFileError {
    move |source| SecretFileError::Io {
        path: path.into(),
        source,
    }
}

/// What others than its owner may do with a file.
#[derive(Clone, Copy)]
enum Others {
    Nothing,
    Read,
}

fn judge(
    path: &Path,
    owner: u32,
    mode: u32,
    user: u32,
    others: Others,
) -> Result<(), SecretFileError> {
    if owner != 0 && owner != user {
        return Err(SecretFileError::Owner {
            path: path.into(),
            owner,
            user,
        });
    }
    match others {
        Others::Nothing if mode & 0o077 != 0 => Err(SecretFileError::Open(path.into())),
        Others::Read if mode & 0o022 != 0 => Err(SecretFileError::Writable(path.into())),
        Others::Nothing | Others::Read => Ok(()),
    }
}

fn user() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn judge_file(path: &Path, metadata: &Metadata) -> Result<(), SecretFileError> {
    // Read by all in any case; the advice is what differs.
    if path
        .canonicalize()
        .is_ok_and(|real| real.starts_with(NIX_STORE))
    {
        return Err(SecretFileError::NixStore(path.into()));
    }
    let (owner, mode) = (metadata.uid(), metadata.mode());
    judge(path, owner, mode, user(), Others::Nothing)
}

fn judge_trusted(path: &Path, metadata: &Metadata) -> Result<(), SecretFileError> {
    let (owner, mode) = (metadata.uid(), metadata.mode());
    judge(path, owner, mode, user(), Others::Read)
}

/// Whether the file, or the one a link leads to, belongs to root or to the user this runs
/// as, and neither group nor others may touch it.
///
/// # Errors
/// When it is not such a file or is not there.
pub fn check_file(path: &Path) -> Result<(), SecretFileError> {
    judge_file(path, &path.metadata().map_err(named(path))?)
}

/// Reads a file that belongs to root or to the user this runs as, and that neither group
/// nor others may touch. What is checked is the file that is read, whatever happens to its
/// name meanwhile.
///
/// # Errors
/// When it is not such a file or cannot be read.
pub fn read_file(path: &Path) -> Result<Vec<u8>, SecretFileError> {
    let mut file = File::open(path).map_err(named(path))?;
    judge_file(path, &file.metadata().map_err(named(path))?)?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).map_err(named(path))?;
    Ok(contents)
}

/// Reads a file that has to be as [`read_file`] wants it if `holds_secret` says so of its
/// contents, and otherwise as [`read_trusted`] does.
///
/// # Errors
/// When it is not such a file or cannot be read.
pub fn read_judged(
    path: &Path,
    holds_secret: impl FnOnce(&[u8]) -> bool,
) -> Result<Vec<u8>, SecretFileError> {
    let mut file = File::open(path).map_err(named(path))?;
    let metadata = file.metadata().map_err(named(path))?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).map_err(named(path))?;
    if holds_secret(&contents) {
        judge_file(path, &metadata)?;
    } else {
        judge_trusted(path, &metadata)?;
    }
    Ok(contents)
}

/// Reads a file without a secret that decides on what this process does or whom it trusts:
/// all may read it. It belongs to root or to the user this runs as, and neither group nor
/// others may change it.
///
/// # Errors
/// When it is not such a file or cannot be read.
pub fn read_trusted(path: &Path) -> Result<Vec<u8>, SecretFileError> {
    read_judged(path, |_| false)
}

/// Whether the file or directory, or the one a link leads to, is as [`read_trusted`] wants
/// it.
///
/// # Errors
/// When it is not or is not there.
pub fn check_trusted(path: &Path) -> Result<(), SecretFileError> {
    judge_trusted(path, &path.metadata().map_err(named(path))?)
}

/// Whether a secret of letters and digits is of the kind people write down: few different
/// characters, the same part over and over, or for the most part a run along the alphabet
/// or the digits, as the token of the Kubernetes documentation. That a secret is none of
/// these does not make it a good one; a random one of 16 characters is one of these less
/// than once in a million.
#[must_use]
pub fn is_guessable(secret: &str) -> bool {
    let characters = secret.as_bytes();
    let mut different = characters.to_vec();
    different.sort_unstable();
    different.dedup();
    if different.len() < 5 {
        return true;
    }
    if (1..=characters.len() / 2).any(|part| {
        characters
            .iter()
            .zip(&characters[part..])
            .all(|(one, other)| one == other)
    }) {
        return true;
    }
    let place = |character: u8| match character {
        b'0'..=b'9' => i16::from(character - b'0'),
        _ => i16::from(character.to_ascii_lowercase()) - i16::from(b'a') + 10,
    };
    let steps = characters.windows(2);
    let count = steps.len();
    let along = steps
        .filter(|pair| (place(pair[0]) - place(pair[1])).abs() <= 1)
        .count();
    along * 5 >= count * 4
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn a_secret_is_read_only_from_a_file_of_its_owner_alone() {
        let dir = std::env::temp_dir().join(format!("v8s-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, link) = (dir.join("secret"), dir.join("link"));
        let missing = read_file(&path).unwrap_err();
        assert!(matches!(
            missing,
            SecretFileError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound
        ));
        std::fs::write(&path, "s").unwrap();
        symlink(&path, &link).unwrap();
        for (mode, good) in [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o604, false),
            (0o620, false),
            (0o601, false),
        ] {
            std::fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            for name in [&path, &link] {
                assert_eq!(check_file(name).is_ok(), good, "{mode:o}");
                match read_file(name) {
                    Ok(contents) => assert!(good && contents == b"s", "{mode:o}"),
                    Err(error) => {
                        assert!(
                            !good && matches!(error, SecretFileError::Open(_)),
                            "{mode:o}"
                        );
                    }
                }
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_another_user_can_reach_is_refused_and_the_remedy_named() {
        let path = Path::new("/etc/keys");
        let refused = |owner, mode, others| {
            let error = judge(path, owner, mode, 0, others).unwrap_err();
            error.to_string()
        };
        for others in [Others::Nothing, Others::Read] {
            for (owner, user) in [(0, 0), (0, 1000), (1000, 1000)] {
                judge(path, owner, 0o100_600, user, others).unwrap();
            }
            let foreign = refused(1001, 0o100_600, others);
            assert!(foreign.ends_with("chown 0 /etc/keys"), "{foreign}");
        }
        let open = refused(0, 0o100_644, Others::Nothing);
        assert!(open.ends_with("chmod 600 /etc/keys"), "{open}");
        judge(path, 0, 0o100_755, 0, Others::Read).unwrap();
        for mode in [0o100_664, 0o100_646] {
            let writable = refused(0, mode, Others::Read);
            assert!(writable.ends_with("chmod go-w /etc/keys"), "{writable}");
        }
    }

    #[test]
    fn what_people_write_down_is_told_from_what_is_drawn() {
        for bad in [
            "",
            "0123456789abcdef",
            "fedcba9876543210",
            "1234567890abcdef",
            "abcdefghijklmnop",
            "abcdefgh12345678",
            "aaaaaaaaaaaaaaaa",
            "0000000000000001",
            "a1b2a1b2a1b2a1b2",
            "k3x9q2m7k3x9q2m7",
            &"0".repeat(64),
            &"deadbeef".repeat(8),
        ] {
            assert!(is_guessable(bad), "{bad}");
        }
        for good in ["q7x2m9k4w8r5t1zp", "8f14e45fceea167a", "zk0v3t8a5wq1y6ne"] {
            assert!(!is_guessable(good), "{good}");
        }
        for _ in 0..1000 {
            let drawn: [u8; 32] = crate::random::bytes().unwrap();
            let hex: String = drawn.iter().map(|byte| format!("{byte:02x}")).collect();
            assert!(!is_guessable(&hex), "{hex}");
        }
    }
}
