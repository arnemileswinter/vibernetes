//! Atomic projection of a set of files into a volume directory.
//!
//! The visible entries are symlinks into `..data`, itself a symlink to a
//! hidden directory holding one complete version of the content. An update
//! writes a new hidden directory and renames a fresh symlink over `..data`,
//! so readers see either the old version or the new one. Names starting with
//! `..` are reserved. Calls for one target directory must not overlap.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _, lchown, symlink};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sys::Place;

pub(crate) struct FileProjection {
    pub data: Vec<u8>,
    pub mode: u32,
    pub fs_user: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum AtomicWriteError {
    #[error("invalid path: {reason}: {path:?}")]
    InvalidPath { path: String, reason: &'static str },
    #[error("invalid path: {what} must be at most {limit} bytes")]
    PathTooLong { what: &'static str, limit: usize },
    #[error("data directory link has unexpected target {target:?}")]
    DataLink { target: PathBuf },
    #[error("{context} {path:?}: {source}")]
    Io {
        context: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

pub(crate) type SetPerms<'a> = dyn Fn(&Path) -> io::Result<()> + 'a;

pub(crate) struct AtomicWriter {
    target_dir: PathBuf,
}

impl AtomicWriter {
    /// `target_dir` must exist.
    pub(crate) fn new(target_dir: impl Into<PathBuf>) -> Result<Self, AtomicWriteError> {
        let target_dir = target_dir.into();
        match fs::metadata(&target_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(io_error("target directory", &target_dir)(e))
            }
            _ => Ok(Self { target_dir }),
        }
    }

    /// Writes `payload` (relative path -> projection). `set_perms` is called
    /// with the new data directory before it becomes visible. Returns whether
    /// anything was written.
    pub(crate) fn write(
        &self,
        payload: &BTreeMap<String, FileProjection>,
        set_perms: Option<&SetPerms<'_>>,
    ) -> Result<bool, AtomicWriteError> {
        let payload = validate_payload(payload)?;

        let data_link = self.target_dir.join(DATA_DIR_NAME);
        let mut old_ts_path = match fs::read_link(&data_link) {
            Ok(target) => Some(self.target_dir.join(timestamp_dir_name(target)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(io_error("reading link", &data_link)(e)),
        };

        let mut stale = BTreeSet::new();
        let mut should_write = true;
        if let Some(old) = &old_ts_path {
            stale = paths_to_remove(&payload, old);
            if !should_write_payload(&payload, old)? && stale.is_empty() {
                // Content is current; only missing visible links are restored
                // below, and the data directory stays.
                should_write = false;
                old_ts_path = None;
            }
        }

        if should_write {
            let ts_name = self.new_timestamp_dir()?;
            let ts_dir = self.target_dir.join(&ts_name);
            write_payload_to_dir(&payload, &ts_dir)?;

            if let Some(set_perms) = set_perms {
                set_perms(&ts_dir).map_err(io_error("applying ownership to", &ts_dir))?;
            }

            let new_link = self.target_dir.join(NEW_DATA_DIR_NAME);
            if let Err(e) = symlink(&ts_name, &new_link) {
                let _ = self.remove(&ts_dir);
                return Err(io_error("creating link", &new_link)(e));
            }
            if let Err(e) = fs::rename(&new_link, &data_link) {
                let _ = fs::remove_file(&new_link);
                let _ = self.remove(&ts_dir);
                return Err(io_error("renaming link", &new_link)(e));
            }
        }

        self.create_user_visible_files(&payload)?;
        self.remove_user_visible_paths(&stale)?;

        if let Some(old) = old_ts_path {
            match self.remove(&old) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(io_error("removing old data directory", &old)(e));
                }
                _ => {}
            }
        }

        Ok(should_write)
    }

    fn remove(&self, version: &Path) -> io::Result<()> {
        Place::of(&self.target_dir, version)?.remove_tree()
    }

    fn new_timestamp_dir(&self) -> Result<String, AtomicWriteError> {
        let mut last = None;
        for _ in 0..TIMESTAMP_DIR_ATTEMPTS {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let name = format!("..{}.{:09}", now.as_secs(), now.subsec_nanos());
            let path = self.target_dir.join(&name);
            match fs::create_dir(&path) {
                Ok(()) => {
                    // Group and other must be able to traverse it whatever
                    // the process umask is.
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                        .map_err(io_error("setting mode on", &path))?;
                    return Ok(name);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(io_error("creating data directory", &path)(e)),
            }
        }
        Err(io_error("creating data directory in", &self.target_dir)(
            last.unwrap_or_else(|| io::ErrorKind::AlreadyExists.into()),
        ))
    }

    /// Links the first element of every payload path into the data directory:
    /// `bar`, `foo/bar` and `foo/baz/blah` yield `bar -> ..data/bar` and
    /// `foo -> ..data/foo`.
    fn create_user_visible_files(
        &self,
        payload: &CleanPayload<'_>,
    ) -> Result<(), AtomicWriteError> {
        for (path, projection) in payload {
            let link_name = path.split('/').next().unwrap_or(path);
            let visible = self.target_dir.join(link_name);
            match fs::read_link(&visible) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                _ => continue,
            }
            symlink(Path::new(DATA_DIR_NAME).join(link_name), &visible)
                .map_err(io_error("creating link", &visible))?;
            if let Some(uid) = projection.fs_user {
                lchown(&visible, Some(uid), None)
                    .map_err(io_error("changing owner of", &visible))?;
            }
        }
        Ok(())
    }

    /// Only entries of the volume root are links to remove; everything below
    /// goes with the old data directory.
    fn remove_user_visible_paths(&self, paths: &BTreeSet<PathBuf>) -> Result<(), AtomicWriteError> {
        let mut last = Ok(());
        for path in paths {
            if path.components().count() != 1 {
                continue;
            }
            let visible = self.target_dir.join(path);
            if let Err(e) = fs::remove_file(&visible) {
                last = Err(io_error("removing old visible path", &visible)(e));
            }
        }
        last
    }
}

const MAX_FILE_NAME_LENGTH: usize = 255;
const MAX_PATH_LENGTH: usize = 4096;
const DATA_DIR_NAME: &str = "..data";
const NEW_DATA_DIR_NAME: &str = "..data_tmp";
const TIMESTAMP_DIR_ATTEMPTS: usize = 10_000;
const PERMISSION_BITS: u32 = 0o777;

type CleanPayload<'a> = BTreeMap<String, &'a FileProjection>;

fn io_error(context: &'static str, path: &Path) -> impl FnOnce(io::Error) -> AtomicWriteError {
    let path = path.to_path_buf();
    move |source| AtomicWriteError::Io {
        context,
        path,
        source,
    }
}

/// The data link is followed for reading and for deleting the old version,
/// so it must name a directory directly inside the target directory.
fn timestamp_dir_name(link_target: PathBuf) -> Result<PathBuf, AtomicWriteError> {
    let mut components = link_target.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(link_target),
        _ => Err(AtomicWriteError::DataLink {
            target: link_target,
        }),
    }
}

fn validate_payload(
    payload: &BTreeMap<String, FileProjection>,
) -> Result<CleanPayload<'_>, AtomicWriteError> {
    let mut clean = CleanPayload::new();
    for (path, projection) in payload {
        validate_path(path)?;
        clean.insert(clean_path(path), projection);
    }
    Ok(clean)
}

fn validate_path(path: &str) -> Result<(), AtomicWriteError> {
    let invalid = |reason| {
        Err(AtomicWriteError::InvalidPath {
            path: path.to_owned(),
            reason,
        })
    };
    if path.is_empty() {
        return invalid("must not be empty");
    }
    if path.starts_with('/') {
        return invalid("must be relative path");
    }
    if path.len() > MAX_PATH_LENGTH {
        return Err(AtomicWriteError::PathTooLong {
            what: "path",
            limit: MAX_PATH_LENGTH,
        });
    }
    let mut first = true;
    let mut names_a_file = false;
    for item in path.split('/') {
        if item == ".." {
            return invalid("must not contain '..'");
        }
        if item.len() > MAX_FILE_NAME_LENGTH {
            return Err(AtomicWriteError::PathTooLong {
                what: "file name",
                limit: MAX_FILE_NAME_LENGTH,
            });
        }
        if first && item.starts_with("..") {
            return invalid("must not start with '..'");
        }
        first = false;
        names_a_file |= !item.is_empty() && item != ".";
    }
    if !names_a_file {
        return invalid("must name a file");
    }
    Ok(())
}

/// Lexical cleaning of a validated path: empty and `.` elements go.
fn clean_path(path: &str) -> String {
    path.split('/')
        .filter(|item| !item.is_empty() && *item != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Content alone decides. Modes on disk are not compared: ownership
/// management may have widened them after the write.
fn should_write_payload(
    payload: &CleanPayload<'_>,
    old_ts_path: &Path,
) -> Result<bool, AtomicWriteError> {
    for (path, projection) in payload {
        let on_disk = old_ts_path.join(path);
        match fs::symlink_metadata(&on_disk) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
            _ => {}
        }
        let current = fs::read(&on_disk).map_err(io_error("reading", &on_disk))?;
        if current != projection.data {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Everything in the old data directory, relative to it, that the payload
/// no longer contains. Directories leading to payload files are kept.
fn paths_to_remove(payload: &CleanPayload<'_>, old_ts_path: &Path) -> BTreeSet<PathBuf> {
    let mut current = BTreeSet::new();
    let mut pending = Vec::new();
    if fs::symlink_metadata(old_ts_path).is_ok_and(|m| m.is_dir()) {
        pending.push(PathBuf::new());
    }
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(old_ts_path.join(&dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = dir.join(entry.file_name());
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                pending.push(path.clone());
            }
            current.insert(path);
        }
    }

    for file in payload.keys() {
        for kept in Path::new(file).ancestors() {
            current.remove(kept);
        }
    }
    current
}

/// Creates the directories of `relative` below `dir`, each open to every user whatever
/// the umask: a container that does not run as root has to reach the files in them.
fn create_traversable_dirs(dir: &Path, relative: &Path) -> Result<(), AtomicWriteError> {
    let mut path = dir.to_path_buf();
    for part in relative.components() {
        path.push(part);
        match fs::create_dir(&path) {
            Ok(()) => fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                .map_err(io_error("setting mode on", &path))?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error("creating directory", &path)(error)),
        }
    }
    Ok(())
}

fn write_payload_to_dir(payload: &CleanPayload<'_>, dir: &Path) -> Result<(), AtomicWriteError> {
    for (path, projection) in payload {
        let full_path = dir.join(path);
        let mode = projection.mode & PERMISSION_BITS;
        if let Some(parent) = Path::new(path).parent() {
            create_traversable_dirs(dir, parent)?;
        }
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&full_path)
            .and_then(|mut file| file.write_all(&projection.data))
            .map_err(io_error("writing", &full_path))?;
        // The mode given at creation is subject to the umask.
        fs::set_permissions(&full_path, fs::Permissions::from_mode(mode))
            .map_err(io_error("setting mode on", &full_path))?;
        if let Some(uid) = projection.fs_user {
            lchown(&full_path, Some(uid), None)
                .map_err(io_error("changing owner of", &full_path))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "v8s-atomic-writer-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn writer(&self) -> AtomicWriter {
            AtomicWriter::new(&self.0).unwrap()
        }

        fn data_target(&self) -> PathBuf {
            fs::read_link(self.0.join(DATA_DIR_NAME)).unwrap()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    type Payload = BTreeMap<String, FileProjection>;

    fn projection(mode: u32, data: &[u8]) -> FileProjection {
        FileProjection {
            data: data.to_vec(),
            mode,
            fs_user: None,
        }
    }

    fn files(entries: &[(&str, u32, &str)]) -> Payload {
        entries
            .iter()
            .map(|(path, mode, data)| ((*path).to_owned(), projection(*mode, data.as_bytes())))
            .collect()
    }

    fn names(paths: &[&str]) -> Payload {
        paths
            .iter()
            .map(|path| ((*path).to_owned(), projection(0, b"")))
            .collect()
    }

    fn binary() -> Vec<u8> {
        (0..=u8::MAX).rev().collect()
    }

    type Observed = BTreeMap<String, (Vec<u8>, u32)>;

    fn collect_files(path: &Path, data_dir: &Path, observed: &mut Observed) {
        let metadata = fs::symlink_metadata(path).unwrap();
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                collect_files(&entry.unwrap().path(), data_dir, observed);
            }
            return;
        }
        let relative = path.strip_prefix(data_dir).unwrap().to_str().unwrap();
        observed.insert(
            relative.to_owned(),
            (fs::read(path).unwrap(), metadata.mode() & 0o7777),
        );
    }

    /// The volume as a reader sees it: every visible link followed through
    /// the data directory.
    fn observe(target_dir: &Path) -> Observed {
        let data_dir = target_dir.join(DATA_DIR_NAME);
        let mut observed = Observed::new();
        for entry in fs::read_dir(target_dir).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_str().unwrap().starts_with("..") {
                continue;
            }
            assert!(
                entry.file_type().unwrap().is_symlink(),
                "{:?} is not a link",
                entry.path()
            );
            let link = fs::read_link(entry.path()).unwrap();
            collect_files(&target_dir.join(link), &data_dir, &mut observed);
        }
        observed
    }

    #[track_caller]
    fn check_volume_contents(target_dir: &Path, case: &str, payload: &Payload) {
        let expected: Observed = payload
            .iter()
            .map(|(path, p)| (clean_path(path), (p.data.clone(), p.mode)))
            .collect();
        assert_eq!(observe(target_dir), expected, "{case}");
    }

    fn hidden_entries(target_dir: &Path) -> BTreeSet<String> {
        fs::read_dir(target_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with(".."))
            .collect()
    }

    #[test]
    fn new_requires_an_existing_target_dir() {
        let dir = TempDir::new();
        assert!(AtomicWriter::new(&dir.0).is_ok());

        let missing = dir.0.join("missing");
        assert!(matches!(
            AtomicWriter::new(&missing),
            Err(AtomicWriteError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn validate_path_cases() {
        let max_path = "a".repeat(MAX_PATH_LENGTH + 1);
        let max_file = "a".repeat(MAX_FILE_NAME_LENGTH + 1);
        let cases = [
            ("valid 1", "i/am/well/behaved.txt", true),
            ("valid 2", "keepyourheaddownandfollowtherules.txt", true),
            ("max path length", max_path.as_str(), false),
            ("max file length", max_file.as_str(), false),
            ("absolute failure", "/dev/null", false),
            ("reserved path", "..sneaky.txt", false),
            (
                "contains doubledot 1",
                "hello/there/../../../../../../etc/passwd",
                false,
            ),
            ("contains doubledot 2", "hello/../etc/somethingbad", false),
            ("leading doubledot", "../etc/passwd", false),
            ("empty", "", false),
            ("current directory", ".", false),
            ("dotfile", ".hidden", true),
            ("doubledot inside a later name", "a/..b", true),
        ];
        for (name, path, valid) in cases {
            assert_eq!(validate_path(path).is_ok(), valid, "{name}");
        }
    }

    #[test]
    fn validate_path_reports_typed_errors() {
        assert!(matches!(
            validate_path("/dev/null"),
            Err(AtomicWriteError::InvalidPath { path, .. }) if path == "/dev/null"
        ));
        assert!(matches!(
            validate_path(&"a".repeat(MAX_FILE_NAME_LENGTH + 1)),
            Err(AtomicWriteError::PathTooLong {
                limit: MAX_FILE_NAME_LENGTH,
                ..
            })
        ));
        assert!(matches!(
            validate_path(&"a/".repeat(MAX_PATH_LENGTH)),
            Err(AtomicWriteError::PathTooLong {
                limit: MAX_PATH_LENGTH,
                ..
            })
        ));
    }

    #[test]
    fn validate_payload_cases() {
        let max_path = "a".repeat(MAX_PATH_LENGTH + 1);
        type Case<'a> = (&'a str, &'a [&'a str], Option<&'a [&'a str]>);
        let cases: [Case<'_>; 7] = [
            ("valid payload", &["foo", "bar"], Some(&["bar", "foo"])),
            (
                "payload with path length > 4096 is invalid",
                &[max_path.as_str()],
                None,
            ),
            (
                "payload with absolute path is invalid",
                &["/dev/null"],
                None,
            ),
            (
                "payload with reserved path is invalid",
                &["..sneaky.txt"],
                None,
            ),
            (
                "payload with doubledot path is invalid",
                &["foo/../etc/password"],
                None,
            ),
            ("payload with empty path is invalid", &[""], None),
            (
                "payload with unclean path should be cleaned",
                &["foo////bar"],
                Some(&["foo/bar"]),
            ),
        ];
        for (name, paths, expected) in cases {
            let payload = names(paths);
            let clean = validate_payload(&payload);
            match expected {
                None => assert!(clean.is_err(), "{name}"),
                Some(expected) => {
                    let clean = clean.unwrap();
                    let paths: Vec<&str> = clean.keys().map(String::as_str).collect();
                    assert_eq!(paths, expected, "{name}");
                }
            }
        }
    }

    #[test]
    fn paths_to_remove_cases() {
        let cases: [(&str, Payload, Payload, &[&str]); 7] = [
            (
                "simple",
                files(&[("foo.txt", 0o644, "foo"), ("bar.txt", 0o644, "bar")]),
                files(&[("foo.txt", 0o644, "foo")]),
                &["bar.txt"],
            ),
            (
                "simple 2",
                files(&[
                    ("foo.txt", 0o644, "foo"),
                    ("zip/bar.txt", 0o644, "zip/b}ar"),
                ]),
                files(&[("foo.txt", 0o644, "foo")]),
                &["zip/bar.txt", "zip"],
            ),
            (
                "subdirs 1",
                files(&[
                    ("foo.txt", 0o644, "foo"),
                    ("zip/zap/bar.txt", 0o644, "zip/bar"),
                ]),
                files(&[("foo.txt", 0o644, "foo")]),
                &["zip/zap/bar.txt", "zip", "zip/zap"],
            ),
            (
                "subdirs 2",
                files(&[
                    ("foo.txt", 0o644, "foo"),
                    ("zip/1/2/3/4/bar.txt", 0o644, "zip/b}ar"),
                ]),
                files(&[("foo.txt", 0o644, "foo")]),
                &[
                    "zip/1/2/3/4/bar.txt",
                    "zip",
                    "zip/1",
                    "zip/1/2",
                    "zip/1/2/3",
                    "zip/1/2/3/4",
                ],
            ),
            (
                "subdirs 3",
                files(&[
                    ("foo.txt", 0o644, "foo"),
                    ("zip/1/2/3/4/bar.txt", 0o644, "zip/b}ar"),
                    ("zap/a/b/c/bar.txt", 0o644, "zap/bar"),
                ]),
                files(&[("foo.txt", 0o644, "foo")]),
                &[
                    "zip/1/2/3/4/bar.txt",
                    "zip",
                    "zip/1",
                    "zip/1/2",
                    "zip/1/2/3",
                    "zip/1/2/3/4",
                    "zap",
                    "zap/a",
                    "zap/a/b",
                    "zap/a/b/c",
                    "zap/a/b/c/bar.txt",
                ],
            ),
            (
                "subdirs 4",
                files(&[
                    ("foo.txt", 0o644, "foo"),
                    ("zap/1/2/3/4/bar.txt", 0o644, "zip/bar"),
                    ("zap/1/2/c/bar.txt", 0o644, "zap/bar"),
                    ("zap/1/2/magic.txt", 0o644, "indigo"),
                ]),
                files(&[
                    ("foo.txt", 0o644, "foo"),
                    ("zap/1/2/magic.txt", 0o644, "indigo"),
                ]),
                &[
                    "zap/1/2/3/4/bar.txt",
                    "zap/1/2/3",
                    "zap/1/2/3/4",
                    "zap/1/2/c",
                    "zap/1/2/c/bar.txt",
                ],
            ),
            (
                "subdirs 5",
                files(&[
                    ("foo.txt", 0o644, "foo"),
                    ("zap/1/2/3/4/bar.txt", 0o644, "zip/bar"),
                    ("zap/1/2/c/bar.txt", 0o644, "zap/bar"),
                ]),
                files(&[
                    ("foo.txt", 0o644, "foo"),
                    ("zap/1/2/magic.txt", 0o644, "indigo"),
                ]),
                &[
                    "zap/1/2/3/4/bar.txt",
                    "zap/1/2/3",
                    "zap/1/2/3/4",
                    "zap/1/2/c",
                    "zap/1/2/c/bar.txt",
                ],
            ),
        ];
        for (name, first, next, expected) in cases {
            let dir = TempDir::new();
            dir.writer().write(&first, None).unwrap();

            let old_ts_path = dir.0.join(dir.data_target());
            let actual = paths_to_remove(&validate_payload(&next).unwrap(), &old_ts_path);

            let expected: BTreeSet<PathBuf> = expected.iter().map(PathBuf::from).collect();
            assert_eq!(actual, expected, "{name}");
        }
    }

    #[test]
    fn paths_to_remove_without_old_directory_is_empty() {
        let dir = TempDir::new();
        let payload = files(&[("foo", 0o644, "foo")]);
        let clean = validate_payload(&payload).unwrap();
        assert!(paths_to_remove(&clean, &dir.0.join("..gone")).is_empty());
    }

    #[test]
    fn write_once_cases() {
        let binary = binary();
        let with_binary = |entries: &[(&str, u32, &str)], names: &[&str]| {
            let mut payload = files(entries);
            for name in names {
                payload.insert((*name).to_owned(), projection(0o644, &binary));
            }
            payload
        };
        let cases: Vec<(&str, Payload, bool)> = vec![
            (
                "invalid payload 1",
                with_binary(
                    &[("foo", 0o644, "foo"), ("..bar", 0o644, "bar")],
                    &["binary.bin"],
                ),
                false,
            ),
            (
                "invalid payload 2",
                files(&[("foo/../bar", 0o644, "foo")]),
                false,
            ),
            (
                "basic 1",
                files(&[("foo", 0o644, "foo"), ("bar", 0o644, "bar")]),
                true,
            ),
            (
                "basic 2",
                with_binary(&[], &["binary.bin", ".binary.bin"]),
                true,
            ),
            (
                "basic mode 1",
                files(&[("foo", 0o777, "foo"), ("bar", 0o400, "bar")]),
                true,
            ),
            (
                "dotfiles",
                files(&[
                    ("foo", 0o644, "foo"),
                    ("bar", 0o644, "bar"),
                    (".dotfile", 0o644, "dotfile"),
                    (".dotfile.file", 0o644, "dotfile.file"),
                ]),
                true,
            ),
            (
                "dotfiles mode",
                files(&[
                    ("foo", 0o407, "foo"),
                    ("bar", 0o440, "bar"),
                    (".dotfile", 0o777, "dotfile"),
                    (".dotfile.file", 0o666, "dotfile.file"),
                ]),
                true,
            ),
            (
                "subdirectories 1",
                files(&[
                    ("foo/bar.txt", 0o644, "foo/bar"),
                    ("bar/zab.txt", 0o644, "bar/zab.txt"),
                ]),
                true,
            ),
            (
                "subdirectories mode 1",
                files(&[
                    ("foo/bar.txt", 0o400, "foo/bar"),
                    ("bar/zab.txt", 0o644, "bar/zab.txt"),
                ]),
                true,
            ),
            (
                "subdirectories 2",
                files(&[
                    ("foo//bar.txt", 0o644, "foo//bar"),
                    ("bar///bar/zab.txt", 0o644, "bar/../bar/zab.txt"),
                ]),
                true,
            ),
            (
                "subdirectories 3",
                files(&[
                    ("foo/bar.txt", 0o644, "foo/bar"),
                    ("bar/zab.txt", 0o644, "bar/zab.txt"),
                    ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar"),
                    ("bar/zib/zab.txt", 0o644, "bar/zib/zab.txt"),
                ]),
                true,
            ),
            (
                "kitchen sink",
                files(&[
                    ("foo.log", 0o644, "foo"),
                    ("bar.zap", 0o644, "bar"),
                    (".dotfile", 0o644, "dotfile"),
                    ("foo/bar.txt", 0o644, "foo/bar"),
                    ("bar/zab.txt", 0o644, "bar/zab.txt"),
                    ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar"),
                    ("bar/zib/zab.txt", 0o400, "bar/zib/zab.txt"),
                    ("1/2/3/4/5/6/7/8/9/10/.dotfile.lib", 0o777, "1-2-3-dotfile"),
                ]),
                true,
            ),
        ];
        for (name, payload, success) in cases {
            let dir = TempDir::new();
            let result = dir.writer().write(&payload, None);
            if success {
                assert!(result.unwrap(), "{name}");
                check_volume_contents(&dir.0, name, &payload);
            } else {
                assert!(
                    matches!(result, Err(AtomicWriteError::InvalidPath { .. })),
                    "{name}"
                );
                assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0, "{name}");
            }
        }
    }

    #[test]
    fn update_cases() {
        let cases: Vec<(&str, Payload, Payload, bool)> = vec![
            (
                "update",
                files(&[("foo", 0o644, "foo"), ("bar", 0o644, "bar")]),
                files(&[("foo", 0o644, "foo2"), ("bar", 0o640, "bar2")]),
                true,
            ),
            (
                "no update",
                files(&[("foo", 0o644, "foo"), ("bar", 0o644, "bar")]),
                files(&[("foo", 0o644, "foo"), ("bar", 0o644, "bar")]),
                false,
            ),
            (
                "no update 2",
                files(&[("foo/bar.txt", 0o644, "foo"), ("bar/zab.txt", 0o644, "bar")]),
                files(&[("foo/bar.txt", 0o644, "foo"), ("bar/zab.txt", 0o644, "bar")]),
                false,
            ),
            (
                "add 1",
                files(&[("foo/bar.txt", 0o644, "foo"), ("bar/zab.txt", 0o644, "bar")]),
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/zab.txt", 0o644, "bar"),
                    ("blu/zip.txt", 0o644, "zip"),
                ]),
                true,
            ),
            (
                "add 2",
                files(&[("foo/bar.txt", 0o644, "foo"), ("bar/zab.txt", 0o644, "bar")]),
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/zab.txt", 0o644, "bar"),
                    ("blu/two/2/3/4/5/zip.txt", 0o644, "zip"),
                ]),
                true,
            ),
            (
                "add 3",
                files(&[("foo/bar.txt", 0o644, "foo"), ("bar/zab.txt", 0o644, "bar")]),
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/zab.txt", 0o644, "bar"),
                    ("bar/2/3/4/5/zip.txt", 0o644, "zip"),
                ]),
                true,
            ),
            (
                "delete 1",
                files(&[("foo/bar.txt", 0o644, "foo"), ("bar/zab.txt", 0o644, "bar")]),
                files(&[("foo/bar.txt", 0o644, "foo")]),
                true,
            ),
            (
                "delete 2",
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/1/2/3/zab.txt", 0o644, "bar"),
                ]),
                files(&[("foo/bar.txt", 0o644, "foo")]),
                true,
            ),
            (
                "delete 3",
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/1/2/sip.txt", 0o644, "sip"),
                    ("bar/1/2/3/zab.txt", 0o644, "bar"),
                ]),
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/1/2/sip.txt", 0o644, "sip"),
                ]),
                true,
            ),
            (
                "delete 4",
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/1/2/sip.txt", 0o644, "sip"),
                    ("bar/1/2/3/4/5/6zab.txt", 0o644, "bar"),
                ]),
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/1/2/sip.txt", 0o644, "sip"),
                ]),
                true,
            ),
            (
                "delete all",
                files(&[
                    ("foo/bar.txt", 0o644, "foo"),
                    ("bar/1/2/sip.txt", 0o644, "sip"),
                    ("bar/1/2/3/4/5/6zab.txt", 0o644, "bar"),
                ]),
                Payload::new(),
                true,
            ),
            (
                "add and delete 1",
                files(&[("foo/bar.txt", 0o644, "foo")]),
                files(&[("bar/baz.txt", 0o644, "baz")]),
                true,
            ),
        ];
        for (name, first, next, should_write) in cases {
            let dir = TempDir::new();
            let writer = dir.writer();

            assert!(writer.write(&first, None).unwrap(), "{name}");
            check_volume_contents(&dir.0, name, &first);
            let first_data_dir = dir.data_target();

            assert_eq!(writer.write(&next, None).unwrap(), should_write, "{name}");
            check_volume_contents(&dir.0, name, &next);

            let data_dir = dir.data_target();
            assert_eq!(data_dir != first_data_dir, should_write, "{name}");
            let expected_hidden = BTreeSet::from([
                DATA_DIR_NAME.to_owned(),
                data_dir.to_str().unwrap().to_owned(),
            ]);
            assert_eq!(hidden_entries(&dir.0), expected_hidden, "{name}");
        }
    }

    #[test]
    fn multiple_updates_cases() {
        let cases: Vec<(&str, Vec<Payload>)> = vec![
            (
                "update 1",
                vec![
                    files(&[("foo", 0o644, "foo"), ("bar", 0o644, "bar")]),
                    files(&[("foo", 0o400, "foo2"), ("bar", 0o400, "bar2")]),
                    files(&[("foo", 0o600, "foo3"), ("bar", 0o600, "bar3")]),
                ],
            ),
            (
                "update 2",
                vec![
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar"),
                        ("bar/zab.txt", 0o644, "bar/zab.txt"),
                    ]),
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar2"),
                        ("bar/zab.txt", 0o400, "bar/zab.txt2"),
                    ]),
                ],
            ),
            (
                "clear sentinel",
                vec![
                    files(&[("foo", 0o644, "foo"), ("bar", 0o644, "bar")]),
                    files(&[("foo", 0o644, "foo2"), ("bar", 0o644, "bar2")]),
                    files(&[("foo", 0o644, "foo3"), ("bar", 0o644, "bar3")]),
                    files(&[("foo", 0o644, "foo4"), ("bar", 0o644, "bar4")]),
                ],
            ),
            (
                "subdirectories 2",
                vec![
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar"),
                        ("bar/zab.txt", 0o644, "bar/zab.txt"),
                        ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar"),
                        ("bar/zib/zab.txt", 0o644, "bar/zib/zab.txt"),
                    ]),
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar2"),
                        ("bar/zab.txt", 0o644, "bar/zab.txt2"),
                        ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar2"),
                        ("bar/zib/zab.txt", 0o644, "bar/zib/zab.txt2"),
                    ]),
                ],
            ),
            (
                "add 1",
                vec![
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar"),
                        ("bar//zab.txt", 0o644, "bar/zab.txt"),
                        ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar"),
                        ("bar/zib////zib/zab.txt", 0o644, "bar/zib/zab.txt"),
                    ]),
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar2"),
                        ("bar/zab.txt", 0o644, "bar/zab.txt2"),
                        ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar2"),
                        ("bar/zib/zab.txt", 0o644, "bar/zib/zab.txt2"),
                        ("add/new/keys.txt", 0o644, "addNewKeys"),
                    ]),
                ],
            ),
            (
                "add 2",
                vec![
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar2"),
                        ("bar/zab.txt", 0o644, "bar/zab.txt2"),
                        ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar2"),
                        ("bar/zib/zab.txt", 0o644, "bar/zib/zab.txt2"),
                        ("add/new/keys.txt", 0o644, "addNewKeys"),
                    ]),
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar2"),
                        ("bar/zab.txt", 0o644, "bar/zab.txt2"),
                        ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar2"),
                        ("bar/zib/zab.txt", 0o644, "bar/zib/zab.txt2"),
                        ("add/new/keys.txt", 0o644, "addNewKeys"),
                        ("add/new/keys2.txt", 0o644, "addNewKeys2"),
                        ("add/new/keys3.txt", 0o644, "addNewKeys3"),
                    ]),
                ],
            ),
            (
                "remove 1",
                vec![
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar"),
                        ("bar//zab.txt", 0o644, "bar/zab.txt"),
                        ("foo/blaz/bar.txt", 0o644, "foo/blaz/bar"),
                        ("zip/zap/zup/fop.txt", 0o644, "zip/zap/zup/fop.txt"),
                    ]),
                    files(&[
                        ("foo/bar.txt", 0o644, "foo/bar2"),
                        ("bar/zab.txt", 0o644, "bar/zab.txt2"),
                    ]),
                    files(&[("foo/bar.txt", 0o644, "foo/bar")]),
                ],
            ),
        ];
        for (name, payloads) in cases {
            let dir = TempDir::new();
            let writer = dir.writer();
            for payload in &payloads {
                assert!(writer.write(payload, None).unwrap(), "{name}");
                check_volume_contents(&dir.0, name, payload);
            }
            assert_eq!(hidden_entries(&dir.0).len(), 2, "{name}");
        }
    }

    #[test]
    fn create_user_visible_files_cases() {
        type Case<'a> = (&'a str, &'a [&'a str], &'a [(&'a str, &'a str)]);
        let cases: [Case<'_>; 3] = [
            (
                "simple path",
                &["foo", "bar"],
                &[("foo", "..data/foo"), ("bar", "..data/bar")],
            ),
            (
                "simple nested path",
                &["foo/bar", "foo/bar/txt", "bar/txt"],
                &[("foo", "..data/foo"), ("bar", "..data/bar")],
            ),
            (
                "unclean nested path",
                &["./bar", "foo///bar"],
                &[("bar", "..data/bar"), ("foo", "..data/foo")],
            ),
        ];
        for (name, paths, expected) in cases {
            let dir = TempDir::new();
            fs::create_dir(dir.0.join(DATA_DIR_NAME)).unwrap();

            let payload = names(paths);
            dir.writer()
                .create_user_visible_files(&validate_payload(&payload).unwrap())
                .unwrap();

            let links: BTreeMap<String, PathBuf> = fs::read_dir(&dir.0)
                .unwrap()
                .map(|entry| entry.unwrap())
                .filter(|entry| entry.file_name() != DATA_DIR_NAME)
                .map(|entry| {
                    (
                        entry.file_name().into_string().unwrap(),
                        fs::read_link(entry.path()).unwrap(),
                    )
                })
                .collect();
            let expected: BTreeMap<String, PathBuf> = expected
                .iter()
                .map(|(link, target)| ((*link).to_owned(), PathBuf::from(target)))
                .collect();
            assert_eq!(links, expected, "{name}");
        }
    }

    #[test]
    fn set_perms_sees_the_new_directory_before_it_is_visible() {
        let dir = TempDir::new();
        let writer = dir.writer();
        let first = files(&[("foo/bar.txt", 0o644, "foo"), ("bar/zab.txt", 0o644, "bar")]);

        let calls = Cell::new(0);
        let set_perms = |ts_dir: &Path| {
            assert!(fs::symlink_metadata(ts_dir).unwrap().is_dir());
            assert_eq!(ts_dir.parent(), Some(dir.0.as_path()));
            assert!(ts_dir.join("foo/bar.txt").is_file());
            assert!(fs::symlink_metadata(dir.0.join(DATA_DIR_NAME)).is_err());
            assert!(fs::symlink_metadata(dir.0.join("foo")).is_err());
            calls.set(calls.get() + 1);
            Ok(())
        };
        assert!(writer.write(&first, Some(&set_perms)).unwrap());
        assert_eq!(calls.get(), 1);
        assert_eq!(
            fs::read_link(dir.0.join(DATA_DIR_NAME))
                .unwrap()
                .iter()
                .count(),
            1
        );

        assert!(!writer.write(&first, Some(&set_perms)).unwrap());
        assert_eq!(calls.get(), 1);

        let next = files(&[
            ("foo/bar.txt", 0o644, "foo2"),
            ("bar/zab.txt", 0o644, "bar2"),
        ]);
        let failing = |_: &Path| Err(io::Error::other("error in setPerms"));
        let error = writer.write(&next, Some(&failing)).unwrap_err();
        assert!(matches!(error, AtomicWriteError::Io { .. }));
        assert!(error.to_string().contains("error in setPerms"), "{error}");
        check_volume_contents(&dir.0, "readers keep the old version", &first);
    }

    #[test]
    fn write_again_after_exit_before_creating_visible_files() {
        let dir = TempDir::new();
        let writer = dir.writer();
        let payload = files(&[("foo", 0o644, "foo"), ("bar", 0o644, "bar")]);
        writer.write(&payload, None).unwrap();
        let data_dir = dir.data_target();

        for name in payload.keys() {
            fs::remove_file(dir.0.join(name)).unwrap();
        }

        assert!(!writer.write(&payload, None).unwrap());
        assert_eq!(dir.data_target(), data_dir);
        check_volume_contents(&dir.0, "links restored", &payload);
    }

    #[test]
    fn unchanged_content_is_not_rewritten_when_only_the_mode_differs() {
        let dir = TempDir::new();
        let writer = dir.writer();
        let first = files(&[("foo", 0o644, "foo")]);
        writer.write(&first, None).unwrap();

        assert!(
            !writer
                .write(&files(&[("foo", 0o600, "foo")]), None)
                .unwrap()
        );
        check_volume_contents(&dir.0, "mode kept", &first);
    }

    #[test]
    fn only_permission_bits_of_the_mode_are_applied() {
        let dir = TempDir::new();
        dir.writer()
            .write(&files(&[("foo", 0o7755, "foo")]), None)
            .unwrap();
        let mode = fs::metadata(dir.0.join("foo")).unwrap().mode();
        assert_eq!(mode & 0o7777, 0o755);
    }

    #[test]
    fn data_directory_is_traversable() {
        let dir = TempDir::new();
        dir.writer()
            .write(&files(&[("foo", 0o644, "foo")]), None)
            .unwrap();
        let data_dir = dir.0.join(dir.data_target());
        assert!(dir.data_target().to_str().unwrap().starts_with(".."));
        assert_eq!(fs::metadata(data_dir).unwrap().mode() & 0o7777, 0o755);
    }

    #[test]
    fn directories_of_mapped_paths_are_traversable() {
        let dir = TempDir::new();
        let data_dir = dir.0.join("data");
        fs::create_dir(&data_dir).unwrap();
        let payload = files(&[("path/to/data-2", 0o644, "value")]);
        let clean = validate_payload(&payload).unwrap();
        let before = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
        let written = write_payload_to_dir(&clean, &data_dir);
        rustix::process::umask(before);
        written.unwrap();
        for sub in ["path", "path/to"] {
            let mode = fs::metadata(data_dir.join(sub)).unwrap().mode();
            assert_eq!(mode & 0o7777, 0o755, "{sub}");
        }
    }

    #[test]
    fn fs_user_owns_files_and_visible_links() {
        let dir = TempDir::new();
        let uid = fs::metadata(&dir.0).unwrap().uid();
        let mut payload = files(&[("foo", 0o644, "foo"), ("sub/bar", 0o600, "bar")]);
        for projection in payload.values_mut() {
            projection.fs_user = Some(uid);
        }

        assert!(dir.writer().write(&payload, None).unwrap());

        check_volume_contents(&dir.0, "fs user", &payload);
        assert_eq!(fs::symlink_metadata(dir.0.join("foo")).unwrap().uid(), uid);
        assert_eq!(fs::metadata(dir.0.join("sub/bar")).unwrap().uid(), uid);
    }

    #[test]
    fn fs_user_that_cannot_be_applied_is_an_error() {
        let dir = TempDir::new();
        let uid = fs::metadata(&dir.0).unwrap().uid();
        if uid == 0 {
            return;
        }
        let mut payload = files(&[("foo", 0o644, "foo")]);
        for projection in payload.values_mut() {
            projection.fs_user = Some(uid + 1);
        }

        let error = dir.writer().write(&payload, None).unwrap_err();

        assert!(matches!(
            error,
            AtomicWriteError::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied
        ));
        assert!(fs::symlink_metadata(dir.0.join(DATA_DIR_NAME)).is_err());
        assert!(fs::symlink_metadata(dir.0.join("foo")).is_err());
    }

    #[test]
    fn data_link_leaving_the_target_directory_is_rejected() {
        let payload = files(&[("foo", 0o644, "foo")]);
        for target in ["/etc", "../elsewhere", "a/b", ".", ".."] {
            let dir = TempDir::new();
            symlink(target, dir.0.join(DATA_DIR_NAME)).unwrap();

            let result = dir.writer().write(&payload, None);

            assert!(
                matches!(result, Err(AtomicWriteError::DataLink { .. })),
                "{target}"
            );
        }
    }

    #[test]
    fn dangling_data_link_is_replaced() {
        let dir = TempDir::new();
        symlink("..gone", dir.0.join(DATA_DIR_NAME)).unwrap();
        let payload = files(&[("foo", 0o644, "foo")]);

        assert!(dir.writer().write(&payload, None).unwrap());

        check_volume_contents(&dir.0, "dangling", &payload);
    }
}
