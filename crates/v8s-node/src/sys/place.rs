//! What the agent does as root below the directories it is configured with. A container may
//! be able to write there, through a `hostPath` volume for one, and put a symbolic link in
//! the place of any name or move any directory at any time. Only the configured directory
//! itself, and the few of fixed names in it, may be a link or a filesystem of their own, as
//! they were when the agent started. Everything below is opened from there one descriptor
//! after the other, a link is never followed, and what changes a name does so in the
//! directory that is held open, not by its path.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::{CStr, CString, OsStr};
use std::io::{self, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{PoisonError, RwLock};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use rustix::mount::UnmountFlags;

use super::{LISTED, descriptor_path, mount_points_below, mount_table};

/// For what lies in a mount of the agent's own making.
const ACROSS_MOUNTS: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);
const CONFINED: ResolveFlags = ACROSS_MOUNTS.union(ResolveFlags::NO_XDEV);

const ROOT: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);
const PINNED: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);
const PINNED_DIRECTORY: OFlags = PINNED.union(OFlags::DIRECTORY);

/// How many of the directories above the one being emptied are remembered. Below that many
/// the way back is lost and the walk starts again from the top.
const LEVELS_KNOWN: usize = 4096;

/// The directories of fixed names in the kubelet directory that places are in.
const FIXED: [&str; 2] = ["pods", "plugins"];

/// What a directory was when the agent started.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Start {
    /// A plain directory or nothing, and no link or mount from then on.
    Plain,
    /// The directory with this identity, behind a link or a mount.
    Elsewhere {
        identity: (u64, u64),
        is_link: bool,
    },
    Refused(String),
}

static STARTS: RwLock<BTreeMap<PathBuf, Start>> = RwLock::new(BTreeMap::new());

/// Finds out where the directories the agent is configured with are, and those of fixed
/// names in the kubelet directory. A link or a mount counts if it leads to a directory that
/// belongs to the agent's user and nobody else can write to. From then on none may appear
/// or change.
pub(crate) fn note_roots(root_dir: &Path, logs_dir: &Path) {
    let fixed = FIXED.map(|name| (root_dir.join(name), true));
    let configured = [root_dir, logs_dir].map(|dir| (dir.to_owned(), false));
    for (dir, is_fixed) in configured.into_iter().chain(fixed) {
        let start = start_of(&dir).unwrap_or_else(|error| Start::Refused(error.to_string()));
        if let Start::Refused(reason) = &start {
            tracing::error!(dir = %dir.display(), %reason, "no pod can use this directory");
        }
        let mut starts = STARTS.write().unwrap_or_else(PoisonError::into_inner);
        if is_fixed && start == Start::Plain {
            // Like everything else below the kubelet directory.
            starts.remove(&dir);
        } else {
            starts.insert(dir, start);
        }
    }
}

fn start_of(dir: &Path) -> io::Result<Start> {
    let (holder, name) = match holder(dir) {
        Err(error) if is_missing(&error) => return Ok(Start::Plain),
        holder => holder?,
    };
    match rustix::fs::openat2(&holder, name, PINNED_DIRECTORY, Mode::empty(), CONFINED) {
        Ok(_) | Err(Errno::NOENT) => return Ok(Start::Plain),
        Err(Errno::XDEV | Errno::LOOP | Errno::NOTDIR) => {}
        Err(error) => return Err(refused(dir, error)),
    }
    let own = rustix::process::geteuid().as_raw();
    let link = rustix::fs::statat(&holder, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let target = rustix::fs::open(dir, ROOT, Mode::empty()).map_err(|error| refused(dir, error))?;
    let status = rustix::fs::fstat(&target)?;
    if link.st_uid != own || status.st_uid != own || status.st_mode & 0o022 != 0 {
        return Ok(Start::Refused(format!(
            "{} leads to a directory that belongs to another user or that others can write to",
            dir.display()
        )));
    }
    Ok(Start::Elsewhere {
        identity: identity(&target)?,
        is_link: FileType::from_raw_mode(link.st_mode) == FileType::Symlink,
    })
}

/// The directory that `dir` is in, and the name.
fn holder(dir: &Path) -> io::Result<(OwnedFd, &OsStr)> {
    let (Some(above), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(invalid(dir));
    };
    rustix::fs::open(above, ROOT, Mode::empty())
        .map(|holder| (holder, name))
        .map_err(|error| refused(above, error))
}

fn started(dir: &Path) -> Option<Start> {
    let starts = STARTS.read().unwrap_or_else(PoisonError::into_inner);
    starts.get(dir).cloned()
}

/// Whether the directory was a link when the agent started. A container that could write to
/// the directory it is in may have made the link before that, so what it leads to need not
/// be the node's.
pub(crate) fn is_behind_link(dir: &Path) -> bool {
    matches!(started(dir), Some(Start::Elsewhere { is_link: true, .. }))
}

fn open_started(dir: &Path, start: Start) -> io::Result<OwnedFd> {
    match start {
        Start::Plain => {
            let (holder, name) = holder(dir)?;
            rustix::fs::openat2(&holder, name, PINNED_DIRECTORY, Mode::empty(), CONFINED)
                .map_err(|error| refused(dir, error))
        }
        Start::Elsewhere {
            identity: known, ..
        } => {
            let opened =
                rustix::fs::open(dir, ROOT, Mode::empty()).map_err(|error| refused(dir, error))?;
            if identity(&opened)? == known {
                Ok(opened)
            } else {
                Err(io::Error::other(format!(
                    "{} leads elsewhere than when the agent started",
                    dir.display()
                )))
            }
        }
        Start::Refused(reason) => Err(io::Error::new(io::ErrorKind::PermissionDenied, reason)),
    }
}

/// Opens a directory the agent is configured with. One that was not looked at when the
/// agent started may be a link.
fn open_root(root: &Path) -> io::Result<OwnedFd> {
    match started(root) {
        Some(start) => open_started(root, start),
        None => rustix::fs::open(root, ROOT, Mode::empty()).map_err(|error| refused(root, error)),
    }
}

fn os(name: &CStr) -> &OsStr {
    OsStr::from_bytes(name.to_bytes())
}

fn refused(what: impl AsRef<Path>, error: Errno) -> io::Error {
    let what = what.as_ref().display();
    let kind = io::Error::from(error).kind();
    let message = match error {
        Errno::XDEV => format!("something is mounted at {what} or on the way there"),
        Errno::LOOP => format!("a symbolic link is on the way to {what}"),
        error => format!("{what}: {error}"),
    };
    io::Error::new(kind, message)
}

fn invalid(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is no place below a directory", path.display()),
    )
}

fn is_missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

/// The path the kernel has for an open directory, which is the one in the mount table.
fn named(dir: &OwnedFd) -> io::Result<PathBuf> {
    std::fs::read_link(descriptor_path(dir))
}

/// A name somewhere below a directory that the agent is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    root: PathBuf,
    below: PathBuf,
}

impl Place {
    /// `below` is relative to `root` and has no `..`.
    pub(crate) fn new(root: impl Into<PathBuf>, below: impl Into<PathBuf>) -> io::Result<Self> {
        let place = Self {
            root: root.into(),
            below: below.into(),
        };
        let is_name = |component| matches!(component, Component::Normal(_));
        if place.below.file_name().is_none() || !place.below.components().all(is_name) {
            return Err(invalid(&place.path()));
        }
        Ok(place)
    }

    /// The place that `path`, put together from `root`, names.
    pub(crate) fn of(root: &Path, path: &Path) -> io::Result<Self> {
        let below = path.strip_prefix(root).map_err(|_| invalid(path))?;
        Self::new(root, below)
    }

    pub(crate) fn join(&self, name: impl AsRef<Path>) -> io::Result<Self> {
        Self::new(&self.root, self.below.join(name))
    }

    /// For messages and for those who take nothing but a path.
    pub(crate) fn path(&self) -> PathBuf {
        self.root.join(&self.below)
    }

    fn split(&self) -> io::Result<(&Path, &OsStr)> {
        match (self.below.parent(), self.below.file_name()) {
            (Some(above), Some(name)) => Ok((above, name)),
            _ => Err(invalid(&self.path())),
        }
    }

    /// The directory everything is opened from, and the way from there to the one the name
    /// is in.
    fn base(&self) -> io::Result<(OwnedFd, &Path)> {
        let (above, _) = self.split()?;
        let mut names = above.components();
        if let Some(first) = names.next() {
            let dir = self.root.join(first);
            if let Some(start) = started(&dir) {
                return Ok((open_started(&dir, start)?, names.as_path()));
            }
        }
        Ok((open_root(&self.root)?, above))
    }

    /// The directory the name is in, and the name.
    fn parent(&self) -> io::Result<(OwnedFd, &OsStr)> {
        let (above, name) = self.split()?;
        let (base, way) = self.base()?;
        if way.as_os_str().is_empty() {
            return Ok((base, name));
        }
        rustix::fs::openat2(&base, way, PINNED_DIRECTORY, Mode::empty(), CONFINED)
            .map(|parent| (parent, name))
            .map_err(|error| refused(self.root.join(above), error))
    }

    /// Like [`Self::parent`], with the directories that are missing made.
    fn made_parent(&self) -> io::Result<(OwnedFd, &OsStr)> {
        let (_, name) = self.split()?;
        let (mut dir, way) = match self.base() {
            Err(error) if is_missing(&error) => {
                std::fs::create_dir_all(&self.root)?;
                self.base()?
            }
            base => base?,
        };
        for component in way.components() {
            dir = made_directory(&dir, component.as_os_str())
                .map_err(|error| refused(self.path(), error))?;
        }
        Ok((dir, name))
    }

    /// Makes the directory and those above it that are missing. The descriptor is that of
    /// the directory, also when something is mounted there afterwards.
    pub(crate) fn create_dirs(&self) -> io::Result<OwnedFd> {
        let (parent, name) = self.made_parent()?;
        made_directory(&parent, name).map_err(|error| refused(self.path(), error))
    }

    /// Makes this an empty directory, or else an empty file, for something to be mounted at.
    pub(crate) fn mount_point(&self, directory: bool) -> io::Result<OwnedFd> {
        if directory {
            self.clear()?;
            return self.create_dirs();
        }
        let (parent, name) = self.made_parent()?;
        let gone = match rustix::fs::unlinkat(&parent, name, AtFlags::empty()) {
            Err(Errno::ISDIR) => rustix::fs::unlinkat(&parent, name, AtFlags::REMOVEDIR),
            gone => gone,
        };
        match gone {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(error) => return Err(refused(self.path(), error)),
        }
        let new = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        rustix::fs::openat2(&parent, name, new, Mode::from_raw_mode(0o666), CONFINED)
            .map_err(|error| refused(self.path(), error))
    }

    /// Opens the directory, or the root of what is mounted there.
    pub(crate) fn open_dir(&self) -> io::Result<OwnedFd> {
        let (parent, name) = self.parent()?;
        let none = Mode::empty();
        rustix::fs::openat2(&parent, name, PINNED_DIRECTORY, none, ACROSS_MOUNTS)
            .map_err(|error| refused(self.path(), error))
    }

    /// A path to the file through its directory, which stays the one that was found for as
    /// long as the descriptor is open. The file itself may still be replaced by a link.
    pub(crate) fn through_parent(&self) -> io::Result<(OwnedFd, PathBuf)> {
        let (parent, name) = self.parent()?;
        let path = descriptor_path(&parent).join(name);
        Ok((parent, path))
    }

    /// Whether there is anything of the name, be it a link that leads nowhere.
    pub(crate) fn is_taken(&self) -> io::Result<bool> {
        let (parent, name) = match self.parent() {
            Err(error) if is_missing(&error) => return Ok(false),
            parent => parent?,
        };
        match rustix::fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(refused(self.path(), error)),
        }
    }

    /// Replaces the content of the file, which stays the same file: it may be mounted into
    /// containers.
    pub(crate) fn write(&self, content: &[u8], mode: u32) -> io::Result<()> {
        let (parent, name) = self.made_parent()?;
        // Not blocking covers a FIFO without a reader.
        let flags = OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::NOCTTY
            | OFlags::CLOEXEC;
        let mode = Mode::from_raw_mode(mode);
        let opened = rustix::fs::openat2(&parent, name, flags, mode, CONFINED)
            .map_err(|error| refused(self.path(), error))?;
        let mut file = std::fs::File::from(opened);
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", self.path().display()),
            ));
        }
        file.set_len(0)?;
        file.write_all(content)?;
        file.set_permissions(PermissionsExt::from_mode(mode.as_raw_mode()))
    }

    /// Puts a file with this content here in the place of any other file or link, for the
    /// agent's user alone. A crash leaves the old file or the new one.
    pub(crate) fn replace(&self, content: &[u8]) -> io::Result<()> {
        let (parent, name) = self.made_parent()?;
        let mut staged = name.to_owned();
        staged.push(".tmp");
        // An earlier attempt may have left it, or somebody else made it a link.
        vacate(&parent, &staged).map_err(|error| refused(self.path(), error))?;
        let new = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let opened =
            rustix::fs::openat2(&parent, &staged, new, Mode::from_raw_mode(0o600), CONFINED)
                .map_err(|error| refused(self.path(), error))?;
        let mut file = std::fs::File::from(opened);
        let written = file
            .write_all(content)
            .and_then(|()| file.sync_all())
            .and_then(|()| Ok(rustix::fs::renameat(&parent, &staged, &parent, name)?));
        if written.is_err() {
            let _ = vacate(&parent, &staged);
        }
        written?;
        let listed = rustix::fs::openat(&parent, ".", LISTED, Mode::empty())?;
        Ok(rustix::fs::fsync(listed)?)
    }

    /// Makes this a symbolic link to `target` in the place of any file or other link.
    pub(crate) fn link_to(&self, target: &Path) -> io::Result<()> {
        let (parent, name) = self.made_parent()?;
        let current = rustix::fs::readlinkat(&parent, name, Vec::new());
        if current.is_ok_and(|current| *os(&current) == *target) {
            return Ok(());
        }
        vacate(&parent, name)
            .and_then(|()| rustix::fs::symlinkat(target, &parent, name))
            .map_err(|error| refused(self.path(), error))
    }

    fn unlink(&self, flags: AtFlags) -> io::Result<()> {
        let (parent, name) = self.parent()?;
        rustix::fs::unlinkat(&parent, name, flags).map_err(|error| refused(self.path(), error))
    }

    /// Removes the file or the link.
    pub(crate) fn remove_file(&self) -> io::Result<()> {
        self.unlink(AtFlags::empty())
    }

    /// Removes the directory, which has to be empty.
    pub(crate) fn remove_dir(&self) -> io::Result<()> {
        self.unlink(AtFlags::REMOVEDIR)
    }

    /// Removes a link or a file that stands where a directory belongs.
    pub(crate) fn clear(&self) -> io::Result<()> {
        let (parent, name) = match self.parent() {
            Err(error) if is_missing(&error) => return Ok(()),
            parent => parent?,
        };
        match rustix::fs::unlinkat(&parent, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT | Errno::ISDIR) => Ok(()),
            Err(error) => Err(refused(self.path(), error)),
        }
    }

    /// Whether something is mounted exactly here. What is mounted is not asked: its server
    /// may not answer.
    pub(crate) fn is_mount_point(&self) -> io::Result<bool> {
        let (parent, name) = match self.parent() {
            Err(error) if is_missing(&error) => return Ok(false),
            parent => parent?,
        };
        let path = named(&parent)?.join(name);
        Ok(mount_points_below(&mount_table()?, &path).contains(&path))
    }

    /// Unmounts what is mounted here, and fails while something still uses it.
    pub(crate) fn unmount(&self) -> io::Result<()> {
        while self.is_mount_point()? {
            let (parent, name) = self.parent()?;
            let target = descriptor_path(&parent).join(name);
            rustix::mount::unmount(target, UnmountFlags::NOFOLLOW)?;
        }
        Ok(())
    }

    /// Unmounts everything mounted at or below the place. After it returned without error
    /// nothing below it reaches into another filesystem any more.
    pub(crate) fn unmount_below(&self) -> io::Result<()> {
        match self.parent() {
            Err(error) if is_missing(&error) => Ok(()),
            parent => {
                let (parent, name) = parent?;
                unmount_points(&parent, Some(name))
            }
        }
    }

    /// Removes the directory with all it holds, but nothing while something is mounted at or
    /// below it: what is mounted there is a volume, whose content is not the node's to
    /// delete. A mount that appears meanwhile ends the removal and keeps its content. A link
    /// or a file in the place of the directory is itself removed.
    ///
    /// This blocks for as long as there are files; call it off the async runtime.
    pub(crate) fn remove_tree(&self) -> io::Result<()> {
        let (parent, name) = self.parent()?;
        let path = named(&parent)?.join(name);
        if let Some(point) = mount_points_below(&mount_table()?, &path).first() {
            return Err(still_mounted(point));
        }
        let c_name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        match enter(&parent, &c_name) {
            Ok(top) => empty(&top, true)?,
            Err(Errno::NOTDIR | Errno::LOOP) => {
                return rustix::fs::unlinkat(&parent, name, AtFlags::empty())
                    .map_err(|error| refused(self.path(), error));
            }
            Err(error) => return Err(refused(self.path(), error)),
        }
        rustix::fs::unlinkat(&parent, name, AtFlags::REMOVEDIR)
            .map_err(|error| refused(self.path(), error))
    }
}

/// Replaces a file in a directory the agent is configured with, see [`Place::replace`].
pub(crate) fn replace_file(path: &Path, content: &[u8]) -> io::Result<()> {
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) => Place::new(dir, name)?.replace(content),
        _ => Err(invalid(path)),
    }
}

/// Removes the file or link `name` in `dir`, if there is one.
fn vacate(dir: &OwnedFd, name: &OsStr) -> rustix::io::Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Err(Errno::NOENT) => Ok(()),
        gone => gone,
    }
}

/// Opens the directory `name` in `dir`, made with what the umask leaves when it is missing.
fn made_directory(dir: &OwnedFd, name: &OsStr) -> rustix::io::Result<OwnedFd> {
    let open = || rustix::fs::openat2(dir, name, PINNED_DIRECTORY, Mode::empty(), CONFINED);
    match open() {
        Err(Errno::NOENT) => {}
        opened => return opened,
    }
    match rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o777)) {
        Ok(()) | Err(Errno::EXIST) => open(),
        Err(error) => Err(error),
    }
}

fn still_mounted(point: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::ResourceBusy,
        format!("something is mounted at {}", point.display()),
    )
}

/// Unmounts the mount point `below`, a path below the directory `above`, which may lead
/// through other mounts.
fn detach(above: &OwnedFd, below: &Path) -> io::Result<()> {
    let (Some(way), Some(name)) = (below.parent(), below.file_name()) else {
        return Err(invalid(below));
    };
    let holder;
    let dir = if way.as_os_str().is_empty() {
        above
    } else {
        holder = rustix::fs::openat2(above, way, PINNED_DIRECTORY, Mode::empty(), ACROSS_MOUNTS)
            .map_err(|error| refused(way, error))?;
        &holder
    };
    let target = descriptor_path(dir).join(name);
    let flags = UnmountFlags::DETACH | UnmountFlags::NOFOLLOW;
    match rustix::mount::unmount(target, flags) {
        // It went with a mount that shares its events; the table is looked at again.
        Ok(()) | Err(Errno::INVAL) => Ok(()),
        Err(error) => Err(refused(below, error)),
    }
}

/// Unmounts what is mounted at or below `name` in the directory `above`, or without a name
/// what is mounted below that directory.
fn unmount_points(above: &OwnedFd, name: Option<&OsStr>) -> io::Result<()> {
    let points = || -> io::Result<Vec<PathBuf>> {
        let above = named(above)?;
        let dir = name.map_or_else(|| above.clone(), |name| above.join(name));
        let points = mount_points_below(&mount_table()?, &dir);
        Ok(points
            .iter()
            .filter_map(|point| point.strip_prefix(&above).ok())
            .filter(|below| !below.as_os_str().is_empty())
            .map(Path::to_owned)
            .collect())
    };
    for below in points()? {
        detach(above, &below)?;
    }
    match points()?.first() {
        Some(left) => Err(io::Error::other(format!(
            "{} is still mounted",
            left.display()
        ))),
        None => Ok(()),
    }
}

/// Unmounts everything mounted below a directory the agent is configured with, which may be
/// a filesystem of its own and stays mounted then.
pub(crate) fn unmount_below_root(root: &Path) -> io::Result<()> {
    unmount_points(&rustix::fs::open(root, ROOT, Mode::empty())?, None)
}

/// Removes a directory the agent is configured with, or what it leads to if it is a symbolic
/// link, with all it holds. Nothing is removed while something is mounted below. If it is a
/// filesystem of its own it is only emptied.
///
/// # Errors
/// When there is no such directory, something is mounted below it or a part of it cannot be
/// removed.
pub fn remove_root(root: &Path) -> io::Result<()> {
    let dir = rustix::fs::open(root, LISTED, Mode::empty())?;
    let path = named(&dir)?;
    let points = mount_points_below(&mount_table()?, &path);
    if let Some(point) = points.iter().find(|point| **point != path) {
        return Err(still_mounted(point));
    }
    empty(&dir, true)?;
    // This takes nothing but an empty directory.
    match std::fs::remove_dir(&path) {
        Err(error) if error.kind() == io::ErrorKind::ResourceBusy => Ok(()),
        removed => removed,
    }
}

/// Removes `dir` and the directories below it, up to the first that cannot be removed. For
/// the hierarchy of cgroups, where nobody can make a link.
///
/// This blocks for as long as there are directories; call it off the async runtime.
pub(crate) fn remove_directories(dir: &Path) -> io::Result<()> {
    empty(
        &rustix::fs::open(dir, LISTED | OFlags::NOFOLLOW, Mode::empty())?,
        false,
    )?;
    std::fs::remove_dir(dir)
}

/// Opens what `path` leads to. It has to lie below `root` once every symbolic link is
/// followed, and a link put there after that was found out is not followed.
pub(crate) fn pin_inside(root: &Path, path: &Path) -> io::Result<OwnedFd> {
    let opened = open_root(root)?;
    let (root, resolved) = (named(&opened)?, path.canonicalize()?);
    let below = resolved.strip_prefix(&root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is outside {}", path.display(), root.display()),
        )
    })?;
    let below = if below.as_os_str().is_empty() {
        Path::new(".")
    } else {
        below
    };
    rustix::fs::openat2(&opened, below, PINNED, Mode::empty(), ACROSS_MOUNTS)
        .map_err(|error| refused(path, error))
}

/// Opens the directory `name` in `dir`, and fails if anything is mounted there: a tree of
/// another filesystem, or a directory of the same one, which has the same device number.
fn enter(dir: &OwnedFd, name: &CStr) -> rustix::io::Result<OwnedFd> {
    let resolve = ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS;
    let flags = LISTED | OFlags::NOFOLLOW;
    rustix::fs::openat2(dir, name, flags, Mode::empty(), resolve)
}

pub(super) fn identity(dir: impl AsFd) -> io::Result<(u64, u64)> {
    let status = rustix::fs::fstat(dir)?;
    Ok((status.st_dev, status.st_ino))
}

/// Removes what it can in `dir`, from `position` in its listing on, then from the start.
/// Returns the first directory that is not empty, with the position it is at. Without
/// `delete_files` only directories are removed.
fn first_filled(
    dir: &OwnedFd,
    mut position: i64,
    delete_files: bool,
) -> io::Result<Option<(CString, i64)>> {
    loop {
        let from_start = position == 0;
        let mut entries = Dir::read_from(dir)?;
        if !from_start {
            entries.seek(position)?;
        }
        while let Some(entry) = entries.read() {
            let entry = entry?;
            let here = std::mem::replace(&mut position, entry.offset());
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            if entry.file_type() != FileType::Directory {
                if !delete_files {
                    continue;
                }
                match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => continue,
                    // Not every filesystem says what an entry is.
                    Err(Errno::ISDIR) => {}
                    Err(error) => return Err(refused(os(name), error)),
                }
            }
            match rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT) => {}
                // A cgroup with others below it is busy, and so is a mount point, which is
                // not entered.
                Err(Errno::NOTEMPTY | Errno::EXIST | Errno::BUSY) => {
                    return Ok(Some((name.to_owned(), here)));
                }
                Err(error) => return Err(refused(os(name), error)),
            }
        }
        if from_start {
            return Ok(None);
        }
        position = 0;
    }
}

/// A directory on the way from the top to the one being emptied.
struct Level {
    identity: (u64, u64),
    /// Where its listing goes on.
    position: i64,
}

/// Removes the directories below `top`, the deepest first, up to the first that cannot be
/// removed; with `delete_files` everything else too. Whoever made them may have nested them
/// deeper than a path can name or a process can open at once, and made any number of them.
/// So this holds no names but the one that leads on and two or three open directories.
///
/// It never leaves the tree `top` is in: nothing that is mounted below is entered, also
/// when it is mounted meanwhile. The kernel does not remove what something is mounted at.
fn empty(top: &OwnedFd, delete_files: bool) -> io::Result<()> {
    empty_knowing(LEVELS_KNOWN, top, delete_files)
}

fn empty_knowing(levels_known: usize, top: &OwnedFd, delete_files: bool) -> io::Result<()> {
    let from_top = || enter(top, c".").map_err(|error| refused(".", error));
    let top_identity = identity(top)?;
    let mut levels: VecDeque<Level> = VecDeque::new();
    let mut current = from_top()?;
    let mut position = 0;
    let mut emptied = None;
    loop {
        if let Some((name, here)) = first_filled(&current, position, delete_files)? {
            let below = enter(&current, &name).map_err(|error| refused(os(&name), error))?;
            if emptied == Some(identity(&below)?) {
                return Err(io::Error::new(
                    io::ErrorKind::DirectoryNotEmpty,
                    format!("{} cannot be removed", os(&name).display()),
                ));
            }
            if levels.len() == levels_known {
                levels.pop_front();
            }
            levels.push_back(Level {
                identity: identity(&current)?,
                position: here,
            });
            current = below;
            position = 0;
            continue;
        }
        let done = identity(&current)?;
        if done == top_identity {
            return Ok(());
        }
        emptied = Some(done);
        let Some(level) = levels.pop_back() else {
            current = from_top()?;
            position = 0;
            continue;
        };
        current = enter(&current, c"..").map_err(|error| refused("..", error))?;
        // Whoever moves a directory away would have what is around it there deleted.
        if identity(&current)? != level.identity {
            return Err(io::Error::other(
                "a directory was moved while it was being removed",
            ));
        }
        position = level.position;
    }
}

#[cfg(test)]
mod tests;
