//! The privileged and low-level operations of the agent, in one place: mounts, path
//! resolution confined to a directory, ownership, filesystem facts, netlink sockets.

pub(crate) mod netlink;

use std::ffi::{CStr, CString};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use rustix::mount::{MountFlags, UnmountFlags};

/// The mount option of a tmpfs that is never swapped out.
const NO_SWAP: &str = "noswap";

/// Size in bytes of the filesystem that holds `path`.
pub(crate) fn filesystem_capacity(path: &Path) -> io::Result<u64> {
    let stat = rustix::fs::statvfs(path)?;
    Ok(stat.f_blocks.saturating_mul(stat.f_frsize))
}

/// Size and free room of a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Filesystem {
    pub device: u64,
    pub capacity_bytes: u64,
    /// Free to unprivileged users.
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub inodes: u64,
    pub inodes_free: u64,
}

/// The filesystem that holds `path`.
pub(crate) fn filesystem(path: &Path) -> io::Result<Filesystem> {
    let stat = rustix::fs::statvfs(path)?;
    Ok(Filesystem {
        device: std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(path)?),
        capacity_bytes: stat.f_blocks.saturating_mul(stat.f_frsize),
        available_bytes: stat.f_bavail.saturating_mul(stat.f_frsize),
        free_bytes: stat.f_bfree.saturating_mul(stat.f_frsize),
        inodes: stat.f_files,
        inodes_free: stat.f_ffree,
    })
}

/// Whether the agent may mount and change ownership at all.
pub(crate) fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

fn mount_tmpfs_with(target: &Path, options: &[&str]) -> rustix::io::Result<()> {
    let data = CString::new(options.join(",")).map_err(|_| rustix::io::Errno::INVAL)?;
    rustix::mount::mount(
        "tmpfs",
        target,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(data.as_c_str()),
    )
}

/// Mounts a tmpfs at `target`, limited to `size_bytes` when given. What it holds stays
/// out of swap where the kernel can do that.
pub(crate) fn mount_tmpfs(target: &Path, size_bytes: Option<u64>) -> io::Result<()> {
    let size = size_bytes.map(|size| format!("size={size}"));
    let options: Vec<&str> = size.as_deref().into_iter().collect();
    let without_swap = [options.as_slice(), &[NO_SWAP]].concat();
    match mount_tmpfs_with(target, &without_swap) {
        // Kernels before 6.4 do not know the option, and later ones refuse it in a user
        // namespace.
        Err(rustix::io::Errno::INVAL) => mount_tmpfs_with(target, &options)?,
        mounted => mounted?,
    }
    Ok(())
}

/// Whether a tmpfs can be kept out of swap, tried out on a new directory in `dir`.
pub(crate) fn tmpfs_avoids_swap(dir: &Path) -> bool {
    let probe = dir.join("tmpfs-noswap-test");
    if let Err(error) = std::fs::create_dir(&probe)
        && error.kind() != io::ErrorKind::AlreadyExists
    {
        return false;
    }
    let mounted = mount_tmpfs_with(&probe, &[NO_SWAP]).is_ok();
    if mounted && let Err(error) = unmount_below(&probe) {
        tracing::warn!(%error, dir = %probe.display(), "test mount not removed");
        return true;
    }
    let _ = std::fs::remove_dir(&probe);
    mounted
}

/// Mounts a filesystem at `target` whose files are made of huge pages of `page_bytes`.
pub(crate) fn mount_hugetlbfs(target: &Path, page_bytes: u64) -> io::Result<()> {
    let data = CString::new(format!("pagesize={page_bytes}")).map_err(io::Error::other)?;
    rustix::mount::mount(
        "nodev",
        target,
        "hugetlbfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(data.as_c_str()),
    )?;
    Ok(())
}

/// Changes how much the tmpfs mounted at `target` may hold. The kernel refuses a size
/// below what it holds already.
pub(crate) fn resize_tmpfs(target: &Path, size_bytes: u64) -> io::Result<()> {
    let data = CString::new(format!("size={size_bytes}")).map_err(io::Error::other)?;
    rustix::mount::mount_remount(
        target,
        MountFlags::NOSUID | MountFlags::NODEV,
        data.as_c_str(),
    )?;
    Ok(())
}

/// Bind-mounts the file or directory behind `source` at `target`. Going through the
/// descriptor binds exactly what was opened, whatever happens to its path meanwhile.
pub(crate) fn bind_mount(source: &OwnedFd, target: &Path) -> io::Result<()> {
    rustix::mount::mount_bind(descriptor_path(source), target)?;
    Ok(())
}

fn descriptor_path(descriptor: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))
}

/// Whether the descriptor refers to a directory.
pub(crate) fn is_directory(descriptor: &OwnedFd) -> io::Result<bool> {
    Ok(std::fs::metadata(descriptor_path(descriptor))?.is_dir())
}

pub(crate) fn unescape_mount_path(field: &str) -> PathBuf {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let octal = bytes
            .get(index + 1..index + 4)
            .filter(|_| bytes[index] == b'\\')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        if let Some(byte) = octal {
            out.push(byte);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    PathBuf::from(String::from_utf8_lossy(&out).into_owned())
}

/// The mount points at or below `dir` according to a mount table in the format of
/// `/proc/self/mountinfo`, deepest first.
fn mount_points_below(mount_table: &str, dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = mount_table
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .map(unescape_mount_path)
        .filter(|point| point.starts_with(dir))
        .collect();
    found.sort_by_key(|point| std::cmp::Reverse(point.components().count()));
    found
}

fn mount_table() -> io::Result<String> {
    std::fs::read_to_string("/proc/self/mountinfo")
}

/// `path` as the mount table names it, which knows no symbolic links. What is mounted at
/// `path` itself is not asked: its server may not answer.
fn in_mount_table(path: &Path) -> io::Result<PathBuf> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(path.to_owned());
    };
    let parent = match parent.canonicalize() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(path.to_owned()),
        parent => parent?,
    };
    let path = parent.join(name);
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let parent = rustix::fs::open(&parent, flags, Mode::empty())?;
    let found = rustix::fs::openat2(
        &parent,
        name,
        flags | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_XDEV,
    );
    match found {
        Ok(found) if file_type(&found)? == rustix::fs::FileType::Symlink => path.canonicalize(),
        Ok(_) | Err(Errno::XDEV | Errno::NOENT) => Ok(path),
        Err(error) => Err(error.into()),
    }
}

/// Unmounts everything mounted at or below `dir`. After it returned without error
/// nothing below `dir` reaches into another filesystem any more.
pub(crate) fn unmount_below(dir: &Path) -> io::Result<()> {
    let dir = in_mount_table(dir)?;
    for point in mount_points_below(&mount_table()?, &dir) {
        rustix::mount::unmount(&point, UnmountFlags::DETACH)?;
    }
    match mount_points_below(&mount_table()?, &dir).first() {
        Some(left) => Err(io::Error::other(format!(
            "{} is still mounted",
            left.display()
        ))),
        None => Ok(()),
    }
}

/// Unmounts what is mounted at `path`, and fails while something still uses it.
pub(crate) fn unmount(path: &Path) -> io::Result<()> {
    while is_mount_point(path)? {
        rustix::mount::unmount(path, UnmountFlags::empty())?;
    }
    Ok(())
}

/// Whether something is mounted exactly at `path`.
pub(crate) fn is_mount_point(path: &Path) -> io::Result<bool> {
    let path = in_mount_table(path)?;
    Ok(mount_points_below(&mount_table()?, &path).contains(&path))
}

/// Time the `mount` program has; it and its helper are killed after that. A server that
/// does not answer would otherwise hold the mount, and the pod's volumes, for good.
const MOUNT_TIMEOUT: Duration = Duration::from_secs(120);
const MOUNT_POLL: Duration = Duration::from_millis(50);
const MOUNT_STDERR_MAX: u64 = 4096;

/// Mounts `source` at `target` through the host's `mount` program, which finds the helper
/// of filesystems the kernel cannot mount from a bare system call, such as NFS.
pub(crate) fn mount_with_helper(
    fs_type: &str,
    source: &str,
    target: &Path,
    options: &[String],
) -> io::Result<()> {
    let mut command = std::process::Command::new("mount");
    command.arg("-t").arg(fs_type);
    if !options.is_empty() {
        command.arg("-o").arg(options.join(","));
    }
    // Past `--` a source that starts with a dash is a source and no option.
    command.arg("--").arg(source).arg(target);
    finish_within(command, MOUNT_TIMEOUT)
}

/// Runs `command` and waits for it at most `limit`; then it is killed, with every
/// process it started in the meantime.
fn finish_within(mut command: std::process::Command, limit: Duration) -> io::Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();
    crate::passed::hide_from(&mut command);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        // Its own group, so that what it starts, as `mount` its helper, can be killed
        // with it.
        .process_group(0);
    let mut child = command.spawn()?;
    v8s_proxy::open_files::give_back(child.id());
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let group = rustix::process::Pid::from_child(&child);
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{program} did not finish within {limit:?}"),
            ));
        }
        std::thread::sleep(MOUNT_POLL);
    };
    if status.success() {
        return Ok(());
    }
    // What `mount` complains about fits the pipe it has already been written to.
    let mut complaint = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(MOUNT_STDERR_MAX).read_to_end(&mut complaint);
    }
    Err(io::Error::other(format!(
        "{program} failed: {status}: {}",
        String::from_utf8_lossy(&complaint).trim()
    )))
}

/// Whether `dir` already belongs to the group `gid` the way [`set_group_ownership`]
/// leaves a writable directory.
pub(crate) fn group_owns(dir: &Path, gid: u32) -> bool {
    std::fs::metadata(dir).is_ok_and(|metadata| {
        metadata.gid() == gid && metadata.permissions().mode() & 0o2070 == 0o2070
    })
}

const WALKED: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
/// How many directories are listed before the first of them is removed.
const LISTED_AT_ONCE: usize = 1024;

fn at(name: &CStr, error: Errno) -> io::Error {
    let kind = io::Error::from(error).kind();
    io::Error::new(kind, format!("{}: {error}", name.to_string_lossy()))
}

/// Opens the directory `name` in `dir`, and fails if anything is mounted there: a tree of
/// another filesystem, or a directory of the same one, which has the same device number.
fn enter(dir: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
    let opened = rustix::fs::openat2(dir, name, WALKED, Mode::empty(), ResolveFlags::NO_XDEV);
    opened.map_err(|error| match error {
        Errno::XDEV => io::Error::new(
            io::ErrorKind::CrossesDevices,
            format!("something is mounted at {}", name.to_string_lossy()),
        ),
        error => at(name, error),
    })
}

fn identity(dir: &OwnedFd) -> io::Result<(u64, u64)> {
    let status = rustix::fs::fstat(dir)?;
    Ok((status.st_dev, status.st_ino))
}

/// Directories in `dir`, at most [`LISTED_AT_ONCE`]. With `delete_files` everything else
/// that is met on the way is deleted.
fn directories_in(dir: &OwnedFd, delete_files: bool) -> io::Result<Vec<CString>> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let is_directory = match entry.file_type() {
            rustix::fs::FileType::Directory => true,
            _ if !delete_files => false,
            _ => match rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => false,
                // Not every filesystem says what an entry is.
                Err(Errno::ISDIR) => true,
                Err(error) => return Err(at(name, error)),
            },
        };
        if is_directory {
            names.push(name.to_owned());
            if names.len() == LISTED_AT_ONCE {
                break;
            }
        }
    }
    Ok(names)
}

/// A directory on the way from the top to the one being emptied.
struct Passed {
    /// The name in it that leads on.
    name: CString,
    /// The directories in it that are still to go.
    left: Vec<CString>,
    identity: (u64, u64),
}

/// Removes the directories below `top`, the deepest first, up to the first that cannot be
/// removed; with `delete_files` everything else too. Whoever made them may have nested
/// them deeper than a path can name or a process can open at once, so this goes one name
/// at a time and holds two open.
///
/// It never leaves the tree `top` is in: nothing that is mounted below is entered, also
/// when it is mounted meanwhile. The kernel does not remove what something is mounted at.
fn empty(top: OwnedFd, delete_files: bool) -> io::Result<()> {
    let mut current = top;
    let mut left: Vec<CString> = Vec::new();
    let mut above: Vec<Passed> = Vec::new();
    loop {
        if let Some(name) = left.pop() {
            let below = enter(&current, &name)?;
            above.push(Passed {
                name,
                left: std::mem::take(&mut left),
                identity: identity(&current)?,
            });
            current = below;
            continue;
        }
        left = directories_in(&current, delete_files)?;
        if !left.is_empty() {
            continue;
        }
        let Some(parent) = above.pop() else {
            return Ok(());
        };
        current = enter(&current, c"..")?;
        if identity(&current)? != parent.identity {
            return Err(io::Error::other(format!(
                "{} was moved while it was being removed",
                parent.name.to_string_lossy()
            )));
        }
        rustix::fs::unlinkat(&current, &parent.name, rustix::fs::AtFlags::REMOVEDIR)
            .map_err(|error| at(&parent.name, error))?;
        left = parent.left;
    }
}

/// Removes `dir` and the directories below it, up to the first that cannot be removed.
///
/// This blocks for as long as there are directories; call it off the async runtime.
pub(crate) fn remove_directories(dir: &Path) -> io::Result<()> {
    empty(rustix::fs::open(dir, WALKED, Mode::empty())?, false)?;
    std::fs::remove_dir(dir)
}

/// Removes `dir` with all it holds, but nothing while something is mounted below it: what
/// is mounted there is a volume, whose content is not the node's to delete. A mount that
/// appears meanwhile ends the removal and keeps its content.
///
/// This blocks for as long as there are files; call it off the async runtime.
pub fn remove_tree(dir: &Path) -> io::Result<()> {
    let dir = in_mount_table(dir)?;
    let mounted = mount_points_below(&mount_table()?, &dir);
    if let Some(point) = mounted.iter().find(|point| **point != dir) {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!("something is mounted at {}", point.display()),
        ));
    }
    empty(rustix::fs::open(&dir, WALKED, Mode::empty())?, true)?;
    std::fs::remove_dir(dir)
}

fn open_in(root: &OwnedFd, path: &Path, flags: OFlags) -> io::Result<OwnedFd> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    Ok(rustix::fs::openat2(
        root.as_fd(),
        path,
        flags | OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT,
    )?)
}

/// Reads the regular file `sub_path` below `root`; no symbolic link, `..` or absolute
/// component leads out of `root`. Anything else there (a FIFO, a device, a socket, a
/// directory) is an error and is never opened for reading: opening one can block
/// forever. Files are read up to one mebibyte.
///
/// This blocks on the disk; call it off the async runtime.
pub(crate) fn read_beneath(root: &Path, sub_path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    const LIMIT: u64 = 1 << 20;
    let root: OwnedFd = std::fs::File::open(root)?.into();
    let found = open_in(&root, sub_path, OFlags::empty())?;
    if rustix::fs::FileType::from_raw_mode(rustix::fs::fstat(&found)?.st_mode)
        != rustix::fs::FileType::RegularFile
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    // The descriptor pins what was checked; opening it again cannot reach another file.
    // Not blocking covers a file replaced by a FIFO on a filesystem that reuses inodes.
    let file = std::fs::File::from(rustix::fs::open(
        descriptor_path(&found),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut content = Vec::new();
    file.take(LIMIT).read_to_end(&mut content)?;
    Ok(content)
}

/// Reads at most `limit` bytes of the regular file at `path`, its end when `tail` is set
/// and its start otherwise. A symbolic link in the last component is not followed, and
/// what is not a regular file is not read: a pod has its hands on these files.
pub(crate) fn read_regular(path: &Path, limit: u64, tail: bool) -> io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::from(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if tail && metadata.len() > limit {
        file.seek(SeekFrom::Start(metadata.len() - limit))?;
    }
    let mut content = Vec::new();
    file.take(limit).read_to_end(&mut content)?;
    Ok(content)
}

/// Opens `sub_path` below `root` such that no symbolic link, `..` or absolute component
/// can lead out of `root`: the kernel resolves the whole path as if `root` were `/`.
/// Missing directories are created with `dir_mode`. The descriptor stays valid for what
/// it refers to even if the path is changed afterwards.
pub(crate) fn open_beneath(root: &Path, sub_path: &Path, dir_mode: u32) -> io::Result<OwnedFd> {
    let root: OwnedFd = std::fs::File::open(root)?.into();
    match open_in(&root, sub_path, OFlags::empty()) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        other => return other,
    }
    let mut walked = PathBuf::new();
    for component in sub_path.components() {
        let Component::Normal(name) = component else {
            walked.push(component);
            continue;
        };
        let parent = open_in(&root, &walked, OFlags::DIRECTORY)?;
        walked.push(name);
        if matches!(open_in(&root, &walked, OFlags::empty()), Err(e) if e.kind() == io::ErrorKind::NotFound)
        {
            match rustix::fs::mkdirat(parent.as_fd(), name, Mode::from_raw_mode(dir_mode)) {
                Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
                Ok(()) => {
                    // The mode again, past the umask, on the directory itself: a link
                    // put in its place meanwhile is not followed.
                    let made = rustix::fs::openat2(
                        parent.as_fd(),
                        name,
                        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
                    )?;
                    rustix::fs::fchmod(&made, Mode::from_raw_mode(dir_mode))?;
                }
            }
        }
    }
    open_in(&root, sub_path, OFlags::empty())
}

/// Gives everything in `dir` to the group `gid` and lets that group use it: read, and
/// write unless `read_only`; directories keep new files in the group.
///
/// The walk holds a descriptor of everything it changes and names an entry only relative
/// to the descriptor of its directory, so that a pod renaming things or planting
/// symbolic links in the volume meanwhile cannot steer a change to a file outside of it.
/// A symbolic link gets the group itself and is never followed.
pub(crate) fn set_group_ownership(dir: &Path, gid: u32, read_only: bool) -> io::Result<()> {
    let pinned = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = rustix::fs::open(dir, pinned, Mode::empty())?;
    if file_type(&root)? == rustix::fs::FileType::Symlink {
        return lchown(dir, None, Some(gid));
    }
    let group = if read_only { 0o040 } else { 0o060 };
    let mut pending = vec![root];
    while let Some(entry) = pending.pop() {
        let status = rustix::fs::fstat(&entry)?;
        let mode = status.st_mode & 0o7777;
        let through = descriptor_path(&entry);
        std::os::unix::fs::chown(&through, None, Some(gid))?;
        if rustix::fs::FileType::from_raw_mode(status.st_mode) != rustix::fs::FileType::Directory {
            std::fs::set_permissions(&through, PermissionsExt::from_mode(mode | group))?;
            continue;
        }
        std::fs::set_permissions(&through, PermissionsExt::from_mode(mode | group | 0o2010))?;
        for child in std::fs::read_dir(&through)? {
            let name = child?.file_name();
            let child = rustix::fs::openat(&entry, &name, pinned, Mode::empty())?;
            if file_type(&child)? == rustix::fs::FileType::Symlink {
                lchown(through.join(&name), None, Some(gid))?;
            } else {
                pending.push(child);
            }
        }
    }
    Ok(())
}

fn file_type(descriptor: &OwnedFd) -> io::Result<rustix::fs::FileType> {
    Ok(rustix::fs::FileType::from_raw_mode(
        rustix::fs::fstat(descriptor)?.st_mode,
    ))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn directories_go_however_deep_they_nest() {
        let root = std::env::temp_dir().join(format!("v8s-sys-deep-{}", std::process::id()));
        let _ = remove_directories(&root);
        std::fs::create_dir_all(root.join("beside/below")).unwrap();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut deepest = rustix::fs::open(&root, flags, Mode::empty()).unwrap();
        let name = "n".repeat(100);
        for _ in 0..2_000 {
            rustix::fs::mkdirat(&deepest, &name, Mode::RWXU).unwrap();
            deepest = rustix::fs::openat(&deepest, &name, flags, Mode::empty()).unwrap();
        }
        // What is not empty stays, with those above it.
        std::fs::write(root.join("beside/file"), "").unwrap();
        remove_directories(&root).unwrap_err();
        assert!(root.join("beside/file").exists());
        std::fs::remove_file(root.join("beside/file")).unwrap();
        remove_directories(&root).unwrap();
        assert!(!root.exists());
        assert_eq!(
            remove_directories(&root).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn a_tree_goes_with_all_it_holds_and_nothing_it_points_to() {
        let base = temp("tree");
        let tree = base.join("tree");
        std::fs::create_dir_all(tree.join("below/deeper")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::write(base.join("outside/file"), "x").unwrap();
        std::fs::write(tree.join("below/deeper/file"), "x").unwrap();
        symlink(base.join("outside"), tree.join("below/link")).unwrap();
        symlink("nowhere", tree.join("dangling")).unwrap();
        for index in 0..=LISTED_AT_ONCE {
            std::fs::create_dir(tree.join(index.to_string())).unwrap();
        }
        remove_tree(&tree).unwrap();
        assert!(!tree.exists());
        assert!(base.join("outside/file").exists());
        let error = remove_tree(&tree).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_mount_point_is_not_entered() {
        let root = rustix::fs::open("/", WALKED, Mode::empty()).unwrap();
        let error = enter(&root, c"proc").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::CrossesDevices, "{error}");
    }

    /// Runs `work`, which is all the test `name` does, as root of a mount namespace of its
    /// own. Does nothing where the kernel gives none.
    fn with_own_mounts(name: &str, work: fn()) {
        const INSIDE: &str = "V8S_TEST_OWN_MOUNTS";
        if std::env::var_os(INSIDE).is_some() {
            return work();
        }
        let unshare = |program: &std::ffi::OsStr| {
            let mut command = std::process::Command::new("unshare");
            command.args(["--user", "--map-root-user", "--mount"]);
            command.arg(program);
            command
        };
        let mut attempt = unshare("true".as_ref());
        if !attempt.output().is_ok_and(|output| output.status.success()) {
            eprintln!("no mount namespace to be had: {name} did not run");
            return;
        }
        let test = std::env::current_exe().unwrap();
        let output = unshare(test.as_os_str())
            .args(["--exact", name])
            .env(INSIDE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
    }

    #[test]
    fn what_is_mounted_in_a_tree_is_never_deleted() {
        with_own_mounts(
            "sys::tests::what_is_mounted_in_a_tree_is_never_deleted",
            delete_around_mounts,
        );
    }

    fn delete_around_mounts() {
        let base = temp("mounted").canonicalize().unwrap();
        let (share, root) = (base.join("share"), base.join("root"));
        std::fs::create_dir_all(&share).unwrap();
        std::fs::write(share.join("data"), "x").unwrap();
        symlink(&root, base.join("link")).unwrap();
        let open = |path: &Path| OwnedFd::from(std::fs::File::open(path).unwrap());
        let same_filesystem = |target: &Path| {
            std::fs::create_dir(target).unwrap();
            bind_mount(&open(&share), target).unwrap();
        };
        let file = |target: &Path| {
            std::fs::write(target, "").unwrap();
            bind_mount(&open(&share.join("data")), target).unwrap();
        };
        let other_filesystem = |target: &Path| {
            std::fs::create_dir(target).unwrap();
            mount_tmpfs(target, None).unwrap();
            std::fs::write(target.join("data"), "x").unwrap();
        };
        type Mount<'a> = &'a dyn Fn(&Path);
        let cases: [(&str, Mount<'_>); 3] = [
            ("same-filesystem", &same_filesystem),
            ("file", &file),
            ("other-filesystem", &other_filesystem),
        ];
        for (case, mount) in cases {
            let pod = root.join(case);
            std::fs::create_dir_all(pod.join("volumes")).unwrap();
            std::fs::write(pod.join("own"), "x").unwrap();
            let target = pod.join("volumes/v");
            mount(&target);

            let linked = base.join("link").join(case);
            assert!(is_mount_point(&linked.join("volumes/v")).unwrap(), "{case}");
            let error = remove_tree(&linked).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ResourceBusy, "{case}: {error}");
            assert!(pod.join("own").exists(), "{case}");

            // As if it had been mounted after the look at the mount table.
            let top = rustix::fs::open(&pod, WALKED, Mode::empty()).unwrap();
            empty(top, true).unwrap_err();
            assert!(is_mount_point(&target).unwrap(), "{case}");
            assert!(target.is_file() || target.join("data").exists(), "{case}");

            unmount_below(&linked).unwrap();
            remove_tree(&linked).unwrap();
            assert!(!pod.exists(), "{case}");
            assert_eq!(std::fs::read(share.join("data")).unwrap(), b"x", "{case}");
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn command_that_does_not_finish_is_killed_with_what_it_started() {
        let noted = std::env::temp_dir().join(format!("v8s-sys-pid-{}", std::process::id()));
        let mut command = std::process::Command::new("sh");
        command
            .arg("-c")
            .arg(format!("sleep 600 & echo $! > {}; wait", noted.display()));
        let began = Instant::now();
        let error = finish_within(command, Duration::from_secs(2)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(30));
        // The process the shell started is gone too, reaped or not.
        let pid = std::fs::read_to_string(&noted).unwrap();
        std::fs::remove_file(&noted).unwrap();
        let ended = || match std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())) {
            Ok(stat) => stat
                .rsplit(") ")
                .next()
                .is_some_and(|rest| rest.starts_with('Z')),
            Err(_) => true,
        };
        for _ in 0..100 {
            if ended() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("process {pid} outlived the deadline of its parent");
    }

    #[test]
    fn command_that_fails_is_reported_with_what_it_said() {
        let mut command = std::process::Command::new("sh");
        command.arg("-c").arg("echo no such server >&2; exit 32");
        let error = finish_within(command, Duration::from_secs(30)).unwrap_err();
        let said = error.to_string();
        assert!(
            said.starts_with("sh failed: ") && said.ends_with(": no such server"),
            "{said}"
        );
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("v8s-node-sys-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mount_points_are_told_from_directories() {
        let dir = temp("mount-point");
        std::fs::create_dir(dir.join("plain")).unwrap();
        assert!(!is_mount_point(&dir.join("plain")).unwrap());
        assert!(is_mount_point(Path::new("/proc")).unwrap());
        assert!(is_mount_point(Path::new("/")).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn files_are_read_only_inside_their_root() {
        let dir = temp("read-beneath");
        std::fs::create_dir(dir.join("root")).unwrap();
        std::fs::write(dir.join("root/inside"), b"in").unwrap();
        std::fs::write(dir.join("outside"), b"out").unwrap();
        symlink("../outside", dir.join("root/link")).unwrap();
        let root = dir.join("root");
        assert_eq!(read_beneath(&root, Path::new("inside")).unwrap(), b"in");
        assert!(read_beneath(&root, Path::new("link")).is_err());
        assert!(read_beneath(&root, Path::new("../outside")).is_err());
        assert_eq!(read_regular(&root.join("inside"), 1, false).unwrap(), b"i");
        assert_eq!(read_regular(&root.join("inside"), 1, true).unwrap(), b"n");
        assert!(read_regular(&root.join("link"), 9, false).is_err());
        // A FIFO without a writer would block a plain open for ever.
        rustix::fs::mknodat(
            rustix::fs::CWD,
            root.join("pipe"),
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        symlink("pipe", root.join("to-pipe")).unwrap();
        for name in ["pipe", "to-pipe", "."] {
            let error = read_beneath(&root, Path::new(name)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
        let error = read_regular(&root.join("pipe"), 9, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn target(descriptor: &OwnedFd) -> PathBuf {
        std::fs::read_link(descriptor_path(descriptor)).unwrap()
    }

    #[test]
    fn sub_paths_cannot_leave_the_volume() {
        let base = temp("beneath");
        let volume = base.join("volume");
        let outside = base.join("outside");
        std::fs::create_dir_all(volume.join("data/inner")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), "x").unwrap();
        symlink(&outside, volume.join("escape-absolute")).unwrap();
        symlink("../outside", volume.join("escape-relative")).unwrap();
        symlink("data/inner", volume.join("inside")).unwrap();
        symlink("/data", volume.join("rooted")).unwrap();
        let volume = volume.canonicalize().unwrap();

        let cases = [
            "data",
            "data/inner",
            "inside",
            "rooted/inner",
            "escape-absolute",
            "escape-relative/secret",
            "../outside",
            "data/../../outside/secret",
            "/data",
            "new/nested/dir",
        ];
        for sub_path in cases {
            match open_beneath(&volume, Path::new(sub_path), 0o2775) {
                Ok(opened) => {
                    let resolved = target(&opened);
                    assert!(
                        resolved.starts_with(&volume),
                        "{sub_path} resolved to {}",
                        resolved.display()
                    );
                }
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::NotFound, "{sub_path}"),
            }
        }
        assert_eq!(
            target(&open_beneath(&volume, Path::new("inside"), 0o750).unwrap()),
            volume.join("data/inner")
        );
        assert_eq!(
            target(&open_beneath(&volume, Path::new("rooted/inner"), 0o750).unwrap()),
            volume.join("data/inner")
        );
        assert!(volume.join("new/nested/dir").is_dir());
        let mode = std::fs::metadata(volume.join("new/nested"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o2775);
        assert!(!outside.join("nested").exists());
        // Creating below a link that points outside creates inside the volume instead.
        let created = open_beneath(&volume, Path::new("escape-relative/made"), 0o750).unwrap();
        assert!(target(&created).starts_with(&volume));
        assert!(!outside.join("made").exists());
        assert!(is_directory(&created).unwrap());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn mount_points_are_found_deepest_first() {
        let table = "\
36 35 98:0 / /var/lib/v/pods/u1/volumes/a rw - tmpfs tmpfs rw
37 35 98:0 / /var/lib/v/pods/u1/volumes/a/b\\040c rw - tmpfs tmpfs rw
38 35 98:0 / /var/lib/v/pods/u10/volumes/x rw - tmpfs tmpfs rw
39 35 98:0 / /proc rw - proc proc rw
";
        assert_eq!(
            mount_points_below(table, Path::new("/var/lib/v/pods/u1")),
            [
                PathBuf::from("/var/lib/v/pods/u1/volumes/a/b c"),
                PathBuf::from("/var/lib/v/pods/u1/volumes/a"),
            ]
        );
    }

    #[test]
    fn group_ownership_opens_files_to_the_group() {
        let dir = temp("group");
        std::fs::write(dir.join("file"), "x").unwrap();
        std::fs::set_permissions(dir.join("file"), PermissionsExt::from_mode(0o600)).unwrap();
        // The process's own group needs no privilege.
        let gid = rustix::process::getegid().as_raw();
        set_group_ownership(&dir, gid, false).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dir.join("file")), 0o660);
        assert_eq!(mode(&dir) & 0o2070, 0o2070);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn group_ownership_does_not_follow_links_out_of_the_volume() {
        let dir = temp("group-links");
        std::fs::create_dir_all(dir.join("volume/sub")).unwrap();
        std::fs::write(dir.join("volume/sub/file"), "x").unwrap();
        std::fs::write(dir.join("outside"), "x").unwrap();
        std::fs::set_permissions(dir.join("outside"), PermissionsExt::from_mode(0o600)).unwrap();
        symlink("../outside", dir.join("volume/link")).unwrap();
        symlink("../../outside", dir.join("volume/sub/link")).unwrap();
        let gid = rustix::process::getegid().as_raw();
        set_group_ownership(&dir.join("volume"), gid, false).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dir.join("outside")), 0o600);
        assert_eq!(mode(&dir.join("volume/sub/file")) & 0o060, 0o060);
        assert_eq!(mode(&dir.join("volume/sub")) & 0o2070, 0o2070);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn memory_backed_volumes_stay_out_of_swap() {
        let dir = std::env::temp_dir().join(format!("v8s-tmpfs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let avoids_swap = tmpfs_avoids_swap(&dir);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        // Mounting takes privileges that tests rarely have.
        if mount_tmpfs(&dir, Some(1 << 20)).is_ok() {
            let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
            let target = dir.to_string_lossy();
            let mount = table.lines().find(|line| line.contains(&*target)).unwrap();
            assert_eq!(mount.contains(NO_SWAP), avoids_swap, "{mount}");
            resize_tmpfs(&dir, 2 << 20).unwrap();
            unmount_below(&dir).unwrap();
        } else {
            assert!(!avoids_swap);
        }
        std::fs::remove_dir(&dir).unwrap();
    }
}
