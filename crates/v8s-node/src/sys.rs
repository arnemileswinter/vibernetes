//! The privileged and low-level operations of the agent, in one place: mounts, path
//! resolution confined to a directory, ownership, filesystem facts, netlink sockets.

pub(crate) mod netlink;
mod place;

use std::ffi::CString;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags};
use rustix::mount::MountFlags;

pub use self::place::remove_root;
pub(crate) use self::place::{
    Place, is_behind_link, note_roots, pin_inside, remove_directories, replace_file,
    unmount_below_root,
};

/// A directory that is opened to read its entries.
const LISTED: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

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

/// Writes everything of the filesystem that holds `path` to its disk.
pub(crate) fn sync(path: &Path) -> io::Result<()> {
    Ok(rustix::fs::syncfs(std::fs::File::open(path)?)?)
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
    let probe = || -> io::Result<bool> {
        let place = Place::new(dir, "tmpfs-noswap-test")?;
        // One that was interrupted.
        place.unmount_below()?;
        let target = place.create_dirs()?;
        let mounted = mount_tmpfs_with(&descriptor_path(&target), &[NO_SWAP]).is_ok();
        drop(target);
        if let Err(error) = place.unmount_below().and_then(|()| place.remove_dir()) {
            tracing::warn!(%error, dir = %place.path().display(), "test mount not removed");
        }
        Ok(mounted)
    };
    probe().unwrap_or(false)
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

/// A path to what is open, for system calls and functions that take nothing else. It leads
/// there whatever becomes of the names on the way, for as long as `descriptor` is open.
pub(crate) fn descriptor_path(descriptor: &OwnedFd) -> PathBuf {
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
pub(crate) fn group_owns(dir: &OwnedFd, gid: u32) -> bool {
    std::fs::metadata(descriptor_path(dir)).is_ok_and(|metadata| {
        metadata.gid() == gid && metadata.permissions().mode() & 0o2070 == 0o2070
    })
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
    let file = open_regular(&open_in(&root, sub_path, OFlags::empty())?)?;
    let mut content = Vec::new();
    file.take(LIMIT).read_to_end(&mut content)?;
    Ok(content)
}

/// Opens the regular file that `found` was opened as a path to. Anything else (a FIFO, a
/// device, a socket, a directory) is an error and is never opened for reading: opening one
/// can block forever.
pub(crate) fn open_regular(found: &OwnedFd) -> io::Result<std::fs::File> {
    let irregular = || io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
    if file_type(found)? != FileType::RegularFile {
        return Err(irregular());
    }
    // The descriptor pins what was checked; opening it again cannot reach another file.
    // Not blocking covers a file replaced by a FIFO on a filesystem that reuses inodes.
    let file = std::fs::File::from(rustix::fs::open(
        descriptor_path(found),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(irregular())
    }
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

/// Opens `path` for what goes by the descriptor. A symbolic link in the last component is
/// itself opened.
pub(crate) fn pin(path: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::open(path, flags, Mode::empty())?)
}

/// Opens the directory `path` leads to, also through a symbolic link in the last component:
/// for paths that an administrator gives.
pub(crate) fn pin_target(path: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(rustix::fs::open(path, flags, Mode::empty())?)
}

/// How many directories on the way down stay open while a tree is given to a group.
const LEVELS_OPEN: usize = 32;
/// Deeper than any path can name.
const MAX_LEVELS: usize = 1 << 16;

/// A directory on the way down whose listing goes on later.
enum Level {
    Open(Dir),
    /// To be opened again from the one below it.
    Closed {
        identity: (u64, u64),
        position: i64,
    },
}

impl Level {
    fn resume(self, below: &Dir) -> io::Result<Dir> {
        let (known, position) = match self {
            Self::Open(dir) => return Ok(dir),
            Self::Closed { identity, position } => (identity, position),
        };
        let above = rustix::fs::openat2(
            below.fd()?,
            "..",
            LISTED,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        // Whoever moves a directory away would have what is around it there changed.
        if place::identity(&above)? != known {
            return Err(io::Error::other(
                "a directory was moved while its tree was given to a group",
            ));
        }
        let mut dir = Dir::new(above)?;
        dir.seek(position)?;
        Ok(dir)
    }
}

/// Gives everything in `dir` to the group `gid` and lets that group use it: read, and
/// write unless `read_only`; directories keep new files in the group.
///
/// The walk opens everything it changes and names an entry only relative to the descriptor
/// of its directory, so that a pod renaming things or planting symbolic links in the volume
/// meanwhile cannot steer a change to a file outside of it. A symbolic link gets the group
/// itself and is never followed. However many directories there are, a fixed number is open.
pub(crate) fn set_group_ownership(dir: &OwnedFd, gid: u32, read_only: bool) -> io::Result<()> {
    if !give_to_group(dir, gid, read_only)? {
        return Ok(());
    }
    let pinned = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let listing = |dir: &OwnedFd| Dir::new(rustix::fs::openat(dir, ".", LISTED, Mode::empty())?);
    let mut levels: Vec<Level> = Vec::new();
    let mut current = listing(dir)?;
    loop {
        let Some(entry) = current.read() else {
            let Some(level) = levels.pop() else {
                return Ok(());
            };
            current = level.resume(&current)?;
            continue;
        };
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let child = match rustix::fs::openat(current.fd()?, name, pinned, Mode::empty()) {
            Err(rustix::io::Errno::NOENT) => continue,
            child => child?,
        };
        if !give_to_group(&child, gid, read_only)? {
            continue;
        }
        if levels.len() == MAX_LEVELS {
            return Err(io::Error::other("the directories are nested too deep"));
        }
        let identity = place::identity(current.fd()?)?;
        let above = std::mem::replace(&mut current, listing(&child)?);
        levels.push(if levels.len() < LEVELS_OPEN {
            Level::Open(above)
        } else {
            Level::Closed {
                identity,
                position: entry.offset(),
            }
        });
    }
}

/// Gives one entry to the group, and tells whether it is a directory.
fn give_to_group(entry: &OwnedFd, gid: u32, read_only: bool) -> io::Result<bool> {
    let status = rustix::fs::fstat(entry)?;
    let type_ = FileType::from_raw_mode(status.st_mode);
    if type_ == FileType::Symlink {
        let group = Some(rustix::fs::Gid::from_raw(gid));
        rustix::fs::chownat(entry, "", None, group, AtFlags::EMPTY_PATH)?;
        return Ok(false);
    }
    let is_directory = type_ == FileType::Directory;
    let group = if read_only { 0o040 } else { 0o060 };
    let group = if is_directory { group | 0o2010 } else { group };
    let through = descriptor_path(entry);
    std::os::unix::fs::chown(&through, None, Some(gid))?;
    let mode = status.st_mode & 0o7777;
    std::fs::set_permissions(&through, PermissionsExt::from_mode(mode | group))?;
    Ok(is_directory)
}

fn file_type(descriptor: &OwnedFd) -> io::Result<FileType> {
    Ok(FileType::from_raw_mode(
        rustix::fs::fstat(descriptor)?.st_mode,
    ))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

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
    fn a_group_gets_more_directories_than_can_be_open() {
        const VOLUME: &str = "V8S_TEST_VOLUME";
        const OPEN: u64 = 64;
        let gid = rustix::process::getegid().as_raw();
        if let Some(volume) = std::env::var_os(VOLUME) {
            let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
            assert_eq!(limit.current, Some(OPEN));
            set_group_ownership(&pin(Path::new(&volume)).unwrap(), gid, false).unwrap();
            return;
        }
        let volume = temp("group-wide-and-deep");
        for index in 0..1_000 {
            std::fs::create_dir_all(volume.join(format!("wide/{index}/in"))).unwrap();
            std::fs::write(volume.join(format!("wide/{index}/in/file")), "").unwrap();
        }
        let mut deep = volume.join("deep");
        for _ in 0..100 {
            // Before and after the one that leads on, whatever the order of the listing.
            for beside in 0..5 {
                std::fs::create_dir_all(deep.join(format!("beside-{beside}/in"))).unwrap();
                std::fs::write(deep.join(format!("file-{beside}")), "").unwrap();
            }
            deep.push("on");
        }

        let output = std::process::Command::new("sh")
            .args(["-c", &format!("ulimit -S -n {OPEN} && exec \"$0\" \"$@\"")])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sys::tests::a_group_gets_more_directories_than_can_be_open",
            ])
            .env(VOLUME, &volume)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");

        let mut pending = vec![volume.clone()];
        let mut seen = 0;
        while let Some(path) = pending.pop() {
            seen += 1;
            let metadata = std::fs::metadata(&path).unwrap();
            let wanted = if metadata.is_dir() { 0o2070 } else { 0o060 };
            assert_eq!(metadata.mode() & wanted, wanted, "{}", path.display());
            if metadata.is_dir() {
                let entries = std::fs::read_dir(&path).unwrap();
                pending.extend(entries.map(|entry| entry.unwrap().path()));
            }
        }
        // The volume, `wide` with 3 for each index, 100 levels with 3 for each beside.
        assert_eq!(seen, 1 + 1 + 3 * 1_000 + 100 * (1 + 3 * 5));
        std::fs::remove_dir_all(volume).unwrap();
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
            FileType::Fifo,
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
        set_group_ownership(&pin(&dir).unwrap(), gid, false).unwrap();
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
        set_group_ownership(&pin(&dir.join("volume")).unwrap(), gid, false).unwrap();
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
            Place::of(&std::env::temp_dir(), &dir)
                .and_then(|place| place.unmount_below())
                .unwrap();
        } else {
            assert!(!avoids_swap);
        }
        std::fs::remove_dir(&dir).unwrap();
    }
}
