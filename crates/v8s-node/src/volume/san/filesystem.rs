//! The filesystem on a disk: made when the disk is blank, checked when it is not, mounted
//! once and bound into every pod that uses it.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use k8s_openapi::api::core::v1::{Pod, PodSecurityContext};
use rustix::io::Errno;

use super::host::{Host, PROGRAM_TIMEOUT};
use super::{SanError, io_error};
use crate::sys::{self, Place};
use crate::volume::{local, selinux};

const DEFAULT_TYPE: &str = "ext4";
/// What `blkid` exits with when it finds nothing it knows on the disk.
const BLKID_NOTHING_FOUND: i32 = 2;
const FSCK_CORRECTED: i32 = 1;
const FSCK_UNCORRECTED: i32 = 4;
/// Read from a disk before it is formatted.
const PROBE_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub(super) struct Filesystem {
    type_: String,
    options: Vec<String>,
    read_only: bool,
    pub label: Option<String>,
    security: Option<PodSecurityContext>,
}

async fn blocking<T: Send + 'static>(
    context: &'static str,
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T, SanError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|error| Err(std::io::Error::other(error)))
        .map_err(io_error(context))
}

fn not_opened(device: &Path, error: std::io::Error) -> SanError {
    // Root is refused this way by the device filter of a cgroup only; file modes and
    // security modules answer with EACCES.
    if Errno::from_io_error(&error) == Some(Errno::PERM) {
        SanError::DevicePolicy(device.to_owned())
    } else {
        io_error(format!("opening disk {}", device.display()))(error)
    }
}

/// Fails if this process may not read the disk. `blkid` calls such a disk blank.
async fn check_access(device: &Path) -> Result<(), SanError> {
    let disk = device.to_owned();
    tokio::task::spawn_blocking(move || std::fs::File::open(disk).map(drop))
        .await
        .unwrap_or_else(|error| Err(std::io::Error::other(error)))
        .map_err(|error| not_opened(device, error))
}

/// Unmounts what is mounted at `mount`, and fails while something still uses it.
pub(super) async fn unmount(mount: Place) -> Result<(), SanError> {
    blocking("unmounting the disk", move || mount.unmount()).await
}

/// Unmounts what is mounted at the directories in `dir`.
pub(super) async fn unmount_all(dir: Place) -> Result<(), SanError> {
    blocking("unmounting the disk from the pod", move || {
        for name in super::host::names(&dir.path()) {
            let mount = dir.join(name)?;
            mount.unmount()?;
            mount.remove_dir()?;
        }
        Ok(())
    })
    .await
}

impl Filesystem {
    pub(super) fn new(
        pod: &Pod,
        type_: Option<&str>,
        read_only: bool,
        options: &[String],
        label: Option<String>,
    ) -> Result<Self, SanError> {
        let type_ = type_.filter(|t| !t.is_empty()).unwrap_or(DEFAULT_TYPE);
        // It becomes part of the name of a program.
        if !type_
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(SanError::Invalid(format!(
                "{type_:?} is not the name of a filesystem"
            )));
        }
        let mut options = options.to_vec();
        if read_only {
            options.push("ro".to_owned());
        }
        options.extend(label.as_deref().map(selinux::mount_option));
        Ok(Self {
            type_: type_.to_owned(),
            options,
            read_only,
            label,
            security: pod
                .spec
                .as_ref()
                .and_then(|spec| spec.security_context.clone()),
        })
    }

    /// Mounts the disk, with a filesystem of the wanted type if it had none.
    pub(super) async fn mount(
        &self,
        host: &Host,
        device: &Path,
        target: &Path,
    ) -> Result<(), SanError> {
        if !sys::is_root() {
            return Err(SanError::Invalid(
                "mounting needs privileges this agent does not have".to_owned(),
            ));
        }
        let expected = self.prepare(host, device).await?;
        let (type_, options) = (self.type_.clone(), self.options.clone());
        let device = device.to_string_lossy().into_owned();
        let target = target.to_owned();
        blocking("mounting the disk", move || {
            sys::mount_with_helper(&type_, &device, &target, &options)
        })
        .await
        .map_err(|error| {
            if expected {
                error
            } else {
                SanError::OtherFilesystem(Box::new(error))
            }
        })
    }

    /// Checks or formats the disk. Returns whether it holds the wanted filesystem.
    pub(super) async fn prepare(&self, host: &Host, device: &Path) -> Result<bool, SanError> {
        let read_only = self.options.iter().any(|option| option == "ro");
        let path = device.to_string_lossy();
        check_access(device).await?;
        match content(host, &path).await? {
            Some(content) => {
                let expected = content == self.type_;
                if !expected {
                    tracing::warn!(
                        device = %path, wanted = %self.type_, %content,
                        "the disk does not hold the filesystem its volume names"
                    );
                }
                if !read_only {
                    self.check(host, &path).await?;
                }
                Ok(expected)
            }
            None if read_only => Err(SanError::Invalid(format!(
                "cannot mount unformatted disk {path} read-only"
            ))),
            None => {
                // A disk that cannot be read looks as blank as one that is.
                let probed = device.to_owned();
                blocking("reading the disk before formatting it", move || {
                    std::fs::File::open(probed)?.read_exact(&mut vec![0; PROBE_BYTES])
                })
                .await?;
                self.format(host, &path).await?;
                Ok(true)
            }
        }
    }

    async fn check(&self, host: &Host, device: &str) -> Result<(), SanError> {
        let checked = match host.run("fsck", &["-a", device], None).await {
            Ok(output) => output,
            Err(error) => {
                tracing::warn!(%error, device, "mounting a disk without a check");
                return Ok(());
            }
        };
        match checked.code {
            Some(0) => {}
            Some(FSCK_CORRECTED) => tracing::info!(device, "fsck corrected errors on the disk"),
            Some(FSCK_UNCORRECTED) => {
                return Err(SanError::Refused {
                    what: format!("'fsck' found errors on device {device} and correcting them"),
                    output: checked.text.trim().to_owned(),
                });
            }
            code => tracing::warn!(device, ?code, output = %checked.text, "fsck failed"),
        }
        Ok(())
    }

    async fn format(&self, host: &Host, device: &str) -> Result<(), SanError> {
        let args = match &*self.type_ {
            // No blocks reserved for root.
            "ext3" | "ext4" => vec!["-F", "-m0", device],
            "xfs" => vec!["-f", device],
            _ => vec![device],
        };
        tracing::info!(device, type_ = %self.type_, "formatting a blank disk");
        host.run(&format!("mkfs.{}", self.type_), &args, None)
            .await?
            .checked(format!("formatting {device} as {}", self.type_))?;
        Ok(())
    }

    /// Binds the mounted disk to `target`, a directory of the pod, and gives it to the
    /// pod's group.
    pub(super) async fn bind(self, mount: Place, target: Place) -> Result<PathBuf, SanError> {
        tokio::task::spawn_blocking(move || {
            let bind = || -> std::io::Result<()> {
                if target.is_mount_point()? {
                    return Ok(());
                }
                let disk = mount.open_dir()?;
                sys::bind_mount(&disk, &sys::descriptor_path(&target.create_dirs()?))
            };
            bind().map_err(io_error("binding the disk into the pod"))?;
            if !self.read_only {
                let dir = target
                    .open_dir()
                    .map_err(io_error("opening the volume of the pod"))?;
                local::give_to_group(&dir, self.security.as_ref())
                    .map_err(|error| SanError::Invalid(error.to_string()))?;
            }
            Ok(target.path())
        })
        .await
        .unwrap_or_else(|error| {
            Err(io_error("binding the disk into the pod")(
                std::io::Error::other(error),
            ))
        })
    }
}

/// What the disk holds, a filesystem by its type; `None` if it is blank.
async fn content(host: &Host, device: &str) -> Result<Option<String>, SanError> {
    let args = ["-p", "-s", "TYPE", "-s", "PTTYPE", "-o", "export", device];
    let output = host.run("blkid", &args, Some(PROGRAM_TIMEOUT)).await?;
    if output.code == Some(BLKID_NOTHING_FOUND) {
        return Ok(None);
    }
    let text = output.checked(format!("finding out what is on {device}"))?;
    let value = |key: &str| {
        text.lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value.trim().to_owned())
    };
    if value("PTTYPE").is_some() {
        return Ok(Some("partitions".to_owned()));
    }
    value("TYPE").map(Some).ok_or_else(|| {
        SanError::Invalid(format!(
            "blkid does not say what it found on {device}: {text}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_the_unit_may_not_open_says_what_the_unit_needs() {
        let disk = Path::new("/dev/sdb");
        let said = not_opened(disk, Errno::PERM.into()).to_string();
        assert!(said.contains("/dev/sdb") && said.contains("DeviceAllow=block-sd rw"));
        let said = not_opened(disk, Errno::ACCESS.into()).to_string();
        assert!(said.starts_with("opening disk /dev/sdb: "), "{said}");
    }
}
