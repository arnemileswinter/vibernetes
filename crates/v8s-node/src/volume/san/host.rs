//! What the host knows about its disks: programs, and the kernel's view in `/sys` and
//! `/dev`.

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use super::{SanError, io_error};

/// How long a program may take that asks another machine. Formatting and checking a disk
/// take as long as they take.
pub(super) const PROGRAM_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) struct Host {
    pub root: PathBuf,
    /// Where the programs are, if not on the search path.
    pub programs: Option<PathBuf>,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            programs: None,
        }
    }
}

/// How a program ended and what it printed.
#[derive(Debug)]
pub(super) struct Output {
    pub code: Option<i32>,
    pub text: String,
}

/// How a service manager tells a process of files passed to it, which are not for the
/// programs it runs.
const PASSED_FILES: [&str; 4] = [
    "LISTEN_PID",
    "LISTEN_PIDFDID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
];

impl Output {
    /// What the program printed if it succeeded, else an error about `what`.
    pub(super) fn checked(self, what: impl Into<String>) -> Result<String, SanError> {
        if self.code == Some(0) {
            return Ok(self.text);
        }
        Err(SanError::Refused {
            what: what.into(),
            output: self.text.trim().to_owned(),
        })
    }
}

/// The sorted names of what is in `dir`, none if it cannot be read.
pub(super) fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort_unstable();
    names
}

fn trimmed(file: &Path) -> Option<String> {
    let text = std::fs::read_to_string(file).ok()?;
    Some(text.trim().to_owned())
}

/// A session of the kernel with an iSCSI target.
struct Session {
    scsi_host: u32,
    dir: PathBuf,
}

impl Host {
    pub(super) async fn run(
        &self,
        program: &str,
        args: &[&str],
        limit: Option<Duration>,
    ) -> Result<Output, SanError> {
        let path = match &self.programs {
            Some(dir) => dir.join(program),
            None => PathBuf::from(program),
        };
        let mut command = tokio::process::Command::new(path);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for variable in PASSED_FILES {
            command.env_remove(variable);
        }
        let finished = async {
            let child = command.spawn()?;
            v8s_proxy::open_files::give_back(child.id());
            child.wait_with_output().await
        };
        let output = match limit {
            Some(limit) => tokio::time::timeout(limit, finished)
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("no answer within {limit:?}"),
                    ))
                }),
            None => finished.await,
        }
        .map_err(io_error(format!("running {program}")))?;
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        Ok(Output {
            code: output.status.code(),
            text,
        })
    }

    /// Writes to a file the kernel provides, which can take as long as a scan of a bus.
    pub(super) async fn tell_kernel(&self, file: &str, value: String) -> Result<(), SanError> {
        let path = self.root.join(file);
        tokio::task::spawn_blocking(move || {
            std::fs::OpenOptions::new()
                .write(true)
                .open(path)?
                .write_all(value.as_bytes())
        })
        .await
        .unwrap_or_else(|error| Err(io::Error::other(error)))
        .map_err(io_error(format!("writing to /{file}")))
    }

    /// The kernel's name of the disk a path or link in `/dev` stands for.
    pub(super) fn disk_name(&self, path: &Path) -> Option<String> {
        let device = std::fs::canonicalize(path).ok()?;
        let dev = std::fs::canonicalize(self.root.join("dev")).ok()?;
        (device.parent() == Some(&*dev))
            .then(|| device.file_name()?.to_str().map(str::to_owned))
            .flatten()
    }

    pub(super) fn device(&self, name: &str) -> PathBuf {
        self.root.join("dev").join(name)
    }

    /// The multipath device that uses the disk. Other mappings on a disk, such as logical
    /// volumes, say in their uuid that they are something else.
    pub(super) fn multipath_of(&self, disk: &str) -> Option<String> {
        let block = self.root.join("sys/block");
        names(&block).into_iter().find(|name| {
            let device = block.join(name);
            name.starts_with("dm-")
                && device.join("slaves").join(disk).exists()
                && trimmed(&device.join("dm/uuid")).is_none_or(|uuid| uuid.starts_with("mpath-"))
        })
    }

    /// The disks a multipath device uses.
    pub(super) fn paths_of(&self, multipath: &str) -> Vec<String> {
        names(&self.root.join("sys/block").join(multipath).join("slaves"))
    }

    pub(super) async fn flush_multipath(&self, multipath: &str) -> Result<(), SanError> {
        let device = self.device(multipath);
        let path = device.to_string_lossy();
        self.run("multipath", &["-f", &path], Some(PROGRAM_TIMEOUT))
            .await?
            .checked(format!("flushing multipath device {multipath}"))?;
        Ok(())
    }

    /// Makes the kernel forget the disk.
    pub(super) async fn delete_disk(&self, disk: &str) -> Result<(), SanError> {
        let file = format!("sys/block/{disk}/device/delete");
        if !self.root.join(&file).exists() {
            return Ok(());
        }
        self.tell_kernel(&file, "1".to_owned()).await
    }

    fn iscsi_sessions(&self, iqn: &str) -> Vec<Session> {
        let hosts = self.root.join("sys/class/iscsi_host");
        let mut sessions = Vec::new();
        for name in names(&hosts) {
            let Some(scsi_host) = name.strip_prefix("host").and_then(|n| n.parse().ok()) else {
                continue;
            };
            let device = hosts.join(&name).join("device");
            for session in names(&device) {
                let dir = device.join(&session);
                let target = dir.join("iscsi_session").join(&session).join("targetname");
                if session.starts_with("session") && trimmed(&target).as_deref() == Some(iqn) {
                    sessions.push(Session { scsi_host, dir });
                }
            }
        }
        sessions
    }

    /// The SCSI host of each portal of the target the kernel has a connection to.
    pub(super) fn iscsi_portals(&self, iqn: &str) -> BTreeMap<String, u32> {
        let mut portals = BTreeMap::new();
        for session in self.iscsi_sessions(iqn) {
            for connection in names(&session.dir) {
                if !connection.starts_with("connection") {
                    continue;
                }
                let dir = session
                    .dir
                    .join(&connection)
                    .join("iscsi_connection")
                    .join(&connection);
                for (address, port) in [
                    ("address", "port"),
                    ("persistent_address", "persistent_port"),
                ] {
                    let (Some(address), Some(port)) =
                        (trimmed(&dir.join(address)), trimmed(&dir.join(port)))
                    else {
                        continue;
                    };
                    let portal = if address.contains(':') {
                        format!("[{address}]:{port}")
                    } else {
                        format!("{address}:{port}")
                    };
                    portals.insert(portal, session.scsi_host);
                }
            }
        }
        portals
    }

    /// The disks the kernel has for a LUN of the target, one per session.
    pub(super) fn iscsi_disks(&self, iqn: &str, lun: i32) -> Vec<String> {
        self.iscsi_sessions(iqn)
            .into_iter()
            .filter_map(|Session { scsi_host, dir }| {
                let block = dir
                    .join(format!("target{scsi_host}:0:0"))
                    .join(format!("{scsi_host}:0:0:{lun}"))
                    .join("block");
                names(&block).into_iter().next()
            })
            .collect()
    }
}
