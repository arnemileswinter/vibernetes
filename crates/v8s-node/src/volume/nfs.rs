//! NFS volumes, mounted by the host's `mount` program and its NFS helper, which negotiate
//! protocol version and transport as on any other machine that mounts the export.

use std::path::Path;

use super::{VolumeError, io_error};
use crate::sys;

pub(super) const PLUGIN_DIR: &str = "kubernetes.io~nfs";

fn source(server: &str, path: &str) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{path}")
    } else {
        format!("{server}:{path}")
    }
}

/// Mounts the export at `target` unless it is mounted there already.
pub(super) async fn mount(
    server: &str,
    path: &str,
    options: Vec<String>,
    target: &Path,
) -> Result<(), VolumeError> {
    if !sys::is_root() {
        return Err(VolumeError::MountUnprivileged);
    }
    std::fs::create_dir_all(target).map_err(io_error("creating the NFS mount point"))?;
    if sys::is_mount_point(target).map_err(io_error("reading the mount table"))? {
        return Ok(());
    }
    let source = source(server, path);
    let target = target.to_owned();
    tokio::task::spawn_blocking(move || sys::mount_with_helper("nfs", &source, &target, &options))
        .await
        .map_err(|error| io_error("mounting NFS")(std::io::Error::other(error)))?
        .map_err(io_error(format!("mounting {server}:{path}")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ipv6_servers_are_bracketed() {
        assert_eq!(
            super::source("nas.example", "/export"),
            "nas.example:/export"
        );
        assert_eq!(super::source("fd00::1", "/export"), "[fd00::1]:/export");
        assert_eq!(super::source("[fd00::1]", "/export"), "[fd00::1]:/export");
    }
}
