//! Fibre Channel: the disks the host's adapters see, found by the names of their target
//! ports and LUN or by their own.

use std::path::PathBuf;

use k8s_openapi::api::core::v1::FCVolumeSource;
use serde::{Deserialize, Serialize};

use super::SanError;
use super::host::{Host, PROGRAM_TIMEOUT, names};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Target {
    Ports { wwns: Vec<String>, lun: i32 },
    Disks { wwids: Vec<String> },
}

impl Target {
    pub(super) fn new(source: &FCVolumeSource) -> Result<Self, SanError> {
        let wwns = source.target_wwns.clone().unwrap_or_default();
        let wwids = source.wwids.clone().unwrap_or_default();
        match source.lun {
            Some(lun) if !wwns.is_empty() => Ok(Self::Ports { wwns, lun }),
            _ if !wwids.is_empty() => Ok(Self::Disks { wwids }),
            _ => Err(SanError::Invalid(
                "the volume names neither target WWNs with a LUN nor WWIDs".to_owned(),
            )),
        }
    }

    pub(super) fn unique_name(&self) -> String {
        match self {
            Self::Ports { wwns, lun } => format!("[{}]:{lun}", wwns.join(" ")),
            Self::Disks { wwids } => format!("[{}]", wwids.join(" ")),
        }
    }

    /// The directory with the links that tell the target's disks.
    fn links(&self) -> &'static str {
        match self {
            Self::Ports { .. } => "dev/disk/by-path",
            Self::Disks { .. } => "dev/disk/by-id",
        }
    }

    fn has_link(&self, link: &str) -> bool {
        match self {
            Self::Ports { wwns, lun } => wwns.iter().any(|wwn| is_path_to(link, wwn, *lun)),
            // Where a disk's name has spaces, its link has underscores.
            Self::Disks { wwids } => link
                .strip_prefix("scsi-")
                .is_some_and(|id| wwids.iter().any(|wwid| wwid.replace(' ', "_") == id)),
        }
    }
}

/// Whether a link in `/dev/disk/by-path` leads to the LUN behind the port.
fn is_path_to(link: &str, wwn: &str, lun: i32) -> bool {
    link.strip_suffix(&format!("fc-0x{wwn}-lun-{lun}"))
        .is_some_and(|before| {
            before.is_empty() || (before.starts_with("pci-") && before.ends_with('-'))
        })
}

/// The names of the target's disks the kernel has.
fn disks(host: &Host, target: &Target) -> Vec<String> {
    let dir = host.root.join(target.links());
    let mut disks: Vec<String> = names(&dir)
        .into_iter()
        .filter(|link| target.has_link(link))
        .filter_map(|link| host.disk_name(&dir.join(link)))
        .collect();
    disks.sort_unstable();
    disks.dedup();
    disks
}

fn multipath(host: &Host, disks: &[String]) -> Option<String> {
    disks.iter().find_map(|disk| host.multipath_of(disk))
}

pub(super) async fn attach(host: &Host, target: &Target) -> Result<PathBuf, SanError> {
    let mut found = disks(host, target);
    let mut device = multipath(host, &found);
    if device.is_none() {
        for scsi_host in names(&host.root.join("sys/class/scsi_host")) {
            let file = format!("sys/class/scsi_host/{scsi_host}/scan");
            // Not every adapter can scan.
            if let Err(error) = host.tell_kernel(&file, "- - -".to_owned()).await {
                tracing::debug!(%error, %scsi_host, "scanning for disks failed");
            }
        }
        found = disks(host, target);
        device = multipath(host, &found);
    }
    device
        .or_else(|| found.into_iter().next())
        .map(|name| host.device(&name))
        .ok_or_else(|| SanError::Invalid("no fc disk found".to_owned()))
}

pub(super) async fn detach(host: &Host, target: &Target) -> Result<(), SanError> {
    let mut disks = disks(host, target);
    if let Some(multipath) = multipath(host, &disks) {
        disks.extend(host.paths_of(&multipath));
        disks.sort_unstable();
        disks.dedup();
        host.flush_multipath(&multipath).await?;
    }
    for disk in disks {
        let device = host.device(&disk);
        let path = device.to_string_lossy();
        let args = ["--flushbufs", &path];
        let flushed = host.run("blockdev", &args, Some(PROGRAM_TIMEOUT)).await;
        if let Err(error) = flushed.and_then(|output| output.checked("flushing the disk")) {
            tracing::warn!(%error, %disk, "removing a disk that could not be flushed");
        }
        host.delete_disk(&disk).await?;
    }
    Ok(())
}
