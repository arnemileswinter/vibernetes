//! Disks of a storage network, iSCSI and Fibre Channel. Nobody attaches them: a node brings
//! them in itself, but only those its status lists as attached. That list is what keeps a
//! volume for one node from being mounted on two.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::nullable;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Iscsi {
    #[serde(default, deserialize_with = "nullable")]
    target_portal: String,
    #[serde(default, deserialize_with = "nullable")]
    iqn: String,
    #[serde(default, deserialize_with = "nullable")]
    lun: i32,
}

#[derive(Deserialize, Default)]
pub(crate) struct Fc {
    #[serde(default, rename = "targetWWNs", deserialize_with = "nullable")]
    target_wwns: Vec<String>,
    #[serde(default)]
    lun: Option<i32>,
    #[serde(default, deserialize_with = "nullable")]
    wwids: Vec<String>,
}

const ISCSI: &str = "kubernetes.io/iscsi/";
const FC: &str = "kubernetes.io/fc/";

/// The name nodes have for the disk in `volumesInUse` and `volumesAttached`.
pub(super) fn unique_name(iscsi: Option<&Iscsi>, fc: Option<&Fc>) -> Option<String> {
    if let Some(disk) = iscsi {
        let (portal, iqn, lun) = (&disk.target_portal, &disk.iqn, disk.lun);
        return Some(format!("{ISCSI}{portal}:{iqn}:{lun}"));
    }
    let disk = fc?;
    match disk.lun {
        Some(lun) if !disk.target_wwns.is_empty() => {
            Some(format!("{FC}[{}]:{lun}", disk.target_wwns.join(" ")))
        }
        _ if !disk.wwids.is_empty() => Some(format!("{FC}[{}]", disk.wwids.join(" "))),
        _ => None,
    }
}

/// The disks each node may use. The node statuses say it when the controller starts; from
/// then on nobody else changes it, and the statuses seen here can lag behind.
#[derive(Default)]
pub(super) struct Granted(BTreeMap<String, BTreeSet<String>>);

impl Granted {
    pub(super) fn knows(&self, node: &str) -> bool {
        self.0.contains_key(node)
    }

    /// Takes over what the status of a node lists as attached.
    pub(super) fn learn<'a>(&mut self, node: &str, attached: impl Iterator<Item = &'a str>) {
        let disks = attached.filter(|name| name.starts_with(ISCSI) || name.starts_with(FC));
        let disks = disks.map(str::to_owned).collect();
        self.0.insert(node.to_owned(), disks);
    }

    /// Forgets the nodes that do not exist any more. Returns whether one had disks.
    pub(super) fn forget(&mut self, exists: impl Fn(&str) -> bool) -> bool {
        let mut had_disks = false;
        self.0.retain(|node, disks| {
            let keep = exists(node);
            had_disks |= !keep && !disks.is_empty();
            keep
        });
        had_disks
    }

    pub(super) fn on(&self, node: &str) -> BTreeSet<String> {
        self.0.get(node).cloned().unwrap_or_default()
    }

    pub(super) fn set(&mut self, node: &str, disks: BTreeSet<String>) {
        self.0.insert(node.to_owned(), disks);
    }

    /// The other nodes that may use the disk.
    pub(super) fn elsewhere(&self, node: &str, disk: &str) -> BTreeSet<String> {
        self.0
            .iter()
            .filter(|(other, disks)| *other != node && disks.contains(disk))
            .map(|(other, _)| other.clone())
            .collect()
    }
}
