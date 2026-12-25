//! iSCSI through the host's `iscsiadm`, which keeps the sessions with the targets.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use k8s_openapi::api::core::v1::ISCSIVolumeSource;
use serde::{Deserialize, Serialize};

use super::host::{Host, Output, PROGRAM_TIMEOUT, names};
use super::{Chap, SanError, records};

const DEFAULT_PORT: &str = "3260";
const DEFAULT_INTERFACE: &str = "default";
/// Paths that make a disk with several portals worth using.
const MIN_PATHS: usize = 2;
/// Rounds over all portals before a disk with [`MIN_PATHS`] is used without the others.
const MIN_ROUNDS: usize = 2;
/// Rounds over all portals before a disk is used with a single path.
const MAX_ROUNDS: usize = 5;
const DISK_WAIT_SECONDS: usize = 30;
const MULTIPATH_WAIT_SECONDS: usize = 10;

/// Longer names and passwords are cut off by `iscsiadm`.
const MAX_CHAP_LENGTH: usize = 255;

const SESSION_NOT_FOUND: i32 = 2;
const SESSION_EXISTS: i32 = 15;
const NO_OBJECTS_FOUND: i32 = 21;

const DISCOVERY_KEYS: [&str; 4] = [
    "discovery.sendtargets.auth.username",
    "discovery.sendtargets.auth.password",
    "discovery.sendtargets.auth.username_in",
    "discovery.sendtargets.auth.password_in",
];
const SESSION_KEYS: [&str; 4] = [
    "node.session.auth.username",
    "node.session.auth.password",
    "node.session.auth.username_in",
    "node.session.auth.password_in",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Target {
    /// As the volume writes it, which is part of the volume's name.
    portal: String,
    /// All portals with their port, the volume's own first.
    portals: Vec<String>,
    pub iqn: String,
    lun: i32,
    /// The interface configured on the host.
    base_interface: String,
    /// The initiator name of the volume, if it has its own, with the interface made for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    initiator: Option<Initiator>,
    chap_discovery: bool,
    chap_session: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Initiator {
    name: String,
    interface: String,
}

fn with_port(portal: &str) -> String {
    if portal.contains(':') {
        portal.to_owned()
    } else {
        format!("{portal}:{DEFAULT_PORT}")
    }
}

impl Target {
    pub(super) fn new(source: &ISCSIVolumeSource, volume: &str) -> Result<Self, SanError> {
        let mut portals = vec![with_port(&source.target_portal)];
        for portal in source.portals.iter().flatten() {
            let portal = with_port(portal);
            if !portals.contains(&portal) {
                portals.push(portal);
            }
        }
        let given = |text: &Option<String>| text.clone().filter(|text| !text.is_empty());
        let interface = given(&source.iscsi_interface);
        let base_interface = interface.unwrap_or_else(|| DEFAULT_INTERFACE.to_owned());
        // They become names of files, here and in the database of `iscsiadm`.
        for name in portals.iter().chain([&source.iqn, &base_interface]) {
            if name.contains('/') || name.starts_with(['-', '.']) {
                return Err(SanError::Invalid(format!(
                    "{name:?} names no iSCSI portal, target or interface"
                )));
            }
        }
        let initiator = given(&source.initiator_name).map(|name| Initiator {
            name,
            interface: format!("{}:{volume}", portals[0]),
        });
        Ok(Self {
            portal: source.target_portal.clone(),
            portals,
            iqn: source.iqn.clone(),
            lun: source.lun,
            base_interface,
            initiator,
            chap_discovery: source.chap_auth_discovery == Some(true),
            chap_session: source.chap_auth_session == Some(true),
        })
    }

    pub(super) fn unique_name(&self) -> String {
        format!("{}:{}:{}", self.portal, self.iqn, self.lun)
    }

    fn interface(&self) -> &str {
        match &self.initiator {
            Some(initiator) => &initiator.interface,
            None => &self.base_interface,
        }
    }

    /// Whether both can have the same session with the target.
    pub(super) fn shares(&self, other: &Self) -> bool {
        self.iqn == other.iqn
            && self
                .portals
                .iter()
                .any(|portal| other.portals.contains(portal))
    }

    /// Whether a link in `/dev/disk/by-path` leads to the target's LUN through the portal.
    fn has_link(&self, link: &str, portal: &str, transport: &str) -> bool {
        let address = portal.replace(['[', ']'], "");
        let (iqn, lun) = (&self.iqn, self.lun);
        link.strip_suffix(&format!("ip-{address}-iscsi-{iqn}-lun-{lun}"))
            .is_some_and(|before| {
                if transport == "tcp" {
                    before.is_empty()
                } else {
                    before.starts_with("pci-") && before.ends_with('-')
                }
            })
    }
}

async fn iscsiadm(host: &Host, args: &[&str]) -> Result<Output, SanError> {
    let output = host.run("iscsiadm", args, Some(PROGRAM_TIMEOUT)).await?;
    tracing::debug!(code = ?output.code, "ran iscsiadm");
    Ok(output)
}

/// The transport in what `iscsiadm` shows of an interface.
fn transport(shown: &str) -> Option<&str> {
    let transport = shown
        .lines()
        .find_map(|line| line.strip_prefix("iface.transport_name = "))?
        .trim();
    Some(if transport == "<empty>" {
        "tcp"
    } else {
        transport
    })
}

/// The settings in what `iscsiadm` shows of an interface that another can take over.
fn interface_settings(shown: &str) -> Result<BTreeMap<&str, &str>, SanError> {
    let mut settings = BTreeMap::new();
    for line in shown.lines() {
        if !line.starts_with("iface.") || line.contains("<empty>") {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [key, "=", value] = fields[..] else {
            return Err(SanError::Invalid(format!(
                "invalid setting of an iSCSI interface: {line}"
            )));
        };
        // Fixed when the interface is made.
        if key != "iface.iscsi_ifacename" {
            settings.insert(key, value);
        }
    }
    Ok(settings)
}

async fn delete_interface(host: &Host, interface: &str) -> Result<Output, SanError> {
    iscsiadm(host, &["-m", "iface", "-I", interface, "-o", "delete"]).await
}

/// Makes the interface that has the volume's initiator name and is otherwise as the host's.
async fn make_interface(host: &Host, initiator: &Initiator, shown: &str) -> Result<(), SanError> {
    let interface = &*initiator.interface;
    let mut settings = interface_settings(shown)?;
    settings.insert("iface.initiatorname", &initiator.name);
    let made = iscsiadm(host, &["-m", "iface", "-I", interface, "-o", "new"]).await?;
    if made.code != Some(SESSION_EXISTS) {
        made.checked("creating an iSCSI interface")?;
    }
    for (key, value) in settings {
        let args = [
            "-m", "iface", "-I", interface, "-o", "update", "-n", key, "-v", value,
        ];
        let updated = iscsiadm(host, &args).await;
        let updated = updated.and_then(|o| o.checked("updating an iSCSI interface"));
        if let Err(error) = updated {
            let _ = delete_interface(host, interface).await;
            return Err(error);
        }
    }
    Ok(())
}

/// A name or password as `iscsiadm` reads it from its record: without the blanks around
/// it, such as the line break at the end of a file.
fn chap_value(key: &str, value: &[u8]) -> Result<String, SanError> {
    let value = std::str::from_utf8(value)
        .map_err(|_| SanError::Invalid(format!("the Secret's {key} is not text")))?
        .trim_matches(|c: char| c.is_ascii_whitespace());
    if value.contains(['\n', '\0']) || value.len() > MAX_CHAP_LENGTH {
        return Err(SanError::Invalid(format!(
            "the Secret's {key} is not one line of at most {MAX_CHAP_LENGTH} bytes"
        )));
    }
    Ok(value.to_owned())
}

/// Turns on CHAP in the record that `record` selects, with the names and passwords among
/// `keys`.
async fn set_chap(
    host: &Host,
    record: &[&str],
    method: &str,
    keys: [&'static str; 4],
    chap: &Chap,
) -> Result<(), SanError> {
    let mut settings = Vec::new();
    for key in keys {
        let Some(value) = chap.get(key) else {
            continue;
        };
        let value = chap_value(key, value)?;
        if !value.is_empty() {
            settings.push((key, value));
        }
    }
    let on = ["-o", "update", "-n", method, "-v", "CHAP"];
    iscsiadm(host, &[record, &on].concat())
        .await?
        .checked(format!("setting {method}"))?;
    if settings.is_empty() {
        return Ok(());
    }
    // Passwords are starred out in this.
    let shown = iscsiadm(host, &[record, &["-o", "show"]].concat())
        .await?
        .checked("reading the record to set CHAP in")?;
    records::set(host, &shown, settings).await
}

async fn log_in(host: &Host, target: &Target, portal: &str, chap: &Chap) -> Result<(), SanError> {
    let interface = target.interface();
    let discovery = [
        "-m",
        "discoverydb",
        "-t",
        "sendtargets",
        "-p",
        portal,
        "-I",
        interface,
    ];
    // A record that exists already is as good.
    let _ = iscsiadm(host, &[&discovery[..], &["-o", "new"]].concat()).await?;
    if target.chap_discovery {
        let method = "discovery.sendtargets.auth.authmethod";
        set_chap(host, &discovery, method, DISCOVERY_KEYS, chap).await?;
    }
    let discovered = iscsiadm(host, &[&discovery[..], &["--discover"]].concat()).await?;
    if discovered.code != Some(0) {
        let _ = iscsiadm(host, &[&discovery[..], &["-o", "delete"]].concat()).await;
    }
    discovered.checked(format!("discovering the targets of portal {portal}"))?;

    let node = [
        "-m",
        "node",
        "-p",
        portal,
        "-T",
        &target.iqn,
        "-I",
        interface,
    ];
    // Without this the kernel would bring in all LUNs of the target, and nobody would
    // take those of no volume away again.
    let manual = ["-o", "update", "-n", "node.session.scan", "-v", "manual"];
    let scan = iscsiadm(host, &[&node[..], &manual].concat()).await?;
    if let Err(error) = scan.checked("setting node.session.scan") {
        tracing::warn!(%error, portal, "the session will bring in every LUN of the target");
    }
    if target.chap_session {
        let method = "node.session.auth.authmethod";
        set_chap(host, &node, method, SESSION_KEYS, chap).await?;
    }
    let logged_in = iscsiadm(host, &[&node[..], &["--login"]].concat()).await?;
    if logged_in.code != Some(0) {
        let _ = iscsiadm(host, &[&node[..], &["-o", "delete"]].concat()).await;
    }
    logged_in.checked(format!("logging in at portal {portal}"))?;
    // A login at boot would wait for a target that may be gone.
    let manual = ["-o", "update", "-n", "node.startup", "-v", "manual"];
    let startup = iscsiadm(host, &[&node[..6], &manual].concat()).await?;
    if let Err(error) = startup.checked("setting node.startup") {
        tracing::warn!(%error, portal, "the host may log in to the target when it boots");
    }
    Ok(())
}

/// The name of the disk behind one portal.
async fn path_through(
    host: &Host,
    target: &Target,
    portal: &str,
    transport: &str,
    chap: &Chap,
) -> Result<String, SanError> {
    let connected = || host.iscsi_portals(&target.iqn).get(portal).copied();
    let scsi_host = match connected() {
        Some(scsi_host) => scsi_host,
        None => {
            log_in(host, target, portal, chap).await?;
            connected().ok_or_else(|| {
                SanError::Invalid(format!("no SCSI host for portal {portal} after the login"))
            })?
        }
    };
    let scan = format!("sys/class/scsi_host/host{scsi_host}/scan");
    host.tell_kernel(&scan, format!("0 0 {}", target.lun))
        .await?;
    let links = host.root.join("dev/disk/by-path");
    for waited in 0..DISK_WAIT_SECONDS {
        if waited > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let disk = names(&links)
            .into_iter()
            .filter(|link| target.has_link(link, portal, transport))
            .find_map(|link| host.disk_name(&links.join(link)));
        if let Some(disk) = disk {
            return Ok(disk);
        }
    }
    Err(SanError::Invalid(format!(
        "no disk for LUN {} of {} at portal {portal} after {DISK_WAIT_SECONDS}s",
        target.lun, target.iqn
    )))
}

/// Logs in to the target where the host is not yet, and returns the disk, or the multipath
/// device over all paths to it.
pub(super) async fn attach(host: &Host, target: &Target, chap: &Chap) -> Result<PathBuf, SanError> {
    let args = ["-m", "iface", "-I", &target.base_interface, "-o", "show"];
    let shown = iscsiadm(host, &args)
        .await?
        .checked(format!("reading iSCSI interface {}", target.base_interface))?;
    let transport = transport(&shown).ok_or_else(|| {
        SanError::Invalid(format!(
            "iSCSI interface {} has no transport",
            target.base_interface
        ))
    })?;
    if let Some(initiator) = &target.initiator {
        make_interface(host, initiator, &shown).await?;
    }

    let mut disks: BTreeMap<&str, String> = BTreeMap::new();
    for round in 1..=MAX_ROUNDS {
        let mut refused = None;
        for portal in &target.portals {
            if disks.contains_key(&**portal) {
                continue;
            }
            match path_through(host, target, portal, transport, chap).await {
                Ok(disk) => {
                    disks.insert(portal, disk);
                }
                Err(error) => {
                    tracing::warn!(%error, %portal, "no path to the disk");
                    refused = Some(error);
                }
            }
        }
        match refused {
            None => break,
            Some(error) if disks.is_empty() => {
                if let Some(initiator) = &target.initiator {
                    let _ = delete_interface(host, &initiator.interface).await;
                }
                return Err(error);
            }
            Some(_) if disks.len() >= MIN_PATHS && round >= MIN_ROUNDS => break,
            Some(_) => {}
        }
    }

    // With one portal a multipath device is there at once or never.
    let wait = if target.portals.len() > 1 {
        MULTIPATH_WAIT_SECONDS
    } else {
        1
    };
    for waited in 0..wait {
        if waited > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if let Some(multipath) = disks.values().find_map(|disk| host.multipath_of(disk)) {
            return Ok(host.device(&multipath));
        }
    }
    let disk = target
        .portals
        .iter()
        .find_map(|portal| disks.get(&**portal));
    disk.map(|disk| host.device(disk))
        .ok_or_else(|| SanError::Invalid("the volume names no portal".to_owned()))
}

/// Has the kernel forget the disk, and logs out unless another volume uses the session.
pub(super) async fn detach(
    host: &Host,
    target: &Target,
    session_busy: bool,
) -> Result<(), SanError> {
    let disks = host.iscsi_disks(&target.iqn, target.lun);
    let multipath: BTreeSet<String> = disks
        .iter()
        .filter_map(|disk| host.multipath_of(disk))
        .collect();
    for multipath in multipath {
        if let Err(error) = host.flush_multipath(&multipath).await {
            tracing::warn!(%error, "removing the paths of a multipath device that is still there");
        }
    }
    for disk in disks {
        if let Err(error) = host.delete_disk(&disk).await {
            tracing::warn!(%error, %disk, "the disk stays until the logout");
        }
    }
    if session_busy {
        return Ok(());
    }
    let gone = |output: Output, what: String| match output.code {
        Some(SESSION_NOT_FOUND | NO_OBJECTS_FOUND) => Ok(()),
        _ => output.checked(what).map(drop),
    };
    for portal in &target.portals {
        let node = ["-m", "node", "-p", portal, "-T", &target.iqn];
        let of = ["-I", target.interface()];
        let logged_out = iscsiadm(host, &[&node[..], &["--logout"], &of].concat()).await?;
        gone(logged_out, format!("logging out at portal {portal}"))?;
        let deleted = iscsiadm(host, &[&node[..], &["-o", "delete"], &of].concat()).await?;
        gone(deleted, format!("forgetting portal {portal}"))?;
    }
    if let Some(initiator) = &target.initiator {
        let deleted = delete_interface(host, &initiator.interface).await?;
        gone(
            deleted,
            format!("deleting interface {}", initiator.interface),
        )?;
    }
    Ok(())
}
