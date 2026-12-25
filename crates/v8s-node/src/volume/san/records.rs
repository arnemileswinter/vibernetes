//! The records in which `iscsiadm` keeps the settings of portals and targets. It takes a
//! setting only as an argument, which every user of the host can read while it runs, but
//! reads its records again for each command: so names and passwords go into the files.

use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use super::host::Host;
use super::{SanError, io_error};

/// Where `iscsiadm` may have been built to keep its records.
const DATABASES: [&str; 2] = ["var/lib/iscsi", "etc/iscsi"];
/// Beside the directories that `iscsiadm` looks for records in.
const STAGING: &str = ".vibernetes.new";

/// One writer at a time has the staging file.
static WRITING: Mutex<()> = Mutex::new(());

/// The file of a record within the database, by what `iscsiadm` shows of the record.
fn file_of(shown: &str) -> Option<String> {
    let field = |key: &str| {
        let value = shown
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(" = "))?
            .trim();
        // Part of it is what the target said about itself.
        (!value.contains('/') && !value.starts_with('.')).then_some(value)
    };
    if let Some(address) = field("discovery.sendtargets.address") {
        let port = field("discovery.sendtargets.port")?;
        return Some(format!("send_targets/{address},{port}/st_config"));
    }
    let target = field("node.name")?;
    let address = field("node.conn[0].address")?;
    let port = field("node.conn[0].port")?;
    let group = field("node.tpgt")?;
    let interface = field("iface.iscsi_ifacename")?;
    Some(format!(
        "nodes/{target}/{address},{port},{group}/{interface}"
    ))
}

/// The database with the file, the one last written to if an earlier `iscsiadm` left
/// another behind.
fn database_with(root: &Path, file: &str) -> io::Result<PathBuf> {
    DATABASES
        .iter()
        .filter_map(|database| {
            let database = root.join(database);
            let written = std::fs::metadata(database.join(file)).ok()?.modified();
            Some((written.ok()?, database))
        })
        .max()
        .map(|(_, database)| database)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "neither in /var/lib/iscsi nor in /etc/iscsi",
            )
        })
}

fn with_settings(record: &str, settings: &[(&str, String)]) -> String {
    let mut lines: Vec<String> = record
        .lines()
        .filter(|line| {
            let key = line.split(['=', ' ', '\t']).next().unwrap_or_default();
            settings.iter().all(|(name, _)| *name != key)
        })
        .map(str::to_owned)
        .collect();
    lines.extend(
        settings
            .iter()
            .map(|(key, value)| format!("{key} = {value}")),
    );
    lines.push(String::new());
    lines.join("\n")
}

fn update(root: &Path, file: &str, settings: &[(&str, String)]) -> io::Result<()> {
    let _alone = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    let database = database_with(root, file)?;
    let record = database.join(file);
    let content = with_settings(&std::fs::read_to_string(&record)?, settings);
    let staging = database.join(STAGING);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staging)
        .and_then(|mut new| {
            new.write_all(content.as_bytes())?;
            new.sync_all()
        })
        .and_then(|()| std::fs::rename(&staging, &record));
    if written.is_err() {
        let _ = std::fs::remove_file(&staging);
    }
    written
}

/// Puts the settings into every record that is in `shown`, the answer of `iscsiadm` to
/// `-o show`. The files are for root alone from the start.
pub(super) async fn set(
    host: &Host,
    shown: &str,
    settings: Vec<(&'static str, String)>,
) -> Result<(), SanError> {
    let files: Option<Vec<String>> = shown.split("# BEGIN RECORD").skip(1).map(file_of).collect();
    let files = files.filter(|files| !files.is_empty()).ok_or_else(|| {
        SanError::Invalid("iscsiadm shows no record that CHAP could be set in".to_owned())
    })?;
    let root = host.root.clone();
    tokio::task::spawn_blocking(move || {
        files
            .iter()
            .try_for_each(|file| update(&root, file, &settings))
    })
    .await
    .unwrap_or_else(|error| Err(io::Error::other(error)))
    .map_err(io_error("writing the CHAP settings for iscsiadm"))
}
