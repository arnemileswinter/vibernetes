//! Hands transactions to the kernel through the `nft` program.
//!
//! The script goes to `nft -f -` on standard input as plain text: no shell is involved and
//! nothing from the API reaches a command line. Text rather than nft's JSON because the
//! table is small enough to render by hand, the result reads like `nft list table` output
//! when debugging, and no JSON model of the nft grammar has to be kept in step with it.
//! `nft` applies a script as one netlink batch, so a sync is atomic: packets see the table
//! before it or after it.

use std::io;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use v8s_api::client::BoxFuture;

use crate::open_files;
use crate::ruleset::{self, Family, Name, Op};
use crate::tables::TableId;

/// Time `nft` has for one call; it is killed after that.
const NFT_TIMEOUT: Duration = Duration::from_secs(30);
/// How a service manager tells a process of files passed to it, which are not for `nft`.
const PASSED_FILES: [&str; 4] = [
    "LISTEN_PID",
    "LISTEN_PIDFDID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
];
/// How much of nft's complaint is kept.
const STDERR_MAX: usize = 2048;

#[derive(Debug, thiserror::Error)]
pub enum NftError {
    #[error("running nft: {0}")]
    Io(#[from] io::Error),
    #[error("nft rejected the transaction: {0}")]
    Rejected(String),
    #[error("nft did not finish in time")]
    TimedOut,
}

/// What a table of an earlier proxy holds, by name: its chains, its sets with the timeout
/// of their elements where they have one, and its maps.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Existing {
    pub chains: Vec<Name>,
    pub sets: Vec<(Name, Option<u32>)>,
    pub maps: Vec<Name>,
}

impl Existing {
    /// Reads the output of `nft -j list table`. `None` when it is not that, or names
    /// something the proxy would never have named.
    fn parse(json: &[u8]) -> Option<Self> {
        let document: serde_json::Value = serde_json::from_slice(json).ok()?;
        let mut existing = Self::default();
        for item in document.get("nftables")?.as_array()? {
            let name = |object: &serde_json::Value| Name::new(object.get("name")?.as_str()?);
            if let Some(chain) = item.get("chain") {
                existing.chains.push(name(chain)?);
            } else if let Some(set) = item.get("set") {
                let timeout = match set.get("timeout") {
                    Some(timeout) => Some(u32::try_from(timeout.as_u64()?).ok()?),
                    None => None,
                };
                existing.sets.push((name(set)?, timeout));
            } else if let Some(map) = item.get("map") {
                existing.maps.push(name(map)?);
            }
        }
        Some(existing)
    }
}

pub trait Nft: Send {
    /// What the table of `family` holds, or `None` when there is no table to keep
    /// anything of.
    fn existing(&mut self, family: Family) -> BoxFuture<'_, Option<Existing>>;

    /// Which table of `family` the kernel has.
    fn table(&self, family: Family) -> TableId;

    /// Applies `ops` to the table of `family` as one transaction.
    fn run<'a>(
        &'a mut self,
        family: Family,
        mark: u32,
        ops: &'a [Op<'a>],
    ) -> BoxFuture<'a, Result<(), NftError>>;
}

/// The `nft` found on `PATH`.
#[derive(Debug, Default)]
pub struct NftCommand;

impl Nft for NftCommand {
    fn existing(&mut self, family: Family) -> BoxFuture<'_, Option<Existing>> {
        Box::pin(async move {
            let listing = command("nft")
                .args(["-j", "list", "table", family.nft(), ruleset::TABLE])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .ok()?;
            open_files::give_back(listing.id());
            let output = tokio::time::timeout(NFT_TIMEOUT, listing.wait_with_output())
                .await
                .ok()?
                .ok()?;
            output
                .status
                .success()
                .then(|| Existing::parse(&output.stdout))?
        })
    }

    fn table(&self, family: Family) -> TableId {
        TableId::read(&ruleset::table(family))
    }

    fn run<'a>(
        &'a mut self,
        family: Family,
        mark: u32,
        ops: &'a [Op<'a>],
    ) -> BoxFuture<'a, Result<(), NftError>> {
        let script = ruleset::render(family, mark, ops);
        Box::pin(async move { feed("nft", &script, NFT_TIMEOUT).await })
    }
}

fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    for variable in PASSED_FILES {
        command.env_remove(variable);
    }
    command
}

/// Has `program` read `script` as `nft` reads a transaction, and waits for it at most
/// `limit`.
async fn feed(program: &str, script: &str, limit: Duration) -> Result<(), NftError> {
    let mut child = command(program)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    open_files::give_back(child.id());
    let finished = async {
        if let Some(mut stdin) = child.stdin.take() {
            // nft may stop reading at the first error; its exit status tells.
            let _ = stdin.write_all(script.as_bytes()).await;
        }
        child.wait_with_output().await
    };
    // Dropping the child at the deadline kills it.
    let output = tokio::time::timeout(limit, finished)
        .await
        .map_err(|_| NftError::TimedOut)??;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let end = stderr
        .char_indices()
        .map(|(i, _)| i)
        .find(|i| *i >= STDERR_MAX)
        .unwrap_or(stderr.len());
    Err(NftError::Rejected(stderr[..end].trim().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn program_that_does_not_finish_is_killed_at_its_deadline() {
        let noted = std::env::temp_dir().join(format!("v8s-proxy-nft-pid-{}", std::process::id()));
        // The shell reads the script as nft reads a transaction: `-f -`.
        let script = format!("echo $$ > {}; exec sleep 600\n", noted.display());
        let outcome = feed("sh", &script, Duration::from_secs(2)).await;
        assert!(matches!(outcome, Err(NftError::TimedOut)), "{outcome:?}");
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
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("process {pid} outlived its deadline");
    }

    #[tokio::test]
    async fn program_that_fails_is_reported_with_what_it_said() {
        let outcome = feed("sh", "echo broken >&2; exit 3\n", Duration::from_secs(30)).await;
        assert!(
            matches!(&outcome, Err(NftError::Rejected(said)) if said == "broken"),
            "{outcome:?}"
        );
    }

    #[test]
    fn reads_the_names_of_a_listed_table() {
        let listed = br#"{"nftables": [
            {"metainfo": {"version": "1.1.3", "json_schema_version": 1}},
            {"table": {"family": "ip", "name": "v8s-proxy", "handle": 3}},
            {"chain": {"family": "ip", "table": "v8s-proxy", "name": "services", "handle": 1}},
            {"chain": {"family": "ip", "table": "v8s-proxy", "name": "nat-prerouting", "handle": 2,
                "type": "nat", "hook": "prerouting", "prio": -100, "policy": "accept"}},
            {"set": {"family": "ip", "name": "affinity-ns/svc/tcp/p80", "table": "v8s-proxy",
                "type": "ipv4_addr", "handle": 4, "flags": ["timeout", "dynamic"], "timeout": 10800,
                "elem": [{"elem": {"val": "10.0.0.1", "expires": 9000}}]}},
            {"set": {"family": "ip", "name": "cluster-ips", "table": "v8s-proxy", "type": "ipv4_addr", "handle": 5}},
            {"map": {"family": "ip", "name": "service-ips", "table": "v8s-proxy", "handle": 6}},
            {"rule": {"family": "ip", "table": "v8s-proxy", "chain": "services", "handle": 7, "expr": []}}
        ]}"#;
        let name = |text| Name::new(text).unwrap();
        assert_eq!(
            Existing::parse(listed),
            Some(Existing {
                chains: vec![name("services"), name("nat-prerouting")],
                sets: vec![
                    (name("affinity-ns/svc/tcp/p80"), Some(10800)),
                    (name("cluster-ips"), None)
                ],
                maps: vec![name("service-ips")],
            })
        );
        assert_eq!(Existing::parse(b"table ip v8s-proxy {}"), None);
        assert_eq!(
            Existing::parse(br#"{"nftables": [{"chain": {"name": "a; flush ruleset"}}]}"#),
            None
        );
    }
}
