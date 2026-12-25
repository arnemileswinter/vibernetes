//! `vibernetes agent`: one worker node. Joins the cluster, keeps the node's certificates
//! current and runs the node agent on the client they identify.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};
use tracing::{info, warn};
use v8s_api::client::Client;
use v8s_client::{HttpClient, Join, JoinError, JoinToken, Rotation, Server, load_kubeconfig};
use v8s_crypto::cert::CaPin;
use v8s_node::cri::GrpcRuntime;
use v8s_node::node::Machine;
use v8s_node::{Agent, Clock, Config};

use crate::Error;
use crate::flags::{self, FlagError};

const USAGE: &str = "\
usage: vibernetes agent [flags]

  --server=<url>             the API server, https://<host>:<port>
  --token-file=<file>        file holding the token to join with: <id>.<secret>, optionally
                             followed by the hash of the cluster's certificate authority
  --ca-cert-hash=<hash>      hash of the cluster's certificate authority, sha384:<hex>,
                             as `vibernetes token create` prints it
  --ca-file=<file>           certificate of the cluster's certificate authority, instead
                             of its hash
  --node-name=<name>         name of the node (default: the host name)
  --node-ip=<ip>             address of this machine in the cluster; repeatable
  --root-dir=<dir>           state directory (default: the working directory)
  --cri-socket=<path>        socket of the container runtime
                             (default /run/containerd/containerd.sock)
  --kubeconfig=<file>        use this identity and do not join

The server is always authenticated: joining needs --ca-cert-hash, --ca-file or a token
file that carries the hash. A node that has joined needs none of them again.";

#[derive(Debug, Default)]
struct Options {
    server: Option<String>,
    token_file: Option<PathBuf>,
    pin: Option<CaPin>,
    ca_file: Option<PathBuf>,
    node_name: Option<String>,
    node_ips: Vec<IpAddr>,
    root_dir: Option<PathBuf>,
    cri_socket: Option<PathBuf>,
    kubeconfig: Option<PathBuf>,
    help: bool,
}

impl Options {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, FlagError> {
        let mut options = Self::default();
        flags::parse(args, |flag| {
            match flag.name() {
                "server" => options.server = Some(flag.value()?),
                "token-file" => options.token_file = Some(flag.value()?.into()),
                "ca-cert-hash" => options.pin = Some(flag.parse()?),
                "ca-file" => options.ca_file = Some(flag.value()?.into()),
                "node-name" => options.node_name = Some(flag.value()?),
                "node-ip" => options.node_ips.push(flag.parse()?),
                "root-dir" => options.root_dir = Some(flag.value()?.into()),
                "cri-socket" => options.cri_socket = Some(flag.value()?.into()),
                "kubeconfig" => options.kubeconfig = Some(flag.value()?.into()),
                "help" => options.help = flag.switch()?,
                _ => return Err(flag.unknown()),
            }
            Ok(())
        })?;
        Ok(options)
    }
}

fn host_name() -> Result<String, Error> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map_err(|e| format!("host name: {e}; give --node-name"))?;
    Ok(name.trim().to_lowercase())
}

/// Whether trying again can help: the cluster may not be up yet, or may not have decided.
fn is_transient(error: &JoinError) -> bool {
    matches!(
        error,
        JoinError::Pin { .. }
            | JoinError::Api(_)
            | JoinError::Refused { .. }
            | JoinError::Issued(_)
    )
}

async fn join(
    options: &Options,
    node_name: &str,
    dir: PathBuf,
) -> Result<(HttpClient, Rotation), Error> {
    let server = options.server.as_deref().ok_or("--server is required")?;
    let mut attempt = 0u32;
    loop {
        let join = Join {
            server: Server::parse(server, None)?,
            node_name: node_name.to_owned(),
            node_ips: options.node_ips.clone(),
            dir: dir.clone(),
            token: options
                .token_file
                .as_deref()
                .map(JoinToken::read)
                .transpose()?,
            pin: options.pin.clone(),
            ca_file: options.ca_file.clone(),
        };
        match join.run().await {
            Ok(joined) => return Ok((joined.client, joined.rotation)),
            Err(error) if is_transient(&error) => {
                attempt += 1;
                warn!(%error, "not joined yet");
                tokio::time::sleep(Duration::from_secs(u64::from(attempt.min(6)) * 5)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

async fn terminated() {
    let (Ok(mut interrupt), Ok(mut terminate)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
}

async fn run(options: Options) -> Result<(), Error> {
    let node_name = match &options.node_name {
        Some(name) => name.clone(),
        None => host_name()?,
    };
    let root_dir = match &options.root_dir {
        Some(dir) => dir.clone(),
        None => std::env::current_dir()?,
    };
    let root_dir = std::path::absolute(&root_dir)?;

    let (client, rotation) = match &options.kubeconfig {
        Some(path) => (HttpClient::new(load_kubeconfig(path, None)?)?, None),
        None => {
            let (client, rotation) = join(&options, &node_name, root_dir.join("agent")).await?;
            (client, Some(rotation))
        }
    };
    info!(node = node_name, server = %client.server(), "node agent starting");
    let client: Arc<dyn Client> = Arc::new(client);

    let socket = options
        .cri_socket
        .unwrap_or_else(|| PathBuf::from("/run/containerd/containerd.sock"));
    let runtime = GrpcRuntime::connect(&format!("unix://{}", socket.display()))?;
    let machine = Machine::read(std::path::Path::new("/"), &root_dir)?;
    let mut config = Config::new(&node_name, options.node_ips);
    config.root_dir = root_dir;
    let agent = Agent::new(client, Arc::new(runtime), config, machine, Clock::system());

    let rotate = async {
        match rotation {
            Some(rotation) => rotation.run().await,
            None => std::future::pending().await,
        }
    };
    // The service proxy joins here, on the same client, once v8s-proxy has an entry point.
    tokio::select! {
        () = agent.run() => {}
        () = rotate => {}
        () = terminated() => info!("shutting down"),
    }
    Ok(())
}

pub fn main(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let options = Options::parse(args).map_err(|e| format!("{e}\n{USAGE}"))?;
    if options.help {
        println!("{USAGE}");
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run(options))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, FlagError> {
        Options::parse(args.iter().map(ToString::to_string))
    }

    #[test]
    fn the_flags_of_the_cluster_harness_are_understood() {
        let options = parse(&[
            "--server=https://server:6443",
            "--node-ip=192.168.1.2",
            "--node-ip=fd00::2",
            "--token-file=/t",
        ])
        .unwrap();
        assert_eq!(options.server.as_deref(), Some("https://server:6443"));
        assert_eq!(options.node_ips.len(), 2);
        assert_eq!(options.token_file, Some(PathBuf::from("/t")));
        assert!(options.pin.is_none() && options.ca_file.is_none());
    }

    #[test]
    fn a_hash_must_be_a_hash_and_nothing_skips_verification() {
        let hash = format!("--ca-cert-hash=sha384:{}", "0a".repeat(48));
        assert!(parse(&[&hash]).unwrap().pin.is_some());
        assert!(parse(&["--ca-cert-hash=sha384:00"]).is_err());
        for flag in [
            "--insecure-skip-tls-verify",
            "--insecure",
            "--discovery-token-unsafe-skip-ca-verification",
        ] {
            assert_eq!(
                parse(&[flag]).unwrap_err(),
                FlagError::Unknown(flag[2..].to_owned())
            );
        }
    }
}
