//! `vibernetes uninstall`: take a stopped node off this machine.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use v8s_node::Config;
use v8s_node::network::NetworkConfig;

use crate::{flags, node};

type Error = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
usage: vibernetes uninstall [flags]

Stops and removes every pod of this machine, unmounts their volumes, and removes
the mesh interface, the nftables tables and the network configuration of the
node. Stop the unit first: a running server or agent starts the pods again. The
container runtime must run and nft must be on the search path. Every step is
tried; after an error, run it again.

  --cri-socket=<path>  socket of the container runtime
                       (default /run/containerd/containerd.sock)
  --data-dir=<dir>     state directory (default /var/lib/vibernetes)
  --remove-data        also delete the kubelet's directory, the pod logs and,
                       when nothing failed, the state directory. On a server
                       this destroys the cluster's state, its certificate
                       authorities and the sealing key";

struct Options {
    cri_socket: PathBuf,
    data_dir: PathBuf,
    remove_data: bool,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Option<Options>, flags::FlagError> {
    let mut options = Options {
        cri_socket: node::DEFAULT_CRI_SOCKET.into(),
        data_dir: flags::DATA_DIR.into(),
        remove_data: false,
    };
    let mut help = false;
    flags::parse(args, |flag| {
        match flag.name() {
            "cri-socket" => options.cri_socket = flag.value()?.into(),
            "data-dir" => options.data_dir = flag.value()?.into(),
            "remove-data" => options.remove_data = flag.switch()?,
            "help" => help = flag.switch()?,
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    Ok((!help).then_some(options))
}

pub fn main(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let Some(options) = parse(args).map_err(|e| format!("{e}\n{USAGE}"))? else {
        println!("{USAGE}");
        return Ok(());
    };
    // The teardown reads only where the node keeps its files, which `node::run` sets
    // the same way; who the node was does not matter any more.
    let config = Config::new("", Vec::new());
    let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mut network = NetworkConfig::new("", unspecified, Vec::new());
    network.cni_conf_dir = options.data_dir.join("cni/net.d");
    let endpoint = format!("unix://{}", options.cri_socket.display());

    let report = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(v8s_node::teardown(
            &endpoint,
            &config,
            &network,
            options.remove_data,
        ));
    println!(
        "removed {} pod sandboxes and {} containers",
        report.sandboxes_removed, report.containers_removed
    );
    if !report.failures.is_empty() {
        return Err(format!(
            "not everything is gone:\n  {}",
            report.failures.join("\n  ")
        )
        .into());
    }
    if options.remove_data {
        match std::fs::remove_dir_all(&options.data_dir) {
            Ok(()) => println!("removed {}", options.data_dir.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("removing {}: {error}", options.data_dir.display()).into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &[&str]) -> Result<Option<Options>, flags::FlagError> {
        parse(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn data_stays_unless_asked() {
        let options = parsed(&[]).unwrap().unwrap();
        assert!(!options.remove_data);
        assert_eq!(options.data_dir, PathBuf::from("/var/lib/vibernetes"));
        let options = parsed(&["--remove-data", "--data-dir=/d"])
            .unwrap()
            .unwrap();
        assert!(options.remove_data);
        assert_eq!(options.data_dir, PathBuf::from("/d"));
    }

    #[test]
    fn unknown_flags_and_arguments_are_refused() {
        assert!(parsed(&["--force"]).is_err());
        assert!(parsed(&["now"]).is_err());
    }
}
