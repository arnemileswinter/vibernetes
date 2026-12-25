//! Vibernetes: a Kubernetes distribution in one binary.

mod address;
mod admission;
mod agent;
mod agent_token;
mod authority;
mod certificates;
mod children;
mod cluster_dns;
mod controllers;
mod flags;
mod late_client;
mod logging;
mod manifests;
mod members;
mod node;
mod notify;
mod private;
mod renewal;
mod server;
mod snapshot;
mod snapshot_schedule;
mod store_probe;
mod token;
mod uninstall;

use std::process::ExitCode;

type Error = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
usage: vibernetes <command> [flags]

commands:
  server     run a control plane
  agent      run a worker node
  token      manage the tokens nodes join with
  snapshot   back up a running server, or restore a backup
  certificate make or replace a certificate authority of the cluster
  member     list or remove the servers of a replicated control plane
  uninstall  take a stopped node off this machine
  version    print the version

`vibernetes <command> --help` lists the flags of a command.";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("server") => server::main(args),
        Some("agent") => agent::main(args),
        Some("token") => token::main(args),
        Some("snapshot") => snapshot::main(args),
        Some("certificate") => authority::main(args),
        Some("member") => members::main(args),
        Some("uninstall") => uninstall::main(args),
        Some("version" | "--version") => {
            println!(
                "vibernetes {} (commit {}), Kubernetes {}",
                v8s_apiserver::version::VERSION,
                v8s_apiserver::version::git_commit(),
                v8s_apiserver::version::KUBERNETES_VERSION,
            );
            Ok(())
        }
        Some("help" | "--help" | "-h") | None => {
            println!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(format!("unknown command {other:?}\n{USAGE}").into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vibernetes: {error}");
            ExitCode::FAILURE
        }
    }
}
