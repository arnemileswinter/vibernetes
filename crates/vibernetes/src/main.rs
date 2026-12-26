//! Vibernetes: a Kubernetes distribution in one binary.

#[macro_use]
mod output;

mod access;
mod address;
mod admission;
mod agent;
mod agent_token;
mod audit_log;
mod authority;
mod certificates;
mod children;
mod cluster_dns;
mod cluster_settings;
mod config_file;
mod controllers;
mod exit;
mod flags;
mod late_client;
mod logging;
mod manifests;
mod members;
mod memory;
mod node;
mod nodes;
mod notify;
mod pod_network;
mod private;
mod scheduling;
mod server;
mod server_label;
mod snapshot;
mod snapshot_schedule;
mod store_probe;
mod token;
mod uninstall;
mod webhook_kubeconfig;

use std::process::ExitCode;

use flags::FlagError;

type Error = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
usage: vibernetes <command> [flags]

commands:
  server     run a control plane
  agent      run a worker node
  token      manage the tokens nodes join with
  node       take a node's identity away, or give its name free
  snapshot   back up a running server, or restore a backup
  certificate make or replace a certificate authority of the cluster
  member     list or remove the servers of a replicated control plane
  uninstall  take a stopped node off this machine
  version    print the version

`vibernetes <command> --help` lists the flags of a command.";

fn run(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let command = match flags::command(&mut args) {
        Ok(command) => command,
        Err(error) => return Err(exit::with_usage(error.into(), USAGE)),
    };
    let (result, usage) = match command.as_str() {
        "server" => (server::main(args), server::usage()),
        "agent" => (agent::main(args), agent::usage()),
        "token" => (token::main(args), token::USAGE.to_owned()),
        "node" => (nodes::main(args), nodes::USAGE.to_owned()),
        "snapshot" => (snapshot::main(args), snapshot::USAGE.to_owned()),
        "certificate" => (authority::main(args), authority::USAGE.to_owned()),
        "member" => (members::main(args), members::USAGE.to_owned()),
        "uninstall" => (uninstall::main(args), uninstall::USAGE.to_owned()),
        "version" | "--version" => {
            println!(
                "vibernetes {} (commit {}), Kubernetes {}",
                v8s_apiserver::version::VERSION,
                v8s_apiserver::version::git_commit(),
                v8s_apiserver::version::KUBERNETES_VERSION,
            );
            return Ok(());
        }
        _ => (Err(FlagError::Command(command).into()), USAGE.to_owned()),
    };
    result.map_err(|error| exit::with_usage(error, &usage))
}

fn main() -> ExitCode {
    exit::tell(run(std::env::args().skip(1)))
}
