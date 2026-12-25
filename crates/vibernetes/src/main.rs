//! Vibernetes: a Kubernetes distribution in one binary.

mod controllers;
mod flags;
mod server;

use std::process::ExitCode;

const USAGE: &str = "\
usage: vibernetes <command> [flags]

commands:
  server     run a control plane
  version    print the version

`vibernetes <command> --help` lists the flags of a command.";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("server") => server::main(args),
        Some("version" | "--version") => {
            println!("vibernetes {}", env!("CARGO_PKG_VERSION"));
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
