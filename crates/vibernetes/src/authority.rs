//! `vibernetes certificate`: making the server authority of a cluster that does not exist
//! yet, and replacing an authority of one that does, step by step.

use std::path::PathBuf;
use std::time::SystemTime;

use v8s_apiserver::pki::replace::{self, Role};
use v8s_apiserver::pki::supplied;
use v8s_crypto::alg::KeyType;

use crate::{Error, flags, token};

const USAGE: &str = "\
usage: vibernetes certificate create-ca --out=<file>
       vibernetes certificate rotate-ca <step> --authority=<name> [--data-dir=<dir>]

create-ca makes a server authority before there is a cluster: it writes
certificate and key to a file for `vibernetes server --server-ca-file` and
prints the hash nodes are given (--ca-cert-hash, or after the token in a
token file). Whoever has the file can pass for the API server.

rotate-ca replaces a certificate authority of the cluster without a moment in
which a valid certificate is refused. Every step changes files in <dir>/pki and takes
effect when the servers are started again; copy <dir>/pki to every other
server before starting any of them. Run it as the user the server runs as.

steps, in this order:
  prepare    make the successor: it is trusted from then on and signs nothing
  activate   let the successor sign; the old key is deleted, what it signed
             stays trusted
  finish     stop trusting the old authority

  --authority=<name>    server, client or front-proxy
  --data-dir=<dir>      state directory (default /var/lib/vibernetes)";

fn create_ca(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let mut out = None::<PathBuf>;
    flags::parse(args, |flag| {
        match flag.name() {
            "out" => out = Some(flag.value()?.into()),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    let out = out.ok_or("--out is required")?;
    let (pem, pin) = supplied::create(KeyType::DEFAULT, SystemTime::now())?;
    token::write_new_secret(&out, &pem)?;
    println!("{pin}");
    Ok(())
}

pub fn main(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let usage = |e: Error| -> Error { format!("{e}\n{USAGE}").into() };
    match args.next().as_deref() {
        Some("rotate-ca") => {}
        Some("create-ca") => return create_ca(args),
        Some("help" | "--help" | "-h") | None => {
            println!("{USAGE}");
            return Ok(());
        }
        Some(other) => return Err(usage(format!("unknown command {other:?}").into())),
    }
    let step = match args.next() {
        Some(step) if !step.starts_with("--") => step,
        _ => return Err(usage("name the step".into())),
    };
    let mut data_dir = PathBuf::from(flags::DATA_DIR);
    let mut authority = None::<String>;
    flags::parse(args, |flag| {
        match flag.name() {
            "data-dir" => data_dir = flag.value()?.into(),
            "authority" => authority = Some(flag.value()?),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })
    .map_err(|e| usage(e.into()))?;
    let authority = authority.ok_or_else(|| usage("--authority is required".into()))?;
    let role = Role::ALL
        .into_iter()
        .find_map(|(name, role)| (name == authority).then_some(role))
        .ok_or_else(|| usage(format!("unknown authority {authority:?}").into()))?;
    let dir = data_dir.join("pki");
    let next = match step.as_str() {
        "prepare" => {
            replace::prepare(&dir, role, KeyType::DEFAULT, SystemTime::now())?;
            "copy pki/ to the other servers, restart every server, then every agent; then \
             `activate`"
        }
        "activate" => {
            replace::activate(&dir, role)?;
            "copy pki/ to the other servers, restart every server, then every agent; once \
             every certificate of the old authority is replaced or expired, `finish`"
        }
        "finish" => {
            replace::retire(&dir, role)?;
            "copy pki/ to the other servers, restart every server, then every agent"
        }
        other => return Err(usage(format!("unknown step {other:?}").into())),
    };
    println!(
        "{authority} authority: {step} done in {}. Next: {next}.",
        dir.display()
    );
    Ok(())
}
