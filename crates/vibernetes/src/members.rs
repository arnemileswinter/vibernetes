//! `vibernetes member`: the servers of a replicated control plane, as one of
//! them sees them.

use std::path::PathBuf;

use vibernetes::member;

use crate::flags;

type Error = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
usage: vibernetes member list [--data-dir=<dir>]
       vibernetes member token [--data-dir=<dir>]
       vibernetes member remove <id> [--data-dir=<dir>]

Asks the server that runs on the data directory; run it as the user the
server runs as. list prints id, role and address of every server.

token prints a new join token and writes it to <data-dir>/join-token. It
lets one server in, through this server (--join=<this server>), within an
hour, and replaces any token issued here before.

remove takes a server out of the control plane for good, so that one that is
gone no longer counts for the majority. Its data directory must not be
started again; a replacement joins with an empty one. The removed server
is no longer listened to, but its disk still holds the keys every server of
the control plane has: if that disk is not in trusted hands, those
keys are replaced with `vibernetes snapshot restore --new-keys`
(docs/security.md).

  --data-dir=<dir>  state directory (default /var/lib/vibernetes)";

pub fn main(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let usage = |e: Error| -> Error { format!("{e}\n{USAGE}").into() };
    let request = match args.next().as_deref() {
        Some(request @ ("list" | "token")) => request.to_owned(),
        Some("remove") => match args.next() {
            Some(id) if !id.starts_with("--") => format!("remove {id}"),
            _ => return Err(usage("name the server to remove".into())),
        },
        Some("help" | "--help" | "-h") | None => {
            println!("{USAGE}");
            return Ok(());
        }
        Some(other) => return Err(usage(format!("unknown command {other:?}").into())),
    };
    let mut dir = PathBuf::from(flags::DATA_DIR);
    flags::parse(args, |flag| {
        match flag.name() {
            "data-dir" => dir = flag.value()?.into(),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })
    .map_err(|e| usage(e.into()))?;
    print!("{}", member::ask(&dir, &request)?);
    Ok(())
}
