//! `vibernetes member`: the servers of a replicated control plane, as one of
//! them sees them.

use std::path::PathBuf;

use vibernetes::member;

use crate::flags;

type Error = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
usage: vibernetes member list [--data-dir=<dir>]
       vibernetes member token [--data-dir=<dir>]
       vibernetes member standing-token
       vibernetes member remove <id> [--data-dir=<dir>]
       vibernetes member reset [--confirm] [--data-dir=<dir>]

Asks the server that runs on the data directory; run it as the user the
server runs as or as root. list prints id, role, address and the start of
the key pin of every server.

token prints a new join token; the servers keep only a digest of it. It lets
one server in within an hour, through any server that is a member now
(--join=<member>). Write it to a file only root reads and pass that file to
the new server as --join-token-file.

standing-token prints a token without asking or telling a server, for hosts
that are declared before the control plane exists: all servers are started with
the same file as --join-token-file. It is good for as long as the servers have
it, and whoever has it is given every key of the control plane; prefer token
where somebody is there to make one.

remove takes a server out of the control plane for good, so that one that is
gone no longer counts for the majority. Its data directory must not be
started again; a replacement joins with an empty one. The removed server
is no longer listened to under any id, but its disk still holds the keys
every server of the control plane shares: if that disk is not in trusted
hands, those keys are replaced with `vibernetes snapshot restore --new-keys`
(docs/security.md).

reset is for when most servers are gone for good and the rest cannot agree on
anything any more. It runs on the data directory of a surviving server that
is stopped, and makes that server the only member of a new control plane
with the state it holds. It says what is lost by that and changes nothing
without --confirm. The other servers are not members any more, whatever they
hold; they join anew from empty data directories. Never run it while a
majority of the servers may still be running somewhere (docs/operations.md).

  --data-dir=<dir>  state directory (default /var/lib/vibernetes)";

pub fn main(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let usage = |e: Error| -> Error { format!("{e}\n{USAGE}").into() };
    let request = match args.next().as_deref() {
        Some(request @ ("list" | "token" | "reset")) => request.to_owned(),
        Some("remove") => match args.next() {
            Some(id) if !id.starts_with("--") => format!("remove {id}"),
            _ => return Err(usage("name the server to remove".into())),
        },
        Some("standing-token") => {
            flags::parse(args, |flag| Err(flag.unknown())).map_err(|e| usage(e.into()))?;
            println!("{}", member::standing::generate()?);
            return Ok(());
        }
        Some("help" | "--help" | "-h") | None => {
            println!("{USAGE}");
            return Ok(());
        }
        Some(other) => return Err(usage(format!("unknown command {other:?}").into())),
    };
    let mut dir = PathBuf::from(flags::DATA_DIR);
    let mut confirmed = false;
    flags::parse(args, |flag| {
        match flag.name() {
            "data-dir" => dir = flag.value()?.into(),
            "confirm" if request == "reset" => confirmed = flag.switch()?,
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })
    .map_err(|e| usage(e.into()))?;
    if request == "reset" {
        print!("{}", member::reset(&dir, confirmed)?);
        return Ok(());
    }
    print!("{}", member::ask(&dir, &request)?);
    Ok(())
}
