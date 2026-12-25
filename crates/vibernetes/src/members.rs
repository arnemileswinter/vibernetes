//! `vibernetes member`: the servers of a replicated control plane, as one of
//! them sees them.

use std::path::PathBuf;

use vibernetes::member;

use crate::flags::{self, FlagError};
use crate::token::hand_out;

type Error = Box<dyn std::error::Error + Send + Sync>;

pub const USAGE: &str = "\
usage: vibernetes member list [--data-dir=<dir>]
       vibernetes member token [--out=<file>] [--data-dir=<dir>]
       vibernetes member standing-token [--out=<file>]
       vibernetes member remove <id> [--data-dir=<dir>]
       vibernetes member reset [--confirm] [--data-dir=<dir>]

Asks the server that runs on the data directory; run it as the user the
server runs as or as root. list prints id, role, address and the start of
the key pin of every server.

token prints a new join token; the servers keep only a digest of it. It lets
one server in within an hour, through any server that is a member now
(--join=<member>). Take it to the new server in a file only root reads and
name that file as --join-token-file.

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
(docs/security.md). Where the servers have a standing token, replace the
file on the ones that stay first: with it the removed one is let in anew.
Servers that were let in and are no members yet have to ask again.
It prints `removed <id>`. If <id> was no member it prints `nothing removed:`
and the members, and ends with 0 all the same, so that it can be repeated
after an error.

reset is for when most servers are gone for good and the rest cannot agree on
anything any more. It runs on the data directory of a surviving server that
is stopped, and makes that server the only member of a new control plane
with the state it holds. It says what is lost by that and changes nothing
without --confirm. The other servers are not members any more, whatever they
hold; they join anew from empty data directories. Never run it while a
majority of the servers may still be running somewhere (docs/operations.md).

  --data-dir=<dir>  state directory (default /var/lib/vibernetes)
  --out=<file>      write the token to a new file with mode 0600 instead of
                    printing it; a server takes a token from no file that
                    others can read";

pub fn main(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let command = flags::command(&mut args)?;
    let request = match command.as_str() {
        "list" | "token" | "reset" => command,
        "remove" => {
            let id = flags::argument(&mut args, "name the server to remove")?;
            format!("remove {id}")
        }
        "standing-token" => {
            let mut out = None::<PathBuf>;
            flags::parse(args, |flag| {
                match flag.name() {
                    "out" => out = Some(flag.value()?.into()),
                    _ => return Err(flag.unknown()),
                }
                Ok(())
            })?;
            let token = format!("{}\n", member::standing::generate()?);
            return hand_out(out.as_deref(), &token);
        }
        _ => return Err(FlagError::Command(command).into()),
    };
    let mut dir = PathBuf::from(flags::DATA_DIR);
    let (mut confirmed, mut out) = (false, None::<PathBuf>);
    flags::parse(args, |flag| {
        match flag.name() {
            "data-dir" => dir = flag.value()?.into(),
            "confirm" if request == "reset" => confirmed = flag.switch()?,
            "out" if request == "token" => out = Some(flag.value()?.into()),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    if request == "reset" {
        print!("{}", member::reset(&dir, confirmed)?);
        return Ok(());
    }
    hand_out(out.as_deref(), &member::ask(&dir, &request)?)
}
