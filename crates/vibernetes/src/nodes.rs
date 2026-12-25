//! `vibernetes node`: which machine each node name belongs to.

use std::path::PathBuf;

use vibernetes::identity;

use crate::flags::{self, FlagError};

type Error = Box<dyn std::error::Error + Send + Sync>;

pub const USAGE: &str = "\
usage: vibernetes node list [--data-dir=<dir>]
       vibernetes node revoke <name> [--data-dir=<dir>]
       vibernetes node allow <name> [--data-dir=<dir>]
       vibernetes node forget <name> [--data-dir=<dir>]

A node name belongs to the machine that joined under it first: to the keys that
machine made. Asks the server that runs on the data directory; run it as the
user the server runs as or as root, on any server of the control plane.

list prints every name with its state: bound to a machine, open for the next one
that joins, revoked, or the node of a server. Nobody is a node whose record is
unreadable, until revoke or allow replaces it.

revoke is for a machine that is stolen or not trusted any more. Within seconds
no server takes its certificates or the tokens of its pods, what it watches
ends, nothing is sent to it, and it gets no new certificate, with whatever
join token it asks. Its pods go on running there until it is switched off.

allow gives a name free: the next machine that joins under it gets it. That is for
a machine that was set up anew and has lost its keys, for one that replaces another
under its name, and for a revoked one that is trusted again. The machine that
had the name is not that node any more. Deleting the Node object does not do
this: a node whose object is deleted registers again. The name of a server of the
control plane is its own until `vibernetes member remove`.

forget drops the record of a machine that is no Node any more, or never became
one. The record of a machine whose Node was deleted goes by itself after its
certificates have ended. With tokens for any name at most 256 machines join
under new names in a day; allow lets one more in, by name.

  --data-dir=<dir>  state directory (default /var/lib/vibernetes)";

pub fn main(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let command = flags::command(&mut args)?;
    let request = match command.as_str() {
        "list" => command,
        "revoke" | "allow" | "forget" => {
            let name = flags::argument(&mut args, "name the node")?;
            format!("{command} {name}")
        }
        _ => return Err(FlagError::Command(command).into()),
    };
    let mut dir = PathBuf::from(flags::DATA_DIR);
    flags::parse(args, |flag| {
        match flag.name() {
            "data-dir" => dir = flag.value()?.into(),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    print!("{}", identity::ask(&dir, &request)?);
    Ok(())
}
