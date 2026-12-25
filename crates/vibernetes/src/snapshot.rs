//! `vibernetes snapshot`: back up the state of a running server, and make a
//! data directory from a backup.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use v8s_store::{Redb, Store};
use vibernetes::{backup, member};

use crate::flags;
use crate::server::store_config;

type Error = Box<dyn std::error::Error + Send + Sync>;

const USAGE: &str = "\
usage: vibernetes snapshot save <file> [--data-dir=<dir>]
       vibernetes snapshot restore <file> --data-dir=<dir> [flags]

save asks the server that runs on the data directory for its state and writes
it to <file>. Run it as the user the server runs as. Values the server keeps
sealed are sealed in the file: keep sealing.key and pki/ with the backup.

restore makes the state in <file> that of a data directory that has none yet
and holds the sealing.key and pki/ of the cluster the backup is from. Start
`vibernetes server` on it afterwards.

  --data-dir=<dir>      state directory (default /var/lib/vibernetes)
  --cluster-init        restore as the first server of a replicated control
                        plane; the others join it anew with empty directories
  --node-ip=<ip>        with --cluster-init: address the other servers reach
                        this one at (default 127.0.0.1)
  --cluster-port=<port> with --cluster-init: port for the other servers
                        (default 6444)";

struct Options {
    data_dir: PathBuf,
    cluster_init: bool,
    node_ip: IpAddr,
    cluster_port: u16,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Options, Error> {
    let mut options = Options {
        data_dir: PathBuf::from(flags::DATA_DIR),
        cluster_init: false,
        node_ip: Ipv4Addr::LOCALHOST.into(),
        cluster_port: v8s_consensus::net::DEFAULT_PORT,
    };
    flags::parse(args, |flag| {
        match flag.name() {
            "data-dir" => options.data_dir = flag.value()?.into(),
            "cluster-init" => options.cluster_init = flag.switch()?,
            "node-ip" => options.node_ip = flag.parse()?,
            "cluster-port" => options.cluster_port = flag.parse()?,
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    Ok(options)
}

/// What a restored store cannot be used without and a start would otherwise make anew:
/// the key its secrets are sealed with, the authorities every certificate in it and on
/// the nodes chains to, and the keys its service account tokens are signed with.
const KEYS: [&str; 6] = [
    "sealing.key",
    "pki/ca.crt",
    "pki/ca.key",
    "pki/front-proxy-ca.crt",
    "pki/front-proxy-ca.key",
    "pki/sa.key",
];

/// The first of [`KEYS`] that `dir` does not hold.
fn missing_keys(dir: &Path) -> Option<&'static str> {
    KEYS.into_iter().find(|file| !dir.join(file).is_file())
}

async fn restore(file: &Path, options: &Options) -> Result<(), Error> {
    let dir = &options.data_dir;
    for state in ["store.redb", "consensus.redb"] {
        if dir.join(state).exists() {
            return Err(format!(
                "{} holds state already ({state}); restore into a directory without it",
                dir.display()
            )
            .into());
        }
    }
    if let Some(missing) = missing_keys(dir) {
        return Err(format!(
            "{} lacks {missing}; copy sealing.key and pki/ from the backed-up cluster first: \
             without them the next start would make new ones, and nothing restored would be \
             readable or trusted",
            dir.display()
        )
        .into());
    }
    let config = store_config(dir)?;
    let backend = Box::new(Redb::open(&dir.join("store.redb"))?);
    if options.cluster_init {
        let address = SocketAddr::new(options.node_ip, options.cluster_port);
        let settings = member::Settings {
            dir: dir.clone(),
            listen: address,
            advertise: address,
            mode: member::Mode::Init,
        };
        let mut input = backup::open(dir, file)?;
        member::restore(&settings, &mut input, backend, config, SystemTime::now()).await
    } else {
        let store = Store::open(backend, config)?;
        let restored = backup::restore(dir, file, &store).await;
        store.shutdown().await;
        restored
    }
}

pub fn main(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let usage = |e: Error| -> Error { format!("{e}\n{USAGE}").into() };
    let command = args.next();
    let file = match command.as_deref() {
        Some("save" | "restore") => match args.next() {
            Some(file) if !file.starts_with("--") => PathBuf::from(file),
            _ => return Err(usage("name the snapshot file".into())),
        },
        Some("help" | "--help" | "-h") | None => {
            println!("{USAGE}");
            return Ok(());
        }
        Some(other) => return Err(usage(format!("unknown command {other:?}").into())),
    };
    let options = parse(args).map_err(usage)?;
    if command.as_deref() == Some("save") {
        let bytes = backup::save(&options.data_dir, &file)?;
        println!("{}: {bytes} bytes", file.display());
        return Ok(());
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(restore(&file, &options))?;
    println!(
        "{}: restored from {}",
        options.data_dir.display(),
        file.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restore_needs_every_key_of_the_backed_up_cluster() {
        let dir = std::env::temp_dir().join(format!("v8s-restore-keys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pki")).unwrap();
        assert_eq!(missing_keys(&dir), Some("sealing.key"));
        for (i, file) in KEYS.iter().enumerate() {
            std::fs::write(dir.join(file), b"x").unwrap();
            assert_eq!(missing_keys(&dir), KEYS.get(i + 1).copied());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
