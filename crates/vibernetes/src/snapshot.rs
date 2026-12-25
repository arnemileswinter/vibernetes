//! `vibernetes snapshot`: back up the state of a running server, and make a
//! data directory from a backup.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use v8s_store::{Redb, Store};
use vibernetes::{backup, member};

use crate::flags::{self, FlagError};
use crate::server::{store_config, store_config_with};

type Error = Box<dyn std::error::Error + Send + Sync>;

pub const USAGE: &str = "\
usage: vibernetes snapshot save <file> [--data-dir=<dir>]
       vibernetes snapshot restore <file> --data-dir=<dir> [flags]

save asks the server that runs on the data directory for its state and writes
it to <file>. Run it as the user the server runs as. Values the server keeps
sealed are sealed in the file: keep sealing.key and pki/ with the backup.

restore makes the state in <file> that of a data directory that has none yet
and holds the sealing.key and pki/ of the cluster the backup is from. Start
`vibernetes server` on it afterwards.

  --data-dir=<dir>      state directory (default /var/lib/vibernetes)
  --new-keys            after a server's disk left trusted hands: restore into
                        a directory without keys and make every key anew.
                        Nodes join again, kubeconfigs are issued again, and
                        service account tokens are no longer accepted. The token
                        files and the --server-ca-file of the servers have to be
                        made anew as well: those of before are refused
  --sealing-key=<file>  with --new-keys: the sealing.key the snapshot was
                        written with; it opens nothing afterwards
  --encryption-provider-config=<file>
                        the EncryptionConfiguration of the cluster the backup is
                        from, if it had one; what a key management service sealed
                        needs its plugin to run here. --new-keys leaves the keys
                        in this file as they are: exchange them afterwards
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
    new_keys: bool,
    sealing_key: Option<PathBuf>,
    encryption_provider_config: Option<PathBuf>,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Options, Error> {
    let mut options = Options {
        data_dir: PathBuf::from(flags::DATA_DIR),
        cluster_init: false,
        node_ip: Ipv4Addr::LOCALHOST.into(),
        cluster_port: v8s_consensus::net::DEFAULT_PORT,
        new_keys: false,
        sealing_key: None,
        encryption_provider_config: None,
    };
    flags::parse(args, |flag| {
        match flag.name() {
            "data-dir" => options.data_dir = flag.value()?.into(),
            "cluster-init" => options.cluster_init = flag.switch()?,
            "node-ip" => options.node_ip = flag.parse()?,
            "cluster-port" => options.cluster_port = flag.parse()?,
            "new-keys" => options.new_keys = flag.switch()?,
            "sealing-key" => options.sealing_key = Some(flag.value()?.into()),
            "encryption-provider-config" => {
                options.encryption_provider_config = Some(flag.value()?.into());
            }
            _ => return Err(flag.unknown()),
        }
        Ok(())
    })?;
    Ok(options)
}

/// What a restored store cannot be used without and a start would otherwise make anew:
/// the key its secrets are sealed with, the authorities every certificate in it and on
/// the nodes chains to, and the keys its service account tokens are signed with.
const KEYS: [&str; 10] = [
    "sealing.key",
    "pki/server-ca.crt",
    "pki/server-ca.key",
    "pki/kubelet-ca.crt",
    "pki/kubelet-ca.key",
    "pki/client-ca.crt",
    "pki/client-ca.key",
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
    if options.new_keys {
        return restore_with_new_keys(file, options).await;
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
    // What is restored is for the owner alone from the first byte, not from the next start.
    member::private_dir(dir)?;
    let (config, _) = store_config(dir, options.encryption_provider_config.as_deref()).await?;
    let backend = Box::new(Redb::open(&dir.join("store.redb"))?);
    if options.cluster_init {
        let address = SocketAddr::new(options.node_ip, options.cluster_port);
        let settings = member::Settings {
            dir: dir.clone(),
            listen: address,
            advertise: address,
            mode: member::Mode::Init,
            standing_token: None,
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

/// Restores into a directory that holds no key of the old cluster and gets none of
/// them: the sealing key is made here, the authorities and the signing key by the
/// first start, the authority of the control-plane servers with the new cluster.
async fn restore_with_new_keys(file: &Path, options: &Options) -> Result<(), Error> {
    let dir = &options.data_dir;
    let old_key = options.sealing_key.as_deref().ok_or(FlagError::Incomplete(
        "--new-keys needs --sealing-key=<file>: the key the snapshot was written with",
    ))?;
    if let Some(kept) = KEYS
        .into_iter()
        .chain(["pki", "peer"])
        .find(|name| dir.join(name).exists())
    {
        return Err(format!(
            "{} holds {kept}; --new-keys makes every key anew and takes a directory without any",
            dir.display()
        )
        .into());
    }
    member::private_dir(dir)?;
    let cluster = options.cluster_init;
    let providers = options.encryption_provider_config.as_deref();
    let config = |keys| -> Result<_, Error> { Ok(store_config_with(keys, providers)?.0) };
    let retired = backup::restore_with_new_keys(file, old_key, dir, &config, cluster).await?;
    let work = dir.join(backup::REKEYING);
    if cluster {
        let address = SocketAddr::new(options.node_ip, options.cluster_port);
        let settings = member::Settings {
            dir: dir.clone(),
            listen: address,
            advertise: address,
            mode: member::Mode::Init,
            standing_token: None,
        };
        let image = work.join(backup::REKEYED_IMAGE);
        let image = std::fs::File::open(&image).map_err(|e| format!("{}: {e}", image.display()))?;
        let mut input = std::io::BufReader::new(image);
        let backend = Box::new(Redb::open(&dir.join("store.redb"))?);
        let (config, _) = store_config(dir, providers).await?;
        member::restore(&settings, &mut input, backend, config, SystemTime::now()).await?;
    } else {
        std::fs::rename(work.join(backup::REKEYED_STORE), dir.join("store.redb"))?;
    }
    std::fs::remove_dir_all(&work)?;
    println!("{}", before_the_start(retired));
    Ok(())
}

/// What is to be done before a server starts with new keys.
fn before_the_start(retired: usize) -> String {
    format!(
        "Before you start a server, on every host: whoever has the lost server also has the \
         files it was given.\n\
         - Make a new --agent-token-file, --token-file and standing --join-token-file.\n\
         - Make a new --server-ca-file, or leave the flag out.\n\
         The new control plane refuses {retired} tokens and authorities the snapshot remembers \
         by their digests; what was handed out and never used is not among them."
    )
}

pub fn main(mut args: impl Iterator<Item = String>) -> Result<(), Error> {
    let command = flags::command(&mut args)?;
    if !["save", "restore"].contains(&command.as_str()) {
        return Err(FlagError::Command(command).into());
    }
    let file = PathBuf::from(flags::argument(&mut args, "name the snapshot file")?);
    let options = parse(args)?;
    if command == "save" {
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
    fn a_restore_with_new_keys_names_every_file_to_replace() {
        let said = before_the_start(3);
        for flag in [
            "--agent-token-file",
            "--token-file",
            "--join-token-file",
            "--server-ca-file",
        ] {
            assert!(said.contains(flag), "{flag}");
        }
    }

    #[test]
    fn the_restored_directory_is_for_its_owner_alone() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("v8s-restore-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        member::private_dir(&dir).unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let below = dir.join("new").join("deeper");
        member::private_dir(&below).unwrap();
        let mode = std::fs::metadata(&below).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::remove_dir_all(&dir).unwrap();
    }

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
