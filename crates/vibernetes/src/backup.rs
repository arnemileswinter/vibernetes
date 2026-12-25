//! Backups: the state of a running server as one file, and a data directory
//! made from such a file.
//!
//! A running server hands its state to whoever may enter the `control`
//! directory under its data directory, which is its owner. The file is the
//! consensus snapshot format, closed by a digest over all of it that is
//! sealed with the cluster's sealing key: a file changed by someone without
//! that key is refused. Values the store keeps sealed are sealed in the
//! file, so the sealing key and the authorities are backed up apart from it.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use v8s_apiserver::pki::retired::Retired;
use v8s_apiserver::registry::Registry;
use v8s_consensus::{
    MachineError, Node, SnapshotMeta, SnapshotSink, SnapshotSource, StateMachine, snapshot,
};
use v8s_crypto::alg::Aead;
use v8s_crypto::seal::{Keyring, SealingKey};
use v8s_store::{Config, Expect, Op, Range, Redb, Store};

use crate::declared;
use crate::member::{ControlSocket, private_dir};
use crate::replica;
use crate::supervise;

type Error = Box<dyn std::error::Error + Send + Sync>;

const SOCKET: &str = "control/snapshot.sock";
const TRAILER: &[u8; 8] = b"v8s-sum2";
const SEALING_KEY: &str = "sealing.key";
/// What the digest is sealed as, so that nothing else sealed with the key passes for it.
const SEALED_AS: &[u8] = b"vibernetes/snapshot-digest";
const MAX_SEAL: u64 = 4096;

/// The key of the cluster whose data directory `dir` is.
fn keyring(dir: &Path) -> Result<Keyring, Error> {
    let path = dir.join(SEALING_KEY);
    let secret = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let key = SealingKey::new("1", Aead::XChaCha20Poly1305, &secret)?;
    Ok(Keyring::new(key))
}
const BLOCK: usize = 64 << 10;

async fn image(
    dir: &Path,
    store: &Store,
    node: Option<&Node>,
) -> Result<(SnapshotMeta, Box<dyn SnapshotSource>), MachineError> {
    match node {
        Some(node) => {
            let export = node.export().await?;
            Ok((export.meta, export.source))
        }
        None => {
            let (mut machine, _) = replica::replica(store.clone(), dir);
            let (_, source) = machine.snapshot().await?;
            Ok((SnapshotMeta::default(), Box::new(source)))
        }
    }
}

/// Hands the state to each connection on the socket under `dir`, one at a
/// time, until the returned task is aborted. With `node`, the image is the
/// one consensus would send a new member.
pub fn serve(dir: &Path, store: Store, node: Option<Node>) -> Result<JoinHandle<()>, Error> {
    let socket = Arc::new(ControlSocket::bind(&dir.join(SOCKET))?);
    let dir = dir.to_owned();
    Ok(supervise::restartable("snapshot-socket", move || {
        let (socket, store, node) = (socket.clone(), store.clone(), node.clone());
        let dir = dir.clone();
        async move {
            loop {
                let stream = socket.accept().await;
                let sent = async {
                    let (meta, mut source) = image(&dir, &store, node.as_ref()).await?;
                    let stream = stream.into_std()?;
                    stream.set_nonblocking(false)?;
                    let written = tokio::task::spawn_blocking(move || {
                        snapshot::write(&mut BufWriter::new(stream), &meta, &mut *source)
                    });
                    Ok::<_, Error>(written.await??)
                };
                match sent.await {
                    Ok(bytes) => info!(bytes, "handed out a snapshot of the state"),
                    Err(error) => warn!(%error, "could not hand out a snapshot"),
                }
            }
        }
    }))
}

fn link(chain: [u8; 32], block: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(32 + block.len());
    data.extend_from_slice(&chain);
    data.extend_from_slice(block);
    v8s_crypto::digest::sha256(&data)
}

/// Reads until `block` is full or the input ends.
fn fill(input: &mut dyn Read, block: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < block.len() {
        match input.read(&mut block[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

/// The digest that closes a file with these contents: each block is hashed
/// together with the digest of all before it.
fn digest(
    input: &mut dyn Read,
    mut each: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<[u8; 32]> {
    let mut chain = [0; 32];
    let mut block = vec![0; BLOCK];
    loop {
        let filled = fill(input, &mut block)?;
        if filled > 0 {
            chain = link(chain, &block[..filled]);
            each(&block[..filled])?;
        }
        if filled < BLOCK {
            return Ok(chain);
        }
    }
}

struct Discard;

impl SnapshotSink for Discard {
    fn write(&mut self, _: Bytes) -> Result<(), MachineError> {
        Ok(())
    }
}

/// Opens a file [`save`] wrote, after checking all of it against the
/// digest that the cluster of `keys` sealed.
fn verified(file: &Path, keys: &Keyring) -> Result<impl Read + use<>, Error> {
    let named = |e: std::io::Error| format!("{}: {e}", file.display());
    let foreign = || format!("{}: not a snapshot file", file.display());
    let mut input = File::open(file).map_err(named)?;
    let length = input.metadata().map_err(named)?.len();
    // The file ends with the sealed digest, its length and the mark.
    let end = length.checked_sub(12).ok_or_else(foreign)?;
    let mut tail = [0; 12];
    input.seek(SeekFrom::Start(end)).map_err(named)?;
    input.read_exact(&mut tail).map_err(named)?;
    let sealed = u64::from(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
    if tail[4..] != TRAILER[..] || sealed > MAX_SEAL {
        return Err(foreign().into());
    }
    let body = end.checked_sub(sealed).ok_or_else(foreign)?;
    let mut envelope = vec![0; sealed as usize];
    input.seek(SeekFrom::Start(body)).map_err(named)?;
    input.read_exact(&mut envelope).map_err(named)?;
    input.rewind().map_err(named)?;
    let found = digest(&mut BufReader::new(&mut input).take(body), |_| Ok(())).map_err(named)?;
    let vouched = keys.open(SEALED_AS, &envelope).ok();
    if !vouched.is_some_and(|digest| v8s_crypto::ct::eq(&digest, &found)) {
        return Err(format!(
            "{}: damaged, or not written by a server of this cluster: its contents do not match the digest sealed with {SEALING_KEY}",
            file.display()
        )
        .into());
    }
    input.rewind().map_err(named)?;
    Ok(BufReader::new(input).take(body))
}

/// Writes the state of the server that runs on the data directory `dir` to
/// `file` and returns the file's length. The file appears under its name
/// only once it is complete and checked.
pub fn save(dir: &Path, file: &Path) -> Result<u64, Error> {
    let keys = keyring(dir)?;
    let socket = dir.join(SOCKET);
    let mut stream = UnixStream::connect(&socket)
        .map_err(|e| format!("no server to ask at {}: {e}", socket.display()))?;
    // Under a name nobody can have prepared, and never through a link
    // that waits there: the file is made new or not at all.
    let suffix: String = v8s_crypto::random::bytes::<8>()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut name = file
        .file_name()
        .ok_or_else(|| format!("{}: not a file name", file.display()))?
        .to_owned();
    name.push(format!(".{suffix}.partial"));
    let partial = file.with_file_name(name);
    let named = |e: std::io::Error| format!("{}: {e}", partial.display());
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)
        .map_err(named)?;
    let chain = digest(&mut stream, |block| out.write_all(block)).map_err(named)?;
    let sealed = keys.seal(SEALED_AS, &chain)?;
    let sealed_len = u32::try_from(sealed.len())?;
    out.write_all(&sealed).map_err(named)?;
    out.write_all(&sealed_len.to_le_bytes()).map_err(named)?;
    out.write_all(TRAILER).map_err(named)?;
    out.sync_all().map_err(named)?;
    let length = out.metadata().map_err(named)?.len();
    drop(out);
    // The server may have stopped half way: only a whole image is kept.
    let whole = verified(&partial, &keys)
        .and_then(|mut input| Ok(snapshot::read(&mut input, &mut Discard)?));
    if let Err(error) = whole {
        let _ = std::fs::remove_file(&partial);
        return Err(format!("the server did not send a whole snapshot: {error}").into());
    }
    std::fs::rename(&partial, file).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(length)
}

/// Replaces the state of `store`, which must be new, with the image in
/// `file`: every key with the revisions it had. `dir` holds the sealing
/// key of the cluster the file is from.
pub async fn restore(dir: &Path, file: &Path, store: &Store) -> Result<(), Error> {
    let mut input = verified(file, &keyring(dir)?)?;
    let (mut machine, _) = replica::replica(store.clone(), dir);
    let mut image = machine.sink()?;
    let meta = snapshot::read(&mut input, &mut image)?;
    machine.install(meta.index, image).await?;
    Ok(())
}

async fn forget_join_tokens(store: &Store) -> Result<(), Error> {
    let prefix = Registry::bootstrap_token_keys().ok_or("no Secrets are served")?;
    let tokens = store
        .range(Range {
            prefix: &prefix,
            ..Range::default()
        })
        .map_err(|error| error.to_string())?;
    let ops = tokens.items.into_iter().map(|token| Op::Delete {
        key: token.key,
        last: None,
        revision_at: None,
        expect: Expect::Any,
    });
    let ops: Vec<Op> = ops.collect();
    if !ops.is_empty() {
        store.commit(ops).await?;
    }
    Ok(())
}

/// Where [`restore_with_new_keys`] works, under the data directory.
pub const REKEYING: &str = "rekeying";
/// The image [`restore_with_new_keys`] leaves there for a replicated control plane.
pub const REKEYED_IMAGE: &str = "image";
pub const REKEYED_STORE: &str = "store.redb";
/// The name the new key goes by while the old one still has its name.
const PASSING: &str = "rekeying";
const KEY: &str = "1";

fn sealing_key(path: &Path, id: &str) -> Result<SealingKey, Error> {
    let secret = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(SealingKey::new(id, Aead::XChaCha20Poly1305, &secret)?)
}

/// Makes a new sealing key for the data directory `dir`, which has none,
/// and a store under [`REKEYING`] there that holds the state in `file`
/// with every sealed value sealed by the new key. `file` is checked
/// against the key it was written with, in `old_key`; that key opens
/// nothing afterwards. `config` is the store's configuration for a
/// keyring. With `image`, the state is also written out as the image a
/// replicated control plane is restored from.
///
/// Every credential the snapshot remembers from a file ([`declared`]) goes into the list
/// of what the new control plane never takes again; returns how many there are. The
/// tokens nodes join with are left out of the state: the one who has the lost server has
/// them, and anybody else needs a new one with the hash of the new authority. Every node
/// name is open for the machine that joins next; the revoked ones stay revoked.
pub async fn restore_with_new_keys(
    file: &Path,
    old_key: &Path,
    dir: &Path,
    config: &(dyn Fn(Keyring) -> Result<Config, Error> + Sync),
    image: bool,
) -> Result<usize, Error> {
    let old = Keyring::new(sealing_key(old_key, KEY)?);
    let mut input = verified(file, &old)?;
    let new_key = dir.join(SEALING_KEY);
    let named = |e: std::io::Error| format!("{}: {e}", new_key.display());
    let secret = v8s_crypto::random::bytes::<32>()?;
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new_key)
        .map_err(named)?;
    out.write_all(&secret).map_err(named)?;
    out.sync_all().map_err(named)?;
    drop(out);
    let work = dir.join(REKEYING);
    private_dir(&work)?;
    let path = work.join(REKEYED_STORE);
    let open = |keys: Keyring| -> Result<Store, Error> {
        Ok(Store::open(Box::new(Redb::open(&path)?), config(keys)?)?)
    };
    // A value names the key that sealed it, and a server knows its key by
    // one name only. So the new key first seals everything under a passing
    // name, beside the old key, and then under the name the old key had.
    let passing = || -> Result<Keyring, Error> {
        Ok(Keyring::new(sealing_key(&new_key, PASSING)?)
            .with_retired(sealing_key(old_key, KEY)?)?)
    };
    let settled = || -> Result<Keyring, Error> {
        Ok(Keyring::new(sealing_key(&new_key, KEY)?)
            .with_retired(sealing_key(&new_key, PASSING)?)?)
    };

    let store = open(passing()?)?;
    let installed = async {
        let (mut machine, _) = replica::replica(store.clone(), &work);
        let mut sink = machine.sink()?;
        let meta = snapshot::read(&mut input, &mut sink)?;
        machine.install(meta.index, sink).await?;
        Ok::<_, Error>(())
    }
    .await;
    store.shutdown().await;
    installed?;
    // Opened anew each time: opening is what finds the values another key sealed.
    for keys in [passing()?, settled()?] {
        let store = open(keys)?;
        let resealed = store.reseal(Bytes::new()).await;
        store.shutdown().await;
        resealed?;
    }
    let store = open(Keyring::new(sealing_key(&new_key, KEY)?))?;
    let finished = async {
        forget_join_tokens(&store).await?;
        // The keys of the nodes were certified by the authorities that are gone.
        let registry = Registry::new(store.clone());
        registry.node_identities().start_over().await?;
        let retired = declared::remembered(&store)?;
        let count = retired.len();
        Retired::write(&dir.join("pki"), retired)?;
        if image {
            let (meta, mut source) = self::image(&work, &store, None).await?;
            let out = File::create_new(work.join(REKEYED_IMAGE))?;
            let written = tokio::task::spawn_blocking(move || {
                let mut out = BufWriter::new(out);
                snapshot::write(&mut out, &meta, &mut *source)?;
                out.flush()?;
                Ok::<_, Error>(())
            });
            written.await??;
        }
        Ok::<_, Error>(count)
    }
    .await;
    store.shutdown().await;
    finished
}

/// [`restore`] for a replicated control plane: see [`crate::member::restore`].
pub fn open(dir: &Path, file: &Path) -> Result<impl Read, Error> {
    verified(file, &keyring(dir)?)
}
