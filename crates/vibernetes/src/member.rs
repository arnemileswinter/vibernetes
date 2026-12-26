//! One server's membership in a replicated control plane: its identity and
//! log, the certificates it meets the other servers with, and how a new
//! server is let in.
//!
//! The first server creates an authority that signs nothing but
//! control-plane servers. A member issues join tokens: a secret together
//! with that authority's certificate and the pins of the members' keys. A
//! new server needs nothing else. It trusts exactly the authority in its
//! token, speaks only to a server whose key the token pins, proves the
//! secret, and receives what every control-plane server must share and the
//! log must never carry: the authorities with their keys and the key values
//! are sealed with.
//!
//! Every server holds the authority's key, so a certificate alone says
//! nothing about who presents it. Each server has one key of its own for
//! the other servers, made when it is created or joins and never sent
//! anywhere; the configuration the cluster agrees on pins it. Certificates
//! are renewed over that same key. A server that lost it, or whose key is
//! to change, is removed and joins anew.
//!
//! The servers keep of a token only its SHA-384, in the replicated state,
//! until it is used, an hour has passed or a member is removed. [`standing`] is the other way in,
//! for servers declared before the control plane exists.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rustls_pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use v8s_apiserver::pki::{PkiError, supplied, write_private};
use v8s_consensus::core::{Config as CoreConfig, RecoverError, Rejected};
use v8s_consensus::net::{self, Limits, Net};
use v8s_consensus::tls::{self, Enroller, ORGANIZATION, Question, Tls};
use v8s_consensus::{
    ChangeError, Digest, Identity, KeyPin, LogStore, Membership, Node, NodeId, Options, Part, Redb,
    cluster,
};
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
use v8s_crypto::key::PrivateKey;
use v8s_store::{Backend, Config, Expect, Forward, Op, Range, Store};

use crate::erase::erase;
use crate::panics::critical;
use crate::supervise;
use crate::{forward, renewal, replica};

mod newcomer;
pub mod standing;
use newcomer::Newcomer;
use standing::Standing;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// How long a server that stops waits for another one to lead.
const HAND_OVER: Duration = Duration::from_secs(2);
const LOG: &str = "consensus.redb";
const STORE: &str = "store.redb";
const PEER_CA: &str = "peer/ca.crt";
const PEER_CA_KEY: &str = "peer/ca.key";
const SEALING_KEY: &str = "sealing.key";
const PKI: &str = "pki";
/// This server's own key for the other servers; never leaves it.
const PEER_KEY: &str = "peer/server.key";
/// Who the members are, as a joining server was told when it was let in.
const KNOWN: &str = "peer/members";
/// What the servers keep of join tokens and of the servers let in with one.
const JOINS: &[u8] = b"vibernetes/join/";
const TOKENS: &[u8] = b"vibernetes/join/token/";
const ADMITTED: &[u8] = b"vibernetes/join/admitted/";
/// Written after a removal, for its place in the order of the writes alone.
const REMOVED: &[u8] = b"vibernetes/join/removed";
const MAX_TOKENS: usize = 16;
const MAX_TOKEN_MEMBERS: usize = 64;
/// Holds the address asked to let this server in until it is a voter.
const JOINING: &str = "joining";
/// Holds the id of the member whose disk the leader knew to be one from before.
const SET_BACK: &str = "set-back";
/// Is there from a reset or a restore until the word of every token from before it has
/// ended.
const RESET: &str = "peer/reset";
const TOKEN_PREFIX: &str = "v8s2";
const AUTHORITY_YEARS: i64 = 10;
const CERTIFICATE_DAYS: i64 = 365;
const CONTROL: &str = "control/members.sock";
const CONTROL_REQUEST: u64 = 64;
/// How long a join token lets a server in, and how long that one may then ask to become a
/// member: no record under [`JOINS`] counts for longer, whoever wrote it.
const LIFE: i64 = net::ADMISSION.as_secs().cast_signed();
/// How far the clocks of two servers may be apart: a record is written to end that much
/// earlier, so that it counts at once on a server whose clock is behind.
const CLOCKS_APART: i64 = 60;
/// How long a removal waits for leadership that is moving, from the request on.
const REMOVE_PATIENCE: Duration = Duration::from_secs(30);
/// How long a server works on one request of a control socket.
const ANSWER_PATIENCE: Duration = Duration::from_secs(60);
const NO_ANSWER: &str = "the server gave no answer in time. Whether it did what was asked is \
     unknown, and it may still do it. Look first: `vibernetes member list` shows the servers, \
     `vibernetes node list` the node names. Then give the command again if it is still needed";

pub enum Mode {
    /// Start a new cluster with this server as its only member.
    Init,
    /// Join the cluster that the server at `seed` belongs to, and with the certificate
    /// authority in the file `authority` no other than the one that has it.
    Join {
        seed: String,
        token: PathBuf,
        authority: Option<PathBuf>,
    },
    /// Continue as the member this data directory already is.
    Resume,
}

pub struct Settings {
    pub dir: PathBuf,
    /// Where to listen for the other servers.
    pub listen: SocketAddr,
    /// Where the other servers reach this one.
    pub advertise: SocketAddr,
    pub mode: Mode,
    /// The file whose standing token, if it holds one, lets further servers in.
    pub standing_token: Option<PathBuf>,
}

/// Whether the data directory belongs to a member of a replicated control plane.
pub fn is_member(dir: &Path) -> bool {
    dir.join(LOG).exists()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

fn unix(time: SystemTime) -> i64 {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
}

/// When a record under [`JOINS`] stops counting: its value begins with
/// that time. One that cannot be read counts no longer.
fn expiry(value: &[u8]) -> i64 {
    let time = value.split(|byte| *byte == b' ').next().unwrap_or_default();
    let time = std::str::from_utf8(time).ok();
    time.and_then(|time| time.parse().ok()).unwrap_or(0)
}

/// Whether a record under [`JOINS`] with this value counts at `now`.
fn counts(value: &[u8], now: i64) -> bool {
    let ends = expiry(value);
    now < ends && ends <= now.saturating_add(LIFE)
}

/// When a record under [`JOINS`] that is written at `now` ends.
fn end_from(now: i64) -> i64 {
    now + LIFE - CLOCKS_APART
}

/// A random id that is not zero, which stands for "none" on the wire.
fn random_id() -> Result<u64, Error> {
    loop {
        let id = u64::from_le_bytes(v8s_crypto::random::bytes()?);
        if id != 0 {
            return Ok(id);
        }
    }
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()).into())
}

/// The contents of a file that holds a secret, which is its owner's alone.
fn secret_text(path: &Path) -> Result<String, Error> {
    let contents = v8s_crypto::secret::read_file(path)?;
    String::from_utf8(contents).map_err(|_| format!("{}: not text", path.display()).into())
}

/// A directory for keys: nobody but the owner enters it, also where it
/// was there before with a wider mode.
///
/// # Errors
/// The directory cannot be made or its mode cannot be set.
pub fn private_dir(path: &Path) -> Result<(), Error> {
    let named = |e: std::io::Error| format!("{}: {e}", path.display());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(named)?;
    let owner_only = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    Ok(std::fs::set_permissions(path, owner_only).map_err(named)?)
}

/// The authority that signs control-plane servers, and nothing else.
struct Peers {
    authority: CertificateAuthority,
    trust: TrustBundle,
    /// This server's key: the one the configuration pins for it.
    key: PrivateKey,
}

impl Peers {
    fn create(dir: &Path, now: SystemTime) -> Result<Self, Error> {
        let validity = Validity {
            not_before: unix(now) - 300,
            not_after: unix(now) + AUTHORITY_YEARS * 365 * 86_400,
        };
        let (authority, key) = CertificateAuthority::generate(
            KeyType::DEFAULT,
            "vibernetes control-plane servers",
            validity,
        )?;
        private_dir(&dir.join("peer"))?;
        write_private(&dir.join(PEER_CA_KEY), key.pkcs8().secret_pkcs8_der())?;
        write_private(&dir.join(PEER_CA), authority.certificate())?;
        Self::load(dir)
    }

    fn load(dir: &Path) -> Result<Self, Error> {
        let certificate = CertificateDer::from(read(&dir.join(PEER_CA))?);
        let key = PrivateKey::from_pkcs8(&read(&dir.join(PEER_CA_KEY))?)?;
        let trust = TrustBundle::new([certificate.clone()])?;
        let authority = CertificateAuthority::new(certificate, &key)?;
        let own = dir.join(PEER_KEY);
        if !own.exists() {
            return Err(format!(
                "{} is missing: without its key this server cannot prove to the others who it \
                 is. Remove it from the control plane (vibernetes member remove) and join it \
                 anew with an empty data directory",
                own.display()
            )
            .into());
        }
        let key = PrivateKey::from_pkcs8(&read(&own)?)?;
        Ok(Self {
            authority,
            trust,
            key,
        })
    }

    /// Makes this server's own key unless the directory holds one.
    fn own_key(dir: &Path) -> Result<PrivateKey, Error> {
        let path = dir.join(PEER_KEY);
        if path.exists() {
            return Ok(PrivateKey::from_pkcs8(&read(&path)?)?);
        }
        private_dir(&dir.join("peer"))?;
        let key = PrivateKey::generate(KeyType::DEFAULT)?;
        write_private(&path, key.pkcs8().secret_pkcs8_der())?;
        Ok(key)
    }

    /// The authority of a new cluster and this server's key; what the
    /// directory holds of them already is kept.
    fn found(dir: &Path, now: SystemTime) -> Result<Self, Error> {
        Self::own_key(dir)?;
        if dir.join(PEER_CA).exists() {
            return Self::load(dir);
        }
        Self::create(dir, now)
    }

    /// What the configuration says of this server's key.
    fn pin(&self) -> KeyPin {
        KeyPin(self.key.public_key().pin())
    }

    /// A fresh certificate for this server's key, to listen or to dial with.
    fn issue(
        &self,
        node: NodeId,
        usage: Usage,
        addresses: &[IpAddr],
        now: SystemTime,
    ) -> Result<Vec<CertificateDer<'static>>, Error> {
        let spec = LeafSpec {
            common_name: &tls::common_name(node),
            organization: Some(ORGANIZATION),
            usage,
            dns_names: &[],
            ip_addresses: addresses,
        };
        let validity = Validity {
            not_before: unix(now) - 300,
            not_after: unix(now) + CERTIFICATE_DAYS * 86_400,
        };
        let certificate = self
            .authority
            .issue(&spec, self.key.public_key(), validity)?;
        Ok(vec![certificate])
    }
}

/// What a join token says: the secret to prove, the authority to trust,
/// and the keys of the servers the secret may be shown to.
struct Token {
    secret: Vec<u8>,
    authority: Vec<u8>,
    members: Vec<KeyPin>,
}

impl Token {
    fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.trim().split('.').collect();
        let [TOKEN_PREFIX, secret, authority, members] = parts[..] else {
            return None;
        };
        let (secret, authority) = (unhex(secret)?, unhex(authority)?);
        let members = unhex(members)?;
        let count = members.len() / 48;
        if secret.len() != 32
            || members.len() % 48 != 0
            || !(1..=MAX_TOKEN_MEMBERS).contains(&count)
        {
            return None;
        }
        let (members, _) = members.as_chunks::<48>();
        Some(Self {
            secret,
            authority,
            members: members.iter().map(|pin| KeyPin(*pin)).collect(),
        })
    }

    fn text(&self) -> String {
        let members: Vec<u8> = self.members.iter().flat_map(|pin| pin.0).collect();
        format!(
            "{TOKEN_PREFIX}.{}.{}.{}\n",
            hex(&self.secret),
            hex(&self.authority),
            hex(&members)
        )
    }

    /// Where the servers keep that a token with this secret is good: under
    /// its digest, which says nothing of the secret.
    fn stored(secret: &[u8]) -> Bytes {
        let mut key = TOKENS.to_vec();
        key.extend_from_slice(hex(&v8s_crypto::digest::sha384(secret)).as_bytes());
        key.into()
    }

    /// Makes a token that lets one server in within the hour, through any
    /// of the servers that are members now, and returns its text. Only its
    /// digest is kept, in the replicated state; the text is nowhere else.
    async fn issue(node: &Node, store: &Store, dir: &Path) -> Result<String, Error> {
        let status = node.status().await.ok_or("consensus is shut down")?;
        let members: Vec<KeyPin> = status.membership.members.values().map(|m| m.key).collect();
        if members.len() > MAX_TOKEN_MEMBERS {
            return Err("the control plane has more servers than a join token names".into());
        }
        if is_reset(dir) {
            return Err(AFTER_RESET.into());
        }
        let now = unix(SystemTime::now());
        let kept = store
            .range(Range {
                prefix: JOINS,
                after: None,
                revision: None,
                limit: 0,
            })
            .map_err(|e| e.to_string())?;
        let mut ops = Vec::new();
        let mut waiting = 0;
        for item in kept.items {
            if !counts(&item.value.bytes, now) {
                ops.push(Op::Delete {
                    key: item.key,
                    last: None,
                    revision_at: None,
                    expect: Expect::Any,
                });
            } else if item.key.starts_with(TOKENS) {
                waiting += 1;
            }
        }
        if waiting >= MAX_TOKENS {
            return Err(format!(
                "{waiting} join tokens wait to be used; each is good for an hour from when it \
                 was made"
            )
            .into());
        }
        let token = Self {
            secret: v8s_crypto::random::bytes::<32>()?.to_vec(),
            authority: read(&dir.join(PEER_CA))?,
            members,
        };
        ops.push(Op::Put {
            key: Self::stored(&token.secret),
            value: end_from(now).to_string().into(),
            revision_at: None,
            expect: Expect::Absent,
            ttl: None,
        });
        store.commit(ops).await?;
        Ok(token.text())
    }
}

/// Why a server does not join, where trying again changes nothing.
#[derive(Debug, thiserror::Error)]
pub enum JoinFailure {
    /// The file with the token it has to show cannot be used.
    #[error("--join-token-file: {0}")]
    Token(Error),
    #[error("{seed} did not let this server in: {reason}")]
    Refused { seed: String, reason: String },
    #[error("--server-ca-file: {0}")]
    Authority(#[source] PkiError),
    /// Whoever answered has the join token and not the authority of the cluster.
    #[error(
        "{seed} answered for a cluster whose certificate authority is not the one of \
         --server-ca-file {}: nothing it sent was kept. It is another cluster that has the \
         same join token, or the authority was replaced and the file is an old one",
        file.display()
    )]
    OtherCluster { seed: String, file: PathBuf },
}

/// What a server that is no member shows to be let in.
enum Credential {
    Once(Token),
    Standing(Standing),
}

impl Credential {
    /// The token in the file at `path`, for the server of the data directory `dir`.
    fn load(path: &Path, dir: &Path) -> Result<Self, Error> {
        let text = secret_text(path)?;
        if text.trim_start().starts_with(standing::PREFIX) {
            return Standing::read(&text, path, dir).map(Self::Standing);
        }
        Token::parse(&text)
            .map(Self::Once)
            .ok_or_else(|| format!("{}: not a join token", path.display()).into())
    }

    /// Asks the member at `seed` to let the server `node` with the key of pin `key` in.
    async fn ask(&self, seed: &str, node: NodeId, key: KeyPin) -> Result<Vec<u8>, Error> {
        let mut server = node.to_le_bytes().to_vec();
        server.extend_from_slice(&key.0);
        let answer = match self {
            Self::Once(token) => {
                let trust = TrustBundle::new([CertificateDer::from(token.authority.clone())])?;
                let request = [&token.secret[..], &server].concat();
                tls::enroll(seed, &trust, &token.members, &request).await
            }
            Self::Standing(token) => tls::enroll_sharing(seed, token.secret(), &server).await,
        };
        let refused = |reason: String| {
            let seed = seed.to_owned();
            Error::from(JoinFailure::Refused { seed, reason })
        };
        answer.map_err(|error| match error.kind() {
            ErrorKind::PermissionDenied => refused(error.to_string()),
            // How a server answers one it does not let in: with nothing.
            ErrorKind::UnexpectedEof => refused(
                "it does not take the join token: it was used, is older than an hour, or is not \
                 of this control plane; its log says which"
                    .to_owned(),
            ),
            ErrorKind::InvalidData => refused(format!(
                "it does not belong to the control plane the join token names: {error}"
            )),
            _ => format!("cannot ask {seed} to let this server in: {error}").into(),
        })
    }
}

/// What every control-plane server shares, by file name under the data directory.
fn shared_files(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut files = Vec::new();
    for name in [SEALING_KEY, PEER_CA, PEER_CA_KEY] {
        files.push((name.to_owned(), read(&dir.join(name))?));
    }
    for entry in std::fs::read_dir(dir.join(PKI))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type()?.is_file() && !name.contains(".tmp") {
            files.push((format!("{PKI}/{name}"), read(&entry.path())?));
        }
    }
    Ok(files)
}

fn shared_name(name: &str) -> bool {
    let plain = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    match name.strip_prefix("pki/") {
        Some(file) => plain(file),
        None => [SEALING_KEY, PEER_CA, PEER_CA_KEY].contains(&name),
    }
}

fn encode_welcome(cluster: u64, members: &Membership, files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = cluster.to_le_bytes().to_vec();
    let members = members.to_bytes();
    out.extend(
        u32::try_from(members.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend(members);
    for (name, contents) in files {
        for part in [name.as_bytes(), contents] {
            out.extend(u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend(part);
        }
    }
    out
}

type Welcome = (u64, Membership, Vec<(String, Vec<u8>)>);

fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(head)
}

fn take_len(input: &mut &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(take(input, 4)?.try_into().ok()?) as usize)
}

fn decode_welcome(mut input: &[u8]) -> Option<Welcome> {
    let cluster = u64::from_le_bytes(take(&mut input, 8)?.try_into().ok()?);
    let len = take_len(&mut input)?;
    let members = Membership::from_bytes(take(&mut input, len)?)?;
    let mut files = Vec::new();
    while !input.is_empty() {
        let len = take_len(&mut input)?;
        let name = String::from_utf8(take(&mut input, len)?.to_vec()).ok()?;
        let len = take_len(&mut input)?;
        let contents = take(&mut input, len)?.to_vec();
        // The names become paths: only the ones this side would have sent.
        shared_name(&name).then_some(())?;
        files.push((name, contents));
    }
    Some((cluster, members, files))
}

/// A server that knows who it is and has its log, before anything else starts.
pub struct Prepared {
    log: Redb,
    identity: Identity,
    peers: Peers,
    /// Whether the cluster is still to be founded, on what the store holds.
    founds: bool,
    seed: Option<String>,
    /// The members a server that is still joining was told of.
    known: Option<Membership>,
}

/// Refuses to join with a directory that belongs to a control plane already:
/// joining puts the keys of the other one in the place of its own, and
/// without its own nothing it stored can be read.
fn vacant(dir: &Path) -> Result<(), Error> {
    // A join that ended half way left a key and has nothing stored under it.
    let key = dir.join(SEALING_KEY).exists() && !dir.join(JOINING).exists();
    if !key && !dir.join(STORE).exists() {
        return Ok(());
    }
    Err(format!(
        "{}: --join needs a data directory of its own, and this one holds the keys or the state of \
         a control plane that joining would destroy. Nothing was changed. Name an empty directory \
         with --data-dir, or move this one aside and keep it",
        dir.display()
    )
    .into())
}

/// Makes the data directory that of a member: has [`Member::start`] found a
/// cluster, or is let into one, or finds that it already is one. Run this
/// before anything reads the authorities or the sealing key from the
/// directory: a joining server receives them here.
pub async fn prepare(settings: &Settings, now: SystemTime) -> Result<Prepared, Error> {
    let dir = &settings.dir;
    if matches!(settings.mode, Mode::Join { .. }) && !is_member(dir) {
        // Before the log is there, which would make the directory a member's.
        vacant(dir)?;
    }
    let mut log = Redb::open(&dir.join(LOG))?;
    if let Some(identity) = log.identity()? {
        let set_back = std::fs::read_to_string(dir.join(SET_BACK));
        if set_back.is_ok_and(|id| id == format!("{:016x}", identity.node)) {
            // It would vote again until the leader tells it once more.
            return Err(RecoverError::SetBack.into());
        }
        let peers = Peers::load(dir)?;
        // A server that stopped before it was made a voter asks again;
        // asking is harmless once it is one.
        let seed = match &settings.mode {
            Mode::Join { seed, .. } => Some(seed.clone()),
            _ => std::fs::read_to_string(dir.join(JOINING)).ok(),
        };
        let known = std::fs::read(dir.join(KNOWN)).ok();
        let known = known.and_then(|known| Membership::from_bytes(&known));
        if let (Some(file), Mode::Init | Mode::Resume) = (&settings.standing_token, &settings.mode)
            && let Err(error) = Standing::load(file, dir)
        {
            if matches!(error.downcast_ref::<PkiError>(), Some(PkiError::Retired(_))) {
                return Err(JoinFailure::Token(error).into());
            }
            warn!(%error, "no server can join with a standing token (--join-token-file)");
        }
        return Ok(Prepared {
            log,
            identity,
            peers,
            founds: false,
            seed,
            known,
        });
    }
    match &settings.mode {
        Mode::Resume => Err(
            "this server never finished becoming a member of a replicated control plane: start \
             it again with --cluster-init, or with --join"
                .into(),
        ),
        Mode::Init => {
            if let Some(file) = &settings.standing_token {
                Standing::load(file, dir).map_err(JoinFailure::Token)?;
            }
            let identity = Identity {
                cluster: random_id()?,
                node: random_id()?,
            };
            let peers = Peers::found(dir, now)?;
            Ok(Prepared {
                log,
                identity,
                peers,
                founds: true,
                seed: None,
                known: None,
            })
        }
        Mode::Join {
            seed,
            token,
            authority,
        } => {
            vacant(dir)?;
            let credential = Credential::load(token, dir).map_err(JoinFailure::Token)?;
            let expected = authority
                .as_deref()
                .map(|file| supplied::read(file, now).map(|(authority, _)| (file, authority)))
                .transpose()
                .map_err(JoinFailure::Authority)?;
            // The server that checks the token vouches for this id and
            // this key to the others. The key is made here and stays here.
            let node = random_id()?;
            let own = KeyPin(Peers::own_key(dir)?.public_key().pin());
            let welcome = credential.ask(seed, node, own).await?;
            let (cluster, members, files) =
                decode_welcome(&welcome).ok_or("malformed answer to the join")?;
            let received = |name: &str| {
                let name = format!("{PKI}/{name}");
                let file = files.iter().find(|(file, _)| *file == name);
                file.map(|(_, contents)| contents.clone())
                    .unwrap_or_default()
            };
            if let Some((file, authority)) = &expected
                && !supplied::is_issuer(authority, &received, now)
            {
                let (seed, file) = (seed.clone(), file.to_path_buf());
                return Err(JoinFailure::OtherCluster { seed, file }.into());
            }
            private_dir(&dir.join("peer"))?;
            private_dir(&dir.join(PKI))?;
            write_private(&dir.join(JOINING), seed.as_bytes())?;
            for (name, contents) in &files {
                write_private(&dir.join(name), contents)?;
            }
            let peers = Peers::load(dir)?;
            let identity = Identity { cluster, node };
            write_private(&dir.join(KNOWN), &members.to_bytes())?;
            cluster::prepare_join(&mut log, identity)?;
            info!(cluster, node = identity.node, %seed, "let into the cluster");
            Ok(Prepared {
                log,
                identity,
                peers,
                founds: false,
                seed: Some(seed.clone()),
                known: Some(members),
            })
        }
    }
}

/// Makes the data directory that of the only member of a new cluster whose
/// state is the snapshot in `input`. The members the snapshot was taken
/// from are not part of it: they join anew, with empty directories and
/// new tokens. Those of the snapshot may have been used since, or ended.
pub async fn restore(
    settings: &Settings,
    input: &mut dyn Read,
    backend: Box<dyn Backend>,
    config: Config,
    now: SystemTime,
) -> Result<(), Error> {
    let dir = &settings.dir;
    let mut log = Redb::open(&dir.join(LOG))?;
    if log.identity()?.is_some() {
        return Err("this server is a member of a control plane already".into());
    }
    let identity = Identity {
        cluster: random_id()?,
        node: random_id()?,
    };
    let own = Peers::found(dir, now)?.pin();
    end_admissions_at_start(dir)?;
    let (sink, _proposals) = replica::sink();
    let store = Store::open(
        backend,
        Config {
            log: Some(sink),
            ..config
        },
    )?;
    let (mut machine, _) = replica::replica(store.clone(), dir);
    let address = settings.advertise.to_string();
    let state = Digest(v8s_crypto::random::bytes()?);
    let restored =
        cluster::restore(&mut log, &mut machine, input, state, identity, address, own).await;
    store.shutdown().await;
    restored?;
    info!(
        cluster = identity.cluster,
        node = identity.node,
        "restored as the first server of a new cluster"
    );
    Ok(())
}

/// Makes the data directory `dir`, a voting member's whose server is stopped,
/// that of the only member of a new cluster that goes on from what this
/// server holds: for when the majority of the servers is gone for good and
/// nothing can be agreed on any more. Returns what it found, and what it
/// did; without `confirmed` it changes nothing.
///
/// The other servers are no members of the new cluster and are refused by
/// it with all they hold: it has another id. They join anew from empty
/// data directories. Never to be run while a majority may still be
/// running somewhere: both would take writes.
pub fn reset(dir: &Path, confirmed: bool) -> Result<String, Error> {
    if !is_member(dir) {
        return Err("this data directory is not a member of a replicated control plane".into());
    }
    if std::os::unix::net::UnixStream::connect(dir.join(CONTROL)).is_ok() {
        return Err("the server on this data directory is running; stop it first".into());
    }
    let mut log = Redb::open(&dir.join(LOG))
        .map_err(|e| format!("cannot open the log; is the server still running? {e}"))?;
    let identity = log
        .identity()?
        .ok_or("this data directory never finished becoming a member")?;
    let recovered = log.load()?;
    if recovered.intent.is_some() {
        return Err(
            "this server was replacing its state with the leader's when it stopped and does \
             not hold a whole state; reset another server or restore a snapshot"
                .into(),
        );
    }
    let held = v8s_store::Redb::open(&dir.join(STORE))?.position()?;
    if recovered.state(held.index) != Some(Digest(held.state)) {
        return Err(RecoverError::OtherState {
            applied: held.index,
        }
        .into());
    }
    let members = recovered
        .memberships
        .last()
        .map_or(&recovered.floor.membership, |(_, members)| members);
    let own = members
        .members
        .get(&identity.node)
        .filter(|own| own.voter)
        .ok_or(
            "this server is not a voting member in its own log: it was removed, or had not caught \
         up when it stopped, and has no state to go on from; reset another server or restore \
         a snapshot",
        )?;
    let key = Peers::load(dir)?.pin();
    if key != own.key {
        return Err("peer/server.key is not the key this server is a member with".into());
    }
    let last = recovered.floor.index + recovered.entries.len() as u64;
    let term = recovered
        .entries
        .last()
        .map_or(recovered.floor.term, |(term, ..)| *term);
    let mut said = format!(
        "this server: {:016x} at {}\ncluster {:016x}, log up to entry {last} of term {term}\n",
        identity.node, own.address, identity.cluster
    );
    said.push_str("servers that stop being members:\n");
    for (id, member) in members
        .members
        .iter()
        .filter(|(id, _)| **id != identity.node)
    {
        said.push_str(&format!("  {id:016x} at {}\n", member.address));
    }
    said.push_str(&format!(
        "What is lost: every write the other servers acknowledged after entry {last}, which \
         this server never received.\nWhat becomes final without having been agreed on: the \
         entries at the end of this server's log that the majority had not confirmed yet; \
         their writes were not acknowledged to anybody, and take effect now.\n\
         The other servers must never be started again on their old data directories.\n"
    ));
    if !confirmed {
        said.push_str("Nothing was changed. Run again with --confirm to do it.\n");
        return Ok(said);
    }
    end_admissions_at_start(dir)?;
    let alone = cluster::force_new_cluster(&mut log, random_id()?, own.address.clone(), key)?;
    for stale in [JOINING, KNOWN, SET_BACK] {
        let _ = std::fs::remove_file(dir.join(stale));
    }
    said.push_str(&format!(
        "Done: this server is the only member of the new cluster {:016x}. Start it, then join \
         the other servers anew from empty data directories (vibernetes member token).\n",
        alone.cluster
    ));
    Ok(said)
}

/// What the enroller, which exists before they do, lets servers in with.
struct Admitting {
    net: Weak<Net<Tls>>,
    node: Node,
    store: Store,
}

type Admission = Arc<OnceLock<Admitting>>;

/// Says that a server asked to join and was not let in; once a second at
/// most, however many ask.
fn turned_away(why: &'static str) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = unix(SystemTime::now()).unsigned_abs();
    if LAST.swap(now, Ordering::Relaxed) != now {
        warn!(why, "a server asked to join and was not let in");
    }
}

fn admitted(node: NodeId) -> Bytes {
    let mut key = ADMITTED.to_vec();
    key.extend_from_slice(format!("{node:016x}").as_bytes());
    key.into()
}

/// Answers a server that asks to be let in with the secret of a join
/// token, the id it will have and the pin of its key. The token is spent by
/// that, in the same commit that records whom it let in: the next server
/// needs a new one. A request with a wrong secret costs one lookup.
async fn admit(dir: &Path, cluster: u64, admitting: &Admission, request: &[u8]) -> Option<Vec<u8>> {
    let (secret, rest) = request.split_at_checked(32)?;
    let (node, key) = rest.split_at_checked(8)?;
    let node = NodeId::from_le_bytes(node.try_into().ok()?);
    let key = KeyPin(key.try_into().ok()?);
    let admitting = admitting.get()?;
    let net = admitting.net.upgrade()?;
    let stored = Token::stored(secret);
    let now = unix(SystemTime::now());
    let Some(token) = admitting.store.get(&stored) else {
        turned_away("no such join token");
        return None;
    };
    if !counts(&token.bytes, now) {
        turned_away("the join token has ended, or says it lasts longer than any may");
        return None;
    }
    let members = admitting.node.status().await?.membership;
    if members.members.contains_key(&node) {
        turned_away("the id it chose is a member's");
        return None;
    }
    // What let the same server in earlier and has ended does not stand in its way.
    if let Some(ended) = admitting.store.get(&admitted(node))
        && !counts(&ended.bytes, now)
    {
        let forget = Op::Delete {
            key: admitted(node),
            last: None,
            revision_at: None,
            expect: Expect::ModRevision(ended.mod_revision),
        };
        admitting.store.commit(vec![forget]).await.ok()?;
    }
    let from = dir.to_owned();
    let Ok(Ok(files)) = tokio::task::spawn_blocking(move || shared_files(&from)).await else {
        warn!("cannot read what a joining server needs");
        return None;
    };
    let until = end_from(now);
    let spent = vec![
        Op::Delete {
            key: stored,
            last: None,
            revision_at: None,
            expect: Expect::ModRevision(token.mod_revision),
        },
        Op::Put {
            key: admitted(node),
            value: format!("{until} {}", hex(&key.0)).into(),
            revision_at: None,
            expect: Expect::Absent,
            ttl: None,
        },
    ];
    if let Err(error) = admitting.store.commit(spent).await {
        warn!(%error, "cannot spend the join token; nobody is let in");
        return None;
    }
    net.admit(node, key);
    Some(encode_welcome(cluster, &members, &files))
}

fn enroller(
    dir: PathBuf,
    cluster: u64,
    standing: Option<PathBuf>,
    admitting: Admission,
) -> Enroller {
    Arc::new(move |question: Question| {
        let (dir, standing, admitting) = (dir.clone(), standing.clone(), admitting.clone());
        Box::pin(async move {
            if is_reset(&dir) {
                turned_away(AFTER_RESET);
                return None;
            }
            if question.is_sharing() {
                let standing = standing.as_deref();
                return standing::admit(&dir, cluster, standing, &admitting, &question).await;
            }
            admit(&dir, cluster, &admitting, question.body()).await
        })
    })
}

/// Lets the servers in again that a token let in within the last hour and
/// that are not members yet: what this server knew of them before it
/// restarted, and what the other servers recorded.
fn readmit(net: &Net<Tls>, store: &Store) {
    let now = unix(SystemTime::now());
    let Ok(kept) = store.range(Range {
        prefix: ADMITTED,
        after: None,
        revision: None,
        limit: 0,
    }) else {
        return;
    };
    for item in kept.items {
        let value = &item.value.bytes;
        let node = item.key.strip_prefix(ADMITTED);
        let node = node.and_then(|node| std::str::from_utf8(node).ok());
        let node = node.and_then(|node| NodeId::from_str_radix(node, 16).ok());
        let key = value.split(|byte| *byte == b' ').nth(1);
        let key = key.and_then(|key| std::str::from_utf8(key).ok());
        let key = key.and_then(unhex).and_then(|key| key.try_into().ok());
        if let (Some(node), Some(key), true) = (node, key, counts(value, now)) {
            net.admit(node, KeyPin(key));
        }
    }
}

/// Whether the control plane still says that the server `node` with the key of pin `key`
/// was let in: a removal, seen by whichever server, ends that.
async fn is_admitted(store: &Store, node: NodeId, key: KeyPin) -> bool {
    if let Err(error) = store.linearize().await {
        warn!(node, %error, "cannot tell whether a server that joins is still let in");
        return false;
    }
    let record = store.get(&admitted(node));
    record.is_some_and(|record| {
        let pin = record.bytes.split(|byte| *byte == b' ').nth(1);
        pin == Some(hex(&key.0).as_bytes()) && counts(&record.bytes, unix(SystemTime::now()))
    })
}

const AFTER_RESET: &str = "the join tokens from before the reset or restore of this control plane \
                           are being ended; ask again in a moment";

/// Has the first start of a control plane on `dir`, whose state is about to become one of
/// an earlier time or of servers that are gone, end every token and admission in it before
/// it lets a server in.
fn end_admissions_at_start(dir: &Path) -> Result<(), Error> {
    let marker = dir.join(RESET);
    marker.parent().map_or(Ok(()), private_dir)?;
    Ok(write_private(&marker, b"")?)
}

/// Whether tokens from before a reset or a restore may still be in the state.
fn is_reset(dir: &Path) -> bool {
    dir.join(RESET).try_exists().unwrap_or(true)
}

/// Ends what [`end_admissions_at_start`] asked for.
async fn finish_reset(store: Store, dir: PathBuf) {
    loop {
        let ended = match end_admissions(&store).await {
            Ok(()) => std::fs::remove_file(dir.join(RESET)).map_err(Error::from),
            Err(error) => Err(error),
        };
        match ended {
            Ok(()) => return,
            Err(error) => {
                warn!(%error, "cannot end the join tokens from before the reset or restore yet");
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Takes back every word that lets a server which is no member yet ask to become one, and
/// every token that would let in another.
///
/// # Errors
/// The store does not take the writes.
pub async fn end_admissions(store: &Store) -> Result<(), Error> {
    erase(store, JOINS).await
}

/// [`end_admissions`] once a server is removed, also for writes of it that still wait on
/// the leader. No read waits for those, since they were not acknowledged; a write of our
/// own is committed after them.
async fn end_admissions_after_removal(store: &Store) -> Result<(), Error> {
    let marker = Op::Put {
        key: Bytes::from_static(REMOVED),
        value: Bytes::from_static(b"0"),
        revision_at: None,
        expect: Expect::Any,
        ttl: None,
    };
    store.commit(vec![marker]).await?;
    end_admissions(store).await
}

/// The members, one in a line.
async fn list(node: &Node) -> Result<String, String> {
    let status = node.status().await.ok_or("consensus is shut down")?;
    let mut out = String::new();
    for (id, member) in &status.membership.members {
        let role = match (status.leader == Some(*id), member.voter) {
            (true, _) => "leader",
            (false, true) => "voter",
            (false, false) => "learner",
        };
        let own = if *id == status.id {
            "  (this server)"
        } else {
            ""
        };
        let key = hex(&member.key.0[..8]);
        out.push_str(&format!(
            "{id:016x}  {role:7}  {}  key sha384:{key}…{own}\n",
            member.address
        ));
    }
    Ok(out)
}

fn not_removed(id: NodeId, silent: &[NodeId]) -> String {
    let silent: Vec<_> = silent.iter().map(|id| format!("{id:016x}")).collect();
    format!(
        "{id:016x} was not removed: without it too few servers answer to agree on anything. These \
         do not answer: {}. Bring them back, or remove them first if they are gone for good. As \
         the last way, when no majority is left, `vibernetes member reset` makes one server a \
         control plane of its own.",
        silent.join(", ")
    )
}

async fn answer(node: &Node, store: &Store, dir: &Path, request: &str) -> Result<String, String> {
    if request == "token" {
        let token = Token::issue(node, store, dir).await;
        return token.map_err(|error| error.to_string());
    }
    if request == "list" {
        return list(node).await;
    }
    let id = request
        .strip_prefix("remove ")
        .and_then(|id| u64::from_str_radix(id.trim(), 16).ok())
        .ok_or("unknown request")?;
    let asked = tokio::time::Instant::now();
    let patience = || REMOVE_PATIENCE.saturating_sub(asked.elapsed());
    // A removal that is refused leaves the join tokens good.
    if let Err(ChangeError::Rejected(Rejected::NoMajority { silent })) =
        cluster::may_remove(node, id, patience()).await
    {
        return Err(not_removed(id, &silent));
    }
    // Whoever has the removed server may have made tokens on it and had others let in: no
    // token made before this lets a server in, and no server, whatever it remembers, lets
    // one that was let in ask to be added.
    if let Err(error) = end_admissions(store).await {
        return Err(format!("the admissions could not be ended: {error}"));
    }
    match cluster::remove(node, id, patience()).await {
        // Once more: until now the removed server could write.
        Ok(()) => match end_admissions_after_removal(store).await {
            Ok(()) => Ok(format!("removed {id:016x}\n")),
            Err(error) => Err(format!(
                "removed {id:016x}, but the join tokens it may have made since are still good \
                 for up to an hour: {error}; run the same command again to end them"
            )),
        },
        // Removed before, by a command that could not end the tokens, or mistyped.
        Err(ChangeError::Rejected(Rejected::UnknownMember)) => {
            match end_admissions_after_removal(store).await {
                Ok(()) => Ok(format!(
                    "nothing removed: {id:016x} was no member. If it was not removed before, the \
                     id is mistyped. The join tokens made until now have ended. The members are:\n{}",
                    list(node).await?
                )),
                Err(error) => Err(format!(
                    "{id:016x} was no member, and the join tokens could not be ended: {error}; \
                     run the same command again to end them"
                )),
            }
        }
        Err(ChangeError::Rejected(Rejected::NoMajority { silent })) => Err(format!(
            "{} The join tokens made until now have ended.",
            not_removed(id, &silent)
        )),
        Err(ChangeError::NotLeader { .. }) => {
            Err("leadership is moving to another server; ask again".to_owned())
        }
        Err(error) => Err(error.to_string()),
    }
}

/// A socket under the data directory that takes orders for this server.
/// Its directory is the server's alone and so is the socket; who connects
/// is asked of the kernel all the same, and only the user the server runs
/// as and root are answered.
pub(crate) struct ControlSocket {
    listener: UnixListener,
    owner: u32,
}

impl ControlSocket {
    pub(crate) fn bind(path: &Path) -> Result<Self, Error> {
        let named = |e: std::io::Error| format!("{}: {e}", path.display());
        let parent = path.parent().ok_or("a control socket needs a directory")?;
        private_dir(parent)?;
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).map_err(named)?;
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)).map_err(named)?;
        let (socket, dir) = (
            std::fs::symlink_metadata(path).map_err(named)?,
            std::fs::symlink_metadata(parent).map_err(named)?,
        );
        // The socket was made by this process, so its owner is who this process is.
        let owner = socket.uid();
        if dir.uid() != owner || !dir.is_dir() || dir.mode() & 0o077 != 0 {
            return Err(format!(
                "{} must be a directory of the user the server runs as, closed to everybody else",
                parent.display()
            )
            .into());
        }
        if socket.mode() & 0o077 != 0 {
            return Err(format!("{} is open to others", path.display()).into());
        }
        Ok(Self { listener, owner })
    }

    /// Reads one request of the next connection and sends back what `answer` makes of it.
    pub(crate) async fn answer<F, Fut>(&self, limit: u64, answer: F)
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = Result<String, String>>,
    {
        let mut stream = self.accept().await;
        let exchange = async {
            let mut request = String::new();
            let mut limited = (&mut stream).take(limit);
            match limited.read_to_string(&mut request).await {
                Ok(_) => answer(request).await,
                Err(error) => Err(error.to_string()),
            }
        };
        let answer = match tokio::time::timeout(ANSWER_PATIENCE, exchange).await {
            Ok(Ok(answer)) => format!("ok: {answer}"),
            Ok(Err(error)) => format!("error: {error}\n"),
            Err(_) => format!("error: {NO_ANSWER}\n"),
        };
        // Whoever asked is gone or slow; the answer was theirs to wait for.
        let sent = stream.write_all(answer.as_bytes());
        let _ = tokio::time::timeout(Duration::from_secs(5), sent).await;
    }

    /// Sends `request` to the control socket at `path` and returns its answer.
    pub(crate) fn ask(path: &Path, request: &str) -> Result<String, Error> {
        let mut stream = std::os::unix::net::UnixStream::connect(path)
            .map_err(|e| format!("no server to ask at {}: {e}", path.display()))?;
        stream.write_all(request.as_bytes())?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        match (answer.strip_prefix("ok: "), answer.strip_prefix("error: ")) {
            (Some(answer), _) => Ok(answer.to_owned()),
            (_, Some(error)) => Err(error.trim().into()),
            _ if answer.is_empty() => Err(NO_ANSWER.into()),
            // From a server of an earlier version.
            _ => Ok(answer),
        }
    }

    /// The next connection from the server's own user or root.
    pub(crate) async fn accept(&self) -> tokio::net::UnixStream {
        loop {
            let Ok((stream, _)) = self.listener.accept().await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            match stream.peer_cred() {
                Ok(peer) if peer.uid() == 0 || peer.uid() == self.owner => return stream,
                Ok(peer) => warn!(uid = peer.uid(), "refused another user on a control socket"),
                Err(error) => warn!(%error, "cannot tell who is on a control socket; refused"),
            }
        }
    }
}

/// Answers [`ask`] on a socket that only the owner of the data directory reaches.
fn control(dir: &Path, node: Node, store: Store) -> Result<JoinHandle<()>, Error> {
    let socket = Arc::new(ControlSocket::bind(&dir.join(CONTROL))?);
    let dir = dir.to_owned();
    Ok(supervise::restartable("member-socket", move || {
        let (socket, node, store) = (socket.clone(), node.clone(), store.clone());
        let dir = dir.clone();
        async move {
            loop {
                let (node, store, dir) = (&node, &store, &dir);
                let answered =
                    |request: String| async move { answer(node, store, dir, request.trim()).await };
                socket.answer(CONTROL_REQUEST, answered).await;
            }
        }
    }))
}

/// Asks the member that runs on the data directory `dir` to `list` the
/// servers of the control plane or to `remove <id>` one of them for good,
/// and returns its answer for the operator to read.
pub fn ask(dir: &Path, request: &str) -> Result<String, Error> {
    ControlSocket::ask(&dir.join(CONTROL), request)
}

/// Ends the process when `ended` resolves, unless the member is stopping:
/// for what the member cannot go on without and cannot start again in
/// place. Whoever supervises the process starts it again, and recovery
/// from the log and the store decides what holds.
fn fatal<F>(name: &'static str, stopping: &Arc<AtomicBool>, ended: F) -> JoinHandle<()>
where
    F: std::future::Future + Send + 'static,
    F::Output: std::fmt::Display + Send,
{
    let stopping = stopping.clone();
    tokio::spawn(async move {
        let why = ended.await;
        if !stopping.load(Ordering::Acquire) {
            tracing::error!(task = name, %why, "the control plane's store cannot go on: exiting");
            std::process::exit(crate::panics::EXIT_CODE);
        }
    })
}

/// How a task that was to run for as long as the member does ended. The
/// task goes when this is dropped.
async fn end_of(task: JoinHandle<()>) -> &'static str {
    struct Abort(tokio::task::AbortHandle);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let abort = Abort(task.abort_handle());
    let ended = task.await;
    drop(abort);
    match ended {
        Ok(()) => "the task ended",
        Err(error) if error.is_panic() => "the task panicked",
        Err(_) => std::future::pending().await,
    }
}

/// A running member.
pub struct Member {
    pub store: Store,
    pub node: Node,
    /// Whether this server leads: where the control loops run.
    pub leading: watch::Receiver<bool>,
    /// Tells whether this server waits for a key before it goes on with the log.
    pub hold: replica::Hold,
    forward: Forward,
    net: Arc<Net<Tls>>,
    tasks: Vec<JoinHandle<()>>,
    stopping: Arc<AtomicBool>,
}

impl Member {
    /// Opens the store on `backend` as a replica and starts consensus.
    pub async fn start(
        prepared: Prepared,
        settings: &Settings,
        backend: Box<dyn Backend>,
        config: Config,
        now: SystemTime,
    ) -> Result<Self, Error> {
        let Prepared {
            mut log,
            identity,
            peers,
            founds,
            seed,
            known,
        } = prepared;
        let mut addresses = vec![settings.advertise.ip()];
        if !settings.listen.ip().is_unspecified() {
            addresses.push(settings.listen.ip());
        }
        let serving = peers.issue(identity.node, Usage::Server, &addresses, now)?;
        let dialling = peers.issue(identity.node, Usage::Client, &addresses, now)?;
        let valid = renewal::validity(serving.iter().chain(&dialling))?;
        let listener = v8s_proxy::listen(settings.listen).map_err(|e| {
            format!(
                "cannot listen for the other servers on {} (--cluster-port): {e}",
                settings.listen
            )
        })?;
        let admitting = Admission::default();
        let own = peers.pin();
        let channel = Tls::new(
            listener,
            (serving, &peers.key),
            (dialling, &peers.key),
            &peers.trust,
            Some(enroller(
                settings.dir.clone(),
                identity.cluster,
                settings.standing_token.clone(),
                admitting.clone(),
            )),
        )?;
        let certificates = channel.certificates();
        let advertise = settings.advertise.to_string();
        let net = Arc::new(Net::new(
            channel,
            identity,
            advertise.clone(),
            Limits::default(),
        ));
        if let Some(known) = &known {
            net.know(known);
        }

        let (sink, proposals) = replica::sink();
        let volatile = config.volatile.clone();
        let store = Store::open(
            backend,
            Config {
                log: Some(sink),
                ..config
            },
        )?;
        if founds {
            // The store first: a start that ends before the log is there does both again.
            let begin = replica::begin(&store, &volatile).await?;
            cluster::bootstrap(&mut log, identity, begin, advertise.clone(), own)?;
            info!(
                cluster = identity.cluster,
                node = identity.node,
                "created a cluster"
            );
        }
        let (mut machine, driver) = replica::replica(store.clone(), &settings.dir);
        let hold = machine.hold_for_keys();
        let options = Options::new(CoreConfig::new(identity.node, random_id()?));
        let node = Node::start(options, Box::new(log), machine, net.clone()).await?;
        let reset = is_reset(&settings.dir);
        if !reset {
            readmit(&net, &store);
        }
        let _ = admitting.set(Admitting {
            net: Arc::downgrade(&net),
            node: node.clone(),
            store: store.clone(),
        });
        net.provide_calls(forward::serve(store.clone()));
        let records = store.clone();
        net.provide_admissions(Arc::new(move |node, key| {
            let records = records.clone();
            Box::pin(async move { is_admitted(&records, node, key).await })
        }));
        let forward = forward::forward(store.clone(), node.clone(), net.clone());
        store.forward(forward.clone());
        store.barrier(forward::barrier(node.clone()));
        let stopping = Arc::new(AtomicBool::new(false));
        let driving = tokio::spawn(critical(
            "replica",
            replica::drive(driver, node.clone(), proposals),
        ));
        let (failing, stored) = (node.clone(), store.clone());
        let (set_back, own_id) = (settings.dir.join(SET_BACK), identity.node);
        let mut tasks = vec![
            control(&settings.dir, node.clone(), store.clone())?,
            // Without it the other servers do not reach this one.
            fatal(
                "consensus-listener",
                &stopping,
                end_of(net.listen(node.clone())),
            ),
            // Without it nothing this server's store originates is proposed.
            fatal("replica", &stopping, end_of(driving)),
            fatal("consensus", &stopping, async move {
                let failure = failing.failed().await;
                if failure.part == Part::SetBack
                    && let Err(error) =
                        write_private(&set_back, format!("{own_id:016x}").as_bytes())
                {
                    warn!(%error, "cannot keep this server from starting again");
                }
                failure
            }),
            fatal("store", &stopping, async move { stored.failed().await }),
        ];
        let (leader, held) = (node.clone(), hold.clone());
        tasks.push(supervise::restartable("hand-over", move || {
            replica::hand_over(leader.clone(), held.clone())
        }));
        if reset {
            let ending = finish_reset(store.clone(), settings.dir.clone());
            tasks.push(tokio::spawn(ending));
        }
        info!(address = %settings.listen, node = identity.node, "serving the other control-plane servers");

        // The certificates the servers show each other are this server's to renew; the
        // authority that issues them is in its data directory.
        let node_id = identity.node;
        let renewing = Arc::new((peers, addresses, certificates));
        tasks.push(supervise::restartable("peer-certificates", move || {
            let renewing = renewing.clone();
            async move {
                let (peers, addresses, certificates) = &*renewing;
                let what = "certificates for the other control-plane servers";
                renewal::run(what, valid, renewal::RETRY, |now| {
                    let serving = peers.issue(node_id, Usage::Server, addresses, now)?;
                    let dialling = peers.issue(node_id, Usage::Client, addresses, now)?;
                    let valid = renewal::validity(serving.iter().chain(&dialling))?;
                    // Over the same key: the one the configuration pins.
                    certificates.renew((serving, &peers.key), (dialling, &peers.key))?;
                    Ok(valid)
                })
                .await;
            }
        }));

        let (leads, leading) = watch::channel(false);
        let mut leadership = node.leadership();
        // Ends with the node at shutdown; a panic here would leave the control loops
        // running on a server that no longer leads.
        tasks.push(tokio::spawn(critical("leadership", async move {
            loop {
                let now = leadership.borrow_and_update().is_leader;
                if leads.send_replace(now) != now {
                    info!(leads = now, "leadership of the control plane changed");
                }
                if leadership.changed().await.is_err() {
                    break;
                }
            }
        })));
        if let Some(seed) = seed {
            let newcomer = Arc::new(Newcomer {
                dir: settings.dir.clone(),
                identity,
                key: own,
                advertise,
                seed,
                token: match &settings.mode {
                    Mode::Join { token, .. } => Some(token.clone()),
                    Mode::Init | Mode::Resume => settings.standing_token.clone(),
                },
                node: node.clone(),
                net: net.clone(),
            });
            tasks.push(supervise::restartable("join", move || {
                let newcomer = newcomer.clone();
                async move {
                    newcomer.become_voter().await;
                    std::future::pending::<()>().await;
                }
            }));
        }
        Ok(Self {
            store,
            node,
            leading,
            hold,
            forward,
            net,
            tasks,
            stopping,
        })
    }

    /// Waits until this server holds everything the control plane had
    /// agreed on when it asked: what it reads from then on is no older than
    /// its own start, and its writes have somewhere to go.
    pub async fn settled(&self) {
        loop {
            if let Ok(revision) = (self.forward)(Vec::new()).await {
                while self.store.revision() < revision {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                return;
            }
            if self.node.status().await.is_none() {
                return;
            }
            info!("waiting for the control plane to have a leader");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Lets another server lead before this one stops: the control plane takes
    /// writes again as soon as it does, and not only when it misses this one.
    pub async fn hand_over(&self) {
        if let Some(to) = self.node.hand_over(HAND_OVER).await {
            info!(to, "handed the lead of the control plane over");
        }
    }

    /// Stops consensus, also while it waits for a key, and with it the signal of leadership.
    pub async fn stop_consensus(&self) {
        self.stopping.store(true, Ordering::Release);
        // Consensus stops only when nothing is being applied any more.
        self.hold.end();
        self.node.shutdown().await;
    }

    /// Stops consensus, then the store.
    pub async fn shutdown(self) {
        self.stopping.store(true, Ordering::Release);
        self.net.channel().close();
        self.stop_consensus().await;
        for task in &self.tasks {
            task.abort();
        }
        self.store.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use v8s_store::Memory;

    use super::*;

    /// What `serve` makes of one request, as whoever asked is told.
    async fn asked<F>(name: &str, serve: impl FnOnce(ControlSocket) -> F) -> Result<String, String>
    where
        F: Future<Output = ()>,
    {
        let dir = std::env::temp_dir().join(format!("v8s-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("control/s.sock");
        std::fs::create_dir_all(&dir).unwrap();
        let socket = ControlSocket::bind(&path).unwrap();
        let (told, heard) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let answer = ControlSocket::ask(&path, "remove 2").map_err(|e| e.to_string());
            told.send(answer)
        });
        serve(socket).await;
        let answer = heard.await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        answer
    }

    #[tokio::test]
    async fn an_answer_that_never_comes_is_no_success() {
        let nothing = asked("nothing", |socket| async move {
            let answer = |_| async { Ok(String::new()) };
            socket.answer(64, answer).await;
        });
        assert_eq!(nothing.await, Ok(String::new()));
        let slow = asked("slow", |socket| async move {
            let never = |_| {
                // Not before the request is here: whoever asks is a thread of its own.
                tokio::time::pause();
                std::future::pending()
            };
            socket.answer(64, never).await;
        });
        assert_eq!(slow.await, Err(NO_ANSWER.to_owned()));
        let gone = asked("gone", |socket| async move {
            let mut stream = socket.accept().await;
            let mut request = String::new();
            stream.read_to_string(&mut request).await.unwrap();
        });
        assert_eq!(gone.await, Err(NO_ANSWER.to_owned()));
    }

    #[tokio::test]
    async fn what_waits_to_be_written_at_a_removal_is_ended_too() {
        let store = Store::open(Box::new(Memory::new()), Config::default()).unwrap();
        for round in 0..100 {
            let late = Op::Put {
                key: Token::stored(&[round]),
                value: end_from(unix(SystemTime::now())).to_string().into(),
                revision_at: None,
                expect: Expect::Any,
                ttl: None,
            };
            // The first is sent and not answered yet when the second begins.
            let (written, ended) = tokio::join!(
                biased;
                store.commit(vec![late]),
                end_admissions_after_removal(&store)
            );
            written.unwrap();
            ended.unwrap();
            let kept = store.range(Range::default()).unwrap().items;
            assert!(kept.is_empty(), "round {round}: {kept:?}");
        }
        store.shutdown().await;
    }

    #[test]
    fn a_join_token_survives_its_file_and_nothing_else_passes_for_one() {
        let token = Token {
            secret: vec![7; 32],
            authority: vec![1, 2, 255],
            members: vec![KeyPin([3; 48]), KeyPin([4; 48])],
        };
        let read = Token::parse(&token.text()).unwrap();
        assert_eq!(
            (read.secret, read.authority, read.members),
            (
                token.secret.clone(),
                token.authority.clone(),
                token.members.clone()
            )
        );
        let text = token.text();
        let unpinned = text.trim().rsplit_once('.').unwrap().0;
        for bad in [
            "",
            "v8s2",
            "v8s1.00.00.00",
            unpinned,
            &format!("{unpinned}."),
            &format!("{unpinned}.{}", "03".repeat(47)),
            &text.replace("07", "0g"),
            &format!("{}.00", text.trim()),
        ] {
            assert!(Token::parse(bad).is_none(), "{bad:?}");
        }
        let short = Token {
            secret: vec![7; 31],
            authority: token.authority.clone(),
            members: token.members.clone(),
        };
        assert!(Token::parse(&short.text()).is_none());
    }

    #[test]
    fn what_is_kept_of_a_token_is_not_its_secret() {
        let secret = [7; 32];
        let kept = Token::stored(&secret);
        assert!(kept.starts_with(TOKENS));
        assert_eq!(kept.len(), TOKENS.len() + 96);
        assert!(!kept.windows(4).any(|part| part == b"0707"));
        assert_ne!(kept, Token::stored(&[8; 32]));
        assert_eq!(expiry(b"1700000000"), 1_700_000_000);
        assert_eq!(expiry(b"1700000000 abcd"), 1_700_000_000);
        assert_eq!(expiry(b"soon"), 0);
    }

    #[test]
    fn no_record_of_a_join_counts_for_longer_than_an_hour() {
        let now = 1_700_000_000;
        let ends = |at: i64| counts(format!("{at} abcd").as_bytes(), now);
        assert!(ends(end_from(now)) && ends(now + 1) && ends(now + 3600));
        for at in [now + 3601, i64::MAX, now, now - 1, 0, i64::MIN] {
            assert!(!ends(at), "{at}");
        }
        assert!(!counts(b"soon", now));
    }

    #[test]
    fn a_welcome_names_only_shared_files() {
        let files = vec![
            ("sealing.key".to_owned(), vec![1; 32]),
            ("peer/ca.crt".to_owned(), vec![2; 500]),
            ("pki/ca.key".to_owned(), Vec::new()),
        ];
        let members = Membership::single(4, "192.0.2.1:6444".into(), KeyPin([5; 48]));
        let encoded = encode_welcome(9, &members, &files);
        assert_eq!(decode_welcome(&encoded), Some((9, members.clone(), files)));
        assert_eq!(decode_welcome(&encoded[..encoded.len() - 1]), None);
        for name in [
            "../etc/passwd",
            "pki/../x",
            "pki/a/b",
            "/abs",
            "pki/",
            "pki/.hidden",
            STORE,
            "peer/server.key",
        ] {
            let evil = encode_welcome(9, &members, &[(name.to_owned(), vec![0])]);
            assert_eq!(decode_welcome(&evil), None, "{name}");
        }
    }
}
