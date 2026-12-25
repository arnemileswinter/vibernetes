//! One server's membership in a replicated control plane: its identity and
//! log, the certificates it meets the other servers with, and how a new
//! server is let in.
//!
//! The first server creates an authority that signs nothing but
//! control-plane servers, and a join token: a secret together with that
//! authority's certificate. A new server needs nothing else. It trusts
//! exactly the authority in its token, proves the secret, and receives what
//! every control-plane server must share and the log must never carry: the
//! authorities with their keys and the key values are sealed with.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls_pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use v8s_apiserver::pki::write_private;
use v8s_consensus::core::Config as CoreConfig;
use v8s_consensus::net::{Limits, Net};
use v8s_consensus::tls::{self, Enroller, ORGANIZATION, Tls};
use v8s_consensus::{ChangeError, Identity, LogStore, Node, NodeId, Options, Redb, cluster};
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
use v8s_crypto::key::PrivateKey;
use v8s_store::{Backend, Config, Forward, Store};

use crate::panics::critical;
use crate::supervise;
use crate::{forward, replica};

type Error = Box<dyn std::error::Error + Send + Sync>;

const LOG: &str = "consensus.redb";
const PEER_CA: &str = "peer/ca.crt";
const PEER_CA_KEY: &str = "peer/ca.key";
const SEALING_KEY: &str = "sealing.key";
const PKI: &str = "pki";
pub const JOIN_TOKEN: &str = "join-token";
/// Holds the address asked to let this server in until it is a voter.
const JOINING: &str = "joining";
const TOKEN_PREFIX: &str = "v8s1";
const AUTHORITY_YEARS: i64 = 10;
const CERTIFICATE_DAYS: i64 = 365;
const CONTROL: &str = "control/members.sock";
const CONTROL_REQUEST: u64 = 64;
const JOIN_PATIENCE: Duration = Duration::from_secs(3600);
/// How long a join token lets a server in; it does so once.
const TOKEN_LIFE: Duration = Duration::from_secs(3600);

pub enum Mode {
    /// Start a new cluster with this server as its only member.
    Init,
    /// Join the cluster that the server at `seed` belongs to.
    Join { seed: String, token: PathBuf },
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
        Ok(Self { authority, trust })
    }

    /// The authority of a new cluster and the token to join it with; what
    /// the directory holds of them already is kept.
    fn found(dir: &Path, now: SystemTime) -> Result<Self, Error> {
        if dir.join(PEER_CA).exists() {
            return Self::load(dir);
        }
        let peers = Self::create(dir, now)?;
        Token::issue(dir)?;
        Ok(peers)
    }

    /// A fresh certificate for this server, to listen or to dial with.
    fn issue(
        &self,
        node: NodeId,
        usage: Usage,
        addresses: &[IpAddr],
        now: SystemTime,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKey), Error> {
        let key = PrivateKey::generate(KeyType::DEFAULT)?;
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
        let certificate = self.authority.issue(&spec, key.public_key(), validity)?;
        Ok((vec![certificate], key))
    }
}

/// What a join token says: the secret to prove, and the authority to trust.
struct Token {
    secret: Vec<u8>,
    authority: Vec<u8>,
}

impl Token {
    fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.trim().split('.').collect();
        let [TOKEN_PREFIX, secret, authority] = parts[..] else {
            return None;
        };
        let (secret, authority) = (unhex(secret)?, unhex(authority)?);
        (secret.len() == 32).then_some(Self { secret, authority })
    }

    fn text(&self) -> String {
        format!(
            "{TOKEN_PREFIX}.{}.{}\n",
            hex(&self.secret),
            hex(&self.authority)
        )
    }

    /// Writes a new token to the data directory, in place of any before
    /// it, and returns its text. It lets one server in, within the hour.
    fn issue(dir: &Path) -> Result<String, Error> {
        let token = Self {
            secret: v8s_crypto::random::bytes::<32>()?.to_vec(),
            authority: read(&dir.join(PEER_CA))?,
        };
        write_private(&dir.join(JOIN_TOKEN), token.text().as_bytes())?;
        Ok(token.text())
    }

    /// The token of the data directory, unless it is older than it may be.
    fn current(dir: &Path) -> Option<Self> {
        let path = dir.join(JOIN_TOKEN);
        let written = std::fs::metadata(&path)
            .and_then(|file| file.modified())
            .ok()?;
        if !written.elapsed().is_ok_and(|age| age < TOKEN_LIFE) {
            return None;
        }
        Self::load(&path).ok()
    }

    fn load(path: &Path) -> Result<Self, Error> {
        let text = String::from_utf8(read(path)?).ok();
        text.as_deref()
            .and_then(Self::parse)
            .ok_or_else(|| format!("{}: not a join token", path.display()).into())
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

fn encode_welcome(cluster: u64, files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = cluster.to_le_bytes().to_vec();
    for (name, contents) in files {
        for part in [name.as_bytes(), contents] {
            out.extend(u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend(part);
        }
    }
    out
}

type Welcome = (u64, Vec<(String, Vec<u8>)>);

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
    Some((cluster, files))
}

/// A server that knows who it is and has its log, before anything else starts.
pub struct Prepared {
    log: Redb,
    identity: Identity,
    peers: Peers,
    seed: Option<String>,
}

/// Makes the data directory that of a member: creates the cluster, or is let
/// into one, or finds that it already is one. Run this before anything reads
/// the authorities or the sealing key from the directory: a joining server
/// receives them here.
pub async fn prepare(settings: &Settings, now: SystemTime) -> Result<Prepared, Error> {
    let dir = &settings.dir;
    let mut log = Redb::open(&dir.join(LOG))?;
    if let Some(identity) = log.identity()? {
        let peers = Peers::load(dir)?;
        // A server that stopped before it was made a voter asks again;
        // asking is harmless once it is one.
        let seed = match &settings.mode {
            Mode::Join { seed, .. } => Some(seed.clone()),
            _ => std::fs::read_to_string(dir.join(JOINING)).ok(),
        };
        return Ok(Prepared {
            log,
            identity,
            peers,
            seed,
        });
    }
    match &settings.mode {
        Mode::Resume => Err("this server is not a member of a replicated control plane".into()),
        Mode::Init => {
            let identity = Identity {
                cluster: random_id()?,
                node: random_id()?,
            };
            let peers = Peers::found(dir, now)?;
            cluster::bootstrap(&mut log, identity, settings.advertise.to_string())?;
            info!(
                cluster = identity.cluster,
                node = identity.node,
                "created a cluster"
            );
            Ok(Prepared {
                log,
                identity,
                peers,
                seed: None,
            })
        }
        Mode::Join { seed, token } => {
            let token = Token::load(token)?;
            let trust = TrustBundle::new([CertificateDer::from(token.authority.clone())])?;
            // The server that checks the token vouches for this id to the others.
            let node = random_id()?;
            let mut request = token.secret.clone();
            request.extend_from_slice(&node.to_le_bytes());
            let welcome = tls::enroll(seed, &trust, &request)
                .await
                .map_err(|e| format!("{seed} did not let this server in: {e}"))?;
            let (cluster, files) =
                decode_welcome(&welcome).ok_or("malformed answer to the join")?;
            private_dir(&dir.join("peer"))?;
            private_dir(&dir.join(PKI))?;
            for (name, contents) in &files {
                write_private(&dir.join(name), contents)?;
            }
            let peers = Peers::load(dir)?;
            let identity = Identity { cluster, node };
            write_private(&dir.join(JOINING), seed.as_bytes())?;
            cluster::prepare_join(&mut log, identity)?;
            info!(cluster, node = identity.node, %seed, "let into the cluster");
            Ok(Prepared {
                log,
                identity,
                peers,
                seed: Some(seed.clone()),
            })
        }
    }
}

/// Makes the data directory that of the only member of a new cluster whose
/// state is the snapshot in `input`. The members the snapshot was taken
/// from are not part of it: they join anew, with empty directories.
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
    Peers::found(dir, now)?;
    let (sink, _proposals) = replica::sink();
    let store = Store::open(
        backend,
        Config {
            log: Some(sink),
            ..config
        },
    )?;
    let (mut machine, _) = replica::replica(store.clone());
    let address = settings.advertise.to_string();
    let restored = cluster::restore(&mut log, &mut machine, input, identity, address).await;
    store.shutdown().await;
    restored?;
    info!(
        cluster = identity.cluster,
        node = identity.node,
        "restored as the first server of a new cluster"
    );
    Ok(())
}

/// Where the enroller, which exists before the transport does, finds it.
type Admitting = Arc<OnceLock<Weak<Net<Tls>>>>;

/// Answers a server that asks to be let in with the secret of the join
/// token and the id it will have. The token is spent by that: the next
/// server needs a new one. The others hear of the id from this server only.
fn enroller(dir: PathBuf, cluster: u64, admitting: Admitting) -> Enroller {
    Arc::new(move |request: &[u8]| {
        let (secret, node) = request.split_at_checked(32)?;
        let node = NodeId::from_le_bytes(node.try_into().ok()?);
        let net = admitting.get().and_then(Weak::upgrade)?;
        let Some(token) = Token::current(&dir) else {
            warn!("a server asked to join, and there is no join token that is still good");
            return None;
        };
        if !v8s_crypto::ct::eq(secret, &token.secret) {
            warn!("a server asked to join with a wrong token");
            return None;
        }
        match shared_files(&dir) {
            Ok(files) => {
                if std::fs::remove_file(dir.join(JOIN_TOKEN)).is_err() {
                    warn!("cannot spend the join token; nobody is let in");
                    return None;
                }
                net.admit(node);
                Some(encode_welcome(cluster, &files))
            }
            Err(error) => {
                warn!(%error, "cannot read what a joining server needs");
                None
            }
        }
    })
}

async fn answer(node: &Node, dir: &Path, request: &str) -> Result<String, String> {
    if request == "token" {
        return Token::issue(dir)
            .map(|token| token + "\n")
            .map_err(|error| error.to_string());
    }
    if request == "list" {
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
            out.push_str(&format!("{id:016x}  {role:7}  {}{own}\n", member.address));
        }
        return Ok(out);
    }
    let id = request
        .strip_prefix("remove ")
        .and_then(|id| u64::from_str_radix(id.trim(), 16).ok())
        .ok_or("unknown request")?;
    match node.remove(id).await {
        Ok(()) => Ok(format!("removed {id:016x}\n")),
        Err(ChangeError::NotLeader { .. }) => {
            Err("leadership is moving to another server; ask again".to_owned())
        }
        Err(error) => Err(error.to_string()),
    }
}

/// Answers [`ask`] on a socket that only the owner of the data directory reaches.
fn control(dir: &Path, node: Node) -> Result<JoinHandle<()>, Error> {
    let path = dir.join(CONTROL);
    if let Some(parent) = path.parent() {
        private_dir(parent)?;
    }
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let dir = dir.to_owned();
    let listener = Arc::new(listener);
    Ok(supervise::restartable("member-socket", move || {
        let (listener, node, dir) = (listener.clone(), node.clone(), dir.clone());
        async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let exchange = async {
                    let mut request = String::new();
                    (&mut stream)
                        .take(CONTROL_REQUEST)
                        .read_to_string(&mut request)
                        .await?;
                    let answer = match answer(&node, &dir, request.trim()).await {
                        Ok(answer) => answer,
                        Err(error) => format!("error: {error}\n"),
                    };
                    stream.write_all(answer.as_bytes()).await
                };
                // Whoever asked is gone or slow; the answer was theirs to wait for.
                let _ = tokio::time::timeout(Duration::from_secs(60), exchange).await;
            }
        }
    }))
}

/// Asks the member that runs on the data directory `dir` to `list` the
/// servers of the control plane or to `remove <id>` one of them for good,
/// and returns its answer for the operator to read.
pub fn ask(dir: &Path, request: &str) -> Result<String, Error> {
    let path = dir.join(CONTROL);
    let mut stream = std::os::unix::net::UnixStream::connect(&path)
        .map_err(|e| format!("no member to ask at {}: {e}", path.display()))?;
    stream.write_all(request.as_bytes())?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    match answer.strip_prefix("error: ") {
        Some(error) => Err(error.trim().into()),
        None => Ok(answer),
    }
}

/// A running member.
pub struct Member {
    pub store: Store,
    pub node: Node,
    /// Whether this server leads: where the control loops run.
    pub leading: watch::Receiver<bool>,
    forward: Forward,
    tasks: Vec<JoinHandle<()>>,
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
            log,
            identity,
            peers,
            seed,
        } = prepared;
        let mut addresses = vec![settings.advertise.ip()];
        if !settings.listen.ip().is_unspecified() {
            addresses.push(settings.listen.ip());
        }
        let serving = peers.issue(identity.node, Usage::Server, &addresses, now)?;
        let dialling = peers.issue(identity.node, Usage::Client, &addresses, now)?;
        let listener = TcpListener::bind(settings.listen).await.map_err(|e| {
            format!(
                "cannot listen for the other servers on {} (--cluster-port): {e}",
                settings.listen
            )
        })?;
        let admitting = Admitting::default();
        let channel = Tls::new(
            listener,
            (serving.0, &serving.1),
            (dialling.0, &dialling.1),
            &peers.trust,
            Some(enroller(
                settings.dir.clone(),
                identity.cluster,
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
        let _ = admitting.set(Arc::downgrade(&net));

        let (sink, proposals) = replica::sink();
        let store = Store::open(
            backend,
            Config {
                log: Some(sink),
                ..config
            },
        )?;
        let (machine, driver) = replica::replica(store.clone());
        let options = Options::new(CoreConfig::new(identity.node, random_id()?));
        let node = Node::start(options, Box::new(log), machine, net.clone()).await?;
        net.provide_calls(forward::serve(store.clone()));
        let forward = forward::forward(store.clone(), node.clone(), net.clone());
        store.forward(forward.clone());
        store.barrier(forward::barrier(node.clone()));
        let mut tasks = vec![
            control(&settings.dir, node.clone())?,
            // Without it the other servers cannot reach this one, which then neither
            // follows nor leads.
            supervise::critical_handle("consensus-listener", net.listen(node.clone())),
            tokio::spawn(critical(
                "replica",
                replica::drive(driver, node.clone(), proposals),
            )),
        ];
        info!(address = %settings.listen, node = identity.node, "serving the other control-plane servers");

        // The certificates the servers show each other are this server's to renew; the
        // authority that issues them is in its data directory.
        let lifetime = Duration::from_secs(CERTIFICATE_DAYS.unsigned_abs() * 86_400);
        let node_id = identity.node;
        let renewing = Arc::new((peers, addresses, certificates));
        tasks.push(supervise::restartable("peer-certificates", move || {
            let renewing = renewing.clone();
            async move {
            let (peers, addresses, certificates) = &*renewing;
            let mut wait = lifetime.mul_f64(0.8);
            loop {
                tokio::time::sleep(wait).await;
                let now = SystemTime::now();
                let renewed = peers
                    .issue(node_id, Usage::Server, addresses, now)
                    .and_then(|serving| {
                        let dialling = peers.issue(node_id, Usage::Client, addresses, now)?;
                        certificates
                            .renew((serving.0, &serving.1), (dialling.0, &dialling.1))
                            .map_err(Error::from)
                    });
                wait = match renewed {
                    Ok(()) => {
                        info!("certificates for the other control-plane servers renewed");
                        lifetime.mul_f64(0.8)
                    }
                    Err(error) => {
                        warn!(%error, "renewing the certificates for the other control-plane servers failed");
                        Duration::from_secs(3600)
                    }
                };
            }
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
            let id = identity.node;
            let joining = settings.dir.join(JOINING);
            tasks.push(tokio::spawn(async move {
                match cluster::join(&*net, id, &advertise, &[seed], JOIN_PATIENCE).await {
                    Ok(()) => {
                        let _ = std::fs::remove_file(joining);
                        info!("joined the cluster as a voting member");
                    }
                    Err(error) => warn!(%error, "not a voting member yet; restart to try again"),
                }
            }));
        }
        Ok(Self {
            store,
            node,
            leading,
            forward,
            tasks,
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

    /// Stops consensus, then the store.
    pub async fn shutdown(self) {
        self.node.shutdown().await;
        for task in &self.tasks {
            task.abort();
        }
        self.store.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_join_token_survives_its_file_and_nothing_else_passes_for_one() {
        let token = Token {
            secret: vec![7; 32],
            authority: vec![1, 2, 255],
        };
        let read = Token::parse(&token.text()).unwrap();
        assert_eq!(
            (read.secret, read.authority),
            (token.secret.clone(), token.authority.clone())
        );
        let text = token.text();
        for bad in [
            "",
            "v8s1",
            "v8s2.00.00",
            &text.replace("07", "0g"),
            &format!("{}.00", text.trim()),
        ] {
            assert!(Token::parse(bad).is_none(), "{bad:?}");
        }
        let short = Token {
            secret: vec![7; 31],
            ..token
        };
        assert!(Token::parse(&short.text()).is_none());
    }

    #[test]
    fn a_welcome_names_only_shared_files() {
        let files = vec![
            ("sealing.key".to_owned(), vec![1; 32]),
            ("peer/ca.crt".to_owned(), vec![2; 500]),
            ("pki/ca.key".to_owned(), Vec::new()),
        ];
        let encoded = encode_welcome(9, &files);
        assert_eq!(decode_welcome(&encoded), Some((9, files)));
        assert_eq!(decode_welcome(&encoded[..encoded.len() - 1]), None);
        for name in [
            "../etc/passwd",
            "pki/../x",
            "pki/a/b",
            "/abs",
            "pki/",
            "pki/.hidden",
            "store.redb",
        ] {
            let evil = encode_welcome(9, &[(name.to_owned(), vec![0])]);
            assert_eq!(decode_welcome(&evil), None, "{name}");
        }
    }
}
