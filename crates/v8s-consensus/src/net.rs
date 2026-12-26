//! The server-to-server protocol over authenticated streams.
//!
//! Servers listen for each other on a port of their own (6444 by default)
//! rather than behind an ALPN on the API port: a firewall can close it to
//! everything but servers, the parser below is never offered to a client,
//! and the API's connection limits and this traffic cannot starve each
//! other. A [`Channel`] has no plaintext form: it hands out a stream only
//! together with the identity it verified.
//!
//! Every connection opens with a `Hello` in each direction. A stream
//! connection then carries protocol messages one way, from the server that
//! dialled; a request connection carries one question and its answer.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::core::{Change, Rejected};
use crate::entry::{KeyPin, Membership, NodeId};
use crate::message::Message;
use crate::node::Node;
use crate::storage::Identity;
use crate::transport::{Reply, Transport, TransportError};
use crate::vouch::Word;
use crate::wire::{Reader, WireError, Writer, crc32c};

pub const DEFAULT_PORT: u16 = 6444;

const MAGIC: u32 = 0x7238_7376;
const VERSION: u8 = 3;
const HELLO_BYTES: usize = 512;
const MAX_ADDRESS: usize = 255;

/// Who the other end proved to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub node: NodeId,
    /// The pin of the key the certificate is for.
    pub key: KeyPin,
}

/// Mutually authenticated connections between control-plane servers.
///
/// An implementation must hand out a stream only after the other end proved
/// possession of a certificate that (a) chains to the authority reserved for
/// control-plane servers, which is not the one node agents and API clients
/// are issued from, and (b) names the node id returned as [`Peer`], together
/// with the pin of the key that certificate is for. Holding a certificate
/// that the API server accepts must not be enough: an agent that could speak
/// this protocol could vote. Nor is a certificate of the right authority
/// enough: every server holds that authority's key, so what makes a peer the
/// member it names is the key the configuration pins for it.
pub trait Channel: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn dial(&self, address: &str) -> impl Future<Output = io::Result<(Self::Stream, Peer)>> + Send;

    /// An error concerns the one connection that failed, unless it carries
    /// [`Closed`]: then the channel accepts nothing any more.
    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, Peer)>> + Send;

    /// Tells the channel where the members of the control plane are, so
    /// that it can keep room for them when strangers crowd the listener.
    fn members(&self, _addresses: &[String]) {}
}

/// In the error of [`Channel::accept`]: the channel stopped accepting for good.
#[derive(Debug, thiserror::Error)]
#[error("the channel between the servers accepts no more connections")]
pub struct Closed;

#[derive(Clone, Debug)]
pub struct Limits {
    /// Largest frame accepted; must exceed the core's message limit.
    pub max_frame: usize,
    /// Messages waiting for one peer; more are dropped, and the protocol repeats them.
    pub queue: usize,
    pub handshake: Duration,
    /// A peer that takes no bytes for this long is disconnected.
    pub stall: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    /// Connections served at once for each member; more are refused.
    pub max_inbound: usize,
    /// Connections served at once for all who are not members, a quarter of
    /// them at most for each.
    pub max_strangers: usize,
    /// How long one request may take, answer included.
    pub request: Duration,
    /// Largest secret bundle handed to a joining server.
    pub max_bundle: usize,
    /// Largest question or answer of a call between servers.
    pub max_call: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_frame: (1 << 20) + (64 << 10),
            queue: 256,
            handshake: Duration::from_secs(5),
            stall: Duration::from_secs(10),
            backoff_min: Duration::from_millis(100),
            backoff_max: Duration::from_secs(5),
            max_inbound: 64,
            max_strangers: 16,
            request: Duration::from_secs(30),
            max_bundle: 1 << 20,
            max_call: 16 << 20,
        }
    }
}

/// Supplies what a new server needs besides the replicated state and may
/// never appear in the log, such as the keys values are sealed with. Opaque
/// here; `None` while this server has nothing to give.
pub type Bundle = Arc<dyn Fn() -> Option<Bytes> + Send + Sync>;

/// Answers what other servers ask of this one beyond consensus itself;
/// question and answer are opaque here.
pub type Calls = Arc<dyn Fn(Bytes) -> Pin<Box<dyn Future<Output = Bytes> + Send>> + Send + Sync>;

/// Says whether the word a token gave for a server, let in over the pin of its key, still
/// stands in the whole cluster.
pub type Admissions =
    Arc<dyn Fn(NodeId, KeyPin) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The question did not leave: nothing happened at the other server.
    #[error("not asked: {0}")]
    NotSent(TransportError),
    /// The question left and no answer came: what it caused is unknown.
    #[error("no answer: {0}")]
    Lost(TransportError),
}

#[derive(Clone, Default)]
struct Services {
    bundle: Option<Bundle>,
    calls: Option<Calls>,
    admissions: Option<Admissions>,
}

impl Services {
    async fn stands_by(&self, peer: Peer) -> bool {
        match &self.admissions {
            Some(admissions) => admissions(peer.node, peer.key).await,
            None => true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stream,
    Request,
    Bundle,
    Call,
    /// Asks a member whether a server is one too.
    Vouch,
}

/// How long a server let in with a token has to become a member.
pub const ADMISSION: Duration = Duration::from_secs(3600);
const MAX_ADMITTED: usize = 64;
/// Connections kept per server for calls, and how long one may sit unused
/// before it is no longer trusted to be open.
const IDLE_CALLS: usize = 4;
const IDLE_CALL: Duration = Duration::from_secs(5);

/// What a peer with a control-plane certificate may do here. The
/// certificate says who it claims to be; whether it is, and whether it
/// belongs, is decided by the configuration the cluster agreed on, which
/// pins each member's key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// A voter or learner of the configuration this server knows.
    Member,
    /// Let in with a token at this server, not a member yet.
    Admitted,
    /// Not in the configuration this server knows.
    Stranger,
    /// Taken out of the configuration this server knows.
    Removed,
    /// Names a member and proves another key than that member's.
    Impostor,
}

struct Shared<C: Channel> {
    channel: C,
    identity: Identity,
    /// Where other servers reach this one.
    address: String,
    limits: Limits,
    members: Mutex<BTreeMap<NodeId, KeyPin>>,
    removed: Mutex<BTreeSet<NodeId>>,
    /// Where the members are, to ask them about a server unknown here.
    addresses: Mutex<Vec<(NodeId, String)>>,
    admitted: Mutex<BTreeMap<NodeId, (tokio::time::Instant, KeyPin)>>,
    idle: Mutex<Idle<C::Stream>>,
}

/// The connections kept for the next call, by address, with when each was put back.
type Idle<S> = BTreeMap<String, Vec<(tokio::time::Instant, S)>>;

type Links = Arc<Mutex<BTreeMap<NodeId, Link>>>;

struct Link {
    address: String,
    queue: mpsc::Sender<Message>,
    task: JoinHandle<()>,
}

pub struct Net<C: Channel> {
    shared: Arc<Shared<C>>,
    links: Links,
    /// The stream each peer sends on; a new one replaces the old.
    inbound: Arc<Mutex<BTreeMap<NodeId, oneshot::Sender<()>>>>,
    services: Mutex<Services>,
}

fn pins(membership: &Membership) -> BTreeMap<NodeId, KeyPin> {
    let pins = membership.members.iter();
    pins.map(|(id, member)| (*id, member.key)).collect()
}

fn addresses(membership: &Membership) -> Vec<(NodeId, String)> {
    let addresses = membership.members.iter();
    addresses
        .map(|(id, member)| (*id, member.address.clone()))
        .collect()
}

fn unreachable(address: &str, source: io::Error) -> TransportError {
    TransportError::Unreachable {
        address: address.to_owned(),
        source,
    }
}

async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    stream.write_all(&len.to_le_bytes()).await?;
    stream.write_all(&crc32c(0, body).to_le_bytes()).await?;
    stream.write_all(body).await
}

#[derive(Debug, thiserror::Error)]
enum FrameError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Wire(#[from] WireError),
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S, max: usize) -> Result<Bytes, FrameError> {
    let mut header = [0; 8];
    stream.read_exact(&mut header).await?;
    let (len, sum) = header.split_at(4);
    let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
    if len > max {
        return Err(WireError::Invalid("frame length").into());
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    if sum != crc32c(0, &body).to_le_bytes() {
        return Err(WireError::Checksum.into());
    }
    Ok(body.into())
}

fn hello(kind: Kind, identity: Identity, address: &str) -> Vec<u8> {
    let mut w = Writer::default();
    w.u32(MAGIC);
    w.u8(VERSION);
    w.u8(match kind {
        Kind::Stream => 0,
        Kind::Request => 1,
        Kind::Bundle => 2,
        Kind::Call => 3,
        Kind::Vouch => 4,
    });
    w.u64(identity.cluster);
    w.u64(identity.node);
    w.bytes(address.as_bytes());
    w.0
}

fn read_hello(frame: Bytes) -> Result<(Kind, Identity, String), WireError> {
    let mut r = Reader(frame);
    if r.u32()? != MAGIC {
        return Err(WireError::Invalid("magic"));
    }
    if r.u8()? != VERSION {
        return Err(WireError::Invalid("protocol version"));
    }
    let kind = match r.u8()? {
        0 => Kind::Stream,
        1 => Kind::Request,
        2 => Kind::Bundle,
        3 => Kind::Call,
        4 => Kind::Vouch,
        _ => return Err(WireError::Invalid("connection kind")),
    };
    let identity = Identity {
        cluster: r.u64()?,
        node: r.u64()?,
    };
    // Whatever follows is from a version that says more about itself; the
    // length of the frame bounds it.
    let address = text(&mut r)?;
    if address.len() > MAX_ADDRESS {
        return Err(WireError::Invalid("address"));
    }
    Ok((kind, identity, address))
}

fn encode_change(change: &Change) -> Vec<u8> {
    let mut w = Writer::default();
    match change {
        Change::AddLearner { id, address, key } => {
            w.u8(0);
            w.u64(*id);
            w.bytes(address.as_bytes());
            w.array(&key.0);
        }
        Change::Promote { id } => {
            w.u8(1);
            w.u64(*id);
        }
        Change::Remove { id } => {
            w.u8(2);
            w.u64(*id);
        }
        Change::MayRemove { id } => {
            w.u8(3);
            w.u64(*id);
        }
    }
    w.0
}

fn text(r: &mut Reader) -> Result<String, WireError> {
    String::from_utf8(r.bytes()?.to_vec()).map_err(|_| WireError::Invalid("address"))
}

fn decode_change(frame: Bytes) -> Result<Change, WireError> {
    let mut r = Reader(frame);
    let change = match r.u8()? {
        0 => Change::AddLearner {
            id: r.u64()?,
            address: text(&mut r)?,
            key: KeyPin(r.array()?),
        },
        1 => Change::Promote { id: r.u64()? },
        2 => Change::Remove { id: r.u64()? },
        3 => Change::MayRemove { id: r.u64()? },
        _ => return Err(WireError::Invalid("change")),
    };
    r.end()?;
    Ok(change)
}

const REJECTED: [Rejected; 12] = [
    Rejected::Busy,
    Rejected::TooLarge,
    Rejected::Transferring,
    Rejected::Failed,
    Rejected::NotReady,
    Rejected::ChangeInProgress,
    Rejected::UnknownMember,
    Rejected::AlreadyMember,
    Rejected::NotCaughtUp,
    Rejected::IsLeader,
    Rejected::NotVoter,
    Rejected::Removed,
];

fn encode_reply(reply: &Reply) -> Vec<u8> {
    let mut w = Writer::default();
    match reply {
        Reply::Done => w.u8(0),
        Reply::NotLeader { leader } => {
            w.u8(1);
            let (id, address) = leader
                .as_ref()
                .map_or((0, ""), |(id, address)| (*id, address));
            w.u64(id);
            w.bytes(address.as_bytes());
        }
        Reply::Refused(Rejected::NotLeader { leader }) => {
            w.u8(1);
            w.u64(leader.unwrap_or(0));
            w.bytes(b"");
        }
        Reply::Refused(Rejected::NoMajority { silent }) => {
            w.u8(4);
            w.u8(u8::try_from(silent.len()).unwrap_or(u8::MAX));
            for id in silent.iter().take(usize::from(u8::MAX)) {
                w.u64(*id);
            }
        }
        Reply::Refused(rejected) => {
            w.u8(2);
            let code = REJECTED
                .iter()
                .position(|r| r == rejected)
                .unwrap_or(REJECTED.len());
            w.u8(u8::try_from(code).unwrap_or(u8::MAX));
        }
        Reply::Unknown => w.u8(3),
    }
    w.0
}

fn decode_reply(frame: Bytes) -> Result<Reply, WireError> {
    let mut r = Reader(frame);
    let reply = match r.u8()? {
        0 => Reply::Done,
        1 => {
            let (id, address) = (r.u64()?, text(&mut r)?);
            Reply::NotLeader {
                leader: (id != 0 && !address.is_empty()).then_some((id, address)),
            }
        }
        2 => {
            let code = usize::from(r.u8()?);
            Reply::Refused(
                REJECTED
                    .get(code)
                    .cloned()
                    .ok_or(WireError::Invalid("refusal"))?,
            )
        }
        3 => Reply::Unknown,
        4 => {
            let count = r.u8()?;
            let silent = (0..count).map(|_| r.u64()).collect::<Result<_, _>>()?;
            Reply::Refused(Rejected::NoMajority { silent })
        }
        _ => return Err(WireError::Invalid("reply")),
    };
    r.end()?;
    Ok(reply)
}

impl<C: Channel> Shared<C> {
    fn standing(&self, peer: Peer) -> Standing {
        let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        // Ids are never used again, so the key of an id never changes.
        if let Some(key) = members.get(&peer.node) {
            return if *key == peer.key {
                Standing::Member
            } else {
                Standing::Impostor
            };
        }
        drop(members);
        let removed = self.removed.lock().unwrap_or_else(PoisonError::into_inner);
        if removed.contains(&peer.node) {
            return Standing::Removed;
        }
        let admitted = self
            .admitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer.node)
            .is_some_and(|(since, key)| since.elapsed() < ADMISSION && *key == peer.key);
        if admitted {
            Standing::Admitted
        } else {
            Standing::Stranger
        }
    }

    /// Whether a member this server knows says that `peer` is a member
    /// too, with the key it proved. A server that was away while the
    /// configuration changed learns of the new one only from a leader it
    /// may never have heard of. That opens the stream of messages and
    /// nothing else, and makes nobody a member here.
    async fn vouched(&self, peer: Peer) -> bool {
        let addresses = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut question = peer.node.to_le_bytes().to_vec();
        question.extend_from_slice(&peer.key.0);
        for (id, address) in addresses.iter().filter(|(_, a)| *a != self.address) {
            let asked = async {
                let (mut stream, answerer) = self.greet(address, Kind::Vouch, Some(*id)).await?;
                if self.standing(answerer) != Standing::Member {
                    return Err(TransportError::Unauthorized(address.clone()));
                }
                self.ask(&mut stream, address, Some(&question), 1).await
            };
            let answer = tokio::time::timeout(self.limits.request, asked).await;
            let word = answer.ok().and_then(Result::ok);
            let word = word.and_then(|word| word.first().copied());
            let removed = self.standing(peer) == Standing::Removed;
            if Word::decode(word.unwrap_or_default()).opens(removed) {
                // Meanwhile the configuration may name it with another key.
                return self.standing(peer) != Standing::Impostor;
            }
        }
        false
    }

    /// An open connection for calls to the server at `address`, if one was
    /// used a moment ago.
    fn idle_call(&self, address: &str) -> Option<C::Stream> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let streams = idle.get_mut(address)?;
        while let Some((since, stream)) = streams.pop() {
            if since.elapsed() < IDLE_CALL {
                return Some(stream);
            }
        }
        None
    }

    fn keep_call(&self, address: &str, stream: C::Stream) {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let streams = idle.entry(address.to_owned()).or_default();
        streams.retain(|(since, _)| since.elapsed() < IDLE_CALL);
        if streams.len() < IDLE_CALLS {
            streams.push((tokio::time::Instant::now(), stream));
        }
    }

    fn link(self: &Arc<Self>, id: NodeId, address: String) -> Link {
        let (queue, messages) = mpsc::channel(self.limits.queue);
        let task = tokio::spawn(self.clone().outbound(id, address.clone(), messages));
        Link {
            address,
            queue,
            task,
        }
    }

    /// Dials and exchanges hellos, for a member: the server that answers
    /// must be one, by the key the configuration pins for it or by the word
    /// of a member this server knows. With `expect`, it must be that
    /// member: an address must never lead to another server's vote.
    async fn connect(
        &self,
        address: &str,
        kind: Kind,
        expect: Option<NodeId>,
    ) -> Result<C::Stream, TransportError> {
        let (stream, peer) = self.greet(address, kind, expect).await?;
        let member = match self.standing(peer) {
            Standing::Member => true,
            Standing::Impostor => false,
            Standing::Admitted | Standing::Stranger | Standing::Removed => {
                kind == Kind::Stream && self.vouched(peer).await
            }
        };
        if member {
            Ok(stream)
        } else {
            tracing::warn!(
                peer = peer.node,
                %address,
                "the server that answered is not the member its certificate names"
            );
            Err(TransportError::Unauthorized(address.to_owned()))
        }
    }

    /// Dials and exchanges hellos, and says whose certificate answered.
    async fn greet(
        &self,
        address: &str,
        kind: Kind,
        expect: Option<NodeId>,
    ) -> Result<(C::Stream, Peer), TransportError> {
        let handshake = async {
            let (mut stream, peer) = self
                .channel
                .dial(address)
                .await
                .map_err(|e| unreachable(address, e))?;
            if expect.is_some_and(|id| id != peer.node) {
                return Err(TransportError::Unauthorized(address.to_owned()));
            }
            let sent = async {
                write_frame(&mut stream, &hello(kind, self.identity, &self.address)).await?;
                stream.flush().await
            };
            sent.await.map_err(|e| unreachable(address, e))?;
            let (_, theirs, _) = match read_frame(&mut stream, HELLO_BYTES).await {
                Ok(frame) => read_hello(frame)?,
                Err(FrameError::Wire(e)) => return Err(e.into()),
                Err(FrameError::Io(e)) => return Err(unreachable(address, e)),
            };
            if theirs.cluster != self.identity.cluster || theirs.node != peer.node {
                return Err(TransportError::Unauthorized(address.to_owned()));
            }
            Ok((stream, peer))
        };
        tokio::time::timeout(self.limits.handshake, handshake)
            .await
            .map_err(|_| TransportError::Timeout)?
    }

    async fn pump(&self, stream: C::Stream, queue: &mut mpsc::Receiver<Message>) -> io::Result<()> {
        let mut stream = BufWriter::with_capacity(64 << 10, stream);
        while let Some(message) = queue.recv().await {
            let mut next = Some(message);
            let batch = async {
                while let Some(message) = next.take() {
                    write_frame(&mut stream, &message.encode()).await?;
                    next = queue.try_recv().ok();
                }
                stream.flush().await
            };
            tokio::time::timeout(self.limits.stall, batch)
                .await
                .map_err(|_| io::ErrorKind::TimedOut)??;
        }
        Ok(())
    }

    async fn outbound(
        self: Arc<Self>,
        id: NodeId,
        address: String,
        mut queue: mpsc::Receiver<Message>,
    ) {
        let mut backoff = self.limits.backoff_min;
        loop {
            match self.connect(&address, Kind::Stream, Some(id)).await {
                Ok(stream) => {
                    backoff = self.limits.backoff_min;
                    match self.pump(stream, &mut queue).await {
                        Ok(()) => return,
                        Err(error) => {
                            tracing::debug!(peer = id, %address, %error, "connection lost");
                        }
                    }
                }
                Err(error) => tracing::debug!(peer = id, %address, %error, "cannot connect"),
            }
            // What waited for the lost connection is stale by the time a new one stands.
            while queue.try_recv().is_ok() {}
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(self.limits.backoff_max);
        }
    }

    async fn ask(
        &self,
        stream: &mut C::Stream,
        address: &str,
        question: Option<&[u8]>,
        max: usize,
    ) -> Result<Bytes, TransportError> {
        if let Some(question) = question {
            let sent = async {
                write_frame(stream, question).await?;
                stream.flush().await
            };
            sent.await.map_err(|e| unreachable(address, e))?;
        }
        match read_frame(stream, max).await {
            Ok(frame) => Ok(frame),
            Err(FrameError::Wire(e)) => Err(e.into()),
            Err(FrameError::Io(e)) => Err(unreachable(address, e)),
        }
    }

    async fn exchange(
        &self,
        address: &str,
        kind: Kind,
        expect: Option<NodeId>,
        question: Option<Vec<u8>>,
        max: usize,
    ) -> Result<Bytes, TransportError> {
        let exchange = async {
            let mut stream = self.connect(address, kind, expect).await?;
            self.ask(&mut stream, address, question.as_deref(), max)
                .await
        };
        tokio::time::timeout(self.limits.request, exchange)
            .await
            .map_err(|_| TransportError::Timeout)?
    }
}

impl<C: Channel> Net<C> {
    /// What the servers are reached over.
    pub fn channel(&self) -> &C {
        &self.shared.channel
    }

    /// `identity` is the one stored with this server's log; `address` is
    /// where the other servers reach this one.
    pub fn new(channel: C, identity: Identity, address: String, limits: Limits) -> Self {
        Self {
            shared: Arc::new(Shared {
                channel,
                identity,
                address,
                limits,
                members: Mutex::default(),
                removed: Mutex::default(),
                addresses: Mutex::default(),
                admitted: Mutex::default(),
                idle: Mutex::default(),
            }),
            links: Links::default(),
            inbound: Arc::default(),
            services: Mutex::default(),
        }
    }

    fn services(&self) -> std::sync::MutexGuard<'_, Services> {
        self.services.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets what [`Net::fetch_bundle`] on another server receives from this
    /// one. Takes effect with [`Net::listen`].
    pub fn provide_bundle(&self, bundle: Bundle) {
        self.services().bundle = Some(bundle);
    }

    /// Sets who answers [`Net::call`] from other servers. Takes effect with
    /// [`Net::listen`].
    pub fn provide_calls(&self, calls: Calls) {
        self.services().calls = Some(calls);
    }

    /// Sets who is asked, each time a server that [`Net::admit`] let in wants something,
    /// whether it still may. Takes effect with [`Net::listen`].
    pub fn provide_admissions(&self, admissions: Admissions) {
        self.services().admissions = Some(admissions);
    }

    /// Tells a server that has no configuration yet who the members are,
    /// as the server that let it in said: until its log says otherwise it
    /// speaks and listens to them and to whom they vouch for, nobody else.
    pub fn know(&self, membership: &Membership) {
        let shared = &self.shared;
        *shared
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = pins(membership);
        *shared
            .removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = membership.removed.clone();
        *shared
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = addresses(membership);
    }

    /// Lets the server `node`, which proved here that it holds a join
    /// token and named `key` as the pin of its key, ask to become a member
    /// with that key for the next hour, or until a member is removed. Without
    /// this, a certificate of the cluster's authority alone opens nothing to
    /// a server that is not in the configuration.
    pub fn admit(&self, node: NodeId, key: KeyPin) {
        let mut admitted = self
            .shared
            .admitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        admitted.retain(|_, (since, _)| since.elapsed() < ADMISSION);
        if admitted.len() < MAX_ADMITTED {
            admitted.insert(node, (tokio::time::Instant::now(), key));
        }
    }

    /// Asks the server `node` at `address` a question its [`Calls`] answer.
    /// Connections are kept and used again; when one that was kept fails,
    /// the question may or may not have arrived.
    pub async fn call(
        &self,
        address: &str,
        node: NodeId,
        question: Bytes,
    ) -> Result<Bytes, CallError> {
        let shared = &self.shared;
        let asked = async {
            // A new connection proves in its handshake that the server is
            // there. A kept one proves nothing, so its answer gets no more
            // time than a handshake would: a server that stopped is given
            // up as quickly either way.
            let (mut stream, patience) = match shared.idle_call(address) {
                Some(stream) => (stream, shared.limits.handshake),
                None => {
                    let stream = shared
                        .connect(address, Kind::Call, Some(node))
                        .await
                        .map_err(CallError::NotSent)?;
                    (stream, shared.limits.request)
                }
            };
            let lost = |e| CallError::Lost(unreachable(address, e));
            write_frame(&mut stream, &question).await.map_err(lost)?;
            stream.flush().await.map_err(lost)?;
            let answer = read_frame(&mut stream, shared.limits.max_call);
            match tokio::time::timeout(patience, answer).await {
                Ok(Ok(frame)) => {
                    shared.keep_call(address, stream);
                    Ok(frame)
                }
                Ok(Err(FrameError::Wire(e))) => Err(CallError::Lost(e.into())),
                Ok(Err(FrameError::Io(e))) => Err(lost(e)),
                Err(_) => Err(CallError::Lost(TransportError::Timeout)),
            }
        };
        tokio::time::timeout(shared.limits.request, asked)
            .await
            .unwrap_or(Err(CallError::Lost(TransportError::Timeout)))
    }

    /// Asks the server at `address` for its bundle; `None` if it has none.
    /// The answer is secret: it crosses only this authenticated channel, and
    /// nothing here logs or keeps it.
    pub async fn fetch_bundle(&self, address: &str) -> Result<Option<Bytes>, TransportError> {
        let max = self.shared.limits.max_bundle + 1;
        let mut frame = self
            .shared
            .exchange(address, Kind::Bundle, None, None, max)
            .await?;
        match frame.split_to(frame.len().min(1)).first() {
            Some(1) => Ok(Some(frame)),
            Some(0) if frame.is_empty() => Ok(None),
            _ => Err(WireError::Invalid("bundle").into()),
        }
    }

    /// Serves connections from other servers until the returned task is
    /// aborted. Run it once `node` is started. The task ends by itself only
    /// when the channel is [`Closed`]: this server then hears nobody, and
    /// whoever owns it must not go on as if it did.
    pub fn listen(&self, node: Node) -> JoinHandle<()> {
        let shared = self.shared.clone();
        let inbound = self.inbound.clone();
        let links = self.links.clone();
        let services = self.services().clone();
        let strangers = Arc::new(Semaphore::new(shared.limits.max_strangers));
        tokio::spawn(async move {
            let mut places = BTreeMap::<(NodeId, bool), Arc<Semaphore>>::new();
            loop {
                let (stream, peer) = match shared.channel.accept().await {
                    Ok(accepted) => accepted,
                    Err(error)
                        if error
                            .get_ref()
                            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Closed>) =>
                    {
                        tracing::error!(%error, "no longer listening for the other servers");
                        return;
                    }
                    Err(error) => {
                        tracing::debug!(%error, "connection not accepted");
                        tokio::time::sleep(shared.limits.backoff_min).await;
                        continue;
                    }
                };
                let member = shared.standing(peer) == Standing::Member;
                let most = if member {
                    shared.limits.max_inbound
                } else {
                    shared.limits.max_strangers / 4
                };
                // One without a connection is not kept.
                places.retain(|_, place| Arc::strong_count(place) > 1);
                let own = places
                    .entry((peer.node, member))
                    .or_insert_with(|| Arc::new(Semaphore::new(most)))
                    .clone()
                    .try_acquire_owned();
                let shared_too = (!member).then(|| strangers.clone().try_acquire_owned());
                let (Ok(slot), Ok(open)) = (own, shared_too.transpose()) else {
                    tracing::warn!(peer = peer.node, "too many connections; refused one");
                    continue;
                };
                let (shared, inbound, node, services) = (
                    shared.clone(),
                    inbound.clone(),
                    node.clone(),
                    services.clone(),
                );
                let links = links.clone();
                tokio::spawn(async move {
                    let served = serve(&shared, &inbound, &links, &node, services, stream, peer);
                    if let Err(error) = served.await {
                        tracing::debug!(peer = peer.node, %error, "connection ended");
                    }
                    drop((slot, open));
                });
            }
        })
    }
}

async fn serve<C: Channel>(
    shared: &Arc<Shared<C>>,
    inbound: &Mutex<BTreeMap<NodeId, oneshot::Sender<()>>>,
    links: &Mutex<BTreeMap<NodeId, Link>>,
    node: &Node,
    services: Services,
    mut stream: C::Stream,
    peer: Peer,
) -> Result<(), FrameError> {
    let limits = &shared.limits;
    let greeting = async {
        let (kind, theirs, address) = read_hello(read_frame(&mut stream, HELLO_BYTES).await?)?;
        // The certificate decides who speaks; a hello that says otherwise is refused.
        if theirs.cluster != shared.identity.cluster || theirs.node != peer.node {
            return Err(WireError::Invalid("identity").into());
        }
        write_frame(&mut stream, &hello(kind, shared.identity, &shared.address)).await?;
        stream.flush().await?;
        Ok::<_, FrameError>((kind, address))
    };
    let timed_out = |_| FrameError::Io(io::ErrorKind::TimedOut.into());
    let (kind, address) = tokio::time::timeout(limits.handshake, greeting)
        .await
        .map_err(timed_out)??;
    let standing = shared.standing(peer);
    let stranger = || FrameError::from(WireError::Invalid("not a member"));
    if standing == Standing::Impostor {
        tracing::warn!(
            peer = peer.node,
            "a certificate names a member and is for another key than that member's; refused"
        );
        return Err(stranger());
    }
    match kind {
        Kind::Stream => {
            let heard = match standing {
                Standing::Member => true,
                Standing::Impostor => false,
                Standing::Admitted | Standing::Stranger | Standing::Removed => {
                    tokio::time::timeout(limits.request, shared.vouched(peer))
                        .await
                        .map_err(timed_out)?
                }
            };
            if !heard {
                return Err(stranger());
            }
            // A server that is not a member yet knows no members: the leader
            // that speaks to it is answered where it says it listens. The
            // dial checks that the certificate there is this peer's again.
            {
                let mut links = links.lock().unwrap_or_else(PoisonError::into_inner);
                if !links.contains_key(&peer.node) && links.len() < limits.max_inbound {
                    links.insert(peer.node, shared.link(peer.node, address));
                }
            }
            let (replace, mut replaced) = oneshot::channel();
            inbound
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(peer.node, replace);
            loop {
                let frame = tokio::select! {
                    _ = &mut replaced => return Ok(()),
                    frame = read_frame(&mut stream, limits.max_frame) => frame?,
                };
                // Waits while the node is busy: the sender's window fills, not our memory.
                node.receive(peer.node, Message::decode(frame)?).await;
            }
        }
        Kind::Request => {
            if matches!(standing, Standing::Stranger | Standing::Removed) {
                return Err(stranger());
            }
            let answer = async {
                let change = decode_change(read_frame(&mut stream, limits.max_frame).await?)?;
                // The question may come long after the greeting, and its
                // sender may have been removed meanwhile.
                let standing = shared.standing(peer);
                let member = standing == Standing::Member;
                // A server that was let in may ask for itself, with the
                // key it proved, and nothing else.
                let own = match &change {
                    Change::AddLearner { id, key, .. } => *id == peer.node && *key == peer.key,
                    Change::Promote { id } => *id == peer.node,
                    Change::Remove { .. } | Change::MayRemove { .. } => false,
                };
                let allowed = member
                    || (own && standing == Standing::Admitted && services.stands_by(peer).await);
                if !allowed {
                    return Err(stranger());
                }
                let question = encode_change(&change);
                let mut reply = node.serve(change).await;
                if let (false, Reply::NotLeader { leader }) = (member, &reply) {
                    // Only this server knows that it let the asker in: it
                    // asks the leader in its place.
                    let asked = match leader {
                        Some((id, at)) => {
                            let max = HELLO_BYTES + 512;
                            shared
                                .exchange(at, Kind::Request, Some(*id), Some(question), max)
                                .await
                                .ok()
                        }
                        None => None,
                    };
                    reply = asked
                        .and_then(|frame| decode_reply(frame).ok())
                        .filter(|reply| !matches!(reply, Reply::NotLeader { .. }))
                        .unwrap_or(Reply::NotLeader { leader: None });
                }
                write_frame(&mut stream, &encode_reply(&reply)).await?;
                Ok::<_, FrameError>(stream.flush().await?)
            };
            tokio::time::timeout(limits.request, answer)
                .await
                .map_err(timed_out)?
        }
        Kind::Vouch => {
            if standing != Standing::Member {
                return Err(stranger());
            }
            let answer = async {
                let mut asked = Reader(read_frame(&mut stream, 56).await?);
                let asked = Peer {
                    node: asked.u64()?,
                    key: KeyPin(asked.array()?),
                };
                let confirmed = node.read_barrier().await.is_ok();
                let led = node.status().await.is_none_or(|status| !status.leaderless);
                let listed = shared.standing(asked) == Standing::Member;
                let word = Word::of(listed, confirmed, led);
                write_frame(&mut stream, &[word.encode()]).await?;
                Ok::<_, FrameError>(stream.flush().await?)
            };
            tokio::time::timeout(limits.handshake, answer)
                .await
                .map_err(timed_out)?
        }
        Kind::Bundle => {
            let allowed = match standing {
                Standing::Member => true,
                Standing::Admitted => {
                    tokio::time::timeout(limits.request, services.stands_by(peer))
                        .await
                        .map_err(timed_out)?
                }
                Standing::Stranger | Standing::Impostor | Standing::Removed => false,
            };
            if !allowed {
                return Err(stranger());
            }
            let secret = services
                .bundle
                .and_then(|bundle| bundle())
                .filter(|b| b.len() <= limits.max_bundle);
            let mut frame = vec![u8::from(secret.is_some())];
            frame.extend_from_slice(secret.as_deref().unwrap_or_default());
            let answer = async {
                write_frame(&mut stream, &frame).await?;
                Ok::<_, FrameError>(stream.flush().await?)
            };
            tokio::time::timeout(limits.stall, answer)
                .await
                .map_err(timed_out)?
        }
        Kind::Call => {
            let calls = services
                .calls
                .ok_or(WireError::Invalid("connection kind"))?;
            if standing != Standing::Member {
                return Err(stranger());
            }
            // The caller keeps the connection for its next questions.
            loop {
                let waiting = read_frame(&mut stream, limits.max_call);
                let Ok(question) = tokio::time::timeout(limits.request, waiting).await else {
                    return Ok(());
                };
                let question = question?;
                // Asked again each time: a server that was removed meanwhile is not answered.
                if shared.standing(peer) != Standing::Member {
                    return Err(stranger());
                }
                let answer = async {
                    write_frame(&mut stream, &calls(question).await).await?;
                    Ok::<_, FrameError>(stream.flush().await?)
                };
                tokio::time::timeout(limits.request, answer)
                    .await
                    .map_err(timed_out)??;
            }
        }
    }
}

impl<C: Channel> Transport for Net<C> {
    fn send(&self, to: NodeId, message: Message) {
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(link) = links.get_mut(&to) {
            // A link keeps nothing but its connection, and what it carries
            // is repeated when lost: one whose task ended is made anew.
            if link.task.is_finished() {
                tracing::error!(
                    peer = to,
                    "the task that sends to a server ended; started again"
                );
                *link = self.shared.link(to, link.address.clone());
            }
            // Full or closed: dropped, and the protocol repeats what matters.
            let _ = link.queue.try_send(message);
        }
    }

    fn set_members(&self, membership: &Membership) {
        if membership.members.is_empty() {
            // A server that is joining has no configuration of its own yet
            // and keeps to what it was told.
            return;
        }
        let pins = pins(membership);
        let addresses = addresses(membership);
        let places: Vec<String> = addresses.iter().map(|(_, at)| at.clone()).collect();
        self.shared.channel.members(&places);
        // What a removed server still sends is no longer read.
        self.inbound
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|id, _| pins.contains_key(id));
        self.shared
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|address, _| places.contains(address));
        *self
            .shared
            .removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = membership.removed.clone();
        *self
            .shared
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = addresses;
        let before = std::mem::replace(
            &mut *self
                .shared
                .members
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            pins.clone(),
        );
        // A token's word lets a server in once: it ends when the server is a
        // member. It ends for all when one is removed, which may have had the
        // tokens of the others.
        let removed = before.keys().any(|id| !pins.contains_key(id));
        self.shared
            .admitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|id, _| !removed && !pins.contains_key(id));
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        links.retain(|id, link| {
            let stays = membership
                .members
                .get(id)
                .is_some_and(|m| m.address == link.address);
            if !stays {
                link.task.abort();
            }
            stays
        });
        for (id, member) in &membership.members {
            if *id == self.shared.identity.node || links.contains_key(id) {
                continue;
            }
            links.insert(*id, self.shared.link(*id, member.address.clone()));
        }
    }

    async fn request(&self, address: &str, change: Change) -> Result<Reply, TransportError> {
        let question = Some(encode_change(&change));
        let frame = self
            .shared
            .exchange(address, Kind::Request, None, question, HELLO_BYTES + 512)
            .await?;
        Ok(decode_reply(frame)?)
    }
}

impl<C: Channel> Drop for Net<C> {
    fn drop(&mut self) {
        for link in self
            .links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            link.task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_replies_survive_the_wire() {
        let changes = [
            Change::AddLearner {
                id: 7,
                address: "s7:6444".into(),
                key: KeyPin([9; 48]),
            },
            Change::Promote { id: 7 },
            Change::Remove { id: u64::MAX },
            Change::MayRemove { id: 4 },
        ];
        for change in changes {
            assert_eq!(decode_change(encode_change(&change).into()), Ok(change));
        }
        let mut replies = vec![
            Reply::Done,
            Reply::Unknown,
            Reply::NotLeader { leader: None },
            Reply::NotLeader {
                leader: Some((3, "s3:6444".into())),
            },
        ];
        replies.extend(REJECTED.iter().cloned().map(Reply::Refused));
        for reply in replies {
            assert_eq!(decode_reply(encode_reply(&reply).into()), Ok(reply));
        }
        assert!(decode_change(Bytes::from_static(&[9])).is_err());
        assert!(decode_reply(Bytes::from_static(&[2, 200])).is_err());
    }
}
