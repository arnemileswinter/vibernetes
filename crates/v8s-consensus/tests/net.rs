//! The server-to-server protocol: who is let in, what a frame may be, and a
//! cluster that forms and grows over it.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use v8s_consensus::core::{Change, Config};
use v8s_consensus::net::{Channel, Limits, Net, Peer};
use v8s_consensus::{
    Digest, Identity, Index, InstallError, KeyPin, LogStore, MachineError, Membership, Memory,
    Node, NodeId, Options, Reply, SnapshotSink, SnapshotSource, StateMachine, Term, Transport,
    TransportError, cluster,
};

type Incoming = mpsc::Sender<(DuplexStream, Peer)>;

/// Stands in for the network and for TLS: a connection arrives together with
/// the identity the dialler's certificate proves.
#[derive(Default)]
struct Wire(Mutex<BTreeMap<String, (Peer, Incoming)>>);

fn term(node: &Node) -> Term {
    node.leadership().borrow().term
}

/// The key the server `id` was made with.
fn pin(id: NodeId) -> KeyPin {
    KeyPin([id as u8; 48])
}

struct Port {
    wire: Arc<Wire>,
    /// The node id in this server's certificate and the key it is for.
    certified: Peer,
    incoming: tokio::sync::Mutex<mpsc::Receiver<(DuplexStream, Peer)>>,
}

impl Wire {
    fn port(self: &Arc<Self>, address: &str, certified: NodeId) -> Port {
        self.port_over(address, certified, pin(certified))
    }

    /// A port whose certificate names `node` and is for the key `key`:
    /// whoever holds the authority's key can make itself one.
    fn port_over(self: &Arc<Self>, address: &str, node: NodeId, key: KeyPin) -> Port {
        let certified = Peer { node, key };
        let (incoming, accepted) = mpsc::channel(16);
        self.0
            .lock()
            .unwrap()
            .insert(address.to_owned(), (certified, incoming));
        Port {
            wire: self.clone(),
            certified,
            incoming: tokio::sync::Mutex::new(accepted),
        }
    }
}

impl Channel for Port {
    type Stream = DuplexStream;

    async fn dial(&self, address: &str) -> io::Result<(DuplexStream, Peer)> {
        let refused = || io::Error::from(io::ErrorKind::ConnectionRefused);
        let (peer, incoming) = self
            .wire
            .0
            .lock()
            .unwrap()
            .get(address)
            .cloned()
            .ok_or_else(refused)?;
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        incoming
            .send((theirs, self.certified))
            .await
            .map_err(|_| refused())?;
        Ok((ours, peer))
    }

    async fn accept(&self) -> io::Result<(DuplexStream, Peer)> {
        match self.incoming.lock().await.recv().await {
            Some(accepted) => Ok(accepted),
            None => std::future::pending().await,
        }
    }
}

#[derive(Clone, Default)]
struct Kv(Arc<Mutex<Vec<Bytes>>>, Arc<Mutex<Index>>);

/// The commands that were applied, a chunk each.
struct Image(Vec<Bytes>);

impl SnapshotSource for Image {
    fn size(&self) -> u64 {
        self.0.iter().map(|chunk| chunk.len() as u64).sum()
    }

    fn read(&mut self, _: usize) -> Result<Option<Bytes>, MachineError> {
        Ok((!self.0.is_empty()).then(|| self.0.remove(0)))
    }
}

impl SnapshotSink for Image {
    fn write(&mut self, chunk: Bytes) -> Result<(), MachineError> {
        self.0.extend((!chunk.is_empty()).then_some(chunk));
        Ok(())
    }
}

impl StateMachine for Kv {
    type Source = Image;
    type Sink = Image;

    async fn durable(&mut self) -> Result<(Index, Digest), MachineError> {
        Ok((0, Digest::default()))
    }

    async fn apply(
        &mut self,
        index: Index,
        _: Digest,
        command: Option<Bytes>,
    ) -> Result<(), MachineError> {
        self.0.lock().unwrap().extend(command);
        *self.1.lock().unwrap() = index;
        Ok(())
    }

    async fn sync(&mut self) -> Result<Index, MachineError> {
        Ok(0)
    }

    async fn snapshot(&mut self) -> Result<(Index, Image), MachineError> {
        let commands = self.0.lock().unwrap().clone();
        Ok((*self.1.lock().unwrap(), Image(commands)))
    }

    fn sink(&mut self) -> Result<Image, MachineError> {
        Ok(Image(Vec::new()))
    }

    async fn install(&mut self, index: Index, _: Digest, image: Image) -> Result<(), InstallError> {
        *self.0.lock().unwrap() = image.0;
        *self.1.lock().unwrap() = index;
        Ok(())
    }
}

const CLUSTER: u64 = 0xC0FFEE;

struct Server {
    node: Node,
    net: Arc<Net<Port>>,
    kv: Kv,
    /// Whether whom it let in is still let in.
    stands: Arc<AtomicBool>,
}

/// What a server that joins is told of the cluster: its first member.
fn founder() -> Membership {
    Membership::single(1, "s1:6444".into(), pin(1))
}

async fn server(wire: &Arc<Wire>, id: NodeId, first: bool) -> Server {
    let address = format!("s{id}:6444");
    server_at(wire, &address, id, pin(id), first).await
}

async fn server_at(
    wire: &Arc<Wire>,
    address: &str,
    id: NodeId,
    key: KeyPin,
    first: bool,
) -> Server {
    let address = address.to_owned();
    let identity = Identity {
        cluster: CLUSTER,
        node: id,
    };
    let mut log = Memory::default();
    if first {
        cluster::bootstrap(
            &mut log,
            identity,
            (0, Digest::default()),
            address.clone(),
            key,
        )
        .unwrap();
    } else {
        cluster::prepare_join(&mut log, identity).unwrap();
    }
    let identity = log.identity().unwrap().unwrap();
    let net = Arc::new(Net::new(
        wire.port_over(&address, id, key),
        identity,
        address.clone(),
        Limits::default(),
    ));
    if !first {
        net.know(&founder());
    }
    net.provide_bundle(Arc::new(move || {
        first.then(|| Bytes::from_static(b"sealing keys"))
    }));
    // Whoever may ask is answered, so that silence means refusal.
    net.provide_calls(Arc::new(|question| Box::pin(async move { question })));
    let stands = Arc::new(AtomicBool::new(true));
    let still = stands.clone();
    net.provide_admissions(Arc::new(move |_, _| {
        let stands = still.load(Ordering::Relaxed);
        Box::pin(async move { stands })
    }));
    let kv = Kv::default();
    let options = Options::new(Config::new(id, id));
    let node = Node::start(options, Box::new(log), kv.clone(), net.clone())
        .await
        .unwrap();
    std::mem::forget(net.listen(node.clone()));
    Server {
        node,
        net,
        kv,
        stands,
    }
}

const PROTOCOL: u8 = 3;
const STREAM: u8 = 0;
const REQUEST: u8 = 1;
const BUNDLE: u8 = 2;
const CALL: u8 = 3;

fn hello(version: u8, kind: u8, id: NodeId) -> Vec<u8> {
    let mut body = 0x7238_7376u32.to_le_bytes().to_vec();
    body.extend([version, kind]);
    body.extend(CLUSTER.to_le_bytes());
    body.extend(id.to_le_bytes());
    body.extend(0u32.to_le_bytes());
    body
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut crc = u32::MAX;
    for byte in body {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82F6_3B78 & (crc & 1).wrapping_neg());
        }
    }
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend((!crc).to_le_bytes());
    frame.extend(body);
    frame
}

/// What still comes until the other end closes.
async fn closed(mut stream: DuplexStream) -> Vec<u8> {
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut rest))
        .await
        .unwrap()
        .ok();
    rest
}

/// Dials `to` and is greeted.
async fn greeted(port: &Port, to: &str, kind: u8) -> DuplexStream {
    let (mut stream, _) = port.dial(to).await.unwrap();
    let hello = frame(&hello(PROTOCOL, kind, port.certified.node));
    stream.write_all(&hello).await.unwrap();
    let mut head = [0; 8];
    stream.read_exact(&mut head).await.unwrap();
    let len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let mut answer = vec![0; len as usize];
    stream.read_exact(&mut answer).await.unwrap();
    stream
}

/// Two members, the first of which leads.
async fn two(wire: &Arc<Wire>) -> [Server; 2] {
    let first = server(wire, 1, true).await;
    leader(&first.node).await;
    let second = server(wire, 2, false).await;
    first.net.admit(2, pin(2));
    let seed = ["s1:6444".into()];
    let patience = Duration::from_secs(120);
    cluster::join(&*second.net, 2, "s2:6444", pin(2), &seed, patience)
        .await
        .unwrap();
    [first, second]
}

/// Whether the other end has closed `stream` a while later.
async fn ended(stream: &mut DuplexStream) -> bool {
    let read = tokio::time::timeout(Duration::from_secs(8), stream.read_u8());
    matches!(read.await, Ok(Err(_)))
}

async fn leader(node: &Node) {
    let mut leadership = node.leadership();
    leadership.wait_for(|l| l.is_leader).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_cluster_forms_and_grows_over_the_protocol() {
    let wire = Arc::new(Wire::default());
    let first = server(&wire, 1, true).await;
    leader(&first.node).await;
    first
        .node
        .propose(term(&first.node), Bytes::from_static(b"before"))
        .await
        .unwrap();

    let mut servers = vec![first];
    for id in 2..=3 {
        let joiner = server(&wire, id, false).await;
        // A certificate alone opens nothing: without a token's word for it,
        // the new server gets no secrets and may not ask to be added.
        assert!(joiner.net.fetch_bundle("s1:6444").await.is_err());
        servers[0].net.admit(id, pin(id));
        servers[id as usize - 2].net.admit(id, pin(id));
        let bundle = joiner.net.fetch_bundle("s1:6444").await.unwrap();
        assert_eq!(bundle.as_deref(), Some(&b"sealing keys"[..]));
        // The server that let it in told it who the members are.
        joiner
            .net
            .know(&servers[0].node.status().await.unwrap().membership);
        // Any member will do as a seed: the last one joined is not the leader.
        let seed = format!("s{}:6444", id - 1);
        let address = format!("s{id}:6444");
        let patience = Duration::from_secs(120);
        cluster::join(&*joiner.net, id, &address, pin(id), &[seed], patience)
            .await
            .unwrap();
        servers.push(joiner);
    }
    assert_eq!(servers[1].net.fetch_bundle("s2:6444").await.unwrap(), None);

    servers[0]
        .node
        .propose(term(&servers[0].node), Bytes::from_static(b"after"))
        .await
        .unwrap();
    for server in &servers {
        server.node.read_barrier().await.unwrap();
        assert_eq!(*server.kv.0.lock().unwrap(), ["before", "after"]);
    }
    let status = servers[0].node.status().await.unwrap();
    assert_eq!(status.membership.voters().count(), 3);

    // The cluster survives its first member: the others elect among themselves.
    servers[0].node.shutdown().await;
    wire.0.lock().unwrap().remove("s1:6444");
    let (mut a, mut b) = (servers[1].node.leadership(), servers[2].node.leadership());
    tokio::select! {
        _ = a.wait_for(|l| l.is_leader) => servers[1].node.propose(term(&servers[1].node), Bytes::from_static(b"on")).await.unwrap(),
        _ = b.wait_for(|l| l.is_leader) => servers[2].node.propose(term(&servers[2].node), Bytes::from_static(b"on")).await.unwrap(),
    };
}

#[tokio::test(start_paused = true)]
async fn only_the_certified_member_of_this_cluster_is_heard() {
    let wire = Arc::new(Wire::default());
    let first = server(&wire, 1, true).await;
    leader(&first.node).await;
    let ask = Change::Promote { id: 5 };

    // A server of another cluster, with a perfectly good certificate.
    let stranger = Identity {
        cluster: CLUSTER + 1,
        node: 8,
    };
    let net = Net::new(
        wire.port("s8:6444", 8),
        stranger,
        "s8:6444".into(),
        Limits::default(),
    );
    let refused = net.request("s1:6444", ask.clone()).await;
    assert!(matches!(
        refused,
        Err(TransportError::Unreachable { .. } | TransportError::Unauthorized(_))
    ));
    assert!(
        net.fetch_bundle("s1:6444").await.is_err(),
        "no secrets for a stranger"
    );

    // Certified as 9, claiming to be 2.
    let liar = Identity {
        cluster: CLUSTER,
        node: 2,
    };
    let net = Net::new(
        wire.port("s9:6444", 9),
        liar,
        "s9:6444".into(),
        Limits::default(),
    );
    assert!(net.request("s1:6444", ask.clone()).await.is_err());
    assert!(net.fetch_bundle("s1:6444").await.is_err());

    // The same question from an honest server is answered.
    let honest = Identity {
        cluster: CLUSTER,
        node: 5,
    };
    let net = Net::new(
        wire.port("s5:6444", 5),
        honest,
        "s5:6444".into(),
        Limits::default(),
    );
    net.know(&founder());
    // Its certificate is good, but nobody let it in.
    assert!(net.request("s1:6444", ask.clone()).await.is_err());
    assert!(net.call("s1:6444", 1, Bytes::new()).await.is_err());
    // Let in over another key than the one it proves, it is still nobody.
    first.net.admit(5, pin(6));
    assert!(net.request("s1:6444", ask.clone()).await.is_err());
    first.net.admit(5, pin(5));
    let answer = net.request("s1:6444", ask.clone()).await.unwrap();
    assert!(matches!(answer, Reply::Refused(_)), "{answer:?}");
    // What this server remembers counts no longer than the cluster's word for it.
    first.stands.store(false, Ordering::Relaxed);
    assert!(net.request("s1:6444", ask.clone()).await.is_err());
    assert!(net.fetch_bundle("s1:6444").await.is_err());
    first.stands.store(true, Ordering::Relaxed);
    assert!(net.request("s1:6444", ask).await.is_ok());
    // Let in, it asks for itself and for nothing else.
    let other = Change::Remove { id: 1 };
    assert!(net.request("s1:6444", other).await.is_err());
    assert!(net.call("s1:6444", 1, Bytes::new()).await.is_err());

    // An address that leads to another server's certificate carries no protocol
    // traffic: member 2 is said to live where 5 answers.
    let impostor = server(&wire, 5, false).await;
    first
        .node
        .add_learner(2, "s5:6444".into(), pin(2))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(impostor.node.status().await.unwrap().commit, 0);
    assert!(impostor.kv.0.lock().unwrap().is_empty());
}

/// Every server holds the key of the authority that certifies servers, a
/// removed one included. A certificate it makes for a member's id is for a
/// key the configuration does not pin for that id.
#[tokio::test(start_paused = true)]
async fn a_members_id_over_another_key_is_nobody() {
    let wire = Arc::new(Wire::default());
    let first = server(&wire, 1, true).await;
    leader(&first.node).await;
    let second = server(&wire, 2, false).await;
    first.net.admit(2, pin(2));
    let patience = Duration::from_secs(120);
    cluster::join(
        &*second.net,
        2,
        "s2:6444",
        pin(2),
        &["s1:6444".into()],
        patience,
    )
    .await
    .unwrap();
    let members = first.node.status().await.unwrap().membership;
    assert_eq!(members.members[&2].key, pin(2));

    // It dials as member 2 and knows all a member knows.
    let forged = KeyPin([0xEE; 48]);
    let two = Identity {
        cluster: CLUSTER,
        node: 2,
    };
    let net = Net::new(
        wire.port_over("s9:6444", 2, forged),
        two,
        "s9:6444".into(),
        Limits::default(),
    );
    net.know(&members);
    for target in ["s1:6444", "s2:6444"] {
        let ask = Change::Remove { id: 1 };
        assert!(net.request(target, ask).await.is_err(), "{target}");
        assert!(net.fetch_bundle(target).await.is_err(), "{target}");
    }
    assert!(net.call("s1:6444", 1, Bytes::new()).await.is_err());
    // A token's word does not make it the member either.
    first.net.admit(2, forged);
    assert!(
        net.request("s1:6444", Change::Promote { id: 2 })
            .await
            .is_err()
    );
    assert_eq!(first.node.status().await.unwrap().membership, members);
    // The member itself is heard as before.
    let answer = second
        .net
        .request("s1:6444", Change::Promote { id: 2 })
        .await;
    assert!(answer.is_ok(), "{answer:?}");

    // The other way round: it answers where member 2 is said to be. The
    // leader dials it and tells it nothing.
    second.node.shutdown().await;
    let impostor = server_at(&wire, "s2:6444", 2, forged, false).await;
    impostor.net.know(&members);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(first.net.call("s2:6444", 2, Bytes::new()).await.is_err());
    assert_eq!(impostor.node.status().await.unwrap().commit, 0);
    assert!(impostor.kv.0.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_removed_member_is_nobody_with_the_key_it_had() {
    let wire = Arc::new(Wire::default());
    let first = server(&wire, 1, true).await;
    leader(&first.node).await;
    let second = server(&wire, 2, false).await;
    first.net.admit(2, pin(2));
    let patience = Duration::from_secs(120);
    cluster::join(
        &*second.net,
        2,
        "s2:6444",
        pin(2),
        &["s1:6444".into()],
        patience,
    )
    .await
    .unwrap();
    assert!(second.net.call("s1:6444", 1, Bytes::new()).await.is_ok());
    // Whoever had the second server may have had a third let in.
    let third = server(&wire, 3, false).await;
    first.net.admit(3, pin(3));
    assert!(third.net.fetch_bundle("s1:6444").await.is_ok());
    first.node.remove(2).await.unwrap();
    let members = first.node.status().await.unwrap().membership;
    assert!(!members.members.contains_key(&2));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(second.net.call("s1:6444", 1, Bytes::new()).await.is_err());
    let ask = Change::Promote { id: 2 };
    assert!(second.net.request("s1:6444", ask).await.is_err());
    assert!(second.net.fetch_bundle("s1:6444").await.is_err());
    assert!(third.net.fetch_bundle("s1:6444").await.is_err());
}

/// The question comes long after the greeting, and in between its sender was
/// removed.
#[tokio::test(start_paused = true)]
async fn a_removed_member_does_not_come_back_through_an_open_request() {
    let wire = Arc::new(Wire::default());
    let [first, _second] = two(&wire).await;
    let port = wire.port("s9:6444", 2);
    let mut question = vec![0];
    question.extend(2u64.to_le_bytes());
    question.extend(7u32.to_le_bytes());
    question.extend(b"s2:6444");
    question.extend(pin(2).0);
    let mut waiting = greeted(&port, "s1:6444", REQUEST).await;
    let mut asked = greeted(&port, "s1:6444", REQUEST).await;
    asked.write_all(&frame(&question)).await.unwrap();
    assert!(!closed(asked).await.is_empty(), "a member is answered");

    first.node.remove(2).await.unwrap();
    waiting.write_all(&frame(&question)).await.unwrap();
    assert!(closed(waiting).await.is_empty());
    let members = first.node.status().await.unwrap().membership.members;
    assert!(!members.contains_key(&2));
}

/// The word of a member lets a server unknown here speak, and do nothing
/// else. A member has one if the majority confirms it, or if there is nobody
/// to ask.
#[tokio::test(start_paused = true)]
async fn a_vouch_opens_the_stream_only() {
    let wire = Arc::new(Wire::default());
    let [first, second] = two(&wire).await;
    let third = server(&wire, 3, false).await;
    let fifth = server(&wire, 5, false).await;
    let port = wire.port("s9:6444", 5);
    for id in [3, 5] {
        let address = format!("s{id}:6444");
        first.node.add_learner(id, address, pin(id)).await.unwrap();
    }
    for new in [&third, &fifth] {
        let barrier = new.node.read_barrier().await;
        assert!(barrier.is_ok(), "{barrier:?}");
    }
    assert!(third.net.call("s5:6444", 5, Bytes::new()).await.is_ok());
    // As if it had been away while the fifth was added.
    let mut before = first.node.status().await.unwrap().membership;
    before.members.remove(&5);
    third.net.know(&before);

    let mut heard = greeted(&port, "s3:6444", STREAM).await;
    assert!(!ended(&mut heard).await);
    for kind in [REQUEST, BUNDLE, CALL] {
        let mut asking = greeted(&port, "s3:6444", kind).await;
        assert!(ended(&mut asking).await, "{kind}");
    }

    assert!(third.net.call("s5:6444", 5, Bytes::new()).await.is_err());
    let nobody = wire.port("s8:6444", 8);
    let mut unheard = greeted(&nobody, "s3:6444", STREAM).await;
    assert!(ended(&mut unheard).await, "no member has a word for it");

    // Nobody is left to confirm anything.
    second.node.shutdown().await;
    let mut unheard = greeted(&port, "s3:6444", STREAM).await;
    assert!(ended(&mut unheard).await, "there may be a leader elsewhere");
    let nobody = async {
        while !first.node.status().await.unwrap().leaderless {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let nobody = tokio::time::timeout(Duration::from_secs(300), nobody).await;
    nobody.expect("it goes on as if there were a leader");
    let mut heard = greeted(&port, "s3:6444", STREAM).await;
    assert!(!ended(&mut heard).await);
    let mut asking = greeted(&port, "s3:6444", REQUEST).await;
    assert!(ended(&mut asking).await);

    // Whoever holds the removal takes the word of the majority alone.
    before.removed.insert(5);
    third.net.know(&before);
    let mut unheard = greeted(&port, "s3:6444", STREAM).await;
    assert!(ended(&mut unheard).await);
}

#[tokio::test(start_paused = true)]
async fn whoever_takes_every_place_takes_only_its_own() {
    let wire = Arc::new(Wire::default());
    let [first, second] = two(&wire).await;
    let stranger = wire.port("s8:6444", 8);
    let member = wire.port("s9:6444", 2);
    let mut open = Vec::new();
    // Silence from somebody who is not a member, before the hello and after.
    for _ in 0..100 {
        open.push(stranger.dial("s1:6444").await.unwrap().0);
    }
    assert!(second.net.call("s1:6444", 1, Bytes::new()).await.is_ok());
    let another = wire.port("s7:6444", 7);
    let mut asking = greeted(&another, "s1:6444", REQUEST).await;
    assert!(ended(&mut asking).await);
    tokio::time::sleep(Duration::from_secs(6)).await;
    let mut asking = greeted(&stranger, "s1:6444", REQUEST).await;
    let waited = tokio::time::Instant::now();
    assert!(ended(&mut asking).await);
    assert!(waited.elapsed() < Duration::from_secs(1), "refused unread");

    // A member that does the same keeps nobody else out.
    for _ in 0..100 {
        open.push(member.dial("s1:6444").await.unwrap().0);
    }
    let third = server(&wire, 3, false).await;
    first.net.admit(3, pin(3));
    assert!(third.net.fetch_bundle("s1:6444").await.is_ok());
    drop(open);
}

#[tokio::test(start_paused = true)]
async fn frames_that_break_the_rules_end_the_connection() {
    let wire = Arc::new(Wire::default());
    let first = server(&wire, 1, true).await;
    leader(&first.node).await;
    let port = wire.port("s7:6444", 7);

    // Garbage instead of a hello.
    let (mut stream, _) = port.dial("s1:6444").await.unwrap();
    stream.write_all(&[0xFF; 64]).await.unwrap();
    assert!(closed(stream).await.is_empty());

    // A length beyond the limit is refused before anything is allocated for it.
    let (mut stream, _) = port.dial("s1:6444").await.unwrap();
    stream
        .write_all(&[0xFF, 0xFF, 0xFF, 0x7F, 0, 0, 0, 0])
        .await
        .unwrap();
    assert!(closed(stream).await.is_empty());

    // A hello whose checksum is wrong is not answered.
    let (mut stream, _) = port.dial("s1:6444").await.unwrap();
    let mut damaged = frame(&hello(PROTOCOL, STREAM, 7));
    damaged[4] ^= 1;
    stream.write_all(&damaged).await.unwrap();
    assert!(closed(stream).await.is_empty());

    // Nor is one of another version of the protocol.
    for version in [PROTOCOL - 1, PROTOCOL + 1] {
        let (mut stream, _) = port.dial("s1:6444").await.unwrap();
        let other = frame(&hello(version, STREAM, 7));
        stream.write_all(&other).await.unwrap();
        assert!(closed(stream).await.is_empty());
    }

    // Silence: the handshake has a deadline.
    let (stream, _) = port.dial("s1:6444").await.unwrap();
    assert!(closed(stream).await.is_empty());

    first
        .node
        .propose(term(&first.node), Bytes::from_static(b"still serving"))
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_greeting_may_say_more_than_this_version_knows() {
    let wire = Arc::new(Wire::default());
    let [_first, _second] = two(&wire).await;
    let port = wire.port("s9:6444", 2);
    for (more, heard) in [(0, true), (1, true), (400, true), (600, false)] {
        let (mut stream, _) = port.dial("s1:6444").await.unwrap();
        let mut greeting = hello(PROTOCOL, CALL, 2);
        greeting.extend(vec![0xEE; more]);
        stream.write_all(&frame(&greeting)).await.unwrap();
        assert_eq!(!closed(stream).await.is_empty(), heard, "{more} bytes more");
    }
}
