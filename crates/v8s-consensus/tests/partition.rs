//! Consensus as a server runs it, node driver and server-to-server protocol
//! together, on a network that is cut and healed under it.
//!
//! `V8S_NET_SEEDS` sets how many random schedules the last test runs.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::mpsc;
use v8s_consensus::core::Config;
use v8s_consensus::net::{Channel, Limits, Net, Peer};
use v8s_consensus::{
    Digest, Identity, Index, InstallError, KeyPin, MachineError, Membership, Memory, Node, NodeId,
    Options, ProposeError, SnapshotSink, SnapshotSource, StateMachine, Term, cluster,
};

type Incoming = mpsc::Sender<(Link, Peer)>;

/// Stands in for the network and for TLS, and can lose the path between
/// two servers.
#[derive(Default)]
struct Wire {
    ports: Mutex<BTreeMap<String, (NodeId, Incoming)>>,
    /// Pairs of servers with nothing getting through between them, smaller id first.
    cut: Mutex<BTreeSet<(NodeId, NodeId)>>,
}

impl Wire {
    fn port(self: &Arc<Self>, address: &str, certified: NodeId) -> Port {
        let (incoming, accepted) = mpsc::channel(16);
        self.ports
            .lock()
            .unwrap()
            .insert(address.to_owned(), (certified, incoming));
        Port {
            wire: self.clone(),
            certified,
            incoming: tokio::sync::Mutex::new(accepted),
        }
    }

    fn cut(&self, a: NodeId, b: NodeId) {
        self.cut.lock().unwrap().insert((a.min(b), a.max(b)));
    }

    fn isolate(&self, id: NodeId) {
        for other in (1..=3).filter(|other| *other != id) {
            self.cut(id, other);
        }
    }

    fn heal(&self) {
        self.cut.lock().unwrap().clear();
    }

    fn passes(&self, a: NodeId, b: NodeId) -> bool {
        !self.cut.lock().unwrap().contains(&(a.min(b), a.max(b)))
    }
}

/// One end of a connection. It breaks when the path between its ends is cut.
struct Link {
    stream: DuplexStream,
    wire: Arc<Wire>,
    ends: (NodeId, NodeId),
}

impl Link {
    fn check(&self) -> io::Result<()> {
        if self.wire.passes(self.ends.0, self.ends.1) {
            Ok(())
        } else {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }
}

impl AsyncRead for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(error) = self.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct Port {
    wire: Arc<Wire>,
    /// The node id in this server's certificate.
    certified: NodeId,
    incoming: tokio::sync::Mutex<mpsc::Receiver<(Link, Peer)>>,
}

impl Channel for Port {
    type Stream = Link;

    async fn dial(&self, address: &str) -> io::Result<(Link, Peer)> {
        let refused = || io::Error::from(io::ErrorKind::ConnectionRefused);
        let (node, incoming) = self
            .wire
            .ports
            .lock()
            .unwrap()
            .get(address)
            .cloned()
            .ok_or_else(refused)?;
        if !self.wire.passes(self.certified, node) {
            return Err(refused());
        }
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let link = |stream| Link {
            stream,
            wire: self.wire.clone(),
            ends: (self.certified, node),
        };
        let peer = Peer {
            node: self.certified,
            key: pin(self.certified),
        };
        incoming
            .send((link(theirs), peer))
            .await
            .map_err(|_| refused())?;
        let key = pin(node);
        Ok((link(ours), Peer { node, key }))
    }

    async fn accept(&self) -> io::Result<(Link, Peer)> {
        match self.incoming.lock().await.recv().await {
            Some(accepted) => Ok(accepted),
            None => std::future::pending().await,
        }
    }
}

/// Keeps every command in the order it was applied.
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

struct Server {
    node: Node,
    net: Arc<Net<Port>>,
    kv: Kv,
}

impl Server {
    /// Whether this server claims to lead, and the term it claims it for.
    fn leads(&self) -> Option<u64> {
        let leadership = self.node.leadership();
        let now = leadership.borrow();
        now.is_leader.then_some(now.term)
    }

    fn applied(&self) -> Vec<Bytes> {
        self.kv.0.lock().unwrap().clone()
    }
}

/// The key the server `id` has.
fn term(node: &Node) -> Term {
    node.leadership().borrow().term
}

fn pin(id: NodeId) -> KeyPin {
    KeyPin([id as u8; 48])
}

async fn server(wire: &Arc<Wire>, id: NodeId, first: bool) -> Server {
    let address = format!("s{id}:6444");
    let identity = Identity {
        cluster: 0xC0FFEE,
        node: id,
    };
    let mut log = Memory::default();
    if first {
        cluster::bootstrap(
            &mut log,
            identity,
            (0, Digest::default()),
            address.clone(),
            pin(id),
        )
        .unwrap();
    } else {
        cluster::prepare_join(&mut log, identity).unwrap();
    }
    let net = Arc::new(Net::new(
        wire.port(&address, id),
        identity,
        address,
        Limits::default(),
    ));
    if !first {
        net.know(&Membership::single(1, "s1:6444".into(), pin(1)));
    }
    let kv = Kv::default();
    let options = Options::new(Config::new(id, id));
    let node = Node::start(options, Box::new(log), kv.clone(), net.clone())
        .await
        .unwrap();
    std::mem::forget(net.listen(node.clone()));
    Server { node, net, kv }
}

/// Three voting servers with ids 1 to 3.
async fn form(wire: &Arc<Wire>) -> Vec<Server> {
    let first = server(wire, 1, true).await;
    let mut leadership = first.node.leadership();
    let led = leadership.wait_for(|l| l.is_leader).await.is_ok();
    assert!(led);
    let mut servers = vec![first];
    for id in 2..=3 {
        let joiner = server(wire, id, false).await;
        let address = format!("s{id}:6444");
        let seeds = ["s1:6444".to_owned()];
        servers[0].net.admit(id, pin(id));
        cluster::join(
            &*joiner.net,
            id,
            &address,
            pin(id),
            &seeds,
            Duration::from_secs(120),
        )
        .await
        .unwrap();
        servers.push(joiner);
    }
    servers
}

async fn within<T>(seconds: u64, what: &str, wait: impl Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(seconds), wait).await {
        Ok(done) => done,
        Err(_) => panic!("{what}: not within {seconds} s"),
    }
}

/// The first of `servers`, other than `except`, that claims to lead.
async fn leader(servers: &[Server], except: Option<usize>) -> usize {
    loop {
        for (at, server) in servers.iter().enumerate() {
            if Some(at) != except && server.leads().is_some() {
                return at;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Returns once every server vouches for its state: all hold what was agreed on.
async fn converged(servers: &[Server]) {
    for server in servers {
        loop {
            if server.node.read_barrier().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_leader_cut_off_from_the_majority_steps_down_and_vouches_for_nothing() {
    let wire = Arc::new(Wire::default());
    let servers = form(&wire).await;
    let old = within(30, "a leader", leader(&servers, None)).await;
    let before = Bytes::from_static(b"before");
    servers[old]
        .node
        .propose(term(&servers[old].node), before.clone())
        .await
        .unwrap();
    within(
        30,
        "all servers to hold the first write",
        converged(&servers),
    )
    .await;

    wire.isolate(old as NodeId + 1);
    // The two that still see each other elect one of them and go on.
    let new = within(30, "a leader in the majority", leader(&servers, Some(old))).await;
    let during = Bytes::from_static(b"during");
    within(30, "a write in the majority", async {
        while servers[new]
            .node
            .propose(term(&servers[new].node), during.clone())
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;

    // The one that is alone notices that nobody answers. It leads no more,
    // takes no write, and does not claim that what it holds is current.
    within(30, "the old leader to step down", async {
        while servers[old].leads().is_some() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let stale = Bytes::from_static(b"stale");
    let refused = servers[old]
        .node
        .propose(term(&servers[old].node), stale.clone())
        .await;
    assert!(matches!(
        refused,
        Err(ProposeError::NotLeader { .. } | ProposeError::Lost)
    ));
    let vouched = tokio::time::timeout(Duration::from_secs(30), servers[old].node.read_barrier());
    assert!(!matches!(vouched.await, Ok(Ok(_))));
    assert_eq!(servers[old].applied(), std::slice::from_ref(&before));

    wire.heal();
    within(
        120,
        "all servers to agree after the heal",
        converged(&servers),
    )
    .await;
    for server in &servers {
        assert_eq!(server.applied(), [before.clone(), during.clone()]);
    }
    // One of them leads, and the one that was alone takes part again.
    let now = within(30, "a leader after the heal", leader(&servers, None)).await;
    let after = Bytes::from_static(b"after");
    servers[now]
        .node
        .propose(term(&servers[now].node), after.clone())
        .await
        .unwrap();
    within(30, "the last write everywhere", converged(&servers)).await;
    assert_eq!(servers[old].applied(), [before, during, after]);
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// Cuts and heals at random while every server is offered writes, then
/// checks what the driver promised about each of them.
async fn schedule(seed: u64) {
    let wire = Arc::new(Wire::default());
    let servers = form(&wire).await;
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (mut acknowledged, mut refused) = (Vec::new(), Vec::new());
    let mut offered = 0;
    for round in 0..40 {
        wire.heal();
        match rng.below(4) {
            0 => {}
            1 => wire.isolate(1 + rng.below(3)),
            2 => {
                // One path is gone; both ends still reach the third server.
                let a = 1 + rng.below(3);
                wire.cut(a, a % 3 + 1);
            }
            _ => (1..=3).for_each(|id| wire.isolate(id)),
        }
        tokio::time::sleep(Duration::from_millis(200 + rng.below(8000))).await;

        let mut terms = BTreeSet::new();
        for server in &servers {
            if let Some(term) = server.leads() {
                assert!(
                    terms.insert(term),
                    "seed {seed} round {round}: two servers lead term {term}"
                );
            }
        }
        // Only a leader that reaches a majority may acknowledge; whoever
        // refuses promises that the write never happens.
        for server in &servers {
            offered += 1;
            let command = Bytes::from(format!("{seed}-{offered}"));
            let proposed = server.node.propose(term(&server.node), command.clone());
            match tokio::time::timeout(Duration::from_secs(20), proposed).await {
                Ok(Ok(_)) => acknowledged.push(command),
                Ok(Err(ProposeError::Unknown)) | Err(_) => {}
                Ok(Err(_)) => refused.push(command),
            }
        }
    }
    wire.heal();
    within(300, "all servers to agree in the end", converged(&servers)).await;

    let applied = servers[0].applied();
    for server in &servers[1..] {
        assert_eq!(server.applied(), applied, "seed {seed}: the logs differ");
    }
    let mut place = BTreeMap::new();
    for (at, command) in applied.iter().enumerate() {
        let twice = place.insert(command.clone(), at).is_some();
        assert!(!twice, "seed {seed}: {command:?} was applied twice");
    }
    let mut last = None;
    for command in &acknowledged {
        let at = place.get(command).copied();
        assert!(
            at.is_some(),
            "seed {seed}: acknowledged {command:?} is gone"
        );
        // Each was acknowledged before the next was offered.
        assert!(at > last, "seed {seed}: {command:?} is out of order");
        last = at;
    }
    for command in &refused {
        let happened = place.contains_key(command);
        assert!(!happened, "seed {seed}: refused {command:?} was applied");
    }
    assert!(
        !acknowledged.is_empty(),
        "seed {seed}: no write got through"
    );
    for server in &servers {
        server.node.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn cuts_at_random_never_fork_the_log_or_break_a_promise() {
    let seeds = std::env::var("V8S_NET_SEEDS")
        .ok()
        .and_then(|seeds| seeds.parse().ok())
        .unwrap_or(3);
    for seed in 1..=seeds {
        schedule(seed).await;
    }
}
