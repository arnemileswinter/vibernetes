//! The server-to-server protocol: who is let in, what a frame may be, and a
//! cluster that forms and grows over it.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use v8s_consensus::core::{Change, Config};
use v8s_consensus::net::{Channel, Limits, Net, Peer};
use v8s_consensus::{
    Identity, Index, LogStore, MachineError, Memory, Node, NodeId, Options, Reply, SnapshotSink,
    SnapshotSource, StateMachine, Transport, TransportError, cluster,
};

type Incoming = mpsc::Sender<(DuplexStream, Peer)>;

/// Stands in for the network and for TLS: a connection arrives together with
/// the identity the dialler's certificate proves.
#[derive(Default)]
struct Wire(Mutex<BTreeMap<String, (NodeId, Incoming)>>);

struct Port {
    wire: Arc<Wire>,
    /// The node id in this server's certificate.
    certified: NodeId,
    incoming: tokio::sync::Mutex<mpsc::Receiver<(DuplexStream, Peer)>>,
}

impl Wire {
    fn port(self: &Arc<Self>, address: &str, certified: NodeId) -> Port {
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
        let (node, incoming) = self
            .wire
            .0
            .lock()
            .unwrap()
            .get(address)
            .cloned()
            .ok_or_else(refused)?;
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        incoming
            .send((
                theirs,
                Peer {
                    node: self.certified,
                },
            ))
            .await
            .map_err(|_| refused())?;
        Ok((ours, Peer { node }))
    }

    async fn accept(&self) -> io::Result<(DuplexStream, Peer)> {
        match self.incoming.lock().await.recv().await {
            Some(accepted) => Ok(accepted),
            None => std::future::pending().await,
        }
    }
}

#[derive(Clone, Default)]
struct Kv(Arc<Mutex<Vec<Bytes>>>);

struct Image(Vec<Bytes>);

impl SnapshotSource for Image {
    fn read(&mut self, _: usize) -> Result<Option<Bytes>, MachineError> {
        Ok((!self.0.is_empty()).then(|| self.0.remove(0)))
    }
}

impl SnapshotSink for Image {
    fn write(&mut self, chunk: Bytes) -> Result<(), MachineError> {
        self.0.push(chunk);
        Ok(())
    }
}

impl StateMachine for Kv {
    type Source = Image;
    type Sink = Image;

    async fn durable(&mut self) -> Result<Index, MachineError> {
        Ok(0)
    }

    async fn apply(&mut self, _: Index, command: Option<Bytes>) -> Result<(), MachineError> {
        self.0.lock().unwrap().extend(command);
        Ok(())
    }

    async fn sync(&mut self) -> Result<Index, MachineError> {
        Ok(0)
    }

    async fn snapshot(&mut self) -> Result<(Index, Image), MachineError> {
        Err(MachineError::new("not in this test"))
    }

    fn sink(&mut self) -> Result<Image, MachineError> {
        Ok(Image(Vec::new()))
    }

    async fn install(&mut self, _: Index, _: Image) -> Result<(), MachineError> {
        Err(MachineError::new("not in this test"))
    }
}

const CLUSTER: u64 = 0xC0FFEE;

struct Server {
    node: Node,
    net: Arc<Net<Port>>,
    kv: Kv,
}

async fn server(wire: &Arc<Wire>, id: NodeId, first: bool) -> Server {
    let address = format!("s{id}:6444");
    let identity = Identity {
        cluster: CLUSTER,
        node: id,
    };
    let mut log = Memory::default();
    if first {
        cluster::bootstrap(&mut log, identity, address.clone()).unwrap();
    } else {
        cluster::prepare_join(&mut log, identity).unwrap();
    }
    let identity = log.identity().unwrap().unwrap();
    let net = Arc::new(Net::new(
        wire.port(&address, id),
        identity,
        address.clone(),
        Limits::default(),
    ));
    net.provide_bundle(Arc::new(move || {
        first.then(|| Bytes::from_static(b"sealing keys"))
    }));
    let kv = Kv::default();
    let options = Options::new(Config::new(id, id));
    let node = Node::start(options, Box::new(log), kv.clone(), net.clone())
        .await
        .unwrap();
    std::mem::forget(net.listen(node.clone()));
    Server { node, net, kv }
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
        .propose(Bytes::from_static(b"before"))
        .await
        .unwrap();

    let mut servers = vec![first];
    for id in 2..=3 {
        let joiner = server(&wire, id, false).await;
        // A certificate alone opens nothing: without a token's word for it,
        // the new server gets no secrets and may not ask to be added.
        assert!(joiner.net.fetch_bundle("s1:6444").await.is_err());
        servers[0].net.admit(id);
        servers[id as usize - 2].net.admit(id);
        let bundle = joiner.net.fetch_bundle("s1:6444").await.unwrap();
        assert_eq!(bundle.as_deref(), Some(&b"sealing keys"[..]));
        // Any member will do as a seed: the last one joined is not the leader.
        let seed = format!("s{}:6444", id - 1);
        let address = format!("s{id}:6444");
        let patience = Duration::from_secs(120);
        cluster::join(&*joiner.net, id, &address, &[seed], patience)
            .await
            .unwrap();
        servers.push(joiner);
    }
    assert_eq!(servers[1].net.fetch_bundle("s2:6444").await.unwrap(), None);

    servers[0]
        .node
        .propose(Bytes::from_static(b"after"))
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
        _ = a.wait_for(|l| l.is_leader) => servers[1].node.propose(Bytes::from_static(b"on")).await.unwrap(),
        _ = b.wait_for(|l| l.is_leader) => servers[2].node.propose(Bytes::from_static(b"on")).await.unwrap(),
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
    // Its certificate is good, but nobody let it in.
    assert!(net.request("s1:6444", ask.clone()).await.is_err());
    assert!(net.call("s1:6444", 1, Bytes::new()).await.is_err());
    first.net.admit(5);
    let answer = net.request("s1:6444", ask).await.unwrap();
    assert!(matches!(answer, Reply::Refused(_)), "{answer:?}");
    // Let in, it asks for itself and for nothing else.
    let other = Change::Remove { id: 1 };
    assert!(net.request("s1:6444", other).await.is_err());
    assert!(net.call("s1:6444", 1, Bytes::new()).await.is_err());

    // An address that leads to another server's certificate carries no protocol
    // traffic: member 2 is said to live where 5 answers.
    let impostor = server(&wire, 5, false).await;
    first.node.add_learner(2, "s5:6444".into()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(impostor.node.status().await.unwrap().commit, 0);
    assert!(impostor.kv.0.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn frames_that_break_the_rules_end_the_connection() {
    let wire = Arc::new(Wire::default());
    let first = server(&wire, 1, true).await;
    leader(&first.node).await;
    let port = wire.port("s7:6444", 7);
    let hello = |kind: u8| {
        let mut body = 0x7238_7376u32.to_le_bytes().to_vec();
        body.extend([1, kind]);
        body.extend(CLUSTER.to_le_bytes());
        body.extend(7u64.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body
    };
    let closed = |mut stream: DuplexStream| async move {
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut rest))
            .await
            .unwrap()
            .ok();
        rest
    };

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
    let mut frame = (hello(0).len() as u32).to_le_bytes().to_vec();
    frame.extend(0u32.to_le_bytes());
    frame.extend(hello(0));
    stream.write_all(&frame).await.unwrap();
    assert!(closed(stream).await.is_empty());

    // Silence: the handshake has a deadline.
    let (stream, _) = port.dial("s1:6444").await.unwrap();
    assert!(closed(stream).await.is_empty());

    first
        .node
        .propose(Bytes::from_static(b"still serving"))
        .await
        .unwrap();
}
