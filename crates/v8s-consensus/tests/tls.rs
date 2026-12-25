//! The production channel: who gets through a TLS handshake on the server
//! port, and a cluster formed over it.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use v8s_consensus::core::Config;
use v8s_consensus::net::{Channel, Limits, Net};
use v8s_consensus::tls::{ORGANIZATION, Tls, common_name};
use v8s_consensus::{
    Identity, Index, MachineError, Memory, Node, NodeId, Options, SnapshotSink, SnapshotSource,
    StateMachine, cluster,
};
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
use v8s_crypto::key::PrivateKey;

type Chain = (Vec<CertificateDer<'static>>, PrivateKey);

struct Authority {
    ca: CertificateAuthority,
    trust: TrustBundle,
}

fn validity() -> Validity {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    Validity {
        not_before: now - 60,
        not_after: now + 3600,
    }
}

impl Authority {
    fn new(name: &str) -> Self {
        let (ca, _) = CertificateAuthority::generate(KeyType::DEFAULT, name, validity()).unwrap();
        let trust = TrustBundle::new([ca.certificate().clone()]).unwrap();
        Self { ca, trust }
    }

    fn issue(&self, common_name: &str, organization: Option<&str>, usage: Usage) -> Chain {
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let spec = LeafSpec {
            common_name,
            organization,
            usage,
            dns_names: &[],
            ip_addresses: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };
        let certificate = self.ca.issue(&spec, key.public_key(), validity()).unwrap();
        (vec![certificate], key)
    }

    fn server(&self, node: NodeId) -> (Chain, Chain) {
        let name = common_name(node);
        (
            self.issue(&name, Some(ORGANIZATION), Usage::Server),
            self.issue(&name, Some(ORGANIZATION), Usage::Client),
        )
    }
}

async fn channel(serving: &Chain, dialling: &Chain, trust: &TrustBundle) -> (Tls, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let serving = (serving.0.clone(), &serving.1);
    let dialling = (dialling.0.clone(), &dialling.1);
    (
        Tls::new(listener, serving, dialling, trust, None).unwrap(),
        address,
    )
}

/// Whether the far end let the connection live: a refused one is closed.
async fn alive(mut stream: impl AsyncReadExt + AsyncWriteExt + Unpin) -> bool {
    let _ = stream.write_all(b"hello?").await;
    let _ = stream.flush().await;
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut byte)).await;
    !matches!(read, Ok(Ok(0) | Err(_)))
}

async fn nobody_arrives(tls: &Tls) {
    let arrival = tokio::time::timeout(Duration::from_millis(300), tls.accept()).await;
    assert!(arrival.is_err(), "a connection was accepted");
}

#[tokio::test]
async fn only_control_plane_servers_get_through() {
    let peers = Authority::new("control-plane peers");
    let (serving, dialling) = peers.server(1);
    let (one, one_address) = channel(&serving, &dialling, &peers.trust).await;
    let (serving, dialling) = peers.server(2);
    let (two, two_address) = channel(&serving, &dialling, &peers.trust).await;

    // Two servers: each learns the other's node id from its certificate.
    let (mut out, there) = one.dial(&two_address).await.unwrap();
    let (mut inward, here) = two.accept().await.unwrap();
    assert_eq!((there.node, here.node), (2, 1));
    out.write_all(b"ping").await.unwrap();
    out.flush().await.unwrap();
    let mut ping = [0; 4];
    inward.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"ping");

    // A node agent's certificate from the very same authority: valid, and not let in.
    let agent = peers.issue("system:node:worker-1", Some("system:nodes"), Usage::Client);
    let agent_serving = peers.issue("worker-1", Some("system:nodes"), Usage::Server);
    let (as_agent, agent_address) = channel(&agent_serving, &agent, &peers.trust).await;
    if let Ok((stream, _)) = as_agent.dial(&one_address).await {
        assert!(!alive(stream).await, "an agent spoke to a server");
    }
    nobody_arrives(&one).await;
    // Nor does a server speak to whatever answers with an agent's certificate.
    assert!(one.dial(&agent_address).await.is_err());

    // A certificate that claims everything, from an authority nobody trusts here.
    let strangers = Authority::new("somebody else");
    let (serving, dialling) = strangers.server(2);
    let (forged, forged_address) = channel(&serving, &dialling, &strangers.trust).await;
    assert!(forged.dial(&one_address).await.is_err());
    nobody_arrives(&one).await;
    assert!(one.dial(&forged_address).await.is_err());

    // No certificate at all.
    let config = v8s_crypto::tls::client_config(&peers.trust, None).unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(&one_address).await.unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    if let Ok(stream) = connector.connect(name, tcp).await {
        assert!(
            !alive(stream).await,
            "an anonymous client spoke to a server"
        );
    }
    nobody_arrives(&one).await;

    // Not TLS at all.
    let mut tcp = TcpStream::connect(&one_address).await.unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    nobody_arrives(&one).await;

    // And after all that the servers still reach each other.
    let (_, there) = two.dial(&one_address).await.unwrap();
    assert_eq!(there.node, 1);
    assert_eq!(one.accept().await.unwrap().1.node, 2);
}

#[derive(Clone, Default)]
struct Applied(Arc<Mutex<Vec<Bytes>>>);

struct Nothing;

impl SnapshotSource for Nothing {
    fn read(&mut self, _: usize) -> Result<Option<Bytes>, MachineError> {
        Ok(None)
    }
}

impl SnapshotSink for Nothing {
    fn write(&mut self, _: Bytes) -> Result<(), MachineError> {
        Ok(())
    }
}

impl StateMachine for Applied {
    type Source = Nothing;
    type Sink = Nothing;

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

    async fn snapshot(&mut self) -> Result<(Index, Nothing), MachineError> {
        Err(MachineError::new("not in this test"))
    }

    fn sink(&mut self) -> Result<Nothing, MachineError> {
        Ok(Nothing)
    }

    async fn install(&mut self, _: Index, _: Nothing) -> Result<(), MachineError> {
        Err(MachineError::new("not in this test"))
    }
}

async fn server(
    peers: &Authority,
    id: NodeId,
    first: bool,
) -> (Node, Arc<Net<Tls>>, Applied, String) {
    let (serving, dialling) = peers.server(id);
    let (tls, address) = channel(&serving, &dialling, &peers.trust).await;
    let identity = Identity {
        cluster: 77,
        node: id,
    };
    let mut log = Memory::default();
    if first {
        cluster::bootstrap(&mut log, identity, address.clone()).unwrap();
    } else {
        cluster::prepare_join(&mut log, identity).unwrap();
    }
    let net = Arc::new(Net::new(tls, identity, address.clone(), Limits::default()));
    let mut core = Config::new(id, id);
    core.heartbeat_ms = 30;
    core.election_min_ms = 200;
    core.election_max_ms = 400;
    let mut options = Options::new(core);
    options.tick = Duration::from_millis(10);
    let applied = Applied::default();
    let node = Node::start(options, Box::new(log), applied.clone(), net.clone())
        .await
        .unwrap();
    std::mem::forget(net.listen(node.clone()));
    (node, net, applied, address)
}

#[tokio::test]
async fn a_cluster_forms_over_tls() {
    let peers = Authority::new("control-plane peers");
    let (first, first_net, first_applied, first_address) = server(&peers, 1, true).await;
    first.leadership().wait_for(|l| l.is_leader).await.unwrap();
    first.propose(Bytes::from_static(b"one")).await.unwrap();
    let mut others = Vec::new();
    for id in 2..=3 {
        let (node, net, applied, address) = server(&peers, id, false).await;
        let seeds = [first_address.clone()];
        first_net.admit(id);
        cluster::join(&*net, id, &address, &seeds, Duration::from_secs(30))
            .await
            .unwrap();
        others.push((node, applied));
    }
    first.propose(Bytes::from_static(b"two")).await.unwrap();
    for (node, applied) in &others {
        node.read_barrier().await.unwrap();
        assert_eq!(*applied.0.lock().unwrap(), ["one", "two"]);
    }
    assert_eq!(*first_applied.0.lock().unwrap(), ["one", "two"]);
}

#[tokio::test]
async fn a_new_server_gets_one_question_answered_and_nothing_more() {
    let peers = Authority::new("control-plane peers");
    let (serving, dialling) = peers.server(1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let enroller: v8s_consensus::tls::Enroller =
        Arc::new(|request: &[u8]| (request == b"the secret").then(|| b"welcome".to_vec()));
    let one = Tls::new(
        listener,
        (serving.0.clone(), &serving.1),
        (dialling.0.clone(), &dialling.1),
        &peers.trust,
        Some(enroller),
    )
    .unwrap();

    let enroll = v8s_consensus::tls::enroll;
    assert_eq!(
        enroll(&address, &peers.trust, b"the secret").await.unwrap(),
        b"welcome"
    );
    assert!(enroll(&address, &peers.trust, b"a guess").await.is_err());
    assert!(enroll(&address, &peers.trust, &[0; 5000]).await.is_err());
    // The asking side checks whom it asks: another authority's server is not asked.
    let strangers = Authority::new("somebody else");
    assert!(
        enroll(&address, &strangers.trust, b"the secret")
            .await
            .is_err()
    );
    // None of this is a connection between servers.
    nobody_arrives(&one).await;
}

#[tokio::test]
async fn strangers_that_hold_connections_open_do_not_keep_members_out() {
    let peers = Authority::new("control-plane peers");
    let (serving, dialling) = peers.server(1);
    let (one, address) = channel(&serving, &dialling, &peers.trust).await;
    let (serving, dialling) = peers.server(2);
    let (two, _) = channel(&serving, &dialling, &peers.trust).await;
    // The servers of the control plane are at 127.0.0.1. A crowd from another
    // address connects and says nothing, far more often than there is room.
    one.members(std::slice::from_ref(&address));
    let mut crowd = Vec::new();
    for _ in 0..200 {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        crowd.push(socket.connect(address.parse().unwrap()).await.unwrap());
    }
    let meeting = async { tokio::join!(two.dial(&address), one.accept()) };
    let (dialled, accepted) = tokio::time::timeout(Duration::from_secs(2), meeting)
        .await
        .unwrap();
    assert_eq!(dialled.unwrap().1.node, 1);
    assert_eq!(accepted.unwrap().1.node, 2);
    // One address gets little of the room that is open to all: most of the
    // crowd was turned away at once rather than kept waiting.
    let mut turned_away = 0;
    for mut idle in crowd {
        let mut byte = [0];
        let closed = tokio::time::timeout(Duration::from_millis(20), idle.read(&mut byte)).await;
        turned_away += usize::from(matches!(closed, Ok(Ok(0) | Err(_))));
    }
    assert!(turned_away >= 190, "{turned_away}");
}
