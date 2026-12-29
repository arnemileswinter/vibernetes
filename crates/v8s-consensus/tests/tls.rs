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
use v8s_consensus::core::{Change, Config};
use v8s_consensus::net::{Channel, Limits, Net};
use v8s_consensus::tls::{ORGANIZATION, Question, Tls, common_name};
use v8s_consensus::{
    Digest, Identity, Index, InstallError, KeyPin, MachineError, Membership, Memory, Node, NodeId,
    Options, ProposeError, ReadError, SnapshotSink, SnapshotSource, StateMachine, Term, Transport,
    cluster,
};
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
use v8s_crypto::key::PrivateKey;

type Chain = (Vec<CertificateDer<'static>>, PrivateKey);

struct Authority {
    ca: CertificateAuthority,
    trust: TrustBundle,
}

fn term(node: &Node) -> Term {
    node.leadership().borrow().term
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
        self.issue_over(common_name, organization, usage, key)
    }

    fn issue_over(
        &self,
        common_name: &str,
        organization: Option<&str>,
        usage: Usage,
        key: PrivateKey,
    ) -> Chain {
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

    /// The two certificates of a server, over the one key it has.
    fn server(&self, node: NodeId) -> (Chain, Chain) {
        let name = common_name(node);
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let again = PrivateKey::from_pkcs8(key.pkcs8().secret_pkcs8_der()).unwrap();
        (
            self.issue_over(&name, Some(ORGANIZATION), Usage::Server, key),
            self.issue_over(&name, Some(ORGANIZATION), Usage::Client, again),
        )
    }
}

fn pin(chain: &Chain) -> KeyPin {
    KeyPin(chain.1.public_key().pin())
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
    let one_key = pin(&serving);
    let (serving, dialling) = peers.server(2);
    let (two, two_address) = channel(&serving, &dialling, &peers.trust).await;

    // Two servers: each learns the other's node id from its certificate,
    // and which key that certificate is for.
    let (mut out, there) = one.dial(&two_address).await.unwrap();
    let (mut inward, here) = two.accept().await.unwrap();
    assert_eq!((there.node, here.node), (2, 1));
    assert_eq!((there.key, here.key), (pin(&serving), one_key));
    // Another certificate for the same id is for another key.
    assert_ne!(pin(&peers.server(2).0), there.key);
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
struct Applied(Arc<Mutex<Vec<Bytes>>>, Arc<Mutex<Index>>);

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

impl StateMachine for Applied {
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

#[tokio::test]
async fn a_peer_that_acknowledges_nothing_is_given_up_at_both_ends() {
    let peers = Authority::new("control-plane peers");
    let (serving, dialling) = peers.server(1);
    let (one, _) = channel(&serving, &dialling, &peers.trust).await;
    let (serving, dialling) = peers.server(2);
    let (two, two_address) = channel(&serving, &dialling, &peers.trust).await;
    let (out, _) = one.dial(&two_address).await.unwrap();
    let (inward, _) = two.accept().await.unwrap();
    for tcp in [out.get_ref().0, inward.get_ref().0] {
        // Sooner than a read gives up waiting for the leader, which is ten seconds.
        let unacknowledged = rustix::net::sockopt::tcp_user_timeout(tcp).unwrap();
        assert!((1..10_000).contains(&unacknowledged), "{unacknowledged} ms");
    }
}

/// Starts the first server of a cluster, or one that was told of `known`.
async fn server(
    peers: &Authority,
    id: NodeId,
    known: Option<&Membership>,
) -> (Node, Arc<Net<Tls>>, Applied, String, KeyPin) {
    let (serving, dialling) = peers.server(id);
    let key = pin(&serving);
    let (tls, address) = channel(&serving, &dialling, &peers.trust).await;
    let identity = Identity {
        cluster: 77,
        node: id,
    };
    let mut log = Memory::default();
    let net = match known {
        None => {
            cluster::bootstrap(
                &mut log,
                identity,
                (0, Digest::default()),
                address.clone(),
                key,
            )
            .unwrap();
            Net::new(tls, identity, address.clone(), Limits::default())
        }
        Some(known) => {
            cluster::prepare_join(&mut log, identity).unwrap();
            let net = Net::new(tls, identity, address.clone(), Limits::default());
            net.know(known);
            net
        }
    };
    let net = Arc::new(net);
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
    (node, net, applied, address, key)
}

#[tokio::test]
async fn a_cluster_forms_over_tls() {
    let peers = Authority::new("control-plane peers");
    let (first, first_net, first_applied, first_address, _) = server(&peers, 1, None).await;
    first.leadership().wait_for(|l| l.is_leader).await.unwrap();
    first
        .propose(term(&first), Bytes::from_static(b"one"))
        .await
        .unwrap();
    let mut others = Vec::new();
    for id in 2..=3 {
        let known = first.status().await.unwrap().membership;
        let (node, net, applied, address, key) = server(&peers, id, Some(&known)).await;
        let seeds = [first_address.clone()];
        first_net.admit(id, key);
        cluster::join(&*net, id, &address, key, &seeds, Duration::from_secs(30))
            .await
            .unwrap();
        others.push((node, applied));
    }
    // Leadership may move at any time, and does here: a write goes to whoever leads.
    let _ = first.transfer_leadership(None).await;
    let mut at = first.clone();
    loop {
        match at.propose(term(&at), Bytes::from_static(b"two")).await {
            Ok(_) => break,
            Err(ProposeError::NotLeader { leader }) => {
                let nodes = others.iter().map(|(node, _)| node).chain([&first]);
                let named = leader.map(|(id, _)| id);
                at = nodes
                    .into_iter()
                    .find(|node| Some(node.id()) == named)
                    .unwrap_or(&first)
                    .clone();
            }
            Err(ProposeError::Lost) => {}
            Err(error) => panic!("{error}"),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let others = others.iter().map(|(node, applied)| (node, applied));
    for (node, applied) in others.chain([(&first, &first_applied)]) {
        loop {
            match node.read_barrier().await {
                Ok(_) => break,
                Err(ReadError::NoLeader) => tokio::time::sleep(Duration::from_millis(10)).await,
                Err(error) => panic!("{error}"),
            }
        }
        assert_eq!(*applied.0.lock().unwrap(), ["one", "two"]);
    }

    // Every server holds the authority's key. One that was a member, or
    // anyone who took that key, certifies itself as member 2: over a key
    // of its own, since member 2's never left member 2.
    let members = first.status().await.unwrap().membership;
    let (serving, dialling) = peers.server(2);
    assert_ne!(pin(&serving), members.members[&2].key);
    let (tls, address) = channel(&serving, &dialling, &peers.trust).await;
    let two = Identity {
        cluster: 77,
        node: 2,
    };
    let forger = Net::new(tls, two, address, Limits::default());
    forger.know(&members);
    let ask = Change::Remove { id: 3 };
    assert!(forger.request(&first_address, ask).await.is_err());
    assert!(forger.fetch_bundle(&first_address).await.is_err());
    assert!(forger.call(&first_address, 1, Bytes::new()).await.is_err());
    assert_eq!(first.status().await.unwrap().membership, members);
}

#[tokio::test]
async fn a_new_server_gets_one_question_answered_and_nothing_more() {
    let peers = Authority::new("control-plane peers");
    let (serving, dialling) = peers.server(1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let enroller: v8s_consensus::tls::Enroller = Arc::new(|question: Question| {
        Box::pin(async move { (question.body() == b"the secret").then(|| b"welcome".to_vec()) })
    });
    let named = [pin(&serving)];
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
        enroll(&address, &peers.trust, &named, b"the secret")
            .await
            .unwrap(),
        b"welcome"
    );
    assert!(
        enroll(&address, &peers.trust, &named, b"a guess")
            .await
            .is_err()
    );
    assert!(
        enroll(&address, &peers.trust, &named, &[0; 5000])
            .await
            .is_err()
    );
    // The asking side checks whom it asks: another authority's server is not asked.
    let strangers = Authority::new("somebody else");
    assert!(
        enroll(&address, &strangers.trust, &named, b"the secret")
            .await
            .is_err()
    );
    // Nor is a server of the right authority whose key the token does not
    // name: it never sees the secret.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let saw = seen.clone();
    let listening: v8s_consensus::tls::Enroller = Arc::new(move |question: Question| {
        saw.lock().unwrap().push(question.body().to_vec());
        Box::pin(async { Some(b"welcome".to_vec()) })
    });
    let (serving, dialling) = peers.server(1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let elsewhere = listener.local_addr().unwrap().to_string();
    let _other = Tls::new(
        listener,
        (serving.0.clone(), &serving.1),
        (dialling.0.clone(), &dialling.1),
        &peers.trust,
        Some(listening),
    )
    .unwrap();
    assert!(
        enroll(&elsewhere, &peers.trust, &named, b"the secret")
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().unwrap().is_empty());
    // None of this is a connection between servers.
    nobody_arrives(&one).await;
}

#[tokio::test]
async fn servers_that_share_a_secret_need_nothing_else_and_never_show_it() {
    let secret = b"thirty-two random bytes, say so.";
    let peers = Authority::new("control-plane peers");
    let listen = async |enroller: v8s_consensus::tls::Enroller| {
        let (serving, dialling) = peers.server(1);
        let key = pin(&serving);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let serving = (serving.0.clone(), &serving.1);
        let dialling = (dialling.0.clone(), &dialling.1);
        let tls = Tls::new(listener, serving, dialling, &peers.trust, Some(enroller));
        (tls.unwrap(), address, key)
    };
    let (_member, address, member) = listen(Arc::new(move |question: Question| {
        Box::pin(async move {
            assert!(question.is_sharing());
            let asked = question.asked_with(secret)?;
            assert_eq!(asked, b"let me in");
            Some(question.answer_with(secret, b"welcome"))
        })
    }))
    .await;
    let ask = async |address: &str, secret: &[u8]| {
        v8s_consensus::tls::enroll_sharing(address, secret, b"let me in").await
    };
    assert_eq!(ask(&address, secret).await.unwrap(), b"welcome");
    let turned_away = ask(&address, b"another secret").await.unwrap_err();
    assert_eq!(turned_away.kind(), std::io::ErrorKind::UnexpectedEof);

    // One that closes before it was asked has not turned anybody away.
    let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let at = busy.local_addr().unwrap().to_string();
    let closing = async { drop(busy.accept().await.unwrap()) };
    let (unasked, ()) = tokio::join!(ask(&at, secret), closing);
    let unasked = unasked.unwrap_err();
    assert_ne!(
        unasked.kind(),
        std::io::ErrorKind::UnexpectedEof,
        "{unasked}"
    );

    // Somebody who answers in the member's place cannot make the answer up, nor get one
    // by passing the question on: what is proven holds for one connection.
    let relayed = Arc::new(Mutex::new(Vec::new()));
    let (seen, trust, real) = (relayed.clone(), peers.trust.clone(), address.clone());
    let (_between, elsewhere, _) = listen(Arc::new(move |question: Question| {
        let (seen, trust, real) = (seen.clone(), trust.clone(), real.clone());
        Box::pin(async move {
            let body = question.body().to_vec();
            assert!(!body.windows(secret.len()).any(|part| part == secret));
            let answer = v8s_consensus::tls::enroll(&real, &trust, &[member], &body).await;
            seen.lock().unwrap().push(answer.is_ok());
            Some(question.answer_with(b"a guess", b"welcome"))
        })
    }))
    .await;
    assert!(ask(&elsewhere, secret).await.is_err());
    assert_eq!(*relayed.lock().unwrap(), [false]);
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
