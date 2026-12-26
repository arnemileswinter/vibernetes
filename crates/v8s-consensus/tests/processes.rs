//! Three server processes on loopback, each with its log in a redb file;
//! the leader is killed with SIGKILL under write load.
//!
//! The channel here is plain TCP with a self-declared identity, which only a
//! test may do: what is under test is consensus across real processes,
//! sockets and files, not the channel.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use v8s_consensus::core::{Config, Save};
use v8s_consensus::net::{Channel, Limits, Net, Peer};
use v8s_consensus::{
    Digest, Identity, Index, InstallError, KeyPin, LogStore, MachineError, Member, Membership,
    Node, NodeId, Options, Redb, SnapshotMeta, SnapshotSink, SnapshotSource, StateMachine, Term,
};

const DIR: &str = "V8S_PROCESS_DIR";
const ID: &str = "V8S_PROCESS_ID";
const PORTS: &str = "V8S_PROCESS_PORTS";

struct Tcp {
    id: NodeId,
    listener: TcpListener,
}

impl Channel for Tcp {
    type Stream = TcpStream;

    async fn dial(&self, address: &str) -> io::Result<(TcpStream, Peer)> {
        let mut stream = TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        stream.write_all(&self.id.to_le_bytes()).await?;
        let node = stream_id(&mut stream).await?;
        let key = KeyPin([node as u8; 48]);
        Ok((stream, Peer { node, key }))
    }

    async fn accept(&self) -> io::Result<(TcpStream, Peer)> {
        let (mut stream, _) = self.listener.accept().await?;
        stream.set_nodelay(true)?;
        let node = stream_id(&mut stream).await?;
        stream.write_all(&self.id.to_le_bytes()).await?;
        let key = KeyPin([node as u8; 48]);
        Ok((stream, Peer { node, key }))
    }
}

async fn stream_id(stream: &mut TcpStream) -> io::Result<NodeId> {
    let mut id = [0; 8];
    stream.read_exact(&mut id).await?;
    Ok(NodeId::from_le_bytes(id))
}

/// Appends every applied command to a file the parent reads.
struct Journal(std::fs::File);

struct Nothing;

impl SnapshotSource for Nothing {
    fn size(&self) -> u64 {
        0
    }

    fn read(&mut self, _: usize) -> Result<Option<Bytes>, MachineError> {
        Ok(None)
    }
}

impl SnapshotSink for Nothing {
    fn write(&mut self, _: Bytes) -> Result<(), MachineError> {
        Ok(())
    }
}

impl StateMachine for Journal {
    type Source = Nothing;
    type Sink = Nothing;

    async fn durable(&mut self) -> Result<(Index, Digest), MachineError> {
        Ok((0, Digest::default()))
    }

    async fn apply(
        &mut self,
        index: Index,
        _: Digest,
        command: Option<Bytes>,
    ) -> Result<(), MachineError> {
        if let Some(command) = command {
            let line = format!("{index} {}\n", String::from_utf8_lossy(&command));
            self.0
                .write_all(line.as_bytes())
                .map_err(MachineError::new)?;
        }
        Ok(())
    }

    async fn sync(&mut self) -> Result<Index, MachineError> {
        Ok(0)
    }

    async fn snapshot(&mut self) -> Result<(Index, Nothing), MachineError> {
        Err(MachineError::new("the log is never cut in this test"))
    }

    fn sink(&mut self) -> Result<Nothing, MachineError> {
        Ok(Nothing)
    }

    async fn install(&mut self, _: Index, _: Digest, _: Nothing) -> Result<(), InstallError> {
        Err(InstallError::Image(MachineError::new(
            "the log is never cut in this test",
        )))
    }
}

fn term(node: &Node) -> Term {
    node.leadership().borrow().term
}

fn ports() -> Vec<u16> {
    std::env::var(PORTS)
        .unwrap()
        .split(',')
        .map(|port| port.parse().unwrap())
        .collect()
}

#[test]
fn server_process() {
    let Some(dir) = std::env::var_os(DIR).map(PathBuf::from) else {
        return;
    };
    let id: NodeId = std::env::var(ID).unwrap().parse().unwrap();
    let ports = ports();
    let address = |id: NodeId| format!("127.0.0.1:{}", ports[id as usize - 1]);
    let identity = Identity {
        cluster: 1,
        node: id,
    };
    let mut log = Redb::open(&dir.join(format!("log-{id}.redb"))).unwrap();
    if log.identity().unwrap().is_none() {
        let members = (1..=3)
            .map(|id| {
                (
                    id,
                    Member {
                        address: address(id),
                        voter: true,
                        key: KeyPin([id as u8; 48]),
                    },
                )
            })
            .collect();
        let floor = SnapshotMeta {
            index: 0,
            term: 0,
            state: Digest::default(),
            origin: Digest::default(),
            terms: Vec::new(),
            membership: Membership {
                members,
                ..Membership::default()
            },
        };
        log.save(&Save {
            floor: Some(floor),
            ..Save::default()
        })
        .unwrap();
        log.set_identity(identity).unwrap();
    }
    let journal = Journal(std::fs::File::create(dir.join(format!("applied-{id}"))).unwrap());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = TcpListener::bind(address(id)).await.unwrap();
        let net = Arc::new(Net::new(
            Tcp { id, listener },
            identity,
            address(id),
            Limits::default(),
        ));
        let mut core = Config::new(
            id,
            id.wrapping_mul(0x9E37_79B9) ^ u64::from(std::process::id()),
        );
        core.heartbeat_ms = 50;
        core.election_min_ms = 400;
        core.election_max_ms = 800;
        let mut options = Options::new(core);
        options.tick = Duration::from_millis(10);
        let node = Node::start(options, Box::new(log), journal, net.clone())
            .await
            .unwrap();
        let _listening = net.listen(node.clone());
        let mut leadership = node.leadership();
        for sequence in 0..=u64::MAX {
            if leadership.wait_for(|l| l.is_leader).await.is_err() {
                break;
            }
            let payload = format!("{id}-{}-{sequence}", std::process::id());
            match node
                .propose(term(&node), Bytes::from(payload.clone()))
                .await
            {
                Ok(index) => println!("acked {index} {payload}"),
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    });
}

/// Who acknowledged which index with which payload.
type Acked = Arc<Mutex<Vec<(NodeId, u64, String)>>>;

fn spawn(dir: &Path, id: NodeId, ports: &str, acked: &Acked) -> Child {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "server_process",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(DIR, dir)
        .env(ID, id.to_string())
        .env(PORTS, ports)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let (stdout, acked) = (child.stdout.take().unwrap(), acked.clone());
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if let Some(report) = line.strip_prefix("acked ") {
                let (index, payload) = report.split_once(' ').unwrap();
                acked
                    .lock()
                    .unwrap()
                    .push((id, index.parse().unwrap(), payload.to_owned()));
            }
        }
    });
    child
}

fn applied(dir: &Path, id: NodeId) -> BTreeMap<u64, String> {
    let text = std::fs::read_to_string(dir.join(format!("applied-{id}"))).unwrap_or_default();
    // The last line may be half written.
    let complete = text.rsplit_once('\n').map_or("", |(complete, _)| complete);
    complete
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(index, payload)| (index.parse().unwrap(), payload.to_owned()))
        .collect()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) -> Duration {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    started.elapsed()
}

#[test]
fn killing_the_leader_under_load_loses_no_acknowledged_write() {
    let dir = std::env::temp_dir().join(format!("v8s-consensus-processes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Ports the kernel just handed out and took back are free for a moment.
    let ports: Vec<String> = (0..3)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect::<Vec<_>>()
        .iter()
        .map(|listener| listener.local_addr().unwrap().port().to_string())
        .collect();
    let ports = ports.join(",");
    let acked = Arc::new(Mutex::new(Vec::new()));
    let mut children: BTreeMap<NodeId, Child> = (1..=3)
        .map(|id| (id, spawn(&dir, id, &ports, &acked)))
        .collect();
    let count = || acked.lock().unwrap().len();

    for round in 0..3 {
        let before = count();
        wait_for("writes", || count() >= before + 300);
        let leader = acked.lock().unwrap().last().unwrap().0;
        let mut victim = children.remove(&leader).unwrap();
        victim.kill().unwrap();
        victim.wait().unwrap();
        let at_kill = count();
        let failover = wait_for("a new leader", || {
            acked.lock().unwrap()[at_kill..]
                .iter()
                .any(|(id, ..)| *id != leader)
        });
        println!("round {round}: leader {leader} killed, writes resumed after {failover:?}");
        children.insert(leader, spawn(&dir, leader, &ports, &acked));
        let target = count() + 100;
        wait_for("writes after the restart", || count() >= target);
    }

    // Everyone catches up with everything acknowledged so far, then stops.
    let acknowledged = acked.lock().unwrap().clone();
    let last = acknowledged
        .iter()
        .map(|(_, index, _)| *index)
        .max()
        .unwrap();
    wait_for("all servers to apply", || {
        (1..=3).all(|id| applied(&dir, id).contains_key(&last))
    });
    for child in children.values_mut() {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let journals: Vec<_> = (1..=3).map(|id| applied(&dir, id)).collect();
    for (_, index, payload) in &acknowledged {
        for (server, journal) in journals.iter().enumerate() {
            assert_eq!(
                journal.get(index),
                Some(payload),
                "server {} at index {index}",
                server + 1
            );
        }
    }
    for journal in &journals[1..] {
        for (index, payload) in journal {
            if let Some(other) = journals[0].get(index) {
                assert_eq!(other, payload, "servers disagree at index {index}");
            }
        }
    }
    assert!(acknowledged.len() >= 1200);
    let _ = std::fs::remove_dir_all(&dir);
}
