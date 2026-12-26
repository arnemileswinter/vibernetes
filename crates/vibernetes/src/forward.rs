//! Transactions of a server that does not lead the log.
//!
//! Every server takes writes from its clients. One that follows sends the
//! transaction as it stands to the leader over the channel between servers,
//! where it is evaluated and logged like the leader's own, and answers its
//! client once its own store has replayed the result.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::time::Instant;
use v8s_consensus::net::{CallError, Calls, Channel, Net};
use v8s_consensus::{Node, ReadError};
use v8s_store::{Barrier, Expect, Forward, Op, Revision, Store, TxnError, Value};

use crate::replica::{Malformed, put_bytes, take_bytes, take_u32, take_u64};

/// How long a transaction waits for a leader to take it.
const PATIENCE: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_millis(50);
/// How long the answer waits for this server to replay what the leader committed.
const CATCH_UP: Duration = Duration::from_secs(5);
const NONE: u64 = u64::MAX;

fn put_optional(out: &mut BytesMut, bytes: Option<&Bytes>) {
    out.put_u8(u8::from(bytes.is_some()));
    if let Some(bytes) = bytes {
        put_bytes(out, bytes);
    }
}

fn take_u8(input: &mut Bytes) -> Result<u8, Malformed> {
    input.try_get_u8().map_err(|_| Malformed)
}

fn take_optional(input: &mut Bytes) -> Result<Option<Bytes>, Malformed> {
    match take_u8(input)? {
        0 => Ok(None),
        1 => take_bytes(input).map(Some),
        _ => Err(Malformed),
    }
}

fn put_expect(out: &mut BytesMut, expect: Expect) {
    match expect {
        Expect::Any => out.put_u8(0),
        Expect::Absent => out.put_u8(1),
        Expect::ModRevision(revision) => {
            out.put_u8(2);
            out.put_u64_le(revision);
        }
    }
}

fn take_expect(input: &mut Bytes) -> Result<Expect, Malformed> {
    match take_u8(input)? {
        0 => Ok(Expect::Any),
        1 => Ok(Expect::Absent),
        2 => take_u64(input).map(Expect::ModRevision),
        _ => Err(Malformed),
    }
}

fn offset(revision_at: Option<usize>) -> u64 {
    revision_at.map_or(NONE, |at| at as u64)
}

fn take_offset(input: &mut Bytes) -> Result<Option<usize>, Malformed> {
    match take_u64(input)? {
        NONE => Ok(None),
        at => usize::try_from(at).map(Some).map_err(|_| Malformed),
    }
}

pub fn encode_ops(ops: &[Op]) -> Bytes {
    let mut out = BytesMut::new();
    out.put_u32_le(u32::try_from(ops.len()).unwrap_or(u32::MAX));
    for op in ops {
        match op {
            Op::Put {
                key,
                value,
                revision_at,
                expect,
                ttl,
            } => {
                out.put_u8(0);
                put_bytes(&mut out, key);
                put_bytes(&mut out, value);
                out.put_u64_le(offset(*revision_at));
                put_expect(&mut out, *expect);
                let millis = ttl.map_or(NONE, |ttl| {
                    u64::try_from(ttl.as_millis()).unwrap_or(NONE - 1)
                });
                out.put_u64_le(millis);
            }
            Op::Delete {
                key,
                last,
                revision_at,
                expect,
            } => {
                out.put_u8(1);
                put_bytes(&mut out, key);
                put_optional(&mut out, last.as_ref());
                out.put_u64_le(offset(*revision_at));
                put_expect(&mut out, *expect);
            }
        }
    }
    out.freeze()
}

pub fn decode_ops(mut input: Bytes) -> Result<Vec<Op>, Malformed> {
    let count = take_u32(&mut input)?;
    let mut ops = Vec::new();
    for _ in 0..count {
        ops.push(match take_u8(&mut input)? {
            0 => Op::Put {
                key: take_bytes(&mut input)?,
                value: take_bytes(&mut input)?,
                revision_at: take_offset(&mut input)?,
                expect: take_expect(&mut input)?,
                ttl: match take_u64(&mut input)? {
                    NONE => None,
                    millis => Some(Duration::from_millis(millis)),
                },
            },
            1 => Op::Delete {
                key: take_bytes(&mut input)?,
                last: take_optional(&mut input)?,
                revision_at: take_offset(&mut input)?,
                expect: take_expect(&mut input)?,
            },
            _ => return Err(Malformed),
        });
    }
    if !input.is_empty() {
        return Err(Malformed);
    }
    Ok(ops)
}

/// What became of a transaction, as the leader tells the server that sent
/// it. What the leader cannot vouch for travels as unknown.
pub fn encode_outcome(outcome: &Result<Revision, TxnError>) -> Bytes {
    let mut out = BytesMut::new();
    match outcome {
        Ok(revision) => {
            out.put_u8(0);
            out.put_u64_le(*revision);
        }
        Err(TxnError::Conflict {
            op,
            key,
            current,
            revision,
        }) => {
            out.put_u8(1);
            out.put_u64_le(*op as u64);
            put_bytes(&mut out, key);
            put_optional(&mut out, current.as_ref().map(|value| &value.bytes));
            let (created, modified) = current
                .as_ref()
                .map_or((0, 0), |v| (v.create_revision, v.mod_revision));
            out.put_u64_le(created);
            out.put_u64_le(modified);
            out.put_u64_le(*revision);
        }
        Err(TxnError::EmptyKey) => out.put_u8(2),
        Err(TxnError::DuplicateKey) => out.put_u8(3),
        Err(TxnError::RevisionOffset) => out.put_u8(4),
        Err(TxnError::TtlOnDurable) => out.put_u8(5),
        Err(TxnError::GroupFull) => out.put_u8(6),
        Err(TxnError::Overloaded) => out.put_u8(7),
        Err(TxnError::Following | TxnError::Closed) => out.put_u8(8),
        Err(
            TxnError::Unknown
            | TxnError::OutOfOrder { .. }
            | TxnError::RevisionsExhausted
            | TxnError::Image(_)
            | TxnError::KeyAway(_)
            | TxnError::Backend(_),
        ) => {
            out.put_u8(9);
        }
        Err(TxnError::TooLarge { size, limit }) => {
            out.put_u8(10);
            out.put_u64_le(*size as u64);
            out.put_u64_le(*limit as u64);
        }
    }
    out.freeze()
}

pub fn decode_outcome(mut input: Bytes) -> Result<Result<Revision, TxnError>, Malformed> {
    let outcome = match take_u8(&mut input)? {
        0 => Ok(take_u64(&mut input)?),
        1 => {
            let op = usize::try_from(take_u64(&mut input)?).map_err(|_| Malformed)?;
            let key = take_bytes(&mut input)?;
            let bytes = take_optional(&mut input)?;
            let (create_revision, mod_revision) = (take_u64(&mut input)?, take_u64(&mut input)?);
            Err(TxnError::Conflict {
                op,
                key,
                current: bytes.map(|bytes| Value {
                    bytes,
                    create_revision,
                    mod_revision,
                }),
                revision: take_u64(&mut input)?,
            })
        }
        2 => Err(TxnError::EmptyKey),
        3 => Err(TxnError::DuplicateKey),
        4 => Err(TxnError::RevisionOffset),
        5 => Err(TxnError::TtlOnDurable),
        6 => Err(TxnError::GroupFull),
        7 => Err(TxnError::Overloaded),
        8 => Err(TxnError::Following),
        9 => Err(TxnError::Unknown),
        10 => {
            let mut number = || usize::try_from(take_u64(&mut input)?).map_err(|_| Malformed);
            Err(TxnError::TooLarge {
                size: number()?,
                limit: number()?,
            })
        }
        _ => return Err(Malformed),
    };
    if !input.is_empty() {
        return Err(Malformed);
    }
    Ok(outcome)
}

/// Answers the transactions other servers send while this one leads.
pub fn serve(store: Store) -> Calls {
    Arc::new(move |question| {
        let store = store.clone();
        Box::pin(async move {
            let outcome = match decode_ops(question) {
                Ok(ops) => store.commit_here(ops).await,
                Err(Malformed) => Err(TxnError::Unknown),
            };
            encode_outcome(&outcome)
        })
    })
}

async fn forwarded<C: Channel>(
    store: Store,
    node: Node,
    net: Arc<Net<C>>,
    ops: Vec<Op>,
) -> Result<Revision, TxnError> {
    let deadline = Instant::now() + PATIENCE;
    let question = encode_ops(&ops);
    loop {
        let leader = node.status().await.and_then(|status| {
            let id = status.leader?;
            let address = status.membership.members.get(&id)?.address.clone();
            Some((id, id == status.id, address))
        });
        let outcome = match leader {
            // Leadership reached consensus before the store: it takes the transaction soon.
            Some((_, true, _)) => store.commit_here(ops.clone()).await,
            Some((id, false, address)) => match net.call(&address, id, question.clone()).await {
                Ok(answer) => decode_outcome(answer).unwrap_or(Err(TxnError::Unknown)),
                Err(CallError::NotSent(_)) => Err(TxnError::Following),
                Err(CallError::Lost(_)) => Err(TxnError::Unknown),
            },
            None => Err(TxnError::Following),
        };
        match outcome {
            Err(TxnError::Following) if Instant::now() < deadline => {
                tokio::time::sleep(RETRY).await;
            }
            Ok(revision) => {
                // The client reads its own write from this server next.
                let caught_up = Instant::now() + CATCH_UP;
                while store.revision() < revision && Instant::now() < caught_up {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                return Ok(revision);
            }
            other => return other,
        }
    }
}

/// Asks consensus whether this server is up to date, for as long as a
/// client may reasonably wait, which is long enough for another leader to be
/// elected: a server cut off from the majority, leader or not, gets no
/// answer and serves no read that claims to be current.
pub fn barrier(node: Node) -> Barrier {
    Arc::new(move || {
        let node = node.clone();
        Box::pin(async move {
            let confirmed = async {
                loop {
                    match node.read_barrier().await {
                        Err(ReadError::NoLeader) => tokio::time::sleep(RETRY).await,
                        answer => return answer,
                    }
                }
            };
            match tokio::time::timeout(PATIENCE, confirmed).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(ReadError::Busy)) => Err(TxnError::Overloaded),
                Ok(Err(ReadError::Stopped)) => Err(TxnError::Closed),
                Ok(Err(ReadError::NoLeader)) | Err(_) => Err(TxnError::Following),
            }
        })
    })
}

/// Takes the transactions this server cannot commit itself to the one that can.
pub fn forward<C: Channel>(store: Store, node: Node, net: Arc<Net<C>>) -> Forward {
    Arc::new(move |ops| Box::pin(forwarded(store.clone(), node.clone(), net.clone(), ops)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use v8s_consensus::core::{Change, Config as CoreConfig};
    use v8s_consensus::{
        Digest, KeyPin, Member, Membership, Message, NodeId, Options, Reply, SnapshotMeta,
        Transport, TransportError,
    };

    use super::*;

    #[test]
    fn transactions_and_outcomes_survive_the_wire() {
        let ops = vec![
            Op::Put {
                key: Bytes::from_static(b"/a"),
                value: Bytes::from_static(b"value"),
                revision_at: Some(3),
                expect: Expect::ModRevision(7),
                ttl: Some(Duration::from_secs(40)),
            },
            Op::Put {
                key: Bytes::from_static(b"/b"),
                value: Bytes::new(),
                revision_at: None,
                expect: Expect::Absent,
                ttl: None,
            },
            Op::Delete {
                key: Bytes::from_static(b"/c"),
                last: Some(Bytes::from_static(b"last")),
                revision_at: Some(0),
                expect: Expect::Any,
            },
            Op::Delete {
                key: Bytes::from_static(b"/d"),
                last: None,
                revision_at: None,
                expect: Expect::ModRevision(1),
            },
        ];
        let encoded = encode_ops(&ops);
        assert_eq!(
            format!("{:?}", decode_ops(encoded.clone()).unwrap()),
            format!("{ops:?}")
        );
        for cut in 0..encoded.len() {
            assert!(decode_ops(encoded.slice(..cut)).is_err(), "{cut}");
        }

        let value = Value {
            bytes: Bytes::from_static(b"now"),
            create_revision: 2,
            mod_revision: 5,
        };
        for outcome in [
            Ok(9),
            Err(TxnError::Conflict {
                op: 1,
                key: Bytes::from_static(b"/a"),
                current: Some(value),
                revision: 6,
            }),
            Err(TxnError::Conflict {
                op: 0,
                key: Bytes::from_static(b"/a"),
                current: None,
                revision: 6,
            }),
            Err(TxnError::GroupFull),
            Err(TxnError::Overloaded),
            Err(TxnError::Following),
            Err(TxnError::Unknown),
        ] {
            let back = decode_outcome(encode_outcome(&outcome)).unwrap();
            assert_eq!(format!("{back:?}"), format!("{outcome:?}"));
        }
        // A leader that is closing has done nothing; one whose disk failed cannot say.
        let closed = decode_outcome(encode_outcome(&Err(TxnError::Closed))).unwrap();
        assert!(matches!(closed, Err(TxnError::Following)));
        assert!(decode_outcome(Bytes::from_static(&[77])).is_err());
    }

    #[derive(Default)]
    struct Hub(Mutex<BTreeMap<NodeId, Node>>);

    struct Link(Arc<Hub>, NodeId);

    impl Transport for Link {
        fn send(&self, to: NodeId, message: Message) {
            if let Some(node) = self.0.0.lock().unwrap().get(&to).cloned() {
                let from = self.1;
                tokio::spawn(async move { node.receive(from, message).await });
            }
        }

        fn set_members(&self, _: &Membership) {}

        async fn request(&self, _: &str, _: Change) -> Result<Reply, TransportError> {
            Err(TransportError::Timeout)
        }
    }

    /// One of two servers, on a store and a log in memory.
    async fn one_of_two(hub: &Arc<Hub>, id: NodeId) -> Node {
        let members = (1..=2).map(|id| {
            let member = Member {
                address: id.to_string(),
                voter: true,
                key: KeyPin([id as u8; 48]),
            };
            (id, member)
        });
        let log = v8s_consensus::Memory::new(SnapshotMeta {
            index: 0,
            term: 0,
            state: Digest::default(),
            origin: Digest::default(),
            terms: Vec::new(),
            membership: Membership {
                members: members.collect(),
                ..Membership::default()
            },
        });
        let (sink, proposals) = crate::replica::sink();
        let config = v8s_store::Config {
            log: Some(sink),
            ..v8s_store::Config::default()
        };
        let store = Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
        let (machine, driver) = crate::replica::replica(store, &std::env::temp_dir());
        let options = Options::new(CoreConfig::new(id, id));
        let link = Arc::new(Link(hub.clone(), id));
        let node = Node::start(options, Box::new(log), machine, link)
            .await
            .unwrap();
        hub.0.lock().unwrap().insert(id, node.clone());
        tokio::spawn(crate::replica::drive(driver, node.clone(), proposals));
        node
    }

    #[tokio::test]
    async fn a_read_waits_for_a_leader_and_not_for_ever() {
        let hub = Arc::new(Hub::default());
        let first = one_of_two(&hub, 1).await;
        // Without the other one there is no majority and no leader.
        assert_eq!(first.read_barrier().await, Err(ReadError::NoLeader));
        let began = Instant::now();
        let cut_off = barrier(first.clone())().await;
        assert!(matches!(cut_off, Err(TxnError::Following)));
        assert!(began.elapsed() >= PATIENCE);

        let waiting = tokio::spawn(barrier(first)());
        one_of_two(&hub, 2).await;
        assert!(waiting.await.unwrap().is_ok());
    }
}
