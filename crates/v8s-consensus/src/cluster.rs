//! Forming, growing, rescuing and restoring a cluster. The first three
//! prepare a server's log store before its [`Node`](crate::Node) starts;
//! [`join`] runs next to a started node, and [`remove`] asks one.

use std::io::Read;
use std::time::Duration;

use crate::core::{Change, HardState, Rejected, Save};
use crate::entry::{Digest, Entry, Index, KeyPin, Membership, NodeId, Payload, SnapshotMeta};
use crate::machine::{InstallError, MachineError, StateMachine};
use crate::node::{ChangeError, Node};
use crate::snapshot::SnapshotError;
use crate::storage::{Identity, LogStore, StorageError};
use crate::transport::{Reply, Transport};

#[derive(Debug, thiserror::Error)]
pub enum ClusterError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Snapshot(#[from] SnapshotError),
    #[error(transparent)]
    Machine(#[from] MachineError),
    #[error(transparent)]
    Install(#[from] InstallError),
    #[error("the log store already belongs to a cluster")]
    Initialized,
    #[error("the log store belongs to no cluster")]
    Uninitialized,
    #[error("the log has no term or index left to go on from")]
    Exhausted,
    #[error(
        "a restore into this directory did not finish, and its state may not be there: restore \
         again into an empty one"
    )]
    Unfinished,
}

fn fresh(log: &mut dyn LogStore) -> Result<(), ClusterError> {
    match log.identity()? {
        Some(_) => Err(ClusterError::Initialized),
        None => Ok(()),
    }
}

/// Makes an empty log store the only member of a new cluster. `key` pins
/// the key this server proves itself to later members with.
///
/// The log goes on after `begin`, the index the state machine durably stands
/// at and the name its state has there. That name is picked at random with
/// the state, so that no other server can have it but through an image.
pub fn bootstrap(
    log: &mut dyn LogStore,
    identity: Identity,
    (begin, state): (Index, Digest),
    address: String,
    key: KeyPin,
) -> Result<(), ClusterError> {
    fresh(log)?;
    if log.load()?.intent.is_some() {
        return Err(ClusterError::Unfinished);
    }
    let floor = SnapshotMeta {
        index: begin,
        term: begin.min(1),
        state,
        origin: state,
        terms: vec![(begin, begin.min(1))],
        membership: Membership::single(identity.node, address, key),
    };
    log.save(&Save {
        hard: Some(HardState {
            term: floor.term,
            vote: None,
        }),
        floor: Some(floor),
        ..Save::default()
    })?;
    Ok(log.set_identity(identity)?)
}

/// Prepares an empty log store for a server that will [`join`] `cluster`.
/// It knows no members and waits to be contacted by the leader.
pub fn prepare_join(log: &mut dyn LogStore, identity: Identity) -> Result<(), ClusterError> {
    fresh(log)?;
    Ok(log.set_identity(identity)?)
}

/// Disaster recovery, for when a majority of the servers is gone for good:
/// declares this server the only member of a new cluster that continues from
/// its log. Whatever the lost servers had committed without this one is lost,
/// and entries this server held uncommitted become committed.
///
/// The cluster gets the new id `cluster`, so servers of the old cluster that
/// reappear are refused; wipe them and join them anew. Never run this while
/// the old cluster may still have a quorum somewhere: both halves would
/// accept writes.
pub fn force_new_cluster(
    log: &mut dyn LogStore,
    cluster: u64,
    address: String,
    key: KeyPin,
) -> Result<Identity, ClusterError> {
    let identity = log.identity()?.ok_or(ClusterError::Uninitialized)?;
    let recovered = log.load()?;
    let term = recovered.hard.term.checked_add(1);
    let index = (recovered.entries.len() as u64)
        .checked_add(1)
        .and_then(|after| recovered.floor.index.checked_add(after));
    let (Some(term), Some(index)) = (term, index) else {
        return Err(ClusterError::Exhausted);
    };
    let alone = Entry {
        index,
        term,
        state: (recovered.entries.last()).map_or(recovered.floor.state, |(_, _, state)| *state),
        payload: Payload::Membership(Membership::single(identity.node, address, key)),
    };
    log.save(&Save {
        hard: Some(HardState { term, vote: None }),
        entries: vec![alone],
        intent: Some(None),
        ..Save::default()
    })?;
    let identity = Identity {
        cluster,
        node: identity.node,
    };
    log.set_identity(identity)?;
    Ok(identity)
}

/// Starts a new single-member cluster from a snapshot file written by
/// [`snapshot::write`](crate::snapshot::write): the backup is the state, the
/// members it was taken from are not carried over. `state`, picked at random,
/// names it from now on. `log` must be empty.
pub async fn restore<M: StateMachine>(
    log: &mut dyn LogStore,
    machine: &mut M,
    input: &mut dyn Read,
    state: Digest,
    identity: Identity,
    address: String,
    key: KeyPin,
) -> Result<SnapshotMeta, ClusterError> {
    fresh(log)?;
    let mut image = machine.sink()?;
    let taken = crate::snapshot::read(input, &mut image)?;
    // The state is never at the very start of the log: a server that joins
    // with nothing must be sent the state, not the log from its beginning,
    // also when the backup is from a store that had no log.
    let meta = SnapshotMeta {
        index: taken.index.max(1),
        term: taken.term.max(1),
        state,
        origin: state,
        terms: vec![(taken.index.max(1), taken.term.max(1))],
        membership: Membership::single(identity.node, address, key),
    };
    // Same order as a snapshot from a leader: the intent survives a crash
    // between the two stores, and the next start completes the switch.
    log.save(&Save {
        hard: Some(HardState {
            term: meta.term,
            vote: None,
        }),
        intent: Some(Some(meta.clone())),
        ..Save::default()
    })?;
    machine.install(meta.index, state, image).await?;
    log.save(&Save {
        truncate_after: Some(meta.index),
        floor: Some(meta.clone()),
        intent: Some(None),
        ..Save::default()
    })?;
    log.set_identity(identity)?;
    Ok(meta)
}

#[derive(Debug, thiserror::Error)]
#[error("could not join within the time allowed; last answer: {last}")]
pub struct JoinError {
    pub last: String,
}

/// Brings the started node `id`, reachable at `address` and proving itself
/// with the key of pin `key`, into the cluster
/// that the servers at `seeds` belong to: asks the leader to add it as a
/// learner, waits while it catches up, and has it promoted to voter. Safe to
/// repeat after a failure.
///
/// The transport must already hold this server's control-plane certificate;
/// obtaining one from a join token and the pinned cluster CA is the PKI's
/// part and comes first.
pub async fn join<T: Transport>(
    transport: &T,
    id: NodeId,
    address: &str,
    key: KeyPin,
    seeds: &[String],
    patience: Duration,
) -> Result<(), JoinError> {
    let mut last = String::from("no seed server given");
    let attempt = async {
        let mut targets: Vec<String> = seeds.to_vec();
        let mut learner = false;
        let mut round = 0usize;
        loop {
            let Some(target) = targets.get(round % targets.len().max(1)).cloned() else {
                return;
            };
            let change = if learner {
                Change::Promote { id }
            } else {
                Change::AddLearner {
                    id,
                    address: address.to_owned(),
                    key,
                }
            };
            let pause = match transport.request(&target, change).await {
                Ok(Reply::Done) if learner => return,
                Ok(Reply::Refused(Rejected::AlreadyMember)) if learner => return,
                Ok(Reply::Done | Reply::Refused(Rejected::AlreadyMember)) => {
                    learner = true;
                    false
                }
                Ok(Reply::NotLeader {
                    leader: Some((_, leader)),
                }) if leader != target => {
                    last = format!("{target} named {leader} as leader");
                    targets.insert(round % targets.len(), leader);
                    false
                }
                Ok(reply) => {
                    last = format!("{target}: {reply:?}");
                    round += 1;
                    true
                }
                Err(e) => {
                    last = e.to_string();
                    round += 1;
                    true
                }
            };
            if pause {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    };
    match tokio::time::timeout(patience, attempt).await {
        Ok(()) => Ok(()),
        Err(_) => Err(JoinError { last }),
    }
}

/// Removes the member `id`, whichever member is asked and whichever leads. A
/// leader that is to go hands leadership over first; while leadership moves,
/// for that reason or another, nothing was removed yet and the question is
/// put again, for as long as `patience`.
pub async fn remove(node: &Node, id: NodeId, patience: Duration) -> Result<(), ChangeError> {
    settled(|| node.remove(id), patience).await
}

/// Whether [`remove`] would be refused, asked in the same way.
pub async fn may_remove(node: &Node, id: NodeId, patience: Duration) -> Result<(), ChangeError> {
    settled(|| node.may_remove(id), patience).await
}

async fn settled<F>(ask: impl Fn() -> F, patience: Duration) -> Result<(), ChangeError>
where
    F: Future<Output = Result<(), ChangeError>>,
{
    let deadline = tokio::time::Instant::now() + patience;
    loop {
        match ask().await {
            Err(
                ChangeError::NotLeader { .. }
                | ChangeError::Lost
                | ChangeError::Rejected(
                    Rejected::NotLeader { .. }
                    | Rejected::Transferring
                    | Rejected::NotReady
                    | Rejected::ChangeInProgress,
                ),
            ) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            settled => return settled,
        }
    }
}
