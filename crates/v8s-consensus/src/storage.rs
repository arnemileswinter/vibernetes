#[cfg(test)]
#[path = "../../v8s-store/src/backend/faulty_disk.rs"]
mod faulty_disk;
mod redb;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use crate::core::{HardState, Recovered, Save};
use crate::entry::{Entry, Index, NodeId, Payload, SnapshotMeta};

pub use self::redb::Redb;

/// Which cluster a log belongs to and which member wrote it. A server's
/// node id lives and dies with its log: after losing the log it must join
/// under a new one, because the old one may have voted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub cluster: u64,
    pub node: NodeId,
}

/// Durable home of the log, the vote and the log's floor. Called from one
/// thread at a time; calls block until done.
pub trait LogStore: Send + 'static {
    fn identity(&mut self) -> Result<Option<Identity>, StorageError>;

    fn set_identity(&mut self, identity: Identity) -> Result<(), StorageError>;

    fn load(&mut self) -> Result<Recovered, StorageError>;

    /// Applies `save` atomically and returns once it survives power loss. On
    /// error nothing of it is visible after a restart.
    fn save(&mut self, save: &Save) -> Result<(), StorageError>;

    /// Entries `from..=to` while they fit `max_bytes`, at least one. Fewer
    /// than asked, or none, when the range is not fully there.
    fn read(
        &mut self,
        from: Index,
        to: Index,
        max_bytes: usize,
    ) -> Result<Vec<Entry>, StorageError>;
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("log storage: {0}")]
    Engine(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("log entry {0} is damaged")]
    Corrupt(Index),
    #[error("the log's record of its own state is damaged")]
    State,
    #[error(
        "the log is in format {found}, written by another version of vibernetes; this one reads \
         format {supported} and nothing else. Keep this directory. With the version that wrote it, \
         look at the objects on each server and save a snapshot on one that has them all; with this \
         version, restore that in an empty directory, look at the objects again, and only then \
         join the other servers from empty directories"
    )]
    Format { found: u8, supported: u8 },
}

/// Keeps the log in memory. Clones share it, so a node opened on a clone
/// sees what an earlier one "persisted".
#[derive(Clone, Default)]
pub struct Memory(Arc<Mutex<MemoryState>>);

#[derive(Clone, Default)]
struct MemoryState {
    identity: Option<Identity>,
    hard: HardState,
    floor: SnapshotMeta,
    entries: BTreeMap<Index, Entry>,
    intent: Option<SnapshotMeta>,
}

impl Memory {
    pub fn new(floor: SnapshotMeta) -> Self {
        Self(Arc::new(Mutex::new(MemoryState {
            floor,
            ..MemoryState::default()
        })))
    }
}

impl Memory {
    /// An independent copy: what the disk held at this moment.
    pub fn fork(&self) -> Self {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Self(Arc::new(Mutex::new(state.clone())))
    }
}

impl LogStore for Memory {
    fn identity(&mut self) -> Result<Option<Identity>, StorageError> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .identity)
    }

    fn set_identity(&mut self, identity: Identity) -> Result<(), StorageError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .identity = Some(identity);
        Ok(())
    }

    fn load(&mut self) -> Result<Recovered, StorageError> {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(Recovered {
            hard: state.hard,
            floor: state.floor.clone(),
            entries: state
                .entries
                .values()
                .map(|e| (e.term, u32::try_from(e.size()).unwrap_or(u32::MAX), e.state))
                .collect(),
            memberships: state
                .entries
                .values()
                .filter_map(|e| match &e.payload {
                    Payload::Membership(m) => Some((e.index, m.clone())),
                    _ => None,
                })
                .collect(),
            intent: state.intent.clone(),
        })
    }

    fn save(&mut self, save: &Save) -> Result<(), StorageError> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(hard) = save.hard {
            state.hard = hard;
        }
        if let Some(after) = save.truncate_after {
            state.entries.split_off(&(after + 1));
        }
        for entry in &save.entries {
            state.entries.insert(entry.index, entry.clone());
        }
        if let Some(floor) = &save.floor {
            state.entries = state.entries.split_off(&(floor.index + 1));
            state.floor = floor.clone();
        }
        if let Some(intent) = &save.intent {
            state.intent.clone_from(intent);
        }
        Ok(())
    }

    fn read(
        &mut self,
        from: Index,
        to: Index,
        max_bytes: usize,
    ) -> Result<Vec<Entry>, StorageError> {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut entries = Vec::new();
        let mut bytes = 0;
        for (index, entry) in state.entries.range(from..=to) {
            bytes += entry.size();
            let gap = *index != from.saturating_add(entries.len() as u64);
            if gap || (bytes > max_bytes && !entries.is_empty()) {
                break;
            }
            entries.push(entry.clone());
        }
        Ok(entries)
    }
}
