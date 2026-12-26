use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};

use tokio::sync::mpsc;

use crate::state::cost;
use crate::store::Shared;
use crate::{Event, Revision};

/// Changes under a prefix in commit order: first replayed from the event ring,
/// then live. Events are shared with every other watcher.
pub struct Watch {
    pub(crate) replay: std::vec::IntoIter<Arc<Event>>,
    pub(crate) live: mpsc::Receiver<Arc<Event>>,
    pub(crate) lagged: Arc<AtomicBool>,
    pub(crate) pending: Arc<AtomicUsize>,
    pub(crate) shared: Arc<Shared>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WatchError {
    /// Events after the requested revision are no longer all in the ring.
    #[error("revision is older than {compacted}, the oldest that can be watched from")]
    Compacted {
        compacted: Revision,
        current: Revision,
    },
    #[error("revision is newer than the current revision {current}")]
    FutureRevision { current: Revision },
    #[error("too many watchers")]
    TooManyWatchers,
}

/// Why a watch ended. Events received before it are valid; events after are missing.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WatchClosed {
    /// The watcher's queue filled up, by count or by size, or the state was replaced
    /// by a dump.
    #[error("watcher missed events")]
    Lagged,
    #[error("store is closed")]
    StoreClosed,
}

impl Watch {
    pub async fn recv(&mut self) -> Result<Arc<Event>, WatchClosed> {
        if let Some(event) = self.replay.next() {
            return Ok(event);
        }
        match self.live.recv().await {
            Some(event) => {
                self.pending.fetch_sub(cost(&event), Ordering::AcqRel);
                Ok(event)
            }
            None => Err(self.closed()),
        }
    }

    /// The next event, or `None` if every change was received that was committed before
    /// the call or that any other watch has delivered.
    pub fn try_recv(&mut self) -> Result<Option<Arc<Event>>, WatchClosed> {
        if let Some(event) = self.replay.next() {
            return Ok(Some(event));
        }
        let received = {
            // While a commit is being published some watches have its events and some not.
            let _published = self
                .shared
                .state
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            self.live.try_recv()
        };
        match received {
            Ok(event) => {
                self.pending.fetch_sub(cost(&event), Ordering::AcqRel);
                Ok(Some(event))
            }
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(self.closed()),
        }
    }

    fn closed(&self) -> WatchClosed {
        if self.lagged.load(Ordering::Acquire) {
            WatchClosed::Lagged
        } else {
            WatchClosed::StoreClosed
        }
    }

    /// The revision up to which this watch has delivered every event, or
    /// `None` while events are pending or after the watch was closed.
    pub fn progress(&self) -> Option<Revision> {
        let state = self
            .shared
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let idle = self.replay.as_slice().is_empty() && self.live.is_empty();
        (idle && !self.live.is_closed()).then_some(state.revision)
    }
}
