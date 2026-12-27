use std::collections::{BTreeMap, VecDeque};

use crate::entry::{Index, NodeId, SnapshotMeta};

/// State that exists only while this server leads.
pub(super) struct Leader {
    pub peers: BTreeMap<NodeId, Progress>,
    /// The entry this leader wrote on election; its commit commits all before.
    pub first_index: Index,
    /// When it began to lead.
    pub since: u64,
    /// Heartbeat round. A quorum answering a round proves leadership at the
    /// time the round was sent.
    pub seq: u64,
    pub heartbeat_due: u64,
    pub quorum_due: u64,
    pub reads: VecDeque<Read>,
    /// Target, deadline, whether it was told to start an election.
    pub transfer: Option<(NodeId, u64, bool)>,
}

pub(super) struct Read {
    pub id: u64,
    pub from: Option<NodeId>,
    pub index: Index,
    pub seq: u64,
}

pub(super) enum Snap {
    Opening,
    Reading {
        meta: SnapshotMeta,
        size: u64,
        offset: u64,
    },
    Sent {
        meta: SnapshotMeta,
        size: u64,
        offset: u64,
        done: bool,
        at: u64,
    },
    Installing {
        meta: SnapshotMeta,
        total: u64,
        since: u64,
    },
}

pub(super) enum Flow {
    /// One message at a time until the follower confirms where logs match.
    Probe {
        paused: bool,
    },
    /// Optimistic: messages follow each other within the byte window.
    Replicate,
    /// Waiting for entries the leader no longer holds in memory.
    Loading {
        probe: bool,
    },
    Snapshot(Snap),
}

pub(super) struct Progress {
    pub matched: Index,
    pub next: Index,
    pub flow: Flow,
    /// Last index, bytes and send time of each unacknowledged message.
    pub inflight: VecDeque<(Index, usize, u64)>,
    pub inflight_bytes: usize,
    pub acked_seq: u64,
    pub last_ack: u64,
    /// Whether it answered this leader at all: `last_ack` begins with the
    /// leadership.
    pub heard: bool,
}

impl Progress {
    pub fn new(next: Index, now: u64) -> Self {
        Self {
            matched: 0,
            next,
            flow: Flow::Probe { paused: false },
            inflight: VecDeque::new(),
            inflight_bytes: 0,
            acked_seq: 0,
            last_ack: now,
            heard: false,
        }
    }

    pub fn hear(&mut self, now: u64) {
        self.last_ack = now;
        self.heard = true;
    }

    pub fn acknowledge(&mut self, index: Index) {
        self.matched = self.matched.max(index);
        self.next = self.next.max(index.saturating_add(1));
        while self.inflight.front().is_some_and(|sent| sent.0 <= index) {
            if let Some(sent) = self.inflight.pop_front() {
                // Every message in flight was added when it was sent; an underflow is a
                // broken window and is to fail loudly.
                self.inflight_bytes -= sent.1;
            }
        }
    }

    pub fn probe(&mut self, next: Index, paused: bool) {
        self.next = next.max(self.matched.saturating_add(1));
        self.flow = Flow::Probe { paused };
        self.inflight.clear();
        self.inflight_bytes = 0;
    }

    pub fn in_snapshot(&self) -> bool {
        matches!(self.flow, Flow::Snapshot(_))
    }
}
