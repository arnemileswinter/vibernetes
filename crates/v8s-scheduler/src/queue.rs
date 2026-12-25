//! The pods waiting to be placed.
//!
//! A pod is in one of four places: *active*, ready to be tried, highest priority first;
//! *backing off* after a failed try; *unschedulable*, parked until the cluster changes in a
//! way that might help; or *in flight*, being tried right now. Gated pods wait apart and are
//! never tried. The queue reads no clock: every operation is told the time.
//!
//! A back-off ends with the second it falls into, counted from the first time the queue
//! is told: the pods of one such window leave it together, the most important first. When
//! nothing is active, the pod that is furthest in its back-off after a rejection is tried
//! early; one whose attempt failed on an error serves its back-off in full.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use tokio::time::Instant;
use v8s_api::client::cache::ObjectKey;

use crate::plugins::Plugin;

pub const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
pub const MAX_BACKOFF: Duration = Duration::from_secs(10);
/// Back-offs that end within the same window of this length end together.
pub const BACKOFF_WINDOW: Duration = Duration::from_secs(1);
/// A parked pod is tried again after this long even if nothing seemed to change.
pub const MAX_UNSCHEDULABLE: Duration = Duration::from_secs(5 * 60);

/// A change in the cluster that may make a parked pod schedulable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClusterEvent {
    /// A node appeared, or changed in labels, taints, capacity or schedulability.
    NodeChanged,
    /// A pod left a node, or shrank.
    AssignedPodRemoved,
    /// A pod arrived on a node or changed its labels, or a node went away.
    AssignedPodChanged,
    /// A claim appeared or changed.
    ClaimChanged,
    /// A volume appeared or changed.
    VolumeChanged,
    StorageClassChanged,
    /// A node's CSI drivers changed, or a driver's own description.
    CsiDriverChanged,
    /// Published storage capacity appeared or changed.
    CapacityChanged,
    /// A volume was detached from a node.
    AttachmentRemoved,
    /// A ResourceClaim, ResourceSlice or DeviceTaintRule appeared, changed or went away.
    DevicesChanged,
    /// A DeviceClass appeared, changed or went away.
    DeviceClassChanged,
}

impl ClusterEvent {
    // Pods turned down by no plugin, for want of nodes, are helped by anything, and nobody
    // knows what helps those that an extender turned down.
    fn may_help(self, rejected_by: &BTreeSet<Plugin>) -> bool {
        if rejected_by.is_empty() || rejected_by.contains(&Plugin::Extender) {
            return true;
        }
        let relevant: &[Plugin] = match self {
            Self::NodeChanged => return true,
            Self::AssignedPodRemoved => &[
                Plugin::NodePorts,
                Plugin::NodeResourcesFit,
                Plugin::VolumeRestrictions,
                Plugin::NodeVolumeLimits,
                Plugin::PodTopologySpread,
                Plugin::InterPodAffinity,
                Plugin::DynamicResources,
            ],
            Self::AssignedPodChanged => &[Plugin::InterPodAffinity, Plugin::PodTopologySpread],
            Self::ClaimChanged => &[
                Plugin::VolumeBinding,
                Plugin::VolumeRestrictions,
                Plugin::VolumeZone,
                Plugin::NodeVolumeLimits,
            ],
            Self::VolumeChanged => &[Plugin::VolumeBinding, Plugin::VolumeZone],
            Self::StorageClassChanged => &[Plugin::VolumeBinding, Plugin::VolumeZone],
            Self::CsiDriverChanged => &[Plugin::VolumeBinding, Plugin::NodeVolumeLimits],
            Self::CapacityChanged => &[Plugin::VolumeBinding],
            Self::AttachmentRemoved => &[Plugin::NodeVolumeLimits],
            Self::DevicesChanged => &[Plugin::DynamicResources],
            // A class may be what serves an extended resource.
            Self::DeviceClassChanged => &[Plugin::DynamicResources, Plugin::NodeResourcesFit],
        };
        relevant.iter().any(|plugin| rejected_by.contains(plugin))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    Active,
    Backoff,
    Unschedulable {
        rejected_by: BTreeSet<Plugin>,
    },
    Gated,
    InFlight {
        cycle: u64,
        /// The pod itself changed since the attempt began.
        updated: bool,
    },
}

/// What the queue knows of a pod's way to a node.
#[derive(Debug, Clone, Copy)]
pub struct History {
    pub attempts: u32,
    /// When the pod became schedulable.
    pub schedulable: Instant,
    /// When the last attempt began.
    pub tried: Instant,
}

#[derive(Debug, Clone)]
struct Entry {
    key: ObjectKey,
    priority: i32,
    /// When the pod last entered the queue: the tie-break among equal priorities, and what
    /// its back-off counts from.
    queued: Instant,
    /// When the pod first became schedulable.
    first_queued: Instant,
    /// When it was last popped; when it was first queued if it never was.
    tried: Instant,
    sequence: u64,
    attempts: u32,
    /// Attempts that ended with the pod fitting nowhere.
    rejections: u32,
    /// Attempts that failed on an error since the last one that did not.
    errors: u32,
    place: Place,
}

impl Entry {
    // Higher priority first, then first come, first served.
    fn rank(&self) -> (i64, Instant, u64) {
        (-i64::from(self.priority), self.queued, self.sequence)
    }

    // The back-off grows with the errors in a row, or else with the rejections.
    fn failures(&self) -> u32 {
        if self.errors > 0 {
            self.errors
        } else {
            self.rejections
        }
    }
}

// The start of the window `at` falls into.
fn window(epoch: Instant, at: Instant) -> Instant {
    let since = at.saturating_duration_since(epoch);
    epoch + Duration::from_secs(since.as_secs())
}

type Rank = (i64, Instant, u64);

type Uid = Box<str>;

/// Holds one entry per pending pod of the cluster, so it is as large as that set.
#[derive(Debug)]
pub struct Queue {
    initial_backoff: Duration,
    max_backoff: Duration,
    pods: HashMap<Uid, Entry>,
    active: BTreeSet<(Rank, Uid)>,
    /// Rejected pods by the window their back-off ends in, then as when active.
    backoff: BTreeSet<(Instant, Rank, Uid)>,
    /// Pods whose attempt failed on an error, by the window their back-off ends in.
    error_backoff: BTreeSet<(Instant, Uid)>,
    /// Parked pods by the time they were parked, which is their time in the queue.
    unschedulable: BTreeSet<(Instant, Uid)>,
    cycle: u64,
    /// The cycle during which each kind of change last happened.
    changes: BTreeMap<ClusterEvent, u64>,
    sequence: u64,
    /// The first time the queue was told.
    epoch: Option<Instant>,
}

impl Default for Queue {
    fn default() -> Self {
        Self::new(INITIAL_BACKOFF, MAX_BACKOFF)
    }
}

impl Queue {
    /// A pod's back-off starts at `initial_backoff` and doubles up to `max_backoff`.
    #[must_use]
    pub fn new(initial_backoff: Duration, max_backoff: Duration) -> Self {
        Self {
            initial_backoff,
            max_backoff,
            pods: HashMap::new(),
            active: BTreeSet::new(),
            backoff: BTreeSet::new(),
            error_backoff: BTreeSet::new(),
            unschedulable: BTreeSet::new(),
            cycle: 0,
            changes: BTreeMap::new(),
            sequence: 0,
            epoch: None,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.pods.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pods.is_empty()
    }

    #[must_use]
    pub fn contains(&self, uid: &str) -> bool {
        self.pods.contains_key(uid)
    }

    fn epoch(&mut self, now: Instant) -> Instant {
        *self.epoch.get_or_insert(now)
    }

    // The start of the window in which the entry's back-off ends.
    fn backoff_window(&self, entry: &Entry) -> Instant {
        let doublings = entry.failures().saturating_sub(1).min(31);
        let backoff = self
            .initial_backoff
            .saturating_mul(1 << doublings)
            .min(self.max_backoff);
        // An entry is only ever linked after the queue was told the time.
        window(self.epoch.unwrap_or(entry.queued), entry.queued + backoff)
    }

    // A back-off lasts until the window it ends in is over.
    fn backing_off(&mut self, entry: &Entry, now: Instant) -> bool {
        let current = window(self.epoch(now), now);
        entry.failures() > 0 && self.backoff_window(entry) >= current
    }

    fn unlink(&mut self, uid: &str, entry: &Entry) {
        let uid: Uid = uid.into();
        match &entry.place {
            Place::Active => {
                self.active.remove(&(entry.rank(), uid));
            }
            Place::Backoff if entry.errors > 0 => {
                self.error_backoff
                    .remove(&(self.backoff_window(entry), uid));
            }
            Place::Backoff => {
                self.backoff
                    .remove(&(self.backoff_window(entry), entry.rank(), uid));
            }
            Place::Unschedulable { .. } => {
                self.unschedulable.remove(&(entry.queued, uid));
            }
            Place::Gated | Place::InFlight { .. } => {}
        }
    }

    fn link(&mut self, uid: &str, entry: &Entry) {
        let uid: Uid = uid.into();
        match &entry.place {
            Place::Active => {
                self.active.insert((entry.rank(), uid));
            }
            Place::Backoff if entry.errors > 0 => {
                self.error_backoff.insert((self.backoff_window(entry), uid));
            }
            Place::Backoff => {
                self.backoff
                    .insert((self.backoff_window(entry), entry.rank(), uid));
            }
            Place::Unschedulable { .. } => {
                self.unschedulable.insert((entry.queued, uid));
            }
            Place::Gated | Place::InFlight { .. } => {}
        }
    }

    fn place(&mut self, uid: &str, place: Place) {
        if let Some(mut entry) = self.pods.remove(uid) {
            self.unlink(uid, &entry);
            entry.place = place;
            self.link(uid, &entry);
            self.pods.insert(uid.into(), entry);
        }
    }

    // Out of the parking lot: straight to the front if the backoff is over.
    fn release(&mut self, uid: &str, now: Instant) {
        let Some(entry) = self.pods.get(uid).cloned() else {
            return;
        };
        let place = if self.backing_off(&entry, now) {
            Place::Backoff
        } else {
            Place::Active
        };
        self.place(uid, place);
    }

    /// A pending pod appeared, or changed in a way that may matter to its placement.
    pub fn upsert(&mut self, uid: &str, key: ObjectKey, priority: i32, gated: bool, now: Instant) {
        self.epoch(now);
        match self.pods.remove(uid) {
            None => {
                self.sequence += 1;
                let entry = Entry {
                    key,
                    priority,
                    queued: now,
                    first_queued: now,
                    tried: now,
                    sequence: self.sequence,
                    attempts: 0,
                    rejections: 0,
                    errors: 0,
                    place: if gated { Place::Gated } else { Place::Active },
                };
                self.link(uid, &entry);
                self.pods.insert(uid.into(), entry);
            }
            Some(mut entry) => {
                self.unlink(uid, &entry);
                entry.priority = priority;
                entry.key = key;
                if let Place::InFlight { updated, .. } = &mut entry.place {
                    // Its own change may be what the running attempt lacks.
                    *updated = true;
                } else if gated {
                    entry.place = Place::Gated;
                } else if matches!(entry.place, Place::Gated | Place::Unschedulable { .. }) {
                    if entry.place == Place::Gated {
                        entry.first_queued = now;
                    }
                    entry.place = Place::Active;
                    if self.backing_off(&entry, now) {
                        entry.place = Place::Backoff;
                    }
                }
                self.link(uid, &entry);
                self.pods.insert(uid.into(), entry);
            }
        }
    }

    pub fn remove(&mut self, uid: &str) {
        if let Some(entry) = self.pods.remove(uid) {
            self.unlink(uid, &entry);
        }
    }

    /// The next pod to try, which is then in flight until one of the `done_*` calls.
    pub fn pop(&mut self, now: Instant) -> Option<(Uid, ObjectKey)> {
        self.flush(now);
        let uid = match self.active.pop_first() {
            Some((_, uid)) => uid,
            // Nothing to do otherwise: a rejected pod need not sit out its back-off.
            None => self.backoff.pop_first()?.2,
        };
        self.cycle += 1;
        let entry = self.pods.get_mut(&uid)?;
        entry.attempts += 1;
        entry.tried = now;
        entry.place = Place::InFlight {
            cycle: self.cycle,
            updated: false,
        };
        Some((uid, entry.key.clone()))
    }

    fn flush(&mut self, now: Instant) {
        let current = window(self.epoch(now), now);
        while let Some((ends, _, uid)) = self.backoff.first().cloned() {
            if ends >= current {
                break;
            }
            self.place(&uid, Place::Active);
        }
        while let Some((ends, uid)) = self.error_backoff.first().cloned() {
            if ends >= current {
                break;
            }
            self.place(&uid, Place::Active);
        }
        while let Some((since, uid)) = self.unschedulable.first().cloned() {
            if since + MAX_UNSCHEDULABLE > now {
                break;
            }
            self.release(&uid, now);
        }
    }

    /// When [`Queue::pop`] may next return a pod although it returns none now.
    #[must_use]
    pub fn next_wake(&self) -> Option<Instant> {
        let rejected = self.backoff.first().map(|(ends, ..)| *ends);
        let errored = self.error_backoff.first().map(|(ends, _)| *ends);
        let backoff = match (rejected, errored) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
        .map(|ends| ends + BACKOFF_WINDOW);
        let parked = self
            .unschedulable
            .first()
            .map(|(since, _)| *since + MAX_UNSCHEDULABLE);
        match (backoff, parked) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    #[must_use]
    pub fn history(&self, uid: &str) -> Option<History> {
        self.pods.get(uid).map(|entry| History {
            attempts: entry.attempts,
            schedulable: entry.first_queued,
            tried: entry.tried,
        })
    }

    /// The pod in flight was placed. One that waits by now does so for something else.
    pub fn done_scheduled(&mut self, uid: &str) {
        let entry = self.pods.get(uid);
        if entry.is_some_and(|entry| matches!(entry.place, Place::InFlight { .. })) {
            self.remove(uid);
        }
    }

    /// The pod in flight fits nowhere. It is parked, unless a change that may help it
    /// happened while it was being tried: then the verdict may be stale and it only backs off.
    pub fn done_unschedulable(&mut self, uid: &str, rejected_by: BTreeSet<Plugin>, now: Instant) {
        let Some(entry) = self.pods.get_mut(uid) else {
            return;
        };
        let Place::InFlight { cycle, updated } = entry.place else {
            return;
        };
        entry.queued = now;
        entry.rejections = entry.rejections.saturating_add(1);
        entry.errors = 0;
        let stale = updated
            || self
                .changes
                .iter()
                .any(|(event, during)| *during >= cycle && event.may_help(&rejected_by));
        if stale {
            self.release(uid, now);
        } else {
            self.place(uid, Place::Unschedulable { rejected_by });
        }
    }

    /// The attempt on the pod in flight failed for a reason that is not the pod's.
    pub fn done_error(&mut self, uid: &str, now: Instant) {
        if let Some(entry) = self.pods.get_mut(uid)
            && matches!(entry.place, Place::InFlight { .. })
        {
            entry.queued = now;
            entry.errors = entry.errors.saturating_add(1);
            self.place(uid, Place::Backoff);
        }
    }

    /// The cluster changed: parked pods the change may help are tried again.
    pub fn cluster_changed(&mut self, event: ClusterEvent, now: Instant) {
        self.changes.insert(event, self.cycle);
        let helped: Vec<Uid> = self
            .pods
            .iter()
            .filter(|(_, entry)| match &entry.place {
                Place::Unschedulable { rejected_by } => event.may_help(rejected_by),
                _ => false,
            })
            .map(|(uid, _)| uid.clone())
            .collect();
        for uid in helped {
            self.release(&uid, now);
        }
    }

    /// Pods by place, for tests and diagnostics: active, backing off, unschedulable, gated.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for entry in self.pods.values() {
            let place = match entry.place {
                Place::Active => "active",
                Place::Backoff => "backoff",
                Place::Unschedulable { .. } => "unschedulable",
                Place::Gated => "gated",
                Place::InFlight { .. } => "in-flight",
            };
            *counts.entry(place).or_default() += 1;
        }
        counts
    }
}
