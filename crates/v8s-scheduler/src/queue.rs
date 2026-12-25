//! The pods waiting to be placed.
//!
//! A pod is in one of four places: *active*, ready to be tried, highest priority first;
//! *backing off* after a failed try; *unschedulable*, parked until the cluster changes in a
//! way that might help; or *in flight*, being tried right now. Gated pods wait apart and are
//! never tried. The queue reads no clock: every operation is told the time.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use tokio::time::Instant;
use v8s_api::client::cache::ObjectKey;

use crate::plugins::Plugin;

pub const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
pub const MAX_BACKOFF: Duration = Duration::from_secs(10);
/// A parked pod is tried again after this long even if nothing seemed to change.
pub const MAX_UNSCHEDULABLE: Duration = Duration::from_secs(5 * 60);

/// A change in the cluster that may make a parked pod schedulable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// A ResourceClaim, ResourceSlice, DeviceClass or DeviceTaintRule appeared, changed
    /// or went away.
    DevicesChanged,
}

impl ClusterEvent {
    // Pods that failed without a rejecting plugin, on an error, are helped by anything.
    fn may_help(self, rejected_by: &BTreeSet<Plugin>) -> bool {
        if rejected_by.is_empty() {
            return true;
        }
        let relevant: &[Plugin] = match self {
            Self::NodeChanged | Self::AssignedPodRemoved => return true,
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
        };
        relevant.iter().any(|plugin| rejected_by.contains(plugin))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    Active,
    Backoff,
    Unschedulable { rejected_by: BTreeSet<Plugin> },
    Gated,
    InFlight { cycle: u64 },
}

#[derive(Debug, Clone)]
struct Entry {
    key: ObjectKey,
    priority: i32,
    /// When the pod last entered the queue; the tie-break among equal priorities.
    queued: Instant,
    /// When the pod first became schedulable.
    first_queued: Instant,
    sequence: u64,
    attempts: u32,
    last_attempt: Instant,
    place: Place,
}

impl Entry {
    // Higher priority first, then first come, first served.
    fn rank(&self) -> (i64, Instant, u64) {
        (-i64::from(self.priority), self.queued, self.sequence)
    }

    fn backoff_until(&self) -> Instant {
        let doublings = self.attempts.saturating_sub(1).min(16);
        let backoff = INITIAL_BACKOFF
            .saturating_mul(1 << doublings)
            .min(MAX_BACKOFF);
        self.last_attempt + backoff
    }
}

type Uid = Box<str>;

/// Holds one entry per pending pod of the cluster, so it is as large as that set.
#[derive(Debug, Default)]
pub struct Queue {
    pods: HashMap<Uid, Entry>,
    active: BTreeSet<((i64, Instant, u64), Uid)>,
    backoff: BTreeSet<(Instant, Uid)>,
    /// Parked pods by the time they were parked.
    unschedulable: BTreeSet<(Instant, Uid)>,
    cycle: u64,
    /// The cycle during which the cluster last changed.
    moved_in_cycle: Option<u64>,
    sequence: u64,
}

impl Queue {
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

    fn unlink(&mut self, uid: &str, entry: &Entry) {
        let uid: Uid = uid.into();
        match &entry.place {
            Place::Active => {
                self.active.remove(&(entry.rank(), uid));
            }
            Place::Backoff => {
                self.backoff.remove(&(entry.backoff_until(), uid));
            }
            Place::Unschedulable { .. } => {
                self.unschedulable.remove(&(entry.last_attempt, uid));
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
            Place::Backoff => {
                self.backoff.insert((entry.backoff_until(), uid));
            }
            Place::Unschedulable { .. } => {
                self.unschedulable.insert((entry.last_attempt, uid));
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
        let Some(entry) = self.pods.get(uid) else {
            return;
        };
        let place = if entry.attempts > 0 && entry.backoff_until() > now {
            Place::Backoff
        } else {
            Place::Active
        };
        self.place(uid, place);
    }

    /// A pending pod appeared, or changed in a way that may matter to its placement.
    pub fn upsert(&mut self, uid: &str, key: ObjectKey, priority: i32, gated: bool, now: Instant) {
        match self.pods.remove(uid) {
            None => {
                self.sequence += 1;
                let entry = Entry {
                    key,
                    priority,
                    queued: now,
                    first_queued: now,
                    sequence: self.sequence,
                    attempts: 0,
                    last_attempt: now,
                    place: if gated { Place::Gated } else { Place::Active },
                };
                self.link(uid, &entry);
                self.pods.insert(uid.into(), entry);
            }
            Some(mut entry) => {
                self.unlink(uid, &entry);
                entry.priority = priority;
                entry.key = key;
                let in_flight = matches!(entry.place, Place::InFlight { .. });
                if gated && !in_flight {
                    entry.place = Place::Gated;
                } else if matches!(entry.place, Place::Gated | Place::Unschedulable { .. }) {
                    if entry.place == Place::Gated {
                        entry.first_queued = now;
                    }
                    entry.place = Place::Active;
                    if entry.attempts > 0 && entry.backoff_until() > now {
                        entry.place = Place::Backoff;
                    }
                }
                if in_flight {
                    // Its own change may be what the running attempt lacks.
                    self.moved_in_cycle = Some(self.cycle);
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
        let (_, uid) = self.active.pop_first()?;
        self.cycle += 1;
        let entry = self.pods.get_mut(&uid)?;
        entry.attempts += 1;
        entry.last_attempt = now;
        entry.place = Place::InFlight { cycle: self.cycle };
        Some((uid, entry.key.clone()))
    }

    fn flush(&mut self, now: Instant) {
        while let Some((until, uid)) = self.backoff.first().cloned() {
            if until > now {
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
        let backoff = self.backoff.first().map(|(until, _)| *until);
        let parked = self
            .unschedulable
            .first()
            .map(|(since, _)| *since + MAX_UNSCHEDULABLE);
        match (backoff, parked) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// How often the pod was tried and how long it has been schedulable.
    #[must_use]
    pub fn history(&self, uid: &str, now: Instant) -> Option<(u32, Duration)> {
        let entry = self.pods.get(uid)?;
        Some((
            entry.attempts,
            now.saturating_duration_since(entry.first_queued),
        ))
    }

    /// The pod in flight was placed.
    pub fn done_scheduled(&mut self, uid: &str) {
        self.remove(uid);
    }

    /// The pod in flight fits nowhere. It is parked, unless the cluster changed while it was
    /// being tried: then the verdict may be stale and it only backs off.
    pub fn done_unschedulable(&mut self, uid: &str, rejected_by: BTreeSet<Plugin>, now: Instant) {
        let Some(Place::InFlight { cycle }) = self.pods.get(uid).map(|e| e.place.clone()) else {
            return;
        };
        if let Some(entry) = self.pods.get_mut(uid) {
            entry.queued = now;
        }
        if self.moved_in_cycle.is_some_and(|moved| moved >= cycle) {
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
            self.place(uid, Place::Backoff);
        }
    }

    /// The cluster changed: parked pods the change may help are tried again.
    pub fn cluster_changed(&mut self, event: ClusterEvent, now: Instant) {
        self.moved_in_cycle = Some(self.cycle);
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
