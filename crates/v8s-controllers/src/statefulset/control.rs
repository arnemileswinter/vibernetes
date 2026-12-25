//! What one sync of a StatefulSet does: a plan made from the observed set, its two revisions,
//! its pods and their claims, with nothing read or written on the way.

use std::borrow::Cow;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;

use super::claims::{ClaimPod, Claims, claims_match_retention_policy, pod_claim_is_stale};
use super::set::{
    Condition, Set, Status, Strategy, is_created, is_pending, is_running_and_ready, is_terminating,
    is_unavailable, ordinal, pod_name, pod_revision,
};
use crate::framework::{is_pod_available, is_pod_terminal};

pub(super) const PROGRESSING: &str = "Progressing";
pub(super) const RECREATE_IN_PROGRESS: &str = "RecreateInProgress";
pub(super) const RECREATE_COMPLETED: &str = "RecreateCompleted";

/// Which of the set's two revisions a new pod is made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Revision {
    Current,
    Update,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Action {
    /// Create the pod at an ordinal, and before it the claims it mounts.
    Create { ordinal: i32, revision: Revision },
    /// Delete a pod. One deleted to be replaced by the update revision no longer counts as
    /// a current replica.
    Delete { pod: String, for_update: bool },
    /// Create the claims a pending pod waits for.
    CreateClaims { pod: String },
    /// Give the pod's claims the owners the retention policy asks for.
    UpdateClaimOwners { pod: String },
    /// Bring the pod's identity, volumes and claims in line with the set.
    Update { pod: String },
    /// Report where a Recreate rollout stands.
    Progressing { message: &'static str },
}

/// Units of actions. A unit's actions run in order and stop at the first failure. The units
/// of a burst phase are independent of each other; otherwise a failure ends the plan. No
/// phase starts after one that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Phase {
    pub burst: bool,
    pub units: Vec<Vec<Action>>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Plan {
    /// The status to report, before the actions' own effects on it.
    pub status: Status,
    pub phases: Vec<Phase>,
    /// Why the plan ends early although every action worked.
    pub failure: Option<String>,
}

pub(super) struct Observed<'a> {
    pub set: &'a Set,
    /// The names of the revisions.
    pub current: &'a str,
    pub update: &'a str,
    pub collision_count: i32,
    pub pods: &'a [Pod],
    pub claims: &'a Claims,
    pub now: Timestamp,
}

fn count_replicas(status: &mut Status, observed: &Observed<'_>) {
    let min_ready = observed.set.spec.min_ready_seconds;
    for pod in observed.pods {
        if is_created(pod) {
            status.replicas += 1;
        }
        if is_running_and_ready(pod) {
            status.ready_replicas += 1;
            if is_pod_available(pod, min_ready, observed.now) {
                status.available_replicas += 1;
            }
        }
        if is_created(pod) && !is_terminating(pod) {
            let revision = pod_revision(pod);
            if revision == observed.current {
                status.current_replicas += 1;
            }
            if revision == observed.update {
                status.updated_replicas += 1;
            }
        }
    }
}

/// Sets the `Progressing` condition. Its transition time moves only when its status does.
pub(super) fn set_progressing(
    status: &mut Status,
    condition_status: &str,
    reason: &str,
    message: &str,
    now: Timestamp,
) {
    let new = Condition {
        type_: PROGRESSING.into(),
        status: condition_status.into(),
        last_transition_time: Some(Time(now)),
        reason: reason.into(),
        message: message.into(),
    };
    match status
        .conditions
        .iter_mut()
        .find(|condition| condition.type_ == PROGRESSING)
    {
        None => status.conditions.push(new),
        Some(current) => {
            if current.status == new.status {
                if current.reason == new.reason && current.message == new.message {
                    return;
                }
            } else {
                current.last_transition_time = new.last_transition_time;
            }
            current.status = new.status;
            current.reason = new.reason;
            current.message = new.message;
        }
    }
}

/// Moves the current revision up to the update revision once every replica runs it and is
/// ready.
pub(super) fn complete_update(set: &Set, status: &mut Status, now: Timestamp) {
    let replicas = set.replicas();
    if status.updated_replicas == replicas
        && status.ready_replicas == replicas
        && status.replicas == replicas
    {
        status.current_replicas = status.updated_replicas;
        status.current_revision.clone_from(&status.update_revision);
        let progressing = status.conditions.iter().any(|c| c.type_ == PROGRESSING);
        if progressing && set.strategy() == Strategy::Recreate {
            set_progressing(
                status,
                "False",
                RECREATE_COMPLETED,
                "All pods recreated successfully",
                now,
            );
        }
    }
}

/// Whether the status differs from the stored one in a way worth a write.
pub(super) fn inconsistent_status(set: &Set, status: &Status) -> bool {
    let old = &set.status;
    status.observed_generation > old.observed_generation
        || status.replicas != old.replicas
        || status.current_replicas != old.current_replicas
        || status.ready_replicas != old.ready_replicas
        || status.updated_replicas != old.updated_replicas
        || status.current_revision != old.current_revision
        || status.available_replicas != old.available_replicas
        || status.update_revision != old.update_revision
        || status.conditions != old.conditions
}

/// At least one; a percentage is of the replicas above the partition, rounded down.
pub(super) fn max_unavailable(set: &Set) -> Result<i32, String> {
    let Some(rolling_update) = &set.spec.update_strategy.rolling_update else {
        return Ok(1);
    };
    let Some(max_unavailable) = &rolling_update.max_unavailable else {
        return Ok(1);
    };
    let range = (set.replicas() - rolling_update.partition).max(0);
    max_unavailable
        .scaled_value(range, false)
        .map(|value| value.max(1))
        .map_err(|error| error.to_string())
}

struct Planner<'a> {
    observed: &'a Observed<'a>,
    monotonic: bool,
    replicas: Vec<Cow<'a, Pod>>,
    /// Pods beyond the set's ordinals, highest first.
    condemned: Vec<&'a Pod>,
    first_unavailable: Option<String>,
}

impl<'a> Planner<'a> {
    fn new(observed: &'a Observed<'a>) -> Self {
        let set = observed.set;
        let start = set.start_ordinal();
        let mut slots: Vec<Option<&Pod>> = (0..set.replicas()).map(|_| None).collect();
        let mut condemned = Vec::new();
        for pod in observed.pods {
            let ordinal = ordinal(pod);
            if set.in_ordinal_range(ordinal) {
                if let Some(slot) = usize::try_from(ordinal - start)
                    .ok()
                    .and_then(|index| slots.get_mut(index))
                {
                    *slot = Some(pod);
                }
            } else if ordinal >= 0 {
                condemned.push(pod);
            }
        }
        let replicas: Vec<Cow<'a, Pod>> = (start..)
            .zip(slots)
            .map(|(ordinal, slot)| match slot {
                Some(pod) => Cow::Borrowed(pod),
                None => Cow::Owned(Self::missing(observed, ordinal)),
            })
            .collect();
        condemned.sort_by_key(|pod| std::cmp::Reverse(ordinal(pod)));

        let min_ready = set.spec.min_ready_seconds;
        let first_unavailable = replicas
            .iter()
            .map(|pod| &**pod)
            .chain(condemned.iter().rev().copied())
            .find(|pod| is_unavailable(pod, min_ready, observed.now))
            .map(|pod| pod_name(pod).to_owned());
        Self {
            observed,
            monotonic: !set.allows_burst(),
            replicas,
            condemned,
            first_unavailable,
        }
    }

    /// A pod below the partition, or one that replaces a current replica while no partition
    /// is given, is made from the current revision; any other from the update revision.
    fn revision_of_new(observed: &Observed<'_>, ordinal: i32) -> Revision {
        let set = observed.set;
        let below = match &set.spec.update_strategy.rolling_update {
            None => {
                set.strategy() == Strategy::RollingUpdate
                    && ordinal
                        < set
                            .start_ordinal()
                            .saturating_add(set.status.current_replicas)
            }
            Some(rolling_update) => {
                ordinal < set.start_ordinal().saturating_add(rolling_update.partition)
            }
        };
        if below {
            Revision::Current
        } else {
            Revision::Update
        }
    }

    fn missing(observed: &Observed<'_>, ordinal: i32) -> Pod {
        let revision = match Self::revision_of_new(observed, ordinal) {
            Revision::Current => observed.current,
            Revision::Update => observed.update,
        };
        observed.set.missing_pod(ordinal, revision)
    }

    fn set(&self) -> &'a Set {
        self.observed.set
    }

    fn available(&self, pod: &Pod) -> bool {
        is_pod_available(pod, self.set().spec.min_ready_seconds, self.observed.now)
    }

    fn unavailable(&self, pod: &Pod) -> bool {
        is_unavailable(pod, self.set().spec.min_ready_seconds, self.observed.now)
    }

    fn claims_match(&self, pod: &Pod) -> bool {
        claims_match_retention_policy(self.set(), self.observed.claims, ClaimPod::of(pod))
    }

    fn delete(pod: &Pod, for_update: bool) -> Action {
        Action::Delete {
            pod: pod_name(pod).to_owned(),
            for_update,
        }
    }

    /// The actions for one replica, and whether an ordered rollout stops here.
    fn replica(&self, pod: &Pod) -> (Vec<Action>, bool) {
        let name = || pod_name(pod).to_owned();
        if is_pod_terminal(pod) {
            let actions = if is_terminating(pod) {
                Vec::new()
            } else {
                vec![Self::delete(pod, false)]
            };
            return (actions, true);
        }
        if !is_created(pod) {
            if pod_claim_is_stale(self.set(), self.observed.claims, ClaimPod::of(pod)) {
                return (Vec::new(), true);
            }
            let ordinal = ordinal(pod);
            let revision = Self::revision_of_new(self.observed, ordinal);
            return (vec![Action::Create { ordinal, revision }], true);
        }
        let mut actions = Vec::new();
        if is_pending(pod) && !self.set().spec.volume_claim_templates.is_empty() {
            actions.push(Action::CreateClaims { pod: name() });
        }
        if self.monotonic
            && (is_terminating(pod) || !is_running_and_ready(pod) || !self.available(pod))
        {
            return (actions, true);
        }
        let consistent = self.set().identity_matches(pod)
            && self.set().storage_matches(pod)
            && self.claims_match(pod);
        if !consistent {
            actions.push(Action::Update { pod: name() });
        }
        (actions, false)
    }

    /// The action for one pod beyond the set's ordinals, and whether an ordered rollout
    /// stops here: it waits for a pod on its way out and for unhealthy pods other than the
    /// first one, and removes one pod at a time.
    fn condemn(&self, pod: &Pod) -> (Option<Action>, bool) {
        if is_terminating(pod) {
            return (None, self.monotonic);
        }
        let first_unavailable = self.first_unavailable.as_deref() == Some(pod_name(pod));
        if self.monotonic
            && !first_unavailable
            && (!is_running_and_ready(pod) || !self.available(pod))
        {
            return (None, true);
        }
        (Some(Self::delete(pod, false)), true)
    }

    fn claim_owner_updates(&self) -> impl Iterator<Item = Action> + '_ {
        self.condemned
            .iter()
            .filter(|pod| !self.claims_match(pod))
            .map(|pod| Action::UpdateClaimOwners {
                pod: pod_name(pod).to_owned(),
            })
    }

    /// Scaling, in order: every replica up and healthy from the lowest ordinal, then the
    /// condemned pods down from the highest. Returns whether the rollout stops here.
    fn ordered(&self, phases: &mut Vec<Phase>) -> bool {
        let mut units = Vec::new();
        let stopped = 'scale: {
            for pod in &self.replicas {
                let (actions, stop) = self.replica(pod);
                if !actions.is_empty() {
                    units.push(actions);
                }
                if stop {
                    break 'scale true;
                }
            }
            units.extend(self.claim_owner_updates().map(|action| vec![action]));
            for pod in &self.condemned {
                let (action, stop) = self.condemn(pod);
                units.extend(action.map(|action| vec![action]));
                if stop {
                    break 'scale true;
                }
            }
            false
        };
        push_phase(phases, false, units);
        stopped
    }

    /// Scaling, all at once: the condemned pods go and the replicas come regardless of each
    /// other's health.
    fn burst(&self, phases: &mut Vec<Phase>) {
        let owners = self.claim_owner_updates().map(|action| vec![action]);
        push_phase(phases, true, owners.collect());
        let deletions = self
            .condemned
            .iter()
            .filter_map(|pod| self.condemn(pod).0)
            .map(|action| vec![action]);
        push_phase(phases, true, deletions.collect());
        let replicas = self
            .replicas
            .iter()
            .map(|pod| self.replica(pod).0)
            .filter(|actions| !actions.is_empty());
        push_phase(phases, true, replicas.collect());
    }

    /// Deletes every pod of another revision than the update revision. Returns whether any
    /// such pod is left.
    fn recreate(&self, phases: &mut Vec<Phase>) -> bool {
        let old: Vec<&Pod> = self
            .replicas
            .iter()
            .map(|pod| &**pod)
            .chain(self.condemned.iter().copied())
            .filter(|pod| is_created(pod) && pod_revision(pod) != self.observed.update)
            .collect();
        let deletions = old
            .iter()
            .filter(|pod| !is_terminating(pod))
            .map(|pod| vec![Self::delete(pod, false)]);
        push_phase(phases, true, deletions.collect());
        !old.is_empty()
    }

    /// The pods to delete so that they come back at the update revision: from the highest
    /// ordinal down to the partition, as many as may be unavailable at once.
    fn rolling_update(&self, max_unavailable: i32) -> Vec<Action> {
        let set = self.set();
        let partition = set
            .spec
            .update_strategy
            .rolling_update
            .as_ref()
            .map_or(0, |rolling_update| rolling_update.partition);
        let update_min = usize::try_from(partition).unwrap_or(0);
        let targets = || self.replicas.iter().skip(update_min).rev();
        let outdated = |pod: &Pod| pod_revision(pod) != self.observed.update;
        let parallel = set.allows_burst();

        let unavailable = targets().filter(|pod| self.unavailable(pod)).count();
        let unavailable = i32::try_from(unavailable).unwrap_or(i32::MAX);
        let unavailable_outdated = parallel
            && targets().any(|pod| self.unavailable(pod) && outdated(pod) && !is_terminating(pod));
        if unavailable >= max_unavailable && !unavailable_outdated {
            return Vec::new();
        }
        let budget = usize::try_from(max_unavailable - unavailable).unwrap_or(0);
        if parallel {
            // Outdated pods that are down anyway cost no availability.
            let broken = targets()
                .filter(|pod| outdated(pod) && !self.available(pod) && !is_terminating(pod));
            let healthy = targets()
                .filter(|pod| outdated(pod) && !self.unavailable(pod))
                .take(budget);
            broken
                .chain(healthy)
                .map(|pod| Self::delete(pod, true))
                .collect()
        } else {
            targets()
                .filter(|pod| outdated(pod) && !is_terminating(pod))
                .take(budget)
                .map(|pod| Self::delete(pod, true))
                .collect()
        }
    }
}

fn push_phase(phases: &mut Vec<Phase>, burst: bool, units: Vec<Vec<Action>>) {
    if !units.is_empty() {
        phases.push(Phase { burst, units });
    }
}

fn progressing(message: &'static str) -> Phase {
    Phase {
        burst: false,
        units: vec![vec![Action::Progressing { message }]],
    }
}

pub(super) fn plan(observed: &Observed<'_>) -> Plan {
    let set = observed.set;
    let mut status = Status {
        observed_generation: set.meta.generation,
        current_revision: observed.current.to_owned(),
        update_revision: observed.update.to_owned(),
        collision_count: Some(observed.collision_count),
        conditions: set.status.conditions.clone(),
        ..Status::default()
    };
    count_replicas(&mut status, observed);
    let mut plan = Plan {
        status,
        phases: Vec::new(),
        failure: None,
    };
    if set.meta.is_deleting() {
        return plan;
    }
    let planner = Planner::new(observed);
    let strategy = set.strategy();

    if strategy == Strategy::Recreate {
        if planner.recreate(&mut plan.phases) {
            plan.phases.push(progressing("Deleting old revision pods"));
            return plan;
        }
        if observed.current != observed.update {
            plan.phases
                .push(progressing("Waiting for new-revision pods to be created"));
        }
    }

    if planner.monotonic {
        if planner.ordered(&mut plan.phases) {
            return plan;
        }
    } else {
        planner.burst(&mut plan.phases);
    }

    if strategy == Strategy::RollingUpdate {
        match max_unavailable(set) {
            Ok(max_unavailable) => {
                let deletions = planner.rolling_update(max_unavailable);
                let units = deletions.into_iter().map(|action| vec![action]).collect();
                push_phase(&mut plan.phases, false, units);
            }
            Err(error) => plan.failure = Some(error),
        }
    }
    plan
}
