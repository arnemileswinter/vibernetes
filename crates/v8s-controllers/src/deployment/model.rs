//! A Deployment and its ReplicaSets as the rollout arithmetic sees them, and that arithmetic:
//! which ReplicaSet is the new one, how large each may be, what the revision annotations say.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, Time as MetaTime};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use v8s_api::client::Object;
use v8s_api::intstr::IntOrString;
use v8s_api::time::Time;

use crate::framework::Error;

pub(super) const REVISION_ANNOTATION: &str = "deployment.kubernetes.io/revision";
pub(super) const REVISION_HISTORY_ANNOTATION: &str = "deployment.kubernetes.io/revision-history";
pub(super) const DESIRED_REPLICAS_ANNOTATION: &str = "deployment.kubernetes.io/desired-replicas";
pub(super) const MAX_REPLICAS_ANNOTATION: &str = "deployment.kubernetes.io/max-replicas";
pub(super) const ROLLBACK_TO_ANNOTATION: &str = "deprecated.deployment.rollback.to";
pub(super) const POD_TEMPLATE_HASH_LABEL: &str = "pod-template-hash";
/// The most characters the revision history annotation of a ReplicaSet may hold.
pub(super) const REVISION_HISTORY_LIMIT_CHARS: usize = 2000;

/// Annotations that describe one object's rollout state and are never copied between a
/// Deployment and its ReplicaSets.
const ANNOTATIONS_NOT_COPIED: [&str; 9] = [
    "kubectl.kubernetes.io/last-applied-configuration",
    REVISION_ANNOTATION,
    REVISION_HISTORY_ANNOTATION,
    DESIRED_REPLICAS_ANNOTATION,
    MAX_REPLICAS_ANNOTATION,
    ROLLBACK_TO_ANNOTATION,
    "scheduling.kubernetes.io/workload-name",
    "scheduling.kubernetes.io/group-template-name",
    "scheduling.kubernetes.io/parent-composite-pod-group",
];

pub(super) type Annotations = BTreeMap<String, String>;

fn one() -> i32 {
    1
}

fn is_zero(n: &i32) -> bool {
    *n == 0
}

fn is_zero_i64(n: &i64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RollingUpdate {
    pub max_surge: Option<IntOrString>,
    pub max_unavailable: Option<IntOrString>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Strategy {
    #[serde(default, rename = "type")]
    pub type_: Option<String>,
    #[serde(default)]
    pub rolling_update: Option<RollingUpdate>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeploymentSpec {
    #[serde(default = "one")]
    pub replicas: i32,
    #[serde(default)]
    pub selector: Option<LabelSelector>,
    #[serde(default)]
    pub template: Value,
    #[serde(default)]
    pub strategy: Strategy,
    #[serde(default)]
    pub min_ready_seconds: i32,
    #[serde(default)]
    pub revision_history_limit: Option<i32>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub progress_deadline_seconds: Option<i32>,
}

impl Default for DeploymentSpec {
    fn default() -> Self {
        Self {
            replicas: 1,
            selector: None,
            template: Value::Null,
            strategy: Strategy::default(),
            min_ready_seconds: 0,
            revision_history_limit: None,
            paused: false,
            progress_deadline_seconds: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Condition {
    #[serde(rename = "type")]
    pub type_: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_update_time: Option<MetaTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<MetaTime>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeploymentStatus {
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub observed_generation: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub replicas: i32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub updated_replicas: i32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ready_replicas: i32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub available_replicas: i32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unavailable_replicas: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminating_replicas: Option<i32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collision_count: Option<i32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct Metadata {
    #[serde(default)]
    pub annotations: Option<Annotations>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct DeploymentDocument {
    #[serde(default)]
    metadata: Metadata,
    #[serde(default)]
    spec: DeploymentSpec,
    #[serde(default)]
    status: DeploymentStatus,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Deployment {
    pub name: String,
    pub generation: i64,
    pub annotations: Annotations,
    pub spec: DeploymentSpec,
    pub status: DeploymentStatus,
}

impl Deployment {
    /// Reads a Deployment, filling in what the API server defaults.
    pub(super) fn decode(object: &Object) -> Result<Self, Error> {
        let document: DeploymentDocument = object.decode()?;
        let mut spec = document.spec;
        if spec.strategy.type_.is_none() {
            spec.strategy.type_ = Some("RollingUpdate".into());
        }
        if spec.strategy.type_.as_deref() == Some("RollingUpdate") {
            let rolling = spec.strategy.rolling_update.get_or_insert_default();
            let quarter = || Some(IntOrString::String("25%".into()));
            rolling.max_surge = rolling.max_surge.take().or_else(quarter);
            rolling.max_unavailable = rolling.max_unavailable.take().or_else(quarter);
        }
        spec.revision_history_limit = spec.revision_history_limit.or(Some(10));
        spec.progress_deadline_seconds = spec.progress_deadline_seconds.or(Some(600));
        Ok(Self {
            name: object.meta.name.to_string(),
            generation: object.meta.generation,
            annotations: document.metadata.annotations.unwrap_or_default(),
            spec,
            status: document.status,
        })
    }

    pub(super) fn is_rolling_update(&self) -> bool {
        self.spec.strategy.type_.as_deref() == Some("RollingUpdate")
    }

    /// `None` when the deadline is switched off.
    pub(super) fn progress_deadline(&self) -> Option<i32> {
        self.spec
            .progress_deadline_seconds
            .filter(|seconds| *seconds != i32::MAX)
    }

    pub(super) fn history_limit(&self) -> Option<i32> {
        self.spec
            .revision_history_limit
            .filter(|limit| *limit != i32::MAX)
    }

    /// The revision a rollback was asked for through the legacy annotation; 0 means the
    /// previous one.
    pub(super) fn rollback_to(&self) -> Option<i64> {
        self.annotations
            .get(ROLLBACK_TO_ANNOTATION)
            .filter(|revision| !revision.is_empty())
            .and_then(|revision| revision.parse().ok())
    }

    fn fenceposts(&self) -> (i32, i32) {
        let rolling = self.spec.strategy.rolling_update.as_ref();
        resolve_fenceposts(
            rolling.and_then(|rolling| rolling.max_surge.as_ref()),
            rolling.and_then(|rolling| rolling.max_unavailable.as_ref()),
            self.spec.replicas,
        )
    }

    /// How many pods may be missing during a rolling update.
    pub(super) fn max_unavailable(&self) -> i32 {
        if !self.is_rolling_update() || self.spec.replicas == 0 {
            return 0;
        }
        self.fenceposts().1.min(self.spec.replicas)
    }

    /// How many pods beyond `spec.replicas` may exist during a rolling update.
    pub(super) fn max_surge(&self) -> i32 {
        if !self.is_rolling_update() {
            return 0;
        }
        self.fenceposts().0
    }

    /// The most pods the deployment may have during a rolling update.
    pub(super) fn max_replicas(&self) -> i32 {
        self.spec.replicas.saturating_add(self.max_surge())
    }

    #[cfg(test)]
    pub(super) fn min_available(&self) -> i32 {
        if !self.is_rolling_update() {
            return 0;
        }
        self.spec.replicas - self.max_unavailable()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ReplicaSetCondition {
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub last_transition_time: Option<MetaTime>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ReplicaSetStatus {
    #[serde(default)]
    pub replicas: i32,
    #[serde(default)]
    pub ready_replicas: i32,
    #[serde(default)]
    pub available_replicas: i32,
    #[serde(default)]
    pub terminating_replicas: Option<i32>,
    #[serde(default)]
    pub observed_generation: i64,
    #[serde(default)]
    pub conditions: Vec<ReplicaSetCondition>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ReplicaSetSpec {
    #[serde(default = "one")]
    pub replicas: i32,
    #[serde(default)]
    pub min_ready_seconds: i32,
    #[serde(default)]
    pub template: Value,
}

impl Default for ReplicaSetSpec {
    fn default() -> Self {
        Self {
            replicas: 1,
            min_ready_seconds: 0,
            template: Value::Null,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ReplicaSetDocument {
    #[serde(default)]
    metadata: Metadata,
    #[serde(default)]
    spec: ReplicaSetSpec,
    #[serde(default)]
    status: ReplicaSetStatus,
}

#[derive(Debug, Clone, Default)]
pub(super) struct ReplicaSet {
    pub name: String,
    pub uid: String,
    pub created: Option<Time>,
    pub generation: i64,
    pub deleting: bool,
    pub annotations: Annotations,
    pub spec: ReplicaSetSpec,
    pub status: ReplicaSetStatus,
    /// The object this view was read from; absent in a view built by hand.
    pub object: Option<Object>,
}

impl ReplicaSet {
    pub(super) fn decode(object: &Object) -> Result<Self, Error> {
        let document: ReplicaSetDocument = object.decode()?;
        Ok(Self {
            name: object.meta.name.to_string(),
            uid: object.meta.uid.to_string(),
            created: object.meta.creation_timestamp,
            generation: object.meta.generation,
            deleting: object.meta.is_deleting(),
            annotations: document.metadata.annotations.unwrap_or_default(),
            spec: document.spec,
            status: document.status,
            object: Some(object.clone()),
        })
    }

    /// The revision annotation; 0 without one, `None` when it is not a number.
    pub(super) fn revision(&self) -> Option<i64> {
        match self.annotations.get(REVISION_ANNOTATION) {
            None => Some(0),
            Some(revision) => revision.parse().ok(),
        }
    }
}

pub(super) fn by_creation(a: &ReplicaSet, b: &ReplicaSet) -> Ordering {
    a.created.cmp(&b.created).then_with(|| a.name.cmp(&b.name))
}

/// Larger first; among equals the older first.
pub(super) fn by_size_older(a: &ReplicaSet, b: &ReplicaSet) -> Ordering {
    b.spec
        .replicas
        .cmp(&a.spec.replicas)
        .then_with(|| by_creation(a, b))
}

/// Larger first; among equals the newer first.
pub(super) fn by_size_newer(a: &ReplicaSet, b: &ReplicaSet) -> Ordering {
    b.spec
        .replicas
        .cmp(&a.spec.replicas)
        .then_with(|| by_creation(b, a))
}

pub(super) fn by_revision(a: &ReplicaSet, b: &ReplicaSet) -> Ordering {
    match (a.revision(), b.revision()) {
        (Some(ra), Some(rb)) if ra != rb => ra.cmp(&rb),
        _ => by_creation(a, b),
    }
}

/// `maxSurge` rounded up and `maxUnavailable` rounded down against `desired`. Both zero
/// would stall the rollout, so then one pod may be unavailable.
pub(super) fn resolve_fenceposts(
    max_surge: Option<&IntOrString>,
    max_unavailable: Option<&IntOrString>,
    desired: i32,
) -> (i32, i32) {
    let scaled = |value: Option<&IntOrString>, round_up| {
        value.map_or(0, |value| {
            value.scaled_value(desired, round_up).unwrap_or(0)
        })
    };
    let surge = scaled(max_surge, true);
    let unavailable = scaled(max_unavailable, false);
    if surge == 0 && unavailable == 0 {
        (0, 1)
    } else {
        (surge, unavailable)
    }
}

/// Whether two pod templates are the same but for the hash label a Deployment adds.
pub(super) fn equal_ignore_hash(a: &Value, b: &Value) -> bool {
    let strip = |template: &Value| {
        let mut template = template.clone();
        if let Some(Value::Object(labels)) = template.pointer_mut("/metadata/labels") {
            labels.remove(POD_TEMPLATE_HASH_LABEL);
        }
        // Absent, null and empty metadata or labels are one and the same.
        if let Some(Value::Object(metadata)) = template.get_mut("metadata") {
            metadata.retain(|_, value| {
                !value.is_null() && value.as_object().is_none_or(|map| !map.is_empty())
            });
        }
        if template
            .get("metadata")
            .is_some_and(|m| m.is_null() || m.as_object().is_some_and(serde_json::Map::is_empty))
            && let Some(template) = template.as_object_mut()
        {
            template.remove("metadata");
        }
        template
    };
    strip(a) == strip(b)
}

/// The ReplicaSet whose template is the Deployment's: the oldest such, so that the choice
/// is stable when several exist.
pub(super) fn find_new_replica_set<'a>(
    deployment: &Deployment,
    sets: &'a [ReplicaSet],
) -> Option<&'a ReplicaSet> {
    let mut sorted: Vec<&ReplicaSet> = sets.iter().collect();
    sorted.sort_by(|a, b| by_creation(a, b));
    sorted
        .into_iter()
        .find(|set| equal_ignore_hash(&set.spec.template, &deployment.spec.template))
}

/// All ReplicaSets but the new one.
pub(super) fn find_old_replica_sets(
    deployment: &Deployment,
    sets: &[ReplicaSet],
) -> Vec<ReplicaSet> {
    let new = find_new_replica_set(deployment, sets).map(|set| set.uid.clone());
    sets.iter()
        .filter(|set| new.as_ref() != Some(&set.uid))
        .cloned()
        .collect()
}

pub(super) fn max_revision(sets: &[ReplicaSet]) -> i64 {
    sets.iter()
        .filter_map(ReplicaSet::revision)
        .max()
        .unwrap_or(0)
        .max(0)
}

/// The second highest revision: the one before the current.
pub(super) fn last_revision<'a>(sets: impl IntoIterator<Item = &'a ReplicaSet>) -> i64 {
    let (mut max, mut second) = (0, 0);
    for revision in sets.into_iter().filter_map(ReplicaSet::revision) {
        if revision >= max {
            second = max;
            max = revision;
        } else if revision > second {
            second = revision;
        }
    }
    second
}

pub(super) fn spec_replicas<'a>(sets: impl IntoIterator<Item = &'a ReplicaSet>) -> i32 {
    sets.into_iter()
        .map(|set| set.spec.replicas)
        .fold(0, i32::saturating_add)
}

pub(super) fn actual_replicas<'a>(sets: impl IntoIterator<Item = &'a ReplicaSet>) -> i32 {
    sets.into_iter()
        .map(|set| set.status.replicas)
        .fold(0, i32::saturating_add)
}

pub(super) fn available_replicas<'a>(sets: impl IntoIterator<Item = &'a ReplicaSet>) -> i32 {
    sets.into_iter()
        .map(|set| set.status.available_replicas)
        .sum()
}

/// Sets `desired-replicas` and `max-replicas`; tells whether that changed anything.
pub(super) fn set_replicas_annotations(
    annotations: &mut Annotations,
    desired: i32,
    max: i32,
) -> bool {
    let mut updated = false;
    for (key, value) in [
        (DESIRED_REPLICAS_ANNOTATION, desired),
        (MAX_REPLICAS_ANNOTATION, max),
    ] {
        let value = value.to_string();
        if annotations.get(key) != Some(&value) {
            annotations.insert(key.to_owned(), value);
            updated = true;
        }
    }
    updated
}

pub(super) fn replicas_annotations_need_update(
    annotations: &Annotations,
    desired: i32,
    max: i32,
) -> bool {
    annotations.get(DESIRED_REPLICAS_ANNOTATION) != Some(&desired.to_string())
        || annotations.get(MAX_REPLICAS_ANNOTATION) != Some(&max.to_string())
}

/// A non-negative 32-bit annotation value, if present and well-formed.
pub(super) fn replicas_annotation(annotations: &Annotations, key: &str) -> Option<i32> {
    let value: u32 = annotations.get(key)?.parse().ok()?;
    i32::try_from(value).ok()
}

fn copy_deployment_annotations(deployment: &Annotations, set: &mut Annotations) -> bool {
    let mut changed = false;
    for (key, value) in deployment {
        if ANNOTATIONS_NOT_COPIED.contains(&key.as_str()) || set.get(key) == Some(value) {
            continue;
        }
        set.insert(key.clone(), value.clone());
        changed = true;
    }
    changed
}

/// Brings the annotations of the new ReplicaSet up to date: the Deployment's own
/// annotations, the revision, the history of revisions this ReplicaSet had before, and for
/// a ReplicaSet about to be created the replica annotations. Tells whether anything changed.
pub(super) fn set_new_replica_set_annotations(
    deployment: &Deployment,
    set: &mut Annotations,
    new_revision: &str,
    exists: bool,
    history_limit_chars: usize,
) -> bool {
    let mut changed = copy_deployment_annotations(&deployment.annotations, set);
    let old_revision = set.get(REVISION_ANNOTATION).cloned();
    let old = match old_revision.as_deref() {
        None | Some("") => 0,
        Some(revision) => match revision.parse::<i64>() {
            Ok(revision) => revision,
            Err(_) => return false,
        },
    };
    let Ok(new) = new_revision.parse::<i64>() else {
        return false;
    };
    if old < new {
        set.insert(REVISION_ANNOTATION.to_owned(), new_revision.to_owned());
        changed = true;
    }
    if let Some(old_revision) = old_revision.filter(|_| old < new) {
        let history = set
            .get(REVISION_HISTORY_ANNOTATION)
            .cloned()
            .unwrap_or_default();
        if history.is_empty() {
            set.insert(REVISION_HISTORY_ANNOTATION.to_owned(), old_revision);
        } else {
            let mut revisions: Vec<&str> = history.split(',').collect();
            let mut total = history.len() + old_revision.len() + 1;
            let mut start = 0;
            while total > history_limit_chars && start < revisions.len() {
                total -= revisions[start].len() + 1;
                start += 1;
            }
            if total <= history_limit_chars {
                revisions.drain(..start);
                revisions.push(&old_revision);
                set.insert(REVISION_HISTORY_ANNOTATION.to_owned(), revisions.join(","));
            }
        }
    }
    if !exists && set_replicas_annotations(set, deployment.spec.replicas, deployment.max_replicas())
    {
        changed = true;
    }
    changed
}

/// The Deployment's annotations after a rollback to `set`: its own rollout annotations
/// kept, everything else taken from the ReplicaSet.
pub(super) fn rollback_annotations(deployment: &Annotations, set: &Annotations) -> Annotations {
    let skipped = |key: &String| ANNOTATIONS_NOT_COPIED.contains(&key.as_str());
    deployment
        .iter()
        .filter(|(key, _)| skipped(key))
        .chain(set.iter().filter(|(key, _)| !skipped(key)))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// The one ReplicaSet to scale when the Deployment is not in the middle of a rollout: the
/// only active one, or if none is active the new one, or else the latest old one.
pub(super) fn find_active_or_latest<'a>(
    new: Option<&'a ReplicaSet>,
    old: &'a [ReplicaSet],
) -> Option<&'a ReplicaSet> {
    if new.is_none() && old.is_empty() {
        return None;
    }
    let active: Vec<&ReplicaSet> = old
        .iter()
        .chain(new)
        .filter(|set| set.spec.replicas > 0)
        .collect();
    match active.len() {
        0 => new.or_else(|| old.iter().max_by(|a, b| by_creation(a, b))),
        1 => Some(active[0]),
        _ => None,
    }
}

/// Whether the new ReplicaSet has everything the Deployment asks for, available.
pub(super) fn is_saturated(deployment: &Deployment, set: Option<&ReplicaSet>) -> bool {
    let Some(set) = set else {
        return false;
    };
    let Some(desired) = set
        .annotations
        .get(DESIRED_REPLICAS_ANNOTATION)
        .and_then(|desired| desired.parse::<i32>().ok())
    else {
        return false;
    };
    set.spec.replicas == deployment.spec.replicas
        && desired == deployment.spec.replicas
        && set.status.available_replicas == deployment.spec.replicas
}

/// The size the new ReplicaSet may grow to now.
pub(super) fn new_set_new_replicas(
    deployment: &Deployment,
    all: &[&ReplicaSet],
    new_replicas: i32,
) -> i32 {
    if !deployment.is_rolling_update() {
        return deployment.spec.replicas;
    }
    let max_total = deployment.max_replicas();
    let current = spec_replicas(all.iter().copied());
    if current >= max_total {
        return new_replicas;
    }
    let scale_up = (max_total - current).min(deployment.spec.replicas - new_replicas);
    new_replicas + scale_up
}

/// The estimated share of a scale change that falls to one ReplicaSet.
#[expect(
    clippy::cast_possible_truncation,
    reason = "replica counts are far below the range where the float is inexact"
)]
fn replica_set_fraction(set: &ReplicaSet, deployment: &Deployment) -> i32 {
    if deployment.spec.replicas == 0 {
        return -set.spec.replicas;
    }
    let max_now = deployment.max_replicas();
    let max_before = match replicas_annotation(&set.annotations, MAX_REPLICAS_ANNOTATION) {
        Some(max) if max != 0 => max,
        _ if deployment.status.replicas == 0 => return 0,
        _ => deployment.status.replicas,
    };
    let size = f64::from(set.spec.replicas) * f64::from(max_now) / f64::from(max_before);
    size.round() as i32 - set.spec.replicas
}

fn replica_set_proportion(
    set: &ReplicaSet,
    deployment: &Deployment,
    to_add: i32,
    added: i32,
) -> i32 {
    if set.spec.replicas == 0 || to_add == 0 || to_add == added {
        return 0;
    }
    let fraction = replica_set_fraction(set, deployment);
    let allowed = to_add.saturating_sub(added);
    if to_add > 0 {
        fraction.min(allowed)
    } else {
        fraction.max(allowed)
    }
}

/// The new sizes of the active ReplicaSets when the Deployment was scaled in the middle of
/// a rollout: each takes its proportion of the change, larger and (when growing) newer ones
/// first, and the first takes what rounding left over.
pub(super) fn proportional_sizes(
    deployment: &Deployment,
    active: &[&ReplicaSet],
) -> Vec<(String, i32)> {
    let mut sets: Vec<&ReplicaSet> = active.to_vec();
    let allowed = if deployment.spec.replicas > 0 {
        deployment.max_replicas()
    } else {
        0
    };
    let to_add = allowed.saturating_sub(spec_replicas(sets.iter().copied()));
    match to_add.cmp(&0) {
        Ordering::Greater => sets.sort_by(|a, b| by_size_newer(a, b)),
        Ordering::Less => sets.sort_by(|a, b| by_size_older(a, b)),
        Ordering::Equal => {}
    }
    let mut added = 0i32;
    let mut sizes: Vec<(String, i32)> = Vec::with_capacity(sets.len());
    for set in &sets {
        let proportion = replica_set_proportion(set, deployment, to_add, added);
        sizes.push((
            set.name.clone(),
            set.spec.replicas.saturating_add(proportion),
        ));
        added = added.saturating_add(proportion);
    }
    if to_add != 0
        && let Some(first) = sizes.first_mut()
    {
        first.1 = first.1.saturating_add(to_add).saturating_sub(added).max(0);
    }
    sizes
}

/// Whether the Deployment's replica count differs from what its active ReplicaSets were
/// last scaled for, i.e. the Deployment was scaled.
pub(super) fn is_scaling_event(deployment: &Deployment, all: &[&ReplicaSet]) -> bool {
    all.iter()
        .filter(|set| set.spec.replicas > 0)
        .filter_map(|set| replicas_annotation(&set.annotations, DESIRED_REPLICAS_ANNOTATION))
        .any(|desired| desired != deployment.spec.replicas)
}

/// How far each unhealthy old ReplicaSet is scaled down, oldest first, taking away at most
/// `max_cleanup` pods that are not available anyway. Returns `(set name, new size)`.
pub(super) fn cleanup_unhealthy_replicas(
    old: &[&ReplicaSet],
    max_cleanup: i32,
) -> Vec<(String, i32)> {
    let mut sets = old.to_vec();
    sets.sort_by(|a, b| by_creation(a, b));
    let mut total = 0i32;
    let mut scaled = Vec::new();
    for set in sets {
        if total >= max_cleanup {
            break;
        }
        if set.spec.replicas == 0 || set.spec.replicas == set.status.available_replicas {
            continue;
        }
        let down = max_cleanup.saturating_sub(total).min(
            set.spec
                .replicas
                .saturating_sub(set.status.available_replicas),
        );
        if down < 0 {
            continue;
        }
        total = total.saturating_add(down);
        scaled.push((set.name.clone(), set.spec.replicas.saturating_sub(down)));
    }
    scaled
}

/// How far old ReplicaSets are scaled down, oldest first, so that `min_available` pods stay
/// available. Returns `(set name, new size)`.
pub(super) fn scale_down_old_replica_sets(
    old: &[&ReplicaSet],
    available: i32,
    min_available: i32,
) -> Vec<(String, i32)> {
    if available <= min_available {
        return Vec::new();
    }
    let mut sets = old.to_vec();
    sets.sort_by(|a, b| by_creation(a, b));
    let budget = available - min_available;
    let mut total = 0i32;
    let mut scaled = Vec::new();
    for set in sets {
        if total >= budget {
            break;
        }
        if set.spec.replicas == 0 {
            continue;
        }
        let down = set.spec.replicas.min(budget.saturating_sub(total));
        total = total.saturating_add(down);
        scaled.push((set.name.clone(), set.spec.replicas.saturating_sub(down)));
    }
    scaled
}

/// How many pods of old ReplicaSets a rolling update may take away now: what exceeds the
/// minimum availability, not counting new pods that are not available yet.
pub(super) fn max_scale_down(
    deployment: &Deployment,
    all: &[&ReplicaSet],
    new: &ReplicaSet,
) -> i32 {
    let min_available = deployment.spec.replicas - deployment.max_unavailable();
    let new_unavailable = new.spec.replicas - new.status.available_replicas;
    spec_replicas(all.iter().copied())
        .saturating_sub(min_available)
        .saturating_sub(new_unavailable)
}

/// `<deployment>-<hash>`, the Deployment's name cut so that the result is a valid name.
pub(super) fn replica_set_name(deployment: &str, hash: &str) -> String {
    let max = 253_usize.saturating_sub(1 + hash.len());
    if deployment.len() > max && max > 0 {
        let mut end = max;
        while !deployment.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}-{hash}", &deployment[..end])
    } else {
        format!("{deployment}-{hash}")
    }
}

/// One resize of a ReplicaSet; `force` also refreshes its replica annotations when the
/// size stays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Resize {
    pub name: String,
    pub replicas: i32,
    pub force: bool,
}

/// The resizes that make the ReplicaSets follow `spec.replicas` without rolling anything
/// out: the single active (or latest) one takes it all; a saturated new one sends the old
/// ones to zero; otherwise, mid-rollout, the change is spread proportionally.
pub(super) fn scale_plan(
    deployment: &Deployment,
    new: Option<&ReplicaSet>,
    old: &[ReplicaSet],
) -> Vec<Resize> {
    let resize = |name: &str, replicas, force| Resize {
        name: name.to_owned(),
        replicas,
        force,
    };
    if let Some(only) = find_active_or_latest(new, old) {
        if only.spec.replicas == deployment.spec.replicas {
            return Vec::new();
        }
        return vec![resize(&only.name, deployment.spec.replicas, false)];
    }
    if is_saturated(deployment, new) {
        return old
            .iter()
            .filter(|set| set.spec.replicas > 0)
            .map(|set| resize(&set.name, 0, false))
            .collect();
    }
    if !deployment.is_rolling_update() {
        return Vec::new();
    }
    let active: Vec<&ReplicaSet> = old
        .iter()
        .chain(new)
        .filter(|set| set.spec.replicas > 0)
        .collect();
    proportional_sizes(deployment, &active)
        .into_iter()
        .map(|(name, replicas)| resize(&name, replicas, true))
        .collect()
}
