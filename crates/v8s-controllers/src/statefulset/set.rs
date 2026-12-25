//! A StatefulSet as its controller reads it, and the identity of its pods: names, ordinals,
//! labels, hostname and volumes.

use std::collections::BTreeMap;
use std::sync::Arc;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, Time};
use k8s_openapi::jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};
use v8s_api::client::Object;
use v8s_api::intstr::IntOrString;
use v8s_api::meta::ObjectMeta;

use crate::framework::{
    Error, Owner, is_pod_available, is_pod_ready, pod_from_template, pod_phase,
};

pub(super) const REVISION_LABEL: &str = "controller-revision-hash";
pub(super) const POD_NAME_LABEL: &str = "statefulset.kubernetes.io/pod-name";
pub(super) const POD_INDEX_LABEL: &str = "apps.kubernetes.io/pod-index";

const DEFAULT_REVISION_HISTORY_LIMIT: i32 = 10;

fn nullable<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RollingUpdate {
    #[serde(default, deserialize_with = "nullable")]
    pub partition: i32,
    #[serde(default)]
    pub max_unavailable: Option<IntOrString>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UpdateStrategy {
    #[serde(default, rename = "type", deserialize_with = "nullable")]
    pub type_: String,
    #[serde(default)]
    pub rolling_update: Option<RollingUpdate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Strategy {
    RollingUpdate,
    OnDelete,
    Recreate,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct Ordinals {
    #[serde(default, deserialize_with = "nullable")]
    pub start: i32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RetentionPolicy {
    #[serde(default, deserialize_with = "nullable")]
    pub when_deleted: String,
    #[serde(default, deserialize_with = "nullable")]
    pub when_scaled: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Spec {
    #[serde(default)]
    pub replicas: Option<i32>,
    #[serde(default, deserialize_with = "nullable")]
    pub min_ready_seconds: i32,
    #[serde(default)]
    pub selector: Option<LabelSelector>,
    #[serde(default, deserialize_with = "nullable")]
    pub service_name: String,
    #[serde(default, deserialize_with = "nullable")]
    pub pod_management_policy: String,
    #[serde(default, deserialize_with = "nullable")]
    pub update_strategy: UpdateStrategy,
    #[serde(default)]
    pub ordinals: Option<Ordinals>,
    #[serde(default)]
    pub revision_history_limit: Option<i32>,
    #[serde(default)]
    pub persistent_volume_claim_retention_policy: Option<RetentionPolicy>,
    #[serde(default, deserialize_with = "nullable")]
    pub volume_claim_templates: Vec<Value>,
    #[serde(default)]
    pub template: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Condition {
    #[serde(rename = "type")]
    pub type_: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<Time>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub reason: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Status {
    #[serde(default, deserialize_with = "nullable")]
    pub observed_generation: i64,
    #[serde(default, deserialize_with = "nullable")]
    pub replicas: i32,
    #[serde(default, deserialize_with = "nullable")]
    pub ready_replicas: i32,
    #[serde(default, deserialize_with = "nullable")]
    pub current_replicas: i32,
    #[serde(default, deserialize_with = "nullable")]
    pub updated_replicas: i32,
    #[serde(default, deserialize_with = "nullable")]
    pub available_replicas: i32,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub current_revision: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub update_revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collision_count: Option<i32>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub conditions: Vec<Condition>,
}

/// `spec.minReadySeconds` alone, for the pod handler, which runs on every pod update.
pub(super) fn min_ready_seconds(set: &Object) -> i32 {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Spec {
        #[serde(default, deserialize_with = "nullable")]
        min_ready_seconds: i32,
    }
    #[derive(Deserialize)]
    struct Body {
        spec: Spec,
    }
    set.decode::<Body>()
        .map_or(0, |body| body.spec.min_ready_seconds)
}

#[derive(Debug, Clone)]
pub(super) struct Set {
    pub meta: Arc<ObjectMeta>,
    pub spec: Spec,
    pub status: Status,
}

impl Set {
    pub(super) fn decode(object: &Object) -> Result<Self, Error> {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default, deserialize_with = "nullable")]
            spec: Spec,
            #[serde(default, deserialize_with = "nullable")]
            status: Status,
        }
        let body: Body = object.decode()?;
        Ok(Self {
            meta: object.meta.clone(),
            spec: body.spec,
            status: body.status,
        })
    }

    pub(super) fn name(&self) -> &str {
        &self.meta.name
    }

    pub(super) fn replicas(&self) -> i32 {
        self.spec.replicas.unwrap_or(1).max(0)
    }

    pub(super) fn start_ordinal(&self) -> i32 {
        self.spec.ordinals.as_ref().map_or(0, |o| o.start)
    }

    pub(super) fn end_ordinal(&self) -> i32 {
        self.start_ordinal().saturating_add(self.replicas() - 1)
    }

    pub(super) fn in_ordinal_range(&self, ordinal: i32) -> bool {
        ordinal >= self.start_ordinal() && ordinal <= self.end_ordinal()
    }

    pub(super) fn pod_name(&self, ordinal: i32) -> String {
        format!("{}-{ordinal}", self.name())
    }

    /// Whether a pod of this name is one of the set's by its name alone.
    pub(super) fn is_member(&self, pod_name: &str) -> bool {
        let (parent, ordinal) = parent_and_ordinal(pod_name);
        ordinal >= 0 && parent == self.name() && pod_name == self.pod_name(ordinal)
    }

    pub(super) fn allows_burst(&self) -> bool {
        self.spec.pod_management_policy == "Parallel"
    }

    pub(super) fn strategy(&self) -> Strategy {
        match self.spec.update_strategy.type_.as_str() {
            "OnDelete" => Strategy::OnDelete,
            "Recreate" => Strategy::Recreate,
            _ => Strategy::RollingUpdate,
        }
    }

    pub(super) fn revision_history_limit(&self) -> i32 {
        self.spec
            .revision_history_limit
            .unwrap_or(DEFAULT_REVISION_HISTORY_LIMIT)
    }

    pub(super) fn claim_template_names(&self) -> impl Iterator<Item = &str> {
        self.spec
            .volume_claim_templates
            .iter()
            .map(|template| template["metadata"]["name"].as_str().unwrap_or_default())
    }

    pub(super) fn claim_name(&self, template: &str, ordinal: i32) -> String {
        format!("{template}-{}-{ordinal}", self.name())
    }

    /// The claims a pod at `ordinal` mounts, by the name of their template, ready to be
    /// created.
    pub(super) fn claims(&self, ordinal: i32) -> Vec<(String, Value)> {
        let selector_labels = self
            .spec
            .selector
            .as_ref()
            .and_then(|selector| selector.match_labels.as_ref());
        self.spec
            .volume_claim_templates
            .iter()
            .zip(self.claim_template_names())
            .map(|(template, template_name)| {
                let mut claim = template.clone();
                if let Some(claim) = claim.as_object_mut() {
                    claim.insert("apiVersion".into(), "v1".into());
                    claim.insert("kind".into(), "PersistentVolumeClaim".into());
                    let metadata = object_entry(claim, "metadata");
                    metadata.insert(
                        "name".into(),
                        self.claim_name(template_name, ordinal).into(),
                    );
                    metadata.insert("namespace".into(), (&*self.meta.namespace).into());
                    if let Some(selector_labels) = selector_labels {
                        let labels = object_entry(metadata, "labels");
                        for (key, value) in selector_labels {
                            labels.insert(key.clone(), value.as_str().into());
                        }
                    }
                }
                (template_name.to_owned(), claim)
            })
            .collect()
    }

    /// Whether the pod is named, placed and labelled as a pod of this set.
    pub(super) fn identity_matches(&self, pod: &Pod) -> bool {
        let name = pod_name(pod);
        self.is_member(name)
            && pod.metadata.namespace.as_deref().unwrap_or_default() == &*self.meta.namespace
            && label(pod, POD_NAME_LABEL) == name
    }

    /// Whether the pod mounts each of the set's claim templates from the claim of its ordinal.
    pub(super) fn storage_matches(&self, pod: &Pod) -> bool {
        let ordinal = ordinal(pod);
        if ordinal < 0 {
            return false;
        }
        let volumes = pod.spec.as_ref().and_then(|spec| spec.volumes.as_deref());
        self.claim_template_names().all(|template| {
            volumes
                .unwrap_or_default()
                .iter()
                .rfind(|volume| volume.name == template)
                .and_then(|volume| volume.persistent_volume_claim.as_ref())
                .is_some_and(|source| source.claim_name == self.claim_name(template, ordinal))
        })
    }

    /// The pod at `ordinal` made from `template`, a revision's pod template.
    pub(super) fn new_pod(
        &self,
        owner: &Owner<'_>,
        template: &Value,
        ordinal: i32,
        revision: &str,
    ) -> Result<Value, Error> {
        let mut pod = pod_from_template(owner, template)?;
        let name = self.pod_name(ordinal);
        if !pod["spec"].is_object() {
            return Err(Error::Invalid("pod template has no spec".into()));
        }
        pod["spec"]["hostname"] = name.as_str().into();
        if !self.spec.service_name.is_empty() {
            pod["spec"]["subdomain"] = self.spec.service_name.as_str().into();
        }
        pod["metadata"]["name"] = name.into();
        self.update_identity(&mut pod, ordinal)?;
        pod["metadata"]["labels"][REVISION_LABEL] = revision.into();
        self.update_storage(&mut pod, ordinal)?;
        Ok(pod)
    }

    /// Places a pod, as JSON, in the set's namespace and gives it the labels of its ordinal.
    pub(super) fn update_identity(&self, pod: &mut Value, ordinal: i32) -> Result<(), Error> {
        let metadata = pod
            .get_mut("metadata")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| Error::Invalid("pod has no metadata".into()))?;
        metadata.insert("namespace".into(), (&*self.meta.namespace).into());
        let labels = object_entry(metadata, "labels");
        labels.insert(POD_NAME_LABEL.into(), self.pod_name(ordinal).into());
        labels.insert(POD_INDEX_LABEL.into(), ordinal.to_string().into());
        Ok(())
    }

    /// Points a pod's volumes, as JSON, at the claims of its ordinal: one volume per claim
    /// template, then the pod's other volumes.
    pub(super) fn update_storage(&self, pod: &mut Value, ordinal: i32) -> Result<(), Error> {
        if self.spec.volume_claim_templates.is_empty() {
            return Ok(());
        }
        let spec = pod
            .get_mut("spec")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| Error::Invalid("pod has no spec".into()))?;
        let mut volumes: Vec<Value> = self
            .claim_template_names()
            .map(|template| {
                json!({
                    "name": template,
                    "persistentVolumeClaim": {"claimName": self.claim_name(template, ordinal)},
                })
            })
            .collect();
        if let Some(Value::Array(current)) = spec.remove("volumes") {
            volumes.extend(current.into_iter().filter(|volume| {
                !self
                    .claim_template_names()
                    .any(|template| volume["name"] == template)
            }));
        }
        spec.insert("volumes".into(), volumes.into());
        Ok(())
    }

    /// A pod that does not exist yet, for the decisions that treat it like one that does.
    pub(super) fn missing_pod(&self, ordinal: i32, revision: &str) -> Pod {
        let mut pod = Pod::default();
        pod.metadata.name = Some(self.pod_name(ordinal));
        pod.metadata.namespace = Some(self.meta.namespace.to_string());
        pod.metadata.labels = Some(BTreeMap::from([
            (POD_NAME_LABEL.to_owned(), self.pod_name(ordinal)),
            (REVISION_LABEL.to_owned(), revision.to_owned()),
        ]));
        pod
    }
}

fn object_entry<'a>(map: &'a mut Map<String, Value>, key: &str) -> &'a mut Map<String, Value> {
    let entry = map.entry(key).or_insert_with(|| json!({}));
    if !entry.is_object() {
        *entry = json!({});
    }
    match entry {
        Value::Object(map) => map,
        _ => unreachable!("set to an object above"),
    }
}

/// Splits `<parent>-<ordinal>`. A name of another shape has no parent and ordinal -1; an
/// ordinal beyond 32 bits is -1 too.
pub(super) fn parent_and_ordinal(pod_name: &str) -> (&str, i32) {
    match pod_name.rsplit_once('-') {
        Some((parent, digits))
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (parent, digits.parse().unwrap_or(-1))
        }
        _ => ("", -1),
    }
}

pub(super) fn pod_name(pod: &Pod) -> &str {
    pod.metadata.name.as_deref().unwrap_or_default()
}

pub(super) fn ordinal(pod: &Pod) -> i32 {
    parent_and_ordinal(pod_name(pod)).1
}

fn label<'a>(pod: &'a Pod, key: &str) -> &'a str {
    pod.metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(key))
        .map_or("", String::as_str)
}

pub(super) fn pod_revision(pod: &Pod) -> &str {
    label(pod, REVISION_LABEL)
}

/// The API gives every pod a phase; one without is not stored yet.
pub(super) fn is_created(pod: &Pod) -> bool {
    !pod_phase(pod).is_empty()
}

pub(super) fn is_pending(pod: &Pod) -> bool {
    pod_phase(pod) == "Pending"
}

pub(super) fn is_terminating(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
}

pub(super) fn is_running_and_ready(pod: &Pod) -> bool {
    pod_phase(pod) == "Running" && is_pod_ready(pod)
}

pub(super) fn is_unavailable(pod: &Pod, min_ready_seconds: i32, now: Timestamp) -> bool {
    !is_pod_available(pod, min_ready_seconds, now) || is_terminating(pod)
}
