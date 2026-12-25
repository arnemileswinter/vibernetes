//! What the scheduler knows about pods and nodes: compact, decoded once per object version,
//! and free of I/O so that every decision is a function of these values.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use v8s_api::client::Object;
use v8s_api::meta::{ObjectMeta, StringMap};
use v8s_api::selector::labels::{LabelSelector, Selector, SelectorError};
use v8s_api::time::Time;

use crate::config::Profile;
use crate::dra::extra_resources::PodShape;
use crate::plugins::node_declared_features;
use crate::resources::{
    PODS, PodRequests, Resources, allocated_requests, desired_requests, pod_requests,
    resize_pending,
};
use crate::view;
use crate::volumes::Volumes;

pub const DEFAULT_SCHEDULER_NAME: &str = "default-scheduler";
/// The type and reason of the condition by which the scheduler tells the node that a
/// deferred resize is worth another try.
pub const RESIZE_EVALUATED: (&str, &str) = ("SchedulerEvaluationCompleted", "DeferredPodResize");
pub const LABEL_HOSTNAME: &str = "kubernetes.io/hostname";

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("decoding object: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("parsing pod: {0}")]
    Selector(#[from] SelectorError),
    #[error("reading metadata: {0}")]
    Meta(#[from] v8s_api::meta::MetaError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPort {
    pub ip: Box<str>,
    pub protocol: Box<str>,
    pub port: i32,
}

impl HostPort {
    fn new(port: &view::ContainerPort) -> Self {
        Self {
            ip: if port.host_ip.is_empty() {
                "0.0.0.0".into()
            } else {
                port.host_ip.as_str().into()
            },
            protocol: if port.protocol.is_empty() {
                "TCP".into()
            } else {
                port.protocol.as_str().into()
            },
            port: port.host_port,
        }
    }

    // The wildcard address collides with every address.
    #[must_use]
    pub fn conflicts_with(&self, other: &Self) -> bool {
        self.port == other.port
            && self.protocol == other.protocol
            && (self.ip == other.ip || &*self.ip == "0.0.0.0" || &*other.ip == "0.0.0.0")
    }
}

/// One term of pod affinity or anti-affinity.
#[derive(Debug, Clone)]
pub struct AffinityTerm {
    pub namespaces: BTreeSet<Box<str>>,
    pub namespace_selector: Selector,
    pub has_namespace_selector: bool,
    pub selector: Selector,
    pub topology_key: Box<str>,
}

impl AffinityTerm {
    fn new(term: &view::PodAffinityTerm, own_namespace: &str) -> Result<Self, SelectorError> {
        let mut namespaces: BTreeSet<Box<str>> =
            term.namespaces.iter().map(|n| n.as_str().into()).collect();
        if namespaces.is_empty() && term.namespace_selector.is_none() {
            namespaces.insert(own_namespace.into());
        }
        Ok(Self {
            namespaces,
            namespace_selector: selector_or_nothing(term.namespace_selector.as_ref())?,
            has_namespace_selector: term.namespace_selector.is_some(),
            selector: selector_or_nothing(term.label_selector.as_ref())?,
            topology_key: term.topology_key.as_str().into(),
        })
    }

    #[must_use]
    pub fn matches(&self, pod: &ObjectMeta, namespace_labels: &StringMap) -> bool {
        (self.namespaces.contains(&pod.namespace)
            || self.namespace_selector.matches(namespace_labels))
            && self.selector.matches(&pod.labels)
    }
}

pub fn selector_or_nothing(selector: Option<&LabelSelector>) -> Result<Selector, SelectorError> {
    v8s_api::selector::labels::label_selector_as_selector(selector)
}

#[derive(Debug, Clone, Default)]
pub struct PodAffinity {
    pub required_affinity: Vec<AffinityTerm>,
    pub required_anti_affinity: Vec<AffinityTerm>,
    pub preferred_affinity: Vec<(i32, AffinityTerm)>,
    pub preferred_anti_affinity: Vec<(i32, AffinityTerm)>,
}

impl PodAffinity {
    fn new(affinity: &view::Affinity, namespace: &str) -> Result<Option<Box<Self>>, SelectorError> {
        let required = |side: Option<&view::PodAffinity>| {
            side.map_or(&[][..], |a| {
                &a.required_during_scheduling_ignored_during_execution
            })
            .iter()
            .map(|term| AffinityTerm::new(term, namespace))
            .collect::<Result<Vec<_>, _>>()
        };
        let preferred = |side: Option<&view::PodAffinity>| {
            side.map_or(&[][..], |a| {
                &a.preferred_during_scheduling_ignored_during_execution
            })
            .iter()
            .map(|term| {
                Ok((
                    term.weight,
                    AffinityTerm::new(&term.pod_affinity_term, namespace)?,
                ))
            })
            .collect::<Result<Vec<_>, SelectorError>>()
        };
        let terms = Self {
            required_affinity: required(affinity.pod_affinity.as_ref())?,
            required_anti_affinity: required(affinity.pod_anti_affinity.as_ref())?,
            preferred_affinity: preferred(affinity.pod_affinity.as_ref())?,
            preferred_anti_affinity: preferred(affinity.pod_anti_affinity.as_ref())?,
        };
        let empty = terms.required_affinity.is_empty()
            && terms.required_anti_affinity.is_empty()
            && terms.preferred_affinity.is_empty()
            && terms.preferred_anti_affinity.is_empty();
        Ok((!empty).then(|| Box::new(terms)))
    }

    pub fn terms(&self) -> impl Iterator<Item = &AffinityTerm> {
        self.required_affinity
            .iter()
            .chain(&self.required_anti_affinity)
            .chain(self.preferred_affinity.iter().map(|(_, term)| term))
            .chain(self.preferred_anti_affinity.iter().map(|(_, term)| term))
    }
}

/// What a pod costs the node it is on, and what other pods' placement may depend on. This is
/// all that is kept of an assigned pod.
#[derive(Debug, Clone)]
pub struct PodInfo {
    pub meta: Arc<ObjectMeta>,
    pub priority: i32,
    pub start_time: Option<Time>,
    pub requests: PodRequests,
    /// What the pod takes of its node without the resize the node has put off; `None`
    /// for a pod without one.
    pub before_resize: Option<Box<Resources>>,
    pub host_ports: Box<[HostPort]>,
    pub affinity: Option<Box<PodAffinity>>,
    /// The claims the pod mounts, in its own namespace and in the order of its volumes.
    pub claims: Box<[PodClaim]>,
    /// The names of the ResourceClaims the pod uses, in its own namespace.
    pub resource_claims: Box<[Box<str>]>,
    /// The volumes of the pod that name a disk outside the cluster.
    pub disks: Box<[Disk]>,
    /// Being deleted because this scheduler evicted it for a more important pod.
    pub preempted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodClaim {
    pub name: Box<str>,
    /// Created for the pod from a generic ephemeral volume, and owned by it.
    pub ephemeral: bool,
}

/// A disk that only one pod of a node may write to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disk {
    Gce {
        name: Box<str>,
        read_only: bool,
    },
    Aws {
        id: Box<str>,
    },
    Iscsi {
        iqn: Box<str>,
        read_only: bool,
    },
    Rbd {
        monitors: Box<[Box<str>]>,
        pool: Box<str>,
        image: Box<str>,
        read_only: bool,
    },
}

impl Disk {
    fn new(volume: &view::Volume) -> Option<Self> {
        if let Some(disk) = &volume.gce_persistent_disk {
            Some(Self::Gce {
                name: disk.pd_name.as_str().into(),
                read_only: disk.read_only,
            })
        } else if let Some(disk) = &volume.aws_elastic_block_store {
            Some(Self::Aws {
                id: disk.volume_id.as_str().into(),
            })
        } else if let Some(disk) = &volume.iscsi {
            Some(Self::Iscsi {
                iqn: disk.iqn.as_str().into(),
                read_only: disk.read_only,
            })
        } else {
            volume.rbd.as_ref().map(|disk| Self::Rbd {
                monitors: disk.monitors.iter().map(|m| m.as_str().into()).collect(),
                pool: disk.pool.as_str().into(),
                image: disk.image.as_str().into(),
                read_only: disk.read_only,
            })
        }
    }

    #[must_use]
    pub fn conflicts_with(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Gce { name, read_only },
                Self::Gce {
                    name: other,
                    read_only: other_read_only,
                },
            ) => name == other && !(*read_only && *other_read_only),
            (Self::Aws { id }, Self::Aws { id: other }) => id == other,
            (
                Self::Iscsi { iqn, read_only },
                Self::Iscsi {
                    iqn: other,
                    read_only: other_read_only,
                },
            ) => iqn == other && !(*read_only && *other_read_only),
            (
                Self::Rbd {
                    monitors,
                    pool,
                    image,
                    read_only,
                },
                Self::Rbd {
                    monitors: other_monitors,
                    pool: other_pool,
                    image: other_image,
                    read_only: other_read_only,
                },
            ) => {
                monitors.iter().any(|m| other_monitors.contains(m))
                    && pool == other_pool
                    && image == other_image
                    && !(*read_only && *other_read_only)
            }
            _ => false,
        }
    }
}

impl PodInfo {
    #[must_use]
    pub fn required_anti_affinity(&self) -> &[AffinityTerm] {
        self.affinity
            .as_ref()
            .map_or(&[], |a| &a.required_anti_affinity)
    }

    #[must_use]
    pub fn is_terminating(&self) -> bool {
        self.meta.deletion_timestamp.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeOperator {
    In,
    NotIn,
    Exists,
    DoesNotExist,
    Gt(i64),
    Lt(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRequirement {
    pub key: Box<str>,
    pub operator: NodeOperator,
    pub values: Box<[Box<str>]>,
}

impl NodeRequirement {
    fn new(requirement: &view::NodeSelectorRequirement) -> Option<Self> {
        let count = requirement.values.len();
        let operator = match requirement.operator.as_str() {
            "In" if count > 0 => NodeOperator::In,
            "NotIn" if count > 0 => NodeOperator::NotIn,
            "Exists" if count == 0 => NodeOperator::Exists,
            "DoesNotExist" if count == 0 => NodeOperator::DoesNotExist,
            "Gt" if count == 1 => NodeOperator::Gt(requirement.values[0].parse().ok()?),
            "Lt" if count == 1 => NodeOperator::Lt(requirement.values[0].parse().ok()?),
            _ => return None,
        };
        Some(Self {
            key: requirement.key.as_str().into(),
            operator,
            values: requirement
                .values
                .iter()
                .map(|v| v.as_str().into())
                .collect(),
        })
    }

    fn matches(&self, value: Option<&str>) -> bool {
        match (&self.operator, value) {
            (NodeOperator::In, Some(value)) => self.values.iter().any(|v| &**v == value),
            (NodeOperator::NotIn, Some(value)) => !self.values.iter().any(|v| &**v == value),
            (NodeOperator::Exists, Some(_))
            | (NodeOperator::NotIn | NodeOperator::DoesNotExist, None) => true,
            (NodeOperator::Gt(bound), Some(value)) => {
                value.parse::<i64>().is_ok_and(|v| v > *bound)
            }
            (NodeOperator::Lt(bound), Some(value)) => {
                value.parse::<i64>().is_ok_and(|v| v < *bound)
            }
            _ => false,
        }
    }
}

/// A term that could not be parsed is not valid and matches no node, as does an empty one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeSelectorTerm {
    pub expressions: Vec<NodeRequirement>,
    pub fields: Vec<NodeRequirement>,
    valid: bool,
}

impl NodeSelectorTerm {
    pub(crate) fn new(term: &view::NodeSelectorTerm) -> Self {
        let expressions: Option<Vec<_>> = term
            .match_expressions
            .iter()
            .map(NodeRequirement::new)
            .collect();
        // A field requirement names the node: `metadata.name` with exactly one value.
        let fields: Option<Vec<_>> = term
            .match_fields
            .iter()
            .map(|f| {
                NodeRequirement::new(f).filter(|r| {
                    &*r.key == "metadata.name"
                        && r.values.len() == 1
                        && matches!(r.operator, NodeOperator::In | NodeOperator::NotIn)
                })
            })
            .collect();
        match (expressions, fields) {
            (Some(expressions), Some(fields)) => Self {
                expressions,
                fields,
                valid: true,
            },
            _ => Self::default(),
        }
    }

    /// Whether the term says something that can be read.
    pub(crate) const fn is_valid(&self) -> bool {
        self.valid
    }

    #[must_use]
    pub fn matches(&self, node: &NodeInfo) -> bool {
        self.valid
            && !(self.expressions.is_empty() && self.fields.is_empty())
            && self
                .expressions
                .iter()
                .all(|r| r.matches(node.labels().get(&r.key)))
            && self.fields.iter().all(|r| r.matches(Some(node.name())))
    }
}

#[derive(Debug, Clone, Default)]
pub struct NodeAffinity {
    /// `spec.nodeSelector`: every label must be on the node.
    pub node_selector: Vec<(Box<str>, Box<str>)>,
    /// Required terms: one of them must match. `None` when the pod has none.
    pub required: Option<Vec<NodeSelectorTerm>>,
    pub preferred: Vec<(i32, NodeSelectorTerm)>,
}

impl NodeAffinity {
    fn new(spec: &view::PodSpec) -> Self {
        let affinity = spec
            .affinity
            .as_ref()
            .and_then(|a| a.node_affinity.as_ref());
        Self {
            node_selector: spec
                .node_selector
                .iter()
                .map(|(k, v)| (k.as_str().into(), v.as_str().into()))
                .collect(),
            required: affinity
                .and_then(|a| {
                    a.required_during_scheduling_ignored_during_execution
                        .as_ref()
                })
                .map(|s| {
                    s.node_selector_terms
                        .iter()
                        .map(NodeSelectorTerm::new)
                        .collect()
                }),
            preferred: affinity
                .map_or(&[][..], |a| {
                    &a.preferred_during_scheduling_ignored_during_execution
                })
                .iter()
                .map(|t| (t.weight, NodeSelectorTerm::new(&t.preference)))
                .collect(),
        }
    }

    #[must_use]
    pub fn required_matches(&self, node: &NodeInfo) -> bool {
        self.node_selector
            .iter()
            .all(|(key, value)| node.labels().get(key) == Some(&**value))
            && self
                .required
                .as_ref()
                .is_none_or(|terms| terms.iter().any(|term| term.matches(node)))
    }
}

#[derive(Debug, Clone)]
pub struct SpreadConstraint {
    pub max_skew: i32,
    pub topology_key: Box<str>,
    pub hard: bool,
    pub selector: Selector,
    pub min_domains: i32,
    pub honor_node_affinity: bool,
    pub honor_node_taints: bool,
}

impl SpreadConstraint {
    pub(crate) fn new(
        constraint: &view::TopologySpreadConstraint,
        labels: &StringMap,
    ) -> Result<Self, SelectorError> {
        let mut selector = constraint.label_selector.clone();
        if let Some(selector) = &mut selector {
            for key in &constraint.match_label_keys {
                if let Some(value) = labels.get(key) {
                    selector.match_labels.insert(key.clone(), value.to_owned());
                }
            }
        }
        Ok(Self {
            max_skew: constraint.max_skew,
            topology_key: constraint.topology_key.as_str().into(),
            hard: constraint.when_unsatisfiable != "ScheduleAnyway",
            selector: selector_or_nothing(selector.as_ref())?,
            min_domains: constraint.min_domains.unwrap_or(1),
            honor_node_affinity: constraint.node_affinity_policy.as_deref() != Some("Ignore"),
            honor_node_taints: constraint.node_taints_policy.as_deref() == Some("Honor"),
        })
    }
}

/// A ResourceClaim the pod uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceClaimRef {
    /// The pod's name for the claim.
    pub name: Box<str>,
    pub source: ResourceClaimSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceClaimSource {
    Claim(Box<str>),
    /// The claim made for the pod from a template.
    Generated(Box<str>),
    /// The claim has not been made from its template yet.
    Missing,
    /// Neither a claim nor a template is named.
    Unsupported,
}

impl ResourceClaimRef {
    fn new(claim: &view::PodResourceClaim, statuses: &[view::PodResourceClaimStatus]) -> Self {
        let source = match (
            &claim.resource_claim_name,
            &claim.resource_claim_template_name,
        ) {
            (Some(name), _) => ResourceClaimSource::Claim(name.as_str().into()),
            (None, Some(_)) => statuses
                .iter()
                .find(|status| status.name == claim.name)
                .and_then(|status| status.resource_claim_name.as_deref())
                .map_or(ResourceClaimSource::Missing, |name| {
                    ResourceClaimSource::Generated(name.into())
                }),
            (None, None) => ResourceClaimSource::Unsupported,
        };
        Self {
            name: claim.name.as_str().into(),
            source,
        }
    }
}

/// The requests of one container for resources that devices may stand in for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerDeviceRequests {
    pub name: Box<str>,
    /// An init container that ends before the pod's containers start.
    pub short_lived: bool,
    /// Resource, whole units, and the resource's place among the names of all the
    /// container's requests.
    pub requests: Vec<(Box<str>, i64, usize)>,
}

/// Whether devices can stand in for the resource: an extended resource, or the
/// resource that every device class has.
#[must_use]
pub fn is_device_resource(name: &str) -> bool {
    let native = !name.contains('/') || name.contains("kubernetes.io/");
    name.starts_with(crate::dra::DEVICE_CLASS_RESOURCE_PREFIX)
        || (!native && !name.starts_with("requests."))
}

impl ContainerDeviceRequests {
    fn of(spec: &view::PodSpec) -> Vec<Self> {
        let one = |container: &view::Container, init: bool| Self {
            name: container.name.as_str().into(),
            short_lived: init && container.restart_policy.as_deref() != Some("Always"),
            requests: container
                .resources
                .requests
                .iter()
                .enumerate()
                .filter(|(_, (name, _))| is_device_resource(name))
                .filter_map(|(index, (name, quantity))| {
                    let whole = quantity.milli_value() % 1000 == 0 && quantity.sign() > 0;
                    whole.then(|| (name.as_str().into(), quantity.value(), index))
                })
                .collect(),
        };
        let init = spec.init_containers.iter().map(|c| one(c, true));
        let all: Vec<Self> = init
            .chain(spec.containers.iter().map(|c| one(c, false)))
            .collect();
        if all.iter().all(|container| container.requests.is_empty()) {
            return Vec::new();
        }
        all
    }
}

/// A pod that is to be placed: its cost plus everything that constrains where it may go.
#[derive(Debug, Clone)]
pub struct Pod {
    pub info: Arc<PodInfo>,
    pub scheduler_name: Box<str>,
    pub node_name: Box<str>,
    pub nominated_node_name: Box<str>,
    pub terminal: bool,
    pub preemption_never: bool,
    pub tolerations: Vec<view::Toleration>,
    pub node_affinity: NodeAffinity,
    pub spread: Vec<SpreadConstraint>,
    /// What the pods of this pod's services and controller have in common; the cluster's
    /// default soft spreading goes by it. It comes from other objects, so whoever decodes
    /// the pod fills it in.
    pub default_spread_selector: Option<Selector>,
    /// Images of the init containers, containers and image volumes, normalised, one entry
    /// per use.
    pub images: Vec<Box<str>>,
    pub scheduling_gates: Vec<Box<str>>,
    pub has_resource_claims: bool,
    pub resource_claims: Vec<ResourceClaimRef>,
    /// What each init container and container, in that order, asks of resources that
    /// devices may stand in for; empty when none asks.
    pub device_requests: Vec<ContainerDeviceRequests>,
    /// What the node resources that devices take depend on; `None` for a pod that
    /// neither uses devices nor has such resources in its status.
    pub extra_resources: Option<Arc<PodShape>>,
    /// The features a node must declare to run the pod.
    pub required_features: Vec<&'static str>,
    /// What a pod that is on a node asks for in a resize the node has put off for want of
    /// room, as long as nobody has said that there is room now.
    pub resize: Option<Resources>,
    pub scheduled_condition: Option<(Box<str>, Box<str>, Box<str>)>,
}

fn normalized_image_name(name: &str) -> Box<str> {
    // A colon before the last slash belongs to a registry port, not to a tag.
    if name.rfind(':') <= name.rfind('/') {
        format!("{name}:latest").into()
    } else {
        name.into()
    }
}

impl Pod {
    /// # Errors
    /// When the bytes are not a pod or one of its selectors is invalid.
    pub fn decode(object: &Object) -> Result<Self, ModelError> {
        let pod: view::Pod = object.decode()?;
        Self::new(Arc::clone(&object.meta), &pod)
    }

    pub(crate) fn new(meta: Arc<ObjectMeta>, pod: &view::Pod) -> Result<Self, ModelError> {
        let spec = &pod.spec;
        let host_ports = spec
            .containers
            .iter()
            .chain(
                spec.init_containers
                    .iter()
                    .filter(|c| c.restart_policy.as_deref() == Some("Always")),
            )
            .flat_map(|c| &c.ports)
            .filter(|p| p.host_port > 0)
            .map(HostPort::new)
            .collect();
        let affinity = match &spec.affinity {
            Some(affinity) => PodAffinity::new(affinity, &meta.namespace)?,
            None => None,
        };
        let spread = spec
            .topology_spread_constraints
            .iter()
            .map(|c| SpreadConstraint::new(c, &meta.labels))
            .collect::<Result<_, _>>()?;
        let images = spec
            .init_containers
            .iter()
            .chain(&spec.containers)
            .map(|c| c.image.as_str())
            .chain(
                spec.volumes
                    .iter()
                    .filter_map(|v| v.image.as_ref().map(|i| i.reference.as_str())),
            )
            .map(normalized_image_name)
            .collect();
        let claims = spec
            .volumes
            .iter()
            .filter_map(|v| match (&v.persistent_volume_claim, &v.ephemeral) {
                (Some(claim), _) => Some(PodClaim {
                    name: claim.claim_name.as_str().into(),
                    ephemeral: false,
                }),
                (None, Some(_)) => Some(PodClaim {
                    name: format!("{}-{}", meta.name, v.name).into(),
                    ephemeral: true,
                }),
                (None, None) => None,
            })
            .collect();
        let disks = spec.volumes.iter().filter_map(Disk::new).collect();
        let scheduled_condition = pod
            .status
            .conditions
            .iter()
            .find(|c| c.kind == "PodScheduled")
            .map(|c| {
                (
                    c.status.as_str().into(),
                    c.reason.as_str().into(),
                    c.message.as_str().into(),
                )
            });
        let device_requests = ContainerDeviceRequests::of(spec);
        let deferred = resize_pending(pod) == Some("Deferred");
        let evaluated = pod.status.conditions.iter().any(|c| {
            c.kind == RESIZE_EVALUATED.0
                && c.status == "True"
                && c.reason == RESIZE_EVALUATED.1
                && c.observed_generation == meta.generation
        });
        let terminal = matches!(pod.status.phase.as_str(), "Succeeded" | "Failed");
        let resize = deferred
            && !evaluated
            && !terminal
            && !spec.node_name.is_empty()
            && !meta.is_deleting();
        let resource_claims: Vec<ResourceClaimRef> = spec
            .resource_claims
            .iter()
            .map(|claim| ResourceClaimRef::new(claim, &pod.status.resource_claim_statuses))
            .collect();
        Ok(Self {
            info: Arc::new(PodInfo {
                priority: spec.priority.unwrap_or(0),
                start_time: pod.status.start_time,
                requests: pod_requests(pod),
                before_resize: deferred.then(|| Box::new(allocated_requests(pod))),
                host_ports,
                affinity,
                claims,
                resource_claims: resource_claims
                    .iter()
                    .filter_map(|claim| match &claim.source {
                        ResourceClaimSource::Claim(name) | ResourceClaimSource::Generated(name) => {
                            Some(name.clone())
                        }
                        ResourceClaimSource::Missing | ResourceClaimSource::Unsupported => None,
                    })
                    .collect(),
                disks,
                preempted: meta.deletion_timestamp.is_some()
                    && pod
                        .status
                        .conditions
                        .iter()
                        .find(|c| c.kind == "DisruptionTarget")
                        .is_some_and(|c| c.status == "True" && c.reason == "PreemptionByScheduler"),
                meta,
            }),
            scheduler_name: spec.scheduler_name.as_str().into(),
            node_name: spec.node_name.as_str().into(),
            nominated_node_name: pod.status.nominated_node_name.as_str().into(),
            terminal,
            preemption_never: spec.preemption_policy == "Never",
            tolerations: spec.tolerations.clone(),
            node_affinity: NodeAffinity::new(spec),
            spread,
            default_spread_selector: None,
            images,
            scheduling_gates: spec
                .scheduling_gates
                .iter()
                .map(|g| g.name.as_str().into())
                .collect(),
            has_resource_claims: !spec.resource_claims.is_empty(),
            extra_resources: (!spec.resource_claims.is_empty()
                || !device_requests.is_empty()
                || !pod.status.extra_node_allocatable_resources.is_empty())
            .then(|| Arc::new(PodShape::of(pod))),
            device_requests,
            resource_claims,
            required_features: node_declared_features::required(spec),
            resize: resize.then(|| desired_requests(pod)),
            scheduled_condition,
        })
    }

    /// The scheduler that is to place the pod.
    #[must_use]
    pub fn scheduler(&self) -> &str {
        if self.scheduler_name.is_empty() {
            DEFAULT_SCHEDULER_NAME
        } else {
            &self.scheduler_name
        }
    }

    #[must_use]
    pub fn meta(&self) -> &ObjectMeta {
        &self.info.meta
    }
}

/// A node and the sum of the pods on it.
#[derive(Debug, Clone)]
pub struct NodeInfo {
    meta: Arc<ObjectMeta>,
    pub unschedulable: bool,
    pub taints: Box<[view::Taint]>,
    pub allocatable: Resources,
    pub allowed_pods: i64,
    /// Image name to size in bytes, sorted by name.
    pub images: Arc<[(Box<str>, i64)]>,
    /// The features the node says it has.
    pub declared_features: Arc<[Box<str>]>,
    /// No pod of the node is to be evicted for another one's resize.
    pub forbids_resize_preemption: bool,
    pub pods: Vec<Arc<PodInfo>>,
    pub requested: Resources,
    pub non_zero_milli_cpu: i64,
    pub non_zero_memory: i64,
}

impl NodeInfo {
    /// # Errors
    /// When the bytes are not a node.
    pub fn decode(object: &Object) -> Result<Self, ModelError> {
        let node: view::Node = object.decode()?;
        Ok(Self::new(Arc::clone(&object.meta), &node))
    }

    pub(crate) fn new(meta: Arc<ObjectMeta>, node: &view::Node) -> Self {
        let mut images: Vec<(Box<str>, i64)> = node
            .status
            .images
            .iter()
            .flat_map(|image| {
                image
                    .names
                    .iter()
                    .map(|name| (name.as_str().into(), image.size_bytes))
            })
            .collect();
        images.sort();
        images.dedup_by(|a, b| a.0 == b.0);
        Self {
            meta,
            unschedulable: node.spec.unschedulable,
            taints: node.spec.taints.clone().into(),
            allocatable: Resources::from_list(&node.status.allocatable),
            allowed_pods: node
                .status
                .allocatable
                .get(PODS)
                .map_or(0, v8s_api::quantity::Quantity::value),
            images: images.into(),
            declared_features: node.status.declared_features.clone().into(),
            forbids_resize_preemption: node
                .spec
                .pod_preemption_policy
                .as_ref()
                .is_some_and(|policy| !policy.disable_resize_preemption.is_empty()),
            pods: Vec::new(),
            requested: Resources::default(),
            non_zero_milli_cpu: 0,
            non_zero_memory: 0,
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.meta.name
    }

    #[must_use]
    pub fn labels(&self) -> &StringMap {
        &self.meta.labels
    }

    #[must_use]
    pub fn image_size(&self, image: &str) -> Option<i64> {
        self.images
            .binary_search_by(|(name, _)| (**name).cmp(image))
            .ok()
            .map(|i| self.images[i].1)
    }

    /// Takes over the pods of the node's previous state.
    pub(crate) fn adopt_pods(&mut self, previous: &Self) {
        self.pods.clone_from(&previous.pods);
        self.requested = previous.requested.clone();
        self.non_zero_milli_cpu = previous.non_zero_milli_cpu;
        self.non_zero_memory = previous.non_zero_memory;
    }

    pub fn add_pod(&mut self, pod: Arc<PodInfo>) {
        self.requested.add(&pod.requests.requests);
        self.non_zero_milli_cpu = self
            .non_zero_milli_cpu
            .saturating_add(pod.requests.non_zero_milli_cpu);
        self.non_zero_memory = self
            .non_zero_memory
            .saturating_add(pod.requests.non_zero_memory);
        self.pods.push(pod);
    }

    /// Removes the pod with this UID and returns it.
    pub fn remove_pod(&mut self, uid: &str) -> Option<Arc<PodInfo>> {
        let index = self.pods.iter().position(|p| &*p.meta.uid == uid)?;
        let pod = self.pods.swap_remove(index);
        self.requested.sub(&pod.requests.requests);
        self.non_zero_milli_cpu = self
            .non_zero_milli_cpu
            .saturating_sub(pod.requests.non_zero_milli_cpu);
        self.non_zero_memory = self
            .non_zero_memory
            .saturating_sub(pod.requests.non_zero_memory);
        Some(pod)
    }

    pub fn used_ports(&self) -> impl Iterator<Item = &HostPort> {
        self.pods.iter().flat_map(|p| &*p.host_ports)
    }
}

/// The cluster as one scheduling cycle sees it.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// In node name order.
    pub nodes: Vec<Arc<NodeInfo>>,
    /// Labels of the namespaces that affinity terms with a namespace selector may ask
    /// about. A namespace that is not here has no labels.
    pub namespace_labels: BTreeMap<Box<str>, StringMap>,
    /// By node name, the pending pods that preemption has made room for there.
    pub nominated: BTreeMap<Box<str>, Vec<Arc<PodInfo>>>,
    pub volumes: Volumes,
    pub devices: crate::dra::Resources,
    /// The rules the pod at hand is placed by.
    pub profile: Arc<Profile>,
    /// Where in `nodes` a search begins that may end before it saw all of them.
    pub start: usize,
}

impl Snapshot {
    #[must_use]
    pub fn namespace_labels(&self, namespace: &str) -> &StringMap {
        static NONE: std::sync::LazyLock<StringMap> = std::sync::LazyLock::new(StringMap::default);
        self.namespace_labels.get(namespace).unwrap_or(&NONE)
    }

    #[must_use]
    pub fn node(&self, name: &str) -> Option<&Arc<NodeInfo>> {
        self.nodes
            .binary_search_by(|n| n.name().cmp(name))
            .ok()
            .map(|i| &self.nodes[i])
    }
}
