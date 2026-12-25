//! Whether this node can run a pod bound to it: resources, node selection, host ports,
//! taints and sysctls. The scheduler decided the same before; the node has the last word.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{
    Container, Node, NodeSelectorRequirement, NodeSelectorTerm, Pod, PodSpec, Taint, Toleration,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as ApiQuantity;
use v8s_api::quantity::Quantity;

use super::actions::is_restartable_init;
use super::apparmor;
use super::security::{admit_sysctls, wants_strict_groups};
use crate::node::Allocatable;

/// What it takes for the node to accept the pod after all. The later one outweighs the
/// earlier when several stand in the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Obstacle {
    /// Another try may do.
    Transient,
    /// The pods next to it leave too little of what the scheduler counts.
    Shortage,
    /// Something else about the node or its pods has to change.
    Blocked,
    /// The pod itself or the configuration of the node has to change.
    Infeasible,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rejection {
    pub reason: String,
    pub message: String,
    pub obstacle: Obstacle,
}

impl Rejection {
    fn predicate(name: &str, description: &str) -> Self {
        Self {
            reason: name.to_owned(),
            message: format!("Predicate {name} failed: {description}"),
            obstacle: Obstacle::Blocked,
        }
    }

    /// The first of those with the greatest obstacle.
    pub(crate) fn weightiest(rejections: impl IntoIterator<Item = Self>) -> Option<Self> {
        rejections.into_iter().reduce(|first, other| {
            if other.obstacle > first.obstacle {
                other
            } else {
                first
            }
        })
    }
}

/// CPU in millicores, memory and ephemeral storage in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Requests {
    cpu: i64,
    memory: i64,
    storage: i64,
}

impl Requests {
    fn of(list: Option<&BTreeMap<String, ApiQuantity>>) -> Self {
        let get = |name: &str| {
            list.and_then(|l| l.get(name))
                .and_then(|q| q.0.parse::<Quantity>().ok())
        };
        Self {
            cpu: get("cpu").map_or(0, |q| q.milli_value()),
            memory: get("memory").map_or(0, |q| q.value()),
            storage: get("ephemeral-storage").map_or(0, |q| q.value()),
        }
    }

    fn plus(self, other: Self) -> Self {
        Self {
            cpu: self.cpu.saturating_add(other.cpu),
            memory: self.memory.saturating_add(other.memory),
            storage: self.storage.saturating_add(other.storage),
        }
    }

    fn max(self, other: Self) -> Self {
        Self {
            cpu: self.cpu.max(other.cpu),
            memory: self.memory.max(other.memory),
            storage: self.storage.max(other.storage),
        }
    }
}

fn container_requests(container: &Container) -> Requests {
    Requests::of(
        container
            .resources
            .as_ref()
            .and_then(|r| r.requests.as_ref()),
    )
}

/// What the pod asks of the node: the larger of what runs together in the end and what
/// any init step needs, plus the pod's overhead.
fn pod_requests(pod: &Pod) -> Requests {
    let Some(spec) = pod.spec.as_ref() else {
        return Requests::default();
    };
    let mut steady = spec
        .containers
        .iter()
        .map(container_requests)
        .fold(Requests::default(), Requests::plus);
    let mut sidecars = Requests::default();
    let mut peak = Requests::default();
    for container in spec.init_containers.iter().flatten() {
        let own = container_requests(container);
        if is_restartable_init(container) {
            sidecars = sidecars.plus(own);
            peak = peak.max(sidecars);
        } else {
            peak = peak.max(sidecars.plus(own));
        }
    }
    steady = steady.plus(sidecars).max(peak);
    if let Some(extra) = super::extra_resources::of_pod(pod) {
        steady = steady.plus(Requests::of(Some(&extra.requests)));
    }
    if let Some(pod_level) = spec.resources.as_ref().and_then(|r| r.requests.as_ref()) {
        let declared = Requests::of(Some(pod_level));
        if pod_level.contains_key("cpu") {
            steady.cpu = declared.cpu;
        }
        if pod_level.contains_key("memory") {
            steady.memory = declared.memory;
        }
    }
    steady.plus(Requests::of(spec.overhead.as_ref()))
}

const HUGEPAGES_PREFIX: &str = "hugepages-";

fn amount(list: Option<&BTreeMap<String, ApiQuantity>>, name: &str) -> i64 {
    list.and_then(|l| l.get(name))
        .and_then(|q| q.0.parse::<Quantity>().ok())
        .map_or(0, |q| q.value())
}

/// The huge page resources the pod names, each a `hugepages-<size>`.
fn hugepage_names(pod: &Pod) -> Vec<String> {
    let Some(spec) = pod.spec.as_ref() else {
        return Vec::new();
    };
    let pod_level = spec.resources.as_ref().and_then(|r| r.requests.as_ref());
    let extra = super::extra_resources::of_pod(pod).map(|extra| extra.requests);
    let mut names: Vec<String> = spec
        .containers
        .iter()
        .chain(spec.init_containers.iter().flatten())
        .filter_map(|c| c.resources.as_ref()?.requests.as_ref())
        .chain(pod_level)
        .chain(extra.as_ref())
        .flat_map(BTreeMap::keys)
        .filter(|name| name.starts_with(HUGEPAGES_PREFIX))
        .cloned()
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// What the pod asks of the node in bytes of the huge pages `name`, by the rule of
/// [`pod_requests`]: what its devices map of them counts as asked for.
fn hugepage_request(pod: &Pod, name: &str) -> i64 {
    let Some(spec) = pod.spec.as_ref() else {
        return 0;
    };
    let own = |c: &Container| amount(c.resources.as_ref().and_then(|r| r.requests.as_ref()), name);
    let pod_level = spec.resources.as_ref().and_then(|r| r.requests.as_ref());
    if pod_level.is_some_and(|l| l.contains_key(name)) {
        return amount(pod_level, name);
    }
    let (mut sidecars, mut peak) = (0i64, 0i64);
    for container in spec.init_containers.iter().flatten() {
        if is_restartable_init(container) {
            sidecars = sidecars.saturating_add(own(container));
            peak = peak.max(sidecars);
        } else {
            peak = peak.max(sidecars.saturating_add(own(container)));
        }
    }
    let extra =
        super::extra_resources::of_pod(pod).map_or(0, |extra| amount(Some(&extra.requests), name));
    spec.containers
        .iter()
        .map(own)
        .fold(sidecars, i64::saturating_add)
        .max(peak)
        .saturating_add(extra)
}

/// Whether the node has the huge pages the pod asks for, next to those of `others`.
/// The node offers what its status says is allocatable; a size it does not list is
/// one it has none of.
fn fits_hugepages(pod: &Pod, others: &[&Pod], node: &Node) -> Result<(), Rejection> {
    let allocatable = node.status.as_ref().and_then(|s| s.allocatable.as_ref());
    for name in &hugepage_names(pod) {
        let requested = hugepage_request(pod, name);
        if requested <= 0 {
            continue;
        }
        let used = others
            .iter()
            .map(|other| hugepage_request(other, name))
            .fold(0, i64::saturating_add);
        let capacity = amount(allocatable, name);
        if requested > capacity.saturating_sub(used) {
            return Err(out_of(name, requested, used, capacity));
        }
    }
    Ok(())
}

/// Whether `pod` requests more CPU or memory than `granted`, the same pod as it runs.
pub(crate) fn asks_for_more(pod: &Pod, granted: &Pod) -> bool {
    let (wanted, held) = (pod_requests(pod), pod_requests(granted));
    wanted.cpu > held.cpu || wanted.memory > held.memory
}

fn out_of(resource: &str, requested: i64, used: i64, capacity: i64) -> Rejection {
    Rejection {
        reason: format!("OutOf{resource}"),
        message: format!(
            "Node didn't have enough resource: {resource}, requested: {requested}, used: {used}, capacity: {capacity}"
        ),
        obstacle: Obstacle::Shortage,
    }
}

fn fits_resources(pod: &Pod, others: &[&Pod], allocatable: &Allocatable) -> Result<(), Rejection> {
    let signed = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    let count = i64::try_from(others.len()).unwrap_or(i64::MAX);
    let pods = i64::from(allocatable.pods);
    if count + 1 > pods {
        return Err(out_of("pods", 1, count, pods));
    }
    let wanted = pod_requests(pod);
    let used = others
        .iter()
        .map(|p| pod_requests(p))
        .fold(Requests::default(), Requests::plus);
    let checks = [
        ("cpu", wanted.cpu, used.cpu, signed(allocatable.cpu_millis)),
        (
            "memory",
            wanted.memory,
            used.memory,
            signed(allocatable.memory_bytes),
        ),
        (
            "ephemeral-storage",
            wanted.storage,
            used.storage,
            signed(allocatable.ephemeral_storage_bytes),
        ),
    ];
    for (resource, requested, used, capacity) in checks {
        if requested > 0 && requested > capacity.saturating_sub(used) {
            return Err(out_of(resource, requested, used, capacity));
        }
    }
    Ok(())
}

fn requirement_matches(requirement: &NodeSelectorRequirement, value: Option<&str>) -> bool {
    let values = requirement.values.as_deref().unwrap_or_default();
    let number = |s: &str| s.parse::<i64>().ok();
    match requirement.operator.as_str() {
        "In" => value.is_some_and(|v| values.iter().any(|x| x == v)),
        "NotIn" => value.is_none_or(|v| !values.iter().any(|x| x == v)),
        "Exists" => value.is_some(),
        "DoesNotExist" => value.is_none(),
        "Gt" | "Lt" => {
            let (Some(have), Some(want)) = (
                value.and_then(number),
                values
                    .first()
                    .filter(|_| values.len() == 1)
                    .and_then(|v| number(v)),
            ) else {
                return false;
            };
            if requirement.operator == "Gt" {
                have > want
            } else {
                have < want
            }
        }
        _ => false,
    }
}

fn term_matches(term: &NodeSelectorTerm, node: &Node) -> bool {
    let expressions = term.match_expressions.as_deref().unwrap_or_default();
    let fields = term.match_fields.as_deref().unwrap_or_default();
    if expressions.is_empty() && fields.is_empty() {
        return false;
    }
    let labels = node.metadata.labels.as_ref();
    expressions
        .iter()
        .all(|r| requirement_matches(r, labels.and_then(|l| l.get(&r.key)).map(String::as_str)))
        && fields.iter().all(|r| {
            r.key == "metadata.name" && requirement_matches(r, node.metadata.name.as_deref())
        })
}

fn matches_node(spec: &PodSpec, node: &Node) -> bool {
    let labels = node.metadata.labels.as_ref();
    let selected = spec
        .node_selector
        .iter()
        .flatten()
        .all(|(key, value)| labels.and_then(|l| l.get(key)) == Some(value));
    let required = spec
        .affinity
        .as_ref()
        .and_then(|a| a.node_affinity.as_ref())
        .and_then(|n| {
            n.required_during_scheduling_ignored_during_execution
                .as_ref()
        });
    selected
        && required.is_none_or(|selector| {
            selector
                .node_selector_terms
                .iter()
                .any(|term| term_matches(term, node))
        })
}

/// `(protocol, host IP, port)` of every host port a pod takes.
fn host_ports(pod: &Pod) -> Vec<(&str, &str, i32)> {
    pod.spec
        .iter()
        .flat_map(|s| {
            s.containers
                .iter()
                .chain(s.init_containers.iter().flatten())
        })
        .flat_map(|c| c.ports.iter().flatten())
        .filter_map(|port| {
            let host_port = port.host_port.filter(|p| *p > 0)?;
            Some((
                port.protocol.as_deref().unwrap_or("TCP"),
                port.host_ip
                    .as_deref()
                    .filter(|ip| !ip.is_empty())
                    .unwrap_or("0.0.0.0"),
                host_port,
            ))
        })
        .collect()
}

fn ports_conflict(pod: &Pod, others: &[&Pod]) -> bool {
    let wildcard = |ip: &str| ip == "0.0.0.0" || ip == "::";
    let wanted = host_ports(pod);
    if wanted.is_empty() {
        return false;
    }
    others.iter().flat_map(|p| host_ports(p)).any(|taken| {
        wanted.iter().any(|want| {
            want.0 == taken.0
                && want.2 == taken.2
                && (want.1 == taken.1 || wildcard(want.1) || wildcard(taken.1))
        })
    })
}

fn tolerates(toleration: &Toleration, taint: &Taint) -> bool {
    if toleration
        .effect
        .as_deref()
        .is_some_and(|e| !e.is_empty() && e != taint.effect)
    {
        return false;
    }
    let key = toleration.key.as_deref().unwrap_or_default();
    if !key.is_empty() && key != taint.key {
        return false;
    }
    match toleration.operator.as_deref() {
        Some("Exists") => true,
        None | Some("" | "Equal") => {
            !key.is_empty()
                && toleration.value.as_deref().unwrap_or_default()
                    == taint.value.as_deref().unwrap_or_default()
        }
        _ => false,
    }
}

fn parse_kernel_version(release: &str) -> (u32, u32) {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

const OS_LABEL: &str = "kubernetes.io/os";
pub(crate) const STRICT_GROUPS_UNSUPPORTED: &str =
    "SupplementalGroupsPolicy=Strict is not supported in this node";

pub(crate) struct NodeFacts<'a> {
    pub node: &'a Node,
    pub allocatable: &'a Allocatable,
    pub allowed_unsafe_sysctls: &'a [String],
    pub kernel_release: &'a str,
    /// Whether the runtime can keep the groups of the image from a pod.
    pub strict_groups: bool,
    /// Whether the kernel enforces AppArmor profiles.
    pub apparmor: bool,
}

/// Decides whether `pod` may run next to `others`, the pods already accepted and not
/// finished.
pub(crate) fn admit(pod: &Pod, others: &[&Pod], facts: &NodeFacts<'_>) -> Result<(), Rejection> {
    let default_spec = PodSpec::default();
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let os = pod.metadata.labels.as_ref().and_then(|l| l.get(OS_LABEL));
    if os.is_some_and(|os| os != "linux") {
        return Err(Rejection {
            reason: "PodOSSelectorNodeLabelDoesNotMatch".to_owned(),
            message: format!(
                "Failed to admit pod as the `{OS_LABEL}` label doesn't match node label"
            ),
            obstacle: Obstacle::Blocked,
        });
    }
    if spec.os.as_ref().is_some_and(|os| os.name != "linux") {
        return Err(Rejection {
            reason: "PodOSNotSupported".to_owned(),
            message: "Failed to admit pod as the OS field doesn't match node OS".to_owned(),
            obstacle: Obstacle::Infeasible,
        });
    }
    if wants_strict_groups(pod) && !facts.strict_groups {
        return Err(Rejection {
            reason: "SupplementalGroupsPolicyNotSupported".to_owned(),
            message: STRICT_GROUPS_UNSUPPORTED.to_owned(),
            obstacle: Obstacle::Infeasible,
        });
    }
    apparmor::admit(pod, facts.apparmor).map_err(|message| Rejection {
        reason: "AppArmor".to_owned(),
        message,
        obstacle: Obstacle::Infeasible,
    })?;
    if let Err(message) = admit_sysctls(
        pod,
        facts.allowed_unsafe_sysctls,
        parse_kernel_version(facts.kernel_release),
    ) {
        return Err(Rejection {
            reason: "SysctlForbidden".to_owned(),
            message,
            obstacle: Obstacle::Transient,
        });
    }
    let shortage = fits_resources(pod, others, facts.allocatable)
        .and_then(|()| fits_hugepages(pod, others, facts.node))
        .err();
    let affinity = (!matches_node(spec, facts.node)).then(|| {
        Rejection::predicate(
            "NodeAffinity",
            "node(s) didn't match Pod's node affinity/selector",
        )
    });
    let ports = ports_conflict(pod, others).then(|| {
        Rejection::predicate(
            "NodePorts",
            "node(s) didn't have free ports for the requested pod ports",
        )
    });
    let tolerations = spec.tolerations.as_deref().unwrap_or_default();
    let untolerated = facts
        .node
        .spec
        .iter()
        .flat_map(|s| s.taints.iter().flatten())
        .filter(|taint| taint.effect == "NoExecute")
        .any(|taint| !tolerations.iter().any(|t| tolerates(t, taint)));
    let taints = untolerated.then(|| {
        Rejection::predicate(
            "TaintToleration",
            "node(s) had taints that the pod didn't tolerate",
        )
    });
    let rejections = [shortage, affinity, ports, taints].into_iter().flatten();
    Rejection::weightiest(rejections).map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[expect(clippy::needless_pass_by_value, reason = "literals at every call")]
    fn pod(spec: Value) -> Pod {
        serde_json::from_value(json!({"metadata": {"name": "p", "namespace": "ns"}, "spec": spec}))
            .unwrap()
    }

    #[expect(clippy::needless_pass_by_value, reason = "literals at every call")]
    fn node(labels: Value, taints: Value) -> Node {
        serde_json::from_value(
            json!({"metadata": {"name": "n1", "labels": labels}, "spec": {"taints": taints}}),
        )
        .unwrap()
    }

    const ALLOCATABLE: Allocatable = Allocatable {
        cpu_millis: 2000,
        memory_bytes: 1 << 30,
        ephemeral_storage_bytes: 10 << 30,
        pods: 3,
    };

    fn check(pod: &Pod, others: &[&Pod], node: &Node) -> Result<(), Rejection> {
        admit(
            pod,
            others,
            &NodeFacts {
                node,
                allocatable: &ALLOCATABLE,
                allowed_unsafe_sysctls: &[],
                kernel_release: "6.12.1-generic",
                strict_groups: false,
                apparmor: true,
            },
        )
    }

    fn requesting(cpu: &str, memory: &str) -> Pod {
        pod(
            json!({"containers": [{"name": "a", "resources": {"requests": {"cpu": cpu, "memory": memory}}}]}),
        )
    }

    #[test]
    fn a_pod_labelled_for_another_system_is_turned_away() {
        let labelled = |os: Option<&str>| {
            let mut pod = pod(json!({"containers": [{"name": "a"}]}));
            let label = os.map(|os| (OS_LABEL.to_owned(), os.to_owned()));
            pod.metadata.labels = Some(label.into_iter().collect());
            pod
        };
        for node in [
            node(json!({(OS_LABEL): "linux"}), json!([])),
            node(json!({(OS_LABEL): "dummyOS"}), json!([])),
            node(json!({}), json!([])),
        ] {
            assert_eq!(check(&labelled(None), &[], &node), Ok(()));
            assert_eq!(check(&labelled(Some("linux")), &[], &node), Ok(()));
            let refused = check(&labelled(Some("dummyOS")), &[], &node).unwrap_err();
            assert_eq!(refused.reason, "PodOSSelectorNodeLabelDoesNotMatch");
        }
    }

    #[test]
    fn strict_groups_need_a_runtime_that_keeps_them() {
        let policy = |policy: Option<&str>| {
            pod(json!({"containers": [{"name": "a"}],
                "securityContext": {"supplementalGroupsPolicy": policy}}))
        };
        let node = node(json!({}), json!([]));
        let checked = |pod: &Pod, strict_groups| {
            let facts = NodeFacts {
                node: &node,
                allocatable: &ALLOCATABLE,
                allowed_unsafe_sysctls: &[],
                kernel_release: "6.12.1-generic",
                strict_groups,
                apparmor: true,
            };
            admit(pod, &[], &facts).map_err(|rejection| rejection.reason)
        };
        let strict = policy(Some("Strict"));
        assert_eq!(
            checked(&strict, false),
            Err("SupplementalGroupsPolicyNotSupported".to_owned())
        );
        assert_eq!(checked(&strict, true), Ok(()));
        for other in [policy(None), policy(Some("Merge"))] {
            assert_eq!(checked(&other, false), Ok(()));
            assert_eq!(checked(&other, true), Ok(()));
        }
    }

    #[test]
    fn huge_pages_must_fit() {
        let asking = |amount: &str| {
            pod(json!({"containers": [{"name": "a", "resources": {
                "requests": {"hugepages-2Mi": amount}, "limits": {"hugepages-2Mi": amount}}}]}))
        };
        let mut with_pages = node(json!({}), json!([]));
        with_pages.status = Some(
            serde_json::from_value(json!({"allocatable": {"hugepages-2Mi": "32Mi"}})).unwrap(),
        );
        let held = asking("24Mi");
        assert_eq!(check(&held, &[], &with_pages), Ok(()));
        assert_eq!(check(&asking("8Mi"), &[&held], &with_pages), Ok(()));
        let rejection = check(&asking("16Mi"), &[&held], &with_pages).unwrap_err();
        assert_eq!(rejection.reason, "OutOfhugepages-2Mi");
        assert_eq!(
            rejection.message,
            "Node didn't have enough resource: hugepages-2Mi, requested: 16777216, used: \
             25165824, capacity: 33554432"
        );
        // A node that lists none of that size has none.
        let without = node(json!({}), json!([]));
        assert_eq!(
            check(&asking("2Mi"), &[], &without).unwrap_err().reason,
            "OutOfhugepages-2Mi"
        );
    }

    #[test]
    fn resources_must_fit() {
        let node = node(json!({}), json!([]));
        let big = requesting("1500m", "512Mi");
        assert_eq!(check(&big, &[], &node), Ok(()));
        let rejection = check(&requesting("600m", "1Mi"), &[&big], &node).unwrap_err();
        assert_eq!(rejection.reason, "OutOfcpu");
        assert_eq!(
            rejection.message,
            "Node didn't have enough resource: cpu, requested: 600, used: 1500, capacity: 2000"
        );
        let rejection = check(&requesting("100m", "600Mi"), &[&big], &node).unwrap_err();
        assert_eq!(rejection.reason, "OutOfmemory");
        assert_eq!(check(&requesting("500m", "512Mi"), &[&big], &node), Ok(()));

        let small = pod(json!({"containers": [{"name": "a"}]}));
        let rejection = check(&small, &[&small, &small, &small], &node).unwrap_err();
        assert_eq!(rejection.reason, "OutOfpods");
        assert_eq!(
            rejection.message,
            "Node didn't have enough resource: pods, requested: 1, used: 3, capacity: 3"
        );
    }

    #[test]
    fn requests_account_for_init_containers_sidecars_and_overhead() {
        let cpu = |v: &str| json!({"requests": {"cpu": v}});
        let p = pod(json!({
            "initContainers": [
                {"name": "side", "restartPolicy": "Always", "resources": cpu("100m")},
                {"name": "init", "resources": cpu("700m")}
            ],
            "containers": [{"name": "a", "resources": cpu("200m")}, {"name": "b", "resources": cpu("300m")}],
            "overhead": {"cpu": "50m"}
        }));
        // max(200 + 300 + 100, 100 + 700) + 50
        assert_eq!(pod_requests(&p).cpu, 850);
        let pod_level = pod(json!({
            "resources": {"requests": {"cpu": "2"}},
            "containers": [{"name": "a", "resources": cpu("200m")}]
        }));
        assert_eq!(pod_requests(&pod_level).cpu, 2000);
    }

    #[test]
    fn node_selection() {
        let n = node(json!({"zone": "a", "cores": "8"}), json!([]));
        let affinity = |expressions: Value| {
            pod(json!({"containers": [], "affinity": {"nodeAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": expressions}]}}}}))
        };
        // (pod, admitted)
        let cases = [
            (
                pod(json!({"containers": [], "nodeSelector": {"zone": "a"}})),
                true,
            ),
            (
                pod(json!({"containers": [], "nodeSelector": {"zone": "b"}})),
                false,
            ),
            (
                affinity(json!([{"key": "zone", "operator": "In", "values": ["a", "b"]}])),
                true,
            ),
            (
                affinity(json!([{"key": "zone", "operator": "NotIn", "values": ["a"]}])),
                false,
            ),
            (
                affinity(json!([{"key": "gpu", "operator": "DoesNotExist"}])),
                true,
            ),
            (
                affinity(json!([{"key": "gpu", "operator": "Exists"}])),
                false,
            ),
            (
                affinity(json!([{"key": "cores", "operator": "Gt", "values": ["4"]}])),
                true,
            ),
            (
                affinity(json!([{"key": "cores", "operator": "Lt", "values": ["4"]}])),
                false,
            ),
            (
                pod(json!({"containers": [], "affinity": {"nodeAffinity": {
                    "requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
                        {"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["n1"]}]}]}}}})),
                true,
            ),
        ];
        for (p, admitted) in cases {
            let result = check(&p, &[], &n);
            assert_eq!(result.is_ok(), admitted, "{:?}", p.spec);
            if let Err(rejection) = result {
                assert_eq!(rejection.reason, "NodeAffinity");
                assert_eq!(
                    rejection.message,
                    "Predicate NodeAffinity failed: node(s) didn't match Pod's node affinity/selector"
                );
            }
        }
    }

    #[test]
    fn host_ports_must_be_free() {
        let n = node(json!({}), json!([]));
        let with_port = |ip: Option<&str>, port: i32, protocol: &str| {
            pod(json!({"containers": [{"name": "a", "ports": [
                {"containerPort": 80, "hostPort": port, "hostIP": ip, "protocol": protocol}]}]}))
        };
        let taken = with_port(None, 8080, "TCP");
        assert_eq!(
            check(&with_port(None, 8080, "TCP"), &[&taken], &n)
                .unwrap_err()
                .reason,
            "NodePorts"
        );
        assert!(check(&with_port(Some("127.0.0.1"), 8080, "TCP"), &[&taken], &n).is_err());
        assert!(check(&with_port(None, 8080, "UDP"), &[&taken], &n).is_ok());
        assert!(check(&with_port(None, 8081, "TCP"), &[&taken], &n).is_ok());
        let local = with_port(Some("127.0.0.1"), 8080, "TCP");
        assert!(check(&with_port(Some("127.0.0.2"), 8080, "TCP"), &[&local], &n).is_ok());
    }

    #[test]
    fn no_execute_taints_need_a_toleration() {
        let n = node(
            json!({}),
            json!([
                {"key": "maintenance", "value": "yes", "effect": "NoExecute"},
                {"key": "dedicated", "effect": "NoSchedule"}
            ]),
        );
        let tolerating =
            |tolerations: Value| pod(json!({"containers": [], "tolerations": tolerations}));
        assert_eq!(
            check(&tolerating(json!([])), &[], &n).unwrap_err().reason,
            "TaintToleration"
        );
        let admitted = [
            json!([{"operator": "Exists"}]),
            json!([{"key": "maintenance", "operator": "Exists", "effect": "NoExecute"}]),
            json!([{"key": "maintenance", "operator": "Equal", "value": "yes"}]),
        ];
        for tolerations in admitted {
            assert!(
                check(&tolerating(tolerations.clone()), &[], &n).is_ok(),
                "{tolerations}"
            );
        }
        let rejected = [
            json!([{"key": "maintenance", "operator": "Equal", "value": "no"}]),
            json!([{"key": "maintenance", "operator": "Exists", "effect": "NoSchedule"}]),
        ];
        for tolerations in rejected {
            assert!(
                check(&tolerating(tolerations.clone()), &[], &n).is_err(),
                "{tolerations}"
            );
        }
    }

    #[test]
    fn what_no_free_resources_would_solve_outweighs_a_shortage() {
        let n = node(json!({"zone": "a"}), json!([]));
        let mut elsewhere = requesting("3", "1Mi");
        assert_eq!(
            check(&elsewhere, &[], &n).unwrap_err().obstacle,
            Obstacle::Shortage
        );
        elsewhere.spec.as_mut().unwrap().node_selector =
            Some([("zone".to_owned(), "b".to_owned())].into());
        let rejection = check(&elsewhere, &[], &n).unwrap_err();
        assert_eq!(rejection.reason, "NodeAffinity");
        assert_eq!(rejection.obstacle, Obstacle::Blocked);
    }

    #[test]
    fn other_operating_systems_and_unsafe_sysctls_are_refused() {
        let n = node(json!({}), json!([]));
        let windows = pod(json!({"containers": [], "os": {"name": "windows"}}));
        assert_eq!(
            check(&windows, &[], &n).unwrap_err().reason,
            "PodOSNotSupported"
        );
        let sysctl = pod(
            json!({"containers": [], "securityContext": {"sysctls": [{"name": "kernel.msgmax", "value": "1"}]}}),
        );
        assert_eq!(
            check(&sysctl, &[], &n).unwrap_err().reason,
            "SysctlForbidden"
        );
    }
}
