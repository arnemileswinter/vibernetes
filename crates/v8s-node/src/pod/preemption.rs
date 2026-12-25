//! Room for critical pods. A critical pod the node has no resources for is not turned
//! away while pods that matter less hold them: those are stopped, pods of a lower
//! quality of service first, and no more of them than it takes.

use k8s_openapi::api::core::v1::Pod;

use super::admission::{NodeFacts, admit};
use super::directory::Termination;
use super::resources::{QosClass, qos_class};
use crate::eviction::is_critical;

const REASON: &str = "Preempting";
const MESSAGE: &str = "Preempted in order to admit critical pod";
const DISRUPTION: &str = "Pod was preempted by Kubelet to accommodate a critical pod.";
const DEFAULT_GRACE_SECONDS: i64 = 30;

fn priority(pod: &Pod) -> i32 {
    pod.spec
        .as_ref()
        .and_then(|spec| spec.priority)
        .unwrap_or(0)
}

/// Whether `other` gives way to the critical pod `pod`.
fn preemptable(pod: &Pod, other: &Pod) -> bool {
    !is_critical(other) || priority(other) < priority(pod)
}

fn qos_rank(pod: &Pod) -> u8 {
    match qos_class(pod) {
        QosClass::BestEffort => 0,
        QosClass::Burstable => 1,
        QosClass::Guaranteed => 2,
    }
}

/// Whether the room reserved for `waiting`, a critical pod not admitted yet, is open
/// to `pod`: only to a critical pod of a higher priority.
pub(crate) fn outranks(pod: &Pod, waiting: &Pod) -> bool {
    is_critical(pod) && priority(pod) > priority(waiting)
}

/// The pods among `others`, by index, to stop so that the node admits `pod` next to
/// them and to `reserved`, the pods that hold room without running. `None` when the
/// pod is not critical, when it is turned away for something other than resources, or
/// when stopping every pod that gives way would not make room.
pub(crate) fn victims(
    pod: &Pod,
    others: &[&Pod],
    reserved: &[&Pod],
    facts: &NodeFacts<'_>,
) -> Option<Vec<usize>> {
    if !is_critical(pod) {
        return None;
    }
    let fits_without = |stopped: &[usize]| {
        let remaining: Vec<&Pod> = others
            .iter()
            .enumerate()
            .filter(|(index, _)| !stopped.contains(index))
            .map(|(_, other)| *other)
            .chain(reserved.iter().copied())
            .collect();
        admit(pod, &remaining, facts)
    };
    match fits_without(&[]) {
        Err(rejection) if rejection.reason.starts_with("OutOf") => {}
        _ => return None,
    }
    let fits_without = |stopped: &[usize]| fits_without(stopped).is_ok();
    let mut candidates: Vec<usize> = (0..others.len())
        .filter(|&index| preemptable(pod, others[index]))
        .collect();
    candidates.sort_by_key(|&index| (qos_rank(others[index]), priority(others[index])));
    let mut stopped = Vec::new();
    for candidate in candidates {
        if fits_without(&stopped) {
            break;
        }
        stopped.push(candidate);
    }
    if !fits_without(&stopped) {
        return None;
    }
    // Whoever is not needed after all is spared, the pods taken last first.
    for position in (0..stopped.len()).rev() {
        let spared = stopped.remove(position);
        if !fits_without(&stopped) {
            stopped.insert(position, spared);
        }
    }
    Some(stopped)
}

/// The order that stops a pod to make room.
pub(crate) fn order(victim: &Pod) -> Termination {
    Termination {
        reason: REASON.to_owned(),
        message: MESSAGE.to_owned(),
        grace_seconds: victim
            .spec
            .as_ref()
            .and_then(|spec| spec.termination_grace_period_seconds)
            .unwrap_or(DEFAULT_GRACE_SECONDS),
        disruption: Some(DISRUPTION.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::Node;
    use serde_json::{Value, json};

    use super::*;
    use crate::node::Allocatable;

    const ALLOCATABLE: Allocatable = Allocatable {
        cpu_millis: 2000,
        memory_bytes: 1 << 30,
        ephemeral_storage_bytes: 10 << 30,
        pods: 4,
    };

    #[expect(clippy::needless_pass_by_value, reason = "literals at every call")]
    fn pod(name: &str, priority: i32, resources: Value) -> Pod {
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "ns", "uid": name},
            "spec": {"priority": priority,
                "containers": [{"name": "a", "image": "i", "resources": resources}]},
        }))
        .unwrap()
    }

    fn cpu(amount: &str) -> Value {
        json!({"requests": {"cpu": amount}})
    }

    fn chosen(pod: &Pod, others: &[&Pod]) -> Option<Vec<String>> {
        let node = Node::default();
        let facts = NodeFacts {
            node: &node,
            allocatable: &ALLOCATABLE,
            allowed_unsafe_sysctls: &[],
            kernel_release: "6.12.1-generic",
            strict_groups: true,
            apparmor: true,
        };
        victims(pod, others, &[], &facts).map(|stopped| {
            stopped
                .into_iter()
                .map(|index| others[index].metadata.name.clone().unwrap())
                .collect()
        })
    }

    #[test]
    fn a_critical_pod_takes_the_room_of_lesser_pods() {
        let critical = pod("critical", 2_000_000_000, cpu("1"));
        let guaranteed = pod(
            "guaranteed",
            0,
            json!({"requests": {"cpu": "900m", "memory": "1Mi"},
                "limits": {"cpu": "900m", "memory": "1Mi"}}),
        );
        let burstable = pod("burstable", 0, cpu("800m"));
        let small = pod("small", 0, cpu("100m"));

        // Burstable pods go before guaranteed ones, and the small one is spared when
        // the larger alone makes the room.
        assert_eq!(
            chosen(&critical, &[&guaranteed, &small, &burstable]),
            Some(vec!["burstable".to_owned()])
        );
        // Nothing is stopped for a pod that is not critical, or for one that fits.
        assert_eq!(
            chosen(&pod("plain", 0, cpu("1")), &[&guaranteed, &burstable]),
            None
        );
        assert_eq!(chosen(&critical, &[&small]), None);
        // Critical pods of the same priority do not give way; of a lower one they do.
        let peer = pod("peer", 2_000_000_000, cpu("1500m"));
        assert_eq!(chosen(&critical, &[&peer]), None);
        let higher = pod("higher", 2_000_001_000, cpu("1"));
        assert_eq!(chosen(&higher, &[&peer]), Some(vec!["peer".to_owned()]));
        // Room that no stopping makes is not made.
        assert_eq!(
            chosen(&pod("huge", 2_000_000_000, cpu("3")), &[&burstable]),
            None
        );
    }

    #[test]
    fn reserved_room_is_not_made_twice() {
        let node = Node::default();
        let facts = NodeFacts {
            node: &node,
            allocatable: &ALLOCATABLE,
            allowed_unsafe_sysctls: &[],
            kernel_release: "6.12.1-generic",
            strict_groups: true,
            apparmor: true,
        };
        let critical = pod("critical", 2_000_000_000, cpu("1"));
        let waiting = pod("waiting", 2_000_000_000, cpu("800m"));
        let lesser = pod("lesser", 0, cpu("400m"));
        // Next to what is reserved the pod fits only without the lesser pod.
        assert_eq!(
            victims(&critical, &[&lesser], &[&waiting], &facts),
            Some(vec![0])
        );
        assert_eq!(victims(&critical, &[&lesser], &[], &facts), None);
        assert!(!outranks(&critical, &waiting));
        assert!(outranks(&pod("higher", 2_000_001_000, cpu("1")), &waiting));
        assert!(!outranks(&pod("plain", 0, cpu("1")), &waiting));
    }

    #[test]
    fn a_preempted_pod_stops_within_its_own_grace_period() {
        let mut victim = pod("victim", 0, cpu("1"));
        assert_eq!(order(&victim).grace_seconds, 30);
        victim
            .spec
            .as_mut()
            .unwrap()
            .termination_grace_period_seconds = Some(5);
        let order = order(&victim);
        assert_eq!(
            (order.reason.as_str(), order.grace_seconds),
            ("Preempting", 5)
        );
        assert!(order.disruption.is_some());
    }
}
