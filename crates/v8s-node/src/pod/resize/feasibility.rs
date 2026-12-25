//! Changes of a pod's resources that this node never carries out in place, however much
//! room it has.

use k8s_openapi::api::core::v1::{Container, Pod};
use v8s_api::quantity::Quantity;

use super::{CPU, MEMORY, amount, restarts_for};
use crate::pod::admission::{Obstacle, Rejection};
use crate::pod::resources::{QosClass, is_sized_as_a_whole, qos_class, swappable_request, swaps};

/// What of the node's configuration rules changes out.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Modes {
    /// The swap the node shares among its pods.
    pub shared_swap_bytes: u64,
    /// Guaranteed pods get CPUs, and memory, for themselves.
    pub pins_cpus: bool,
    pub pins_memory: bool,
}

fn containers(pod: &Pod) -> impl Iterator<Item = &Container> {
    pod.spec
        .iter()
        .flat_map(|s| s.init_containers.iter().flatten().chain(&s.containers))
}

fn request(container: &Container, resource: &str) -> Quantity {
    amount(container.resources.as_ref(), false, resource).unwrap_or_default()
}

/// Whether the change would alter how much a container that may swap gets of the swap.
/// The share of the pod as a whole is set only when its cgroup is made, that of a
/// container also when it restarts.
fn alters_swap(pod: &Pod, granted: &Pod, shared_swap_bytes: u64) -> bool {
    let whole = |pod: &Pod| {
        let request = swappable_request(pod, shared_swap_bytes);
        (is_sized_as_a_whole(pod), request)
    };
    let (wanted, held) = (whole(pod), whole(granted));
    let whole_altered = (wanted.0 || held.0) && wanted != held;
    containers(pod)
        .zip(containers(granted))
        .any(|(wanted, held)| {
            let altered =
                request(wanted, MEMORY) != request(held, MEMORY) && !restarts_for(held, MEMORY);
            (whole_altered || altered)
                && (swaps(pod, wanted, shared_swap_bytes)
                    || swaps(granted, held, shared_swap_bytes))
        })
}

/// Why the node cannot carry out a change.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Refusal {
    /// The reason as the metrics tell it.
    pub detail: &'static str,
    message: &'static str,
}

impl From<Refusal> for Rejection {
    fn from(refusal: Refusal) -> Self {
        Self {
            reason: "Infeasible".to_owned(),
            message: refusal.message.to_owned(),
            obstacle: Obstacle::Infeasible,
        }
    }
}

/// Turns away a change from `granted` to `pod` that the node cannot carry out.
pub(crate) fn admit(pod: &Pod, granted: &Pod, modes: Modes) -> Option<Refusal> {
    let changes = |resource: &str| {
        containers(pod)
            .zip(containers(granted))
            .any(|(wanted, held)| request(wanted, resource) != request(held, resource))
    };
    let pinned = |pins: bool, resource: &str| {
        pins && qos_class(pod) == QosClass::Guaranteed && changes(resource)
    };
    let (detail, message) = if alters_swap(pod, granted, modes.shared_swap_bytes) {
        (
            "swap_limitation",
            "In-place resize of containers with swap is not supported.",
        )
    } else if pinned(modes.pins_cpus, CPU) {
        (
            "guaranteed_pod_cpu_manager_static_policy",
            "Resize is infeasible for Guaranteed Pods when CPU allocation mode is exclusive",
        )
    } else if pinned(modes.pins_memory, MEMORY) {
        (
            "guaranteed_pod_memory_manager_static_policy",
            "Resize is infeasible for Guaranteed Pods when memory allocation mode is exclusive",
        )
    } else {
        return None;
    };
    Some(Refusal { detail, message })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const GI: u64 = 1 << 30;
    const SWAP: Modes = Modes {
        shared_swap_bytes: GI,
        pins_cpus: false,
        pins_memory: false,
    };

    fn resources(cpu: (&str, &str), memory: (&str, &str)) -> Value {
        json!({"requests": {"cpu": cpu.0, "memory": memory.0},
            "limits": {"cpu": cpu.1, "memory": memory.1}})
    }

    fn pod(container: &Value, whole: Option<&Value>) -> Pod {
        serde_json::from_value(json!({
            "metadata": {"name": "p", "uid": "u"},
            "spec": {"containers": [container], "resources": whole},
        }))
        .unwrap()
    }

    fn of_container(cpu: (&str, &str), memory: (&str, &str)) -> Pod {
        pod(
            &json!({"name": "a", "resources": resources(cpu, memory)}),
            None,
        )
    }

    fn message(pod: &Pod, granted: &Pod, modes: Modes) -> Option<String> {
        let rejection = Rejection::from(admit(pod, granted, modes)?);
        assert_eq!(rejection.obstacle, Obstacle::Infeasible);
        Some(rejection.message)
    }

    #[test]
    fn the_memory_request_of_a_container_that_swaps_stays() {
        let cpu = ("500m", "1");
        let granted = of_container(cpu, ("1Gi", "4Gi"));
        let refused = Some("In-place resize of containers with swap is not supported.".to_owned());
        let more = of_container(cpu, ("2Gi", "4Gi"));
        assert_eq!(message(&more, &granted, SWAP), refused);
        assert_eq!(message(&more, &granted, Modes::default()), None);
        let limit_only = of_container(cpu, ("1Gi", "2Gi"));
        assert_eq!(message(&limit_only, &granted, SWAP), None);
        let cpu_only = of_container(("1", "1"), ("1Gi", "4Gi"));
        assert_eq!(message(&cpu_only, &granted, SWAP), None);
    }

    #[test]
    fn a_container_that_restarts_takes_its_new_swap_with_it() {
        let restarting = |memory: &str| {
            let policy = json!([{"resourceName": "memory", "restartPolicy": "RestartContainer"}]);
            pod(
                &json!({"name": "a", "resizePolicy": policy,
                    "resources": resources(("500m", "1"), (memory, "4Gi"))}),
                None,
            )
        };
        assert_eq!(message(&restarting("2Gi"), &restarting("1Gi"), SWAP), None);
    }

    #[test]
    fn the_swap_of_a_pod_sized_as_a_whole_stays() {
        let whole = |memory: (&str, &str)| {
            pod(
                &json!({"name": "a"}),
                Some(&resources(("500m", "1"), memory)),
            )
        };
        let granted = whole(("2Gi", "4Gi"));
        assert!(message(&whole(("3Gi", "4Gi")), &granted, SWAP).is_some());
        assert!(message(&whole(("2Gi", "2Gi")), &granted, SWAP).is_some());
        assert!(message(&granted, &whole(("2Gi", "2Gi")), SWAP).is_some());
        assert_eq!(message(&whole(("2Gi", "6Gi")), &granted, SWAP), None);
        assert_eq!(
            message(&whole(("4Gi", "4Gi")), &whole(("2Gi", "2Gi")), SWAP),
            None
        );
    }

    #[test]
    fn what_a_guaranteed_pod_has_for_itself_stays() {
        let guaranteed = |cpu, memory| of_container((cpu, cpu), (memory, memory));
        let granted = guaranteed("1", "1Gi");
        let (more_cpu, more_memory) = (guaranteed("2", "1Gi"), guaranteed("1", "2Gi"));
        let cpus = Modes {
            pins_cpus: true,
            ..Modes::default()
        };
        let memory = Modes {
            pins_memory: true,
            ..Modes::default()
        };
        assert_eq!(
            message(&more_cpu, &granted, cpus).as_deref(),
            Some("Resize is infeasible for Guaranteed Pods when CPU allocation mode is exclusive")
        );
        assert_eq!(message(&more_memory, &granted, cpus), None);
        assert_eq!(
            message(&more_memory, &granted, memory).as_deref(),
            Some(
                "Resize is infeasible for Guaranteed Pods when memory allocation mode is exclusive"
            )
        );
        assert_eq!(message(&more_cpu, &granted, memory), None);
        let detail = |pod, modes| admit(pod, &granted, modes).map(|refusal| refusal.detail);
        assert_eq!(
            detail(&more_cpu, cpus),
            Some("guaranteed_pod_cpu_manager_static_policy")
        );
        assert_eq!(
            detail(&more_memory, memory),
            Some("guaranteed_pod_memory_manager_static_policy")
        );
        let burstable = |cpu| of_container((cpu, "4"), ("1Gi", "1Gi"));
        assert_eq!(message(&burstable("2"), &burstable("1"), cpus), None);
    }
}
