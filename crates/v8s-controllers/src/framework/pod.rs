//! What controllers ask of a pod: is it active, ready, available, and which to delete first.

use std::cmp::Ordering;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Pod, PodCondition};
use k8s_openapi::jiff::{SignedDuration, Timestamp};

pub const DELETION_COST_ANNOTATION: &str = "controller.kubernetes.io/pod-deletion-cost";

#[must_use]
pub fn pod_phase(pod: &Pod) -> &str {
    pod.status
        .as_ref()
        .and_then(|status| status.phase.as_deref())
        .unwrap_or_default()
}

#[must_use]
pub fn pod_condition<'a>(pod: &'a Pod, condition_type: &str) -> Option<&'a PodCondition> {
    pod.status
        .as_ref()?
        .conditions
        .as_ref()?
        .iter()
        .find(|condition| condition.type_ == condition_type)
}

#[must_use]
pub fn is_pod_ready(pod: &Pod) -> bool {
    pod_condition(pod, "Ready").is_some_and(|condition| condition.status == "True")
}

/// Ready, and ready for at least `min_ready_seconds`.
#[must_use]
pub fn is_pod_available(pod: &Pod, min_ready_seconds: i32, now: Timestamp) -> bool {
    let Some(ready) = pod_condition(pod, "Ready").filter(|condition| condition.status == "True")
    else {
        return false;
    };
    min_ready_seconds == 0
        || ready.last_transition_time.as_ref().is_some_and(|since| {
            since
                .0
                .checked_add(SignedDuration::from_secs(i64::from(min_ready_seconds)))
                .is_ok_and(|ready| ready <= now)
        })
}

#[must_use]
pub fn is_pod_terminal(pod: &Pod) -> bool {
    matches!(pod_phase(pod), "Succeeded" | "Failed")
}

/// Neither finished nor being deleted.
#[must_use]
pub fn is_pod_active(pod: &Pod) -> bool {
    !is_pod_terminal(pod) && pod.metadata.deletion_timestamp.is_none()
}

/// Being deleted and not finished yet.
#[must_use]
pub fn is_pod_terminating(pod: &Pod) -> bool {
    !is_pod_terminal(pod) && pod.metadata.deletion_timestamp.is_some()
}

/// How long until a pod that is ready but not yet available becomes available, the shortest
/// such wait over `pods`.
#[must_use]
pub fn next_availability_check(
    pods: &[Pod],
    min_ready_seconds: i32,
    now: Timestamp,
) -> Option<Duration> {
    if min_ready_seconds <= 0 {
        return None;
    }
    pods.iter()
        .filter(|pod| is_pod_ready(pod))
        .filter_map(|pod| pod_condition(pod, "Ready")?.last_transition_time.as_ref())
        .filter_map(|since| {
            let wait = since
                .0
                .checked_add(SignedDuration::from_secs(i64::from(min_ready_seconds)))
                .unwrap_or(Timestamp::MAX)
                .duration_since(now);
            Duration::try_from(wait).ok().filter(|wait| !wait.is_zero())
        })
        .min()
}

/// The deletion cost a pod's annotation states; 0 when absent or malformed.
#[must_use]
pub fn deletion_cost(pod: &Pod) -> i32 {
    let Some(value) = pod
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(DELETION_COST_ANNOTATION))
    else {
        return 0;
    };
    let valid_start = match value.as_bytes().first() {
        Some(b'-' | b'1'..=b'9') => true,
        Some(b'0') => value == "0",
        _ => false,
    };
    if valid_start {
        value.parse().unwrap_or(0)
    } else {
        0
    }
}

fn phase_ordinal(pod: &Pod) -> u8 {
    match pod_phase(pod) {
        "Unknown" => 1,
        "Running" => 2,
        _ => 0,
    }
}

fn ready_time(pod: &Pod) -> Option<Timestamp> {
    pod_condition(pod, "Ready")
        .filter(|condition| condition.status == "True")
        .and_then(|condition| condition.last_transition_time.as_ref())
        .map(|time| time.0)
}

fn max_container_restarts(pod: &Pod) -> (i32, i32) {
    let status = pod.status.as_ref();
    let regular = status
        .and_then(|status| status.container_statuses.as_ref())
        .into_iter()
        .flatten()
        .map(|container| container.restart_count)
        .max()
        .unwrap_or(0);
    let sidecars: Vec<&str> = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.init_containers.as_ref())
        .into_iter()
        .flatten()
        .filter(|container| container.restart_policy.as_deref() == Some("Always"))
        .map(|container| container.name.as_str())
        .collect();
    let sidecar = status
        .and_then(|status| status.init_container_statuses.as_ref())
        .into_iter()
        .flatten()
        .filter(|container| sidecars.contains(&container.name.as_str()))
        .map(|container| container.restart_count)
        .max()
        .unwrap_or(0);
    (regular, sidecar)
}

fn log_rank(time: Timestamp, now: Timestamp) -> i64 {
    let age = now.duration_since(time).as_nanos();
    if age > 0 { i64::from(age.ilog2()) } else { -1 }
}

/// Later first; a missing time counts as latest. With `now`, times in the same power-of-two
/// age bracket tie and the UID decides, which spreads deletions pseudo-randomly.
fn newer_first(
    a: (Option<Timestamp>, &Pod),
    b: (Option<Timestamp>, &Pod),
    now: Option<Timestamp>,
) -> Ordering {
    match (a.0, b.0, now) {
        (None, None, _) => Ordering::Equal,
        (None, Some(_), _) => Ordering::Less,
        (Some(_), None, _) => Ordering::Greater,
        (Some(ta), Some(tb), None) => tb.cmp(&ta),
        (Some(ta), Some(tb), Some(now)) => log_rank(ta, now)
            .cmp(&log_rank(tb, now))
            .then_with(|| a.1.metadata.uid.cmp(&b.1.metadata.uid)),
    }
}

/// Orders two active pods so that the one to delete first is `Less`: unassigned before
/// assigned, pending before unknown before running, not ready before ready, lower deletion
/// cost, higher rank (more pods of the same owner on its node), ready for a shorter time,
/// more container restarts, created more recently.
#[must_use]
pub fn deletion_order(a: (&Pod, i32), b: (&Pod, i32), now: Option<Timestamp>) -> Ordering {
    let (pa, pb) = (a.0, b.0);
    let node = |pod: &Pod| {
        pod.spec
            .as_ref()
            .and_then(|spec| spec.node_name.as_deref())
            .unwrap_or_default()
            .is_empty()
    };
    // `true` (unassigned) sorts first.
    let ordering = node(pb)
        .cmp(&node(pa))
        .then_with(|| phase_ordinal(pa).cmp(&phase_ordinal(pb)))
        .then_with(|| is_pod_ready(pa).cmp(&is_pod_ready(pb)))
        .then_with(|| deletion_cost(pa).cmp(&deletion_cost(pb)))
        .then_with(|| b.1.cmp(&a.1));
    if ordering != Ordering::Equal {
        return ordering;
    }
    if is_pod_ready(pa) && is_pod_ready(pb) {
        let (ta, tb) = (ready_time(pa), ready_time(pb));
        if ta != tb {
            return newer_first((ta, pa), (tb, pb), now);
        }
    }
    let (ra, rb) = (max_container_restarts(pa), max_container_restarts(pb));
    if ra != rb {
        return rb.cmp(&ra);
    }
    let created = |pod: &Pod| pod.metadata.creation_timestamp.as_ref().map(|time| time.0);
    let (ca, cb) = (created(pa), created(pb));
    if ca != cb {
        return newer_first((ca, pa), (cb, pb), now);
    }
    Ordering::Equal
}

/// Sorts active pods of one owner so that those to delete first come first. A pod's rank is
/// the number of the owner's active pods on its node, so that scaling down thins out the
/// most crowded nodes first.
pub fn sort_for_deletion(pods: &mut [Pod], related: &[Pod], now: Timestamp) {
    let on_node = |pod: &Pod| -> i32 {
        let node = pod.spec.as_ref().and_then(|spec| spec.node_name.as_deref());
        let Some(node) = node.filter(|node| !node.is_empty()) else {
            return 0;
        };
        let count = related
            .iter()
            .filter(|other| is_pod_active(other))
            .filter(|other| {
                other
                    .spec
                    .as_ref()
                    .and_then(|spec| spec.node_name.as_deref())
                    == Some(node)
            })
            .count();
        i32::try_from(count).unwrap_or(i32::MAX)
    };
    let mut ranked: Vec<(Pod, i32)> = pods
        .iter()
        .cloned()
        .map(|pod| {
            let rank = on_node(&pod);
            (pod, rank)
        })
        .collect();
    ranked.sort_by(|a, b| deletion_order((&a.0, a.1), (&b.0, b.1), Some(now)));
    for (slot, (pod, _)) in pods.iter_mut().zip(ranked) {
        *slot = pod;
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::{ContainerStatus, PodSpec, PodStatus};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

    use super::*;

    fn at(secs: i64) -> Timestamp {
        Timestamp::from_second(secs).unwrap()
    }

    struct P {
        node: &'static str,
        phase: &'static str,
        ready: Option<i64>,
        restarts: i32,
        created: Option<i64>,
        cost: Option<&'static str>,
        uid: &'static str,
    }

    impl Default for P {
        fn default() -> Self {
            Self {
                node: "node",
                phase: "Running",
                ready: None,
                restarts: 0,
                created: Some(0),
                cost: None,
                uid: "",
            }
        }
    }

    fn pod(p: &P) -> Pod {
        let mut pod = Pod::default();
        pod.metadata.uid = Some(p.uid.to_owned());
        pod.metadata.creation_timestamp = p.created.map(|t| Time(at(t)));
        if let Some(cost) = p.cost {
            pod.metadata.annotations =
                Some([(DELETION_COST_ANNOTATION.to_owned(), cost.to_owned())].into());
        }
        pod.spec = Some(PodSpec {
            node_name: (!p.node.is_empty()).then(|| p.node.to_owned()),
            ..PodSpec::default()
        });
        pod.status = Some(PodStatus {
            phase: Some(p.phase.to_owned()),
            conditions: p.ready.map(|t| {
                vec![PodCondition {
                    type_: "Ready".into(),
                    status: "True".into(),
                    last_transition_time: Some(Time(at(t))),
                    ..PodCondition::default()
                }]
            }),
            container_statuses: Some(vec![ContainerStatus {
                restart_count: p.restarts,
                ..ContainerStatus::default()
            }]),
            ..PodStatus::default()
        });
        pod
    }

    #[test]
    fn availability_needs_ready_for_min_ready_seconds() {
        let ready_at_100 = pod(&P {
            ready: Some(100),
            ..P::default()
        });
        let not_ready = pod(&P::default());
        assert!(!is_pod_available(&not_ready, 0, at(1000)));
        assert!(is_pod_available(&ready_at_100, 0, at(100)));
        assert!(!is_pod_available(&ready_at_100, 10, at(109)));
        assert!(is_pod_available(&ready_at_100, 10, at(110)));

        let mut no_transition_time = ready_at_100.clone();
        no_transition_time
            .status
            .as_mut()
            .unwrap()
            .conditions
            .as_mut()
            .unwrap()[0]
            .last_transition_time = None;
        assert!(is_pod_available(&no_transition_time, 0, at(0)));
        assert!(!is_pod_available(&no_transition_time, 1, at(1000)));
    }

    #[test]
    fn next_availability_check_is_the_shortest_remaining_wait() {
        let pods = [
            pod(&P {
                ready: Some(100),
                ..P::default()
            }),
            pod(&P {
                ready: Some(104),
                ..P::default()
            }),
            pod(&P {
                ready: Some(10),
                ..P::default()
            }),
            pod(&P::default()),
        ];
        assert_eq!(next_availability_check(&pods, 0, at(105)), None);
        assert_eq!(
            next_availability_check(&pods, 10, at(105)),
            Some(Duration::from_secs(5))
        );
        assert_eq!(next_availability_check(&pods, 10, at(200)), None);
    }

    #[test]
    fn activity_follows_phase_and_deletion() {
        let running = pod(&P::default());
        let succeeded = pod(&P {
            phase: "Succeeded",
            ..P::default()
        });
        let mut deleting = running.clone();
        deleting.metadata.deletion_timestamp = Some(Time(at(5)));
        let mut deleting_failed = pod(&P {
            phase: "Failed",
            ..P::default()
        });
        deleting_failed.metadata.deletion_timestamp = Some(Time(at(5)));

        assert!(is_pod_active(&running) && !is_pod_terminating(&running));
        assert!(!is_pod_active(&succeeded) && !is_pod_terminating(&succeeded));
        assert!(!is_pod_active(&deleting) && is_pod_terminating(&deleting));
        assert!(!is_pod_active(&deleting_failed) && !is_pod_terminating(&deleting_failed));
    }

    #[test]
    fn deletion_cost_rejects_what_upstream_rejects() {
        for (value, cost) in [
            ("10", 10),
            ("-10", -10),
            ("0", 0),
            ("+10", 0),
            ("008", 0),
            ("", 0),
            ("x", 0),
            ("99999999999", 0),
        ] {
            assert_eq!(
                deletion_cost(&pod(&P {
                    cost: Some(value),
                    ..P::default()
                })),
                cost,
                "{value}"
            );
        }
    }

    // The upstream ordering table: each pod is preferred for deletion over every later one.
    #[test]
    fn deletion_order_without_reference_time() {
        let now = None;
        let pods: Vec<(Pod, i32)> = [
            (
                P {
                    node: "",
                    phase: "Pending",
                    ..P::default()
                },
                0,
            ),
            (
                P {
                    phase: "Pending",
                    ..P::default()
                },
                0,
            ),
            (
                P {
                    phase: "Unknown",
                    ..P::default()
                },
                0,
            ),
            (P { ..P::default() }, 0),
            (
                P {
                    ready: Some(50),
                    cost: Some("-5"),
                    ..P::default()
                },
                0,
            ),
            (
                P {
                    ready: Some(50),
                    ..P::default()
                },
                2,
            ),
            (
                P {
                    ready: Some(50),
                    ..P::default()
                },
                1,
            ),
            (
                P {
                    ready: Some(40),
                    restarts: 3,
                    ..P::default()
                },
                1,
            ),
            (
                P {
                    ready: Some(30),
                    restarts: 3,
                    ..P::default()
                },
                1,
            ),
            (
                P {
                    ready: Some(30),
                    restarts: 1,
                    created: None,
                    ..P::default()
                },
                1,
            ),
            (
                P {
                    ready: Some(30),
                    restarts: 1,
                    created: Some(20),
                    ..P::default()
                },
                1,
            ),
            (
                P {
                    ready: Some(30),
                    restarts: 1,
                    created: Some(10),
                    ..P::default()
                },
                1,
            ),
            (
                P {
                    ready: Some(30),
                    restarts: 1,
                    created: Some(10),
                    cost: Some("7"),
                    ..P::default()
                },
                1,
            ),
        ]
        .iter()
        .map(|(p, rank)| (pod(p), *rank))
        .collect();
        for i in 0..pods.len() {
            for j in 0..pods.len() {
                let got = deletion_order((&pods[i].0, pods[i].1), (&pods[j].0, pods[j].1), now);
                assert_eq!(got, i.cmp(&j), "pods {i} and {j}");
            }
        }
    }

    #[test]
    fn times_in_the_same_logarithmic_bracket_fall_back_to_the_uid() {
        let now = Some(at(1_000_000));
        // Ages 1000 s and 1001 s share a bracket; 1000 s and 3000 s do not.
        let a = pod(&P {
            ready: Some(999_000),
            uid: "b",
            ..P::default()
        });
        let b = pod(&P {
            ready: Some(998_999),
            uid: "a",
            ..P::default()
        });
        let c = pod(&P {
            ready: Some(997_000),
            uid: "0",
            ..P::default()
        });
        assert_eq!(deletion_order((&a, 0), (&b, 0), now), Ordering::Greater);
        assert_eq!(deletion_order((&b, 0), (&a, 0), now), Ordering::Less);
        assert_eq!(deletion_order((&a, 0), (&c, 0), now), Ordering::Less);
        assert_eq!(deletion_order((&c, 0), (&a, 0), now), Ordering::Greater);
    }

    #[test]
    fn sorting_ranks_pods_by_how_crowded_their_node_is() {
        let on = |node, uid| {
            pod(&P {
                node,
                uid,
                ready: Some(0),
                ..P::default()
            })
        };
        let all = vec![on("a", "1"), on("b", "2"), on("b", "3"), on("c", "4")];
        let mut pods = all.clone();
        sort_for_deletion(&mut pods, &all, at(0));
        let nodes: Vec<_> = pods
            .iter()
            .map(|pod| pod.spec.as_ref().unwrap().node_name.clone().unwrap())
            .collect();
        assert_eq!(&nodes[..2], ["b", "b"]);
    }
}
