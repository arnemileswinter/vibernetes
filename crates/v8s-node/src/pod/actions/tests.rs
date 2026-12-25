use std::collections::HashMap;

use k8s_openapi::api::core::v1::{
    ContainerRestartRule, ContainerRestartRuleOnExitCodes, EphemeralContainer, Probe,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

use super::*;
use crate::api;
use crate::cri::v1;

#[derive(Default)]
struct Probes {
    liveness: HashMap<String, ProbeOutcome>,
    startup: HashMap<String, ProbeOutcome>,
}

impl ProbeView for Probes {
    fn liveness(&self, id: &str) -> Option<ProbeOutcome> {
        self.liveness.get(id).copied()
    }
    fn startup(&self, id: &str) -> Option<ProbeOutcome> {
        self.startup.get(id).copied()
    }
    fn readiness(&self, _: &str) -> Option<ProbeOutcome> {
        None
    }
}

fn container(name: &str) -> Container {
    Container {
        name: name.to_owned(),
        image: Some("busybox".to_owned()),
        ..Container::default()
    }
}

fn pod(policy: &str, init: &[&str], containers: &[&str]) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some("p".to_owned()),
            namespace: Some("ns".to_owned()),
            uid: Some("uid".to_owned()),
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            restart_policy: Some(policy.to_owned()),
            init_containers: (!init.is_empty())
                .then(|| init.iter().map(|n| container(n)).collect()),
            containers: containers.iter().map(|n| container(n)).collect(),
            ..PodSpec::default()
        }),
        status: None,
    }
}

fn sandbox(id: &str, attempt: u32, ready: bool) -> v1::PodSandboxStatus {
    v1::PodSandboxStatus {
        id: id.to_owned(),
        metadata: Some(v1::PodSandboxMetadata {
            attempt,
            ..v1::PodSandboxMetadata::default()
        }),
        state: if ready {
            PodSandboxState::SandboxReady
        } else {
            PodSandboxState::SandboxNotready
        }
        .into(),
        network: Some(v1::PodSandboxNetworkStatus {
            ip: if ready { "10.0.0.5" } else { "" }.to_owned(),
            additional_ips: Vec::new(),
        }),
        linux: Some(v1::LinuxPodSandboxStatus {
            namespaces: Some(v1::Namespace {
                options: Some(v1::NamespaceOption {
                    network: NamespaceMode::Pod.into(),
                    ..v1::NamespaceOption::default()
                }),
            }),
        }),
        ..v1::PodSandboxStatus::default()
    }
}

fn record(name: &str, state: State, exit_code: i32) -> ContainerRecord {
    ContainerRecord {
        id: format!("id-{name}"),
        name: name.to_owned(),
        sandbox_id: "s1".to_owned(),
        state,
        created_at: 1,
        started_at: 2,
        finished_at: if state == State::Exited { 3 } else { 0 },
        exit_code,
        image: "busybox".to_owned(),
        image_ref: "sha256:busybox".to_owned(),
        reason: String::new(),
        message: String::new(),
        hash: container_hash(&container(name)),
        restart_count: 0,
        resources: None,
        user: None,
        stop_signal: None,
    }
}

fn status(containers: Vec<ContainerRecord>) -> RuntimePod {
    RuntimePod {
        ips: vec!["10.0.0.5".to_owned()],
        sandboxes: vec![sandbox("s1", 0, true)],
        containers,
    }
}

fn compute_default(pod: &Pod, status: &RuntimePod) -> PodActions {
    compute(pod, status, &Probes::default())
}

#[test]
fn new_pod_gets_a_sandbox_and_all_containers() {
    let actions = compute_default(&pod("Always", &[], &["a", "b"]), &RuntimePod::default());
    assert!(actions.kill_pod && actions.create_sandbox);
    assert_eq!(actions.attempt, 0);
    assert_eq!(actions.sandbox_id, "");
    assert_eq!(actions.containers_to_start, [0, 1]);
    assert!(actions.init_containers_to_start.is_empty());
}

#[test]
fn new_pod_with_init_containers_starts_the_first_only() {
    let actions = compute_default(
        &pod("Always", &["i1", "i2"], &["a"]),
        &RuntimePod::default(),
    );
    assert!(actions.create_sandbox);
    assert_eq!(actions.init_containers_to_start, [0]);
    assert!(actions.containers_to_start.is_empty());
}

#[test]
fn everything_running_means_nothing_to_do() {
    let status = status(vec![
        record("a", State::Running, 0),
        record("b", State::Running, 0),
    ]);
    let actions = compute_default(&pod("Always", &[], &["a", "b"]), &status);
    assert_eq!(
        actions,
        PodActions {
            sandbox_id: "s1".to_owned(),
            ..PodActions::default()
        }
    );
}

#[test]
fn restart_policy_decides_about_exited_containers() {
    // (policy, exit code, restarted)
    let cases = [
        ("Always", 0, true),
        ("Always", 1, true),
        ("OnFailure", 0, false),
        ("OnFailure", 1, true),
        ("Never", 0, false),
        ("Never", 1, false),
    ];
    for (policy, exit_code, restarted) in cases {
        let status = status(vec![
            record("a", State::Running, 0),
            record("b", State::Exited, exit_code),
        ]);
        let actions = compute_default(&pod(policy, &[], &["a", "b"]), &status);
        let want: &[usize] = if restarted { &[1] } else { &[] };
        assert_eq!(actions.containers_to_start, want, "{policy} {exit_code}");
        assert!(!actions.kill_pod, "{policy} {exit_code}");
        assert!(!actions.create_sandbox);
    }
}

#[test]
fn pod_is_killed_when_nothing_runs_and_nothing_restarts() {
    for (policy, codes) in [("Never", [0, 1]), ("OnFailure", [0, 0])] {
        let status = status(vec![
            record("a", State::Exited, codes[0]),
            record("b", State::Exited, codes[1]),
        ]);
        let actions = compute_default(&pod(policy, &[], &["a", "b"]), &status);
        assert!(actions.kill_pod, "{policy}");
        assert!(!actions.create_sandbox);
        assert!(actions.containers_to_start.is_empty());
    }
}

#[test]
fn created_and_unknown_containers_are_started_again() {
    let status = status(vec![
        record("a", State::Created, 0),
        record("b", State::Unknown, 0),
    ]);
    let actions = compute_default(&pod("Never", &[], &["a", "b"]), &status);
    assert_eq!(actions.containers_to_start, [0, 1]);
    assert_eq!(actions.containers_to_kill.len(), 1);
    assert_eq!(actions.containers_to_kill[0].name, "b");
    assert_eq!(actions.containers_to_kill[0].reason, KillReason::Unknown);
}

#[test]
fn changed_definition_restarts_whatever_the_policy() {
    let mut changed = record("a", State::Running, 0);
    changed.hash += 1;
    let status = status(vec![changed, record("b", State::Running, 0)]);
    let actions = compute_default(&pod("Never", &[], &["a", "b"]), &status);
    assert_eq!(actions.containers_to_start, [0]);
    assert_eq!(
        actions.containers_to_kill,
        [Kill {
            id: "id-a".to_owned(),
            name: "a".to_owned(),
            message: "Container a definition changed, will be restarted".to_owned(),
            reason: KillReason::Unspecified,
        }]
    );
}

#[test]
fn failed_probes_kill_and_restart_by_policy() {
    let status = status(vec![
        record("a", State::Running, 0),
        record("b", State::Running, 0),
    ]);
    let mut probes = Probes::default();
    probes
        .liveness
        .insert("id-a".to_owned(), ProbeOutcome::Failure);
    probes
        .startup
        .insert("id-b".to_owned(), ProbeOutcome::Failure);
    let actions = compute(&pod("Always", &[], &["a", "b"]), &status, &probes);
    assert_eq!(actions.containers_to_start, [0, 1]);
    assert_eq!(
        actions.containers_to_kill[0].message,
        "Container a failed liveness probe, will be restarted"
    );
    assert_eq!(
        actions.containers_to_kill[0].reason,
        KillReason::LivenessProbe
    );
    assert_eq!(
        actions.containers_to_kill[1].reason,
        KillReason::StartupProbe
    );

    let actions = compute(&pod("Never", &[], &["a", "b"]), &status, &probes);
    assert!(actions.containers_to_start.is_empty());
    assert_eq!(actions.containers_to_kill.len(), 2);
    assert_eq!(
        actions.containers_to_kill[0].message,
        "Container a failed liveness probe"
    );
    assert!(actions.kill_pod);

    probes
        .liveness
        .insert("id-a".to_owned(), ProbeOutcome::Success);
    probes
        .startup
        .insert("id-b".to_owned(), ProbeOutcome::Success);
    let actions = compute(&pod("Always", &[], &["a", "b"]), &status, &probes);
    assert!(actions.containers_to_kill.is_empty());
}

#[test]
fn dead_sandbox_is_replaced_with_the_next_attempt() {
    let mut status = status(vec![record("a", State::Exited, 137)]);
    status.sandboxes = vec![sandbox("s1", 2, false)];
    let actions = compute_default(&pod("Always", &[], &["a"]), &status);
    assert!(actions.kill_pod && actions.create_sandbox);
    assert_eq!(actions.attempt, 3);
    assert_eq!(actions.sandbox_id, "s1");
    assert_eq!(actions.containers_to_start, [0]);

    // A pod that never restarts does not get a second sandbox once it ran containers.
    let actions = compute_default(&pod("Never", &[], &["a"]), &status);
    assert!(actions.kill_pod);
    assert!(!actions.create_sandbox);

    // On-failure pods skip the containers that already succeeded.
    status.containers = vec![record("a", State::Exited, 0), record("b", State::Exited, 1)];
    let actions = compute_default(&pod("OnFailure", &[], &["a", "b"]), &status);
    assert!(actions.create_sandbox);
    assert_eq!(actions.containers_to_start, [1]);
    status.containers = vec![record("a", State::Exited, 0)];
    let actions = compute_default(&pod("OnFailure", &[], &["a"]), &status);
    assert!(actions.kill_pod);
    assert!(!actions.create_sandbox);
}

#[test]
fn sandbox_change_reasons() {
    let p = pod("Always", &[], &["a"]);
    assert_eq!(
        sandbox_changed(&p, &RuntimePod::default()).message,
        SANDBOX_NOT_READY_NO_SANDBOX
    );
    let mut two = status(vec![]);
    two.sandboxes.push(sandbox("s0", 0, true));
    assert_eq!(
        sandbox_changed(&p, &two).message,
        SANDBOX_NOT_READY_MULTIPLE
    );
    let mut no_ip = status(vec![]);
    no_ip.sandboxes[0].network.as_mut().unwrap().ip.clear();
    assert_eq!(sandbox_changed(&p, &no_ip).message, SANDBOX_NOT_READY_NO_IP);

    let mut host = p.clone();
    host.spec.as_mut().unwrap().host_network = Some(true);
    let change = sandbox_changed(&host, &status(vec![]));
    assert!(change.changed);
    assert_eq!(change.message, SANDBOX_NOT_READY_NETNS);
    assert_eq!(change.sandbox_id, "");
    assert_eq!(change.attempt, 1);
    assert!(!sandbox_changed(&p, &status(vec![])).changed);
}

#[test]
fn init_containers_run_one_after_the_other() {
    let p = pod("Always", &["i1", "i2"], &["a"]);
    // (records, init to start, containers to start)
    let cases: Vec<(Vec<ContainerRecord>, Vec<usize>, Vec<usize>)> = vec![
        (vec![], vec![0], vec![]),
        (vec![record("i1", State::Running, 0)], vec![], vec![]),
        (vec![record("i1", State::Exited, 0)], vec![1], vec![]),
        (vec![record("i1", State::Exited, 1)], vec![0], vec![]),
        (vec![record("i1", State::Created, 0)], vec![0], vec![]),
        (
            vec![
                record("i2", State::Running, 0),
                record("i1", State::Exited, 0),
            ],
            vec![],
            vec![],
        ),
        (
            vec![
                record("i2", State::Exited, 0),
                record("i1", State::Exited, 0),
            ],
            vec![],
            vec![0],
        ),
        (
            vec![
                record("i2", State::Exited, 3),
                record("i1", State::Exited, 0),
            ],
            vec![1],
            vec![],
        ),
        // Initialised once: an init container the runtime forgot is not run again.
        (vec![record("a", State::Running, 0)], vec![], vec![]),
    ];
    for (records, init, regular) in cases {
        let names: Vec<_> = records.iter().map(|r| (r.name.clone(), r.state)).collect();
        let actions = compute_default(&p, &status(records));
        assert_eq!(actions.init_containers_to_start, init, "{names:?}");
        assert_eq!(actions.containers_to_start, regular, "{names:?}");
        assert!(!actions.kill_pod, "{names:?}");
    }
}

#[test]
fn failed_init_container_fails_a_pod_that_never_restarts() {
    let p = pod("Never", &["i1"], &["a"]);
    let actions = compute_default(&p, &status(vec![record("i1", State::Exited, 1)]));
    assert!(actions.kill_pod);
    assert!(!actions.create_sandbox);
    assert!(actions.init_containers_to_start.is_empty());

    let mut oom = record("i1", State::Exited, 0);
    oom.reason = "OOMKilled".to_owned();
    assert!(compute_default(&p, &status(vec![oom])).kill_pod);

    let on_failure = pod("OnFailure", &["i1"], &["a"]);
    let actions = compute_default(&on_failure, &status(vec![record("i1", State::Exited, 1)]));
    assert_eq!(actions.init_containers_to_start, [0]);
}

#[test]
fn sidecars_start_in_order_and_are_kept_running() {
    let mut p = pod("Never", &["s1", "i2"], &["a"]);
    {
        let init = p.spec.as_mut().unwrap().init_containers.as_mut().unwrap();
        init[0].restart_policy = Some("Always".to_owned());
        init[0].startup_probe = Some(Probe::default());
    }
    let mut probes = Probes::default();
    // Running but not started yet: the next init container waits.
    let running = status(vec![record("s1", State::Running, 0)]);
    assert!(
        compute(&p, &running, &probes)
            .init_containers_to_start
            .is_empty()
    );
    probes
        .startup
        .insert("id-s1".to_owned(), ProbeOutcome::Success);
    assert_eq!(compute(&p, &running, &probes).init_containers_to_start, [1]);
    // The ordinary init container is done: regular containers start.
    let done = status(vec![
        record("i2", State::Exited, 0),
        record("s1", State::Running, 0),
    ]);
    assert_eq!(compute(&p, &done, &probes).containers_to_start, [0]);
    // A sidecar that exited is restarted even in a pod that never restarts.
    let exited = status(vec![
        record("a", State::Running, 0),
        record("s1", State::Exited, 1),
    ]);
    assert_eq!(compute(&p, &exited, &probes).init_containers_to_start, [0]);
    // A sidecar failing its startup probe is killed and started again.
    probes
        .startup
        .insert("id-s1".to_owned(), ProbeOutcome::Failure);
    let actions = compute(&p, &running, &probes);
    assert_eq!(actions.init_containers_to_start, [0]);
    assert_eq!(
        actions.containers_to_kill[0].reason,
        KillReason::StartupProbe
    );
}

#[test]
fn container_level_restart_policy_and_rules() {
    let spec = PodSpec {
        restart_policy: Some("Never".to_owned()),
        ..PodSpec::default()
    };
    let mut c = container("a");
    assert!(!restarts_after_exit(&c, &spec, 1));
    c.restart_policy = Some("OnFailure".to_owned());
    assert!(restarts_after_exit(&c, &spec, 1));
    assert!(!restarts_after_exit(&c, &spec, 0));
    c.restart_policy = Some("Never".to_owned());
    c.restart_policy_rules = Some(vec![ContainerRestartRule {
        action: "Restart".to_owned(),
        exit_codes: Some(ContainerRestartRuleOnExitCodes {
            operator: "In".to_owned(),
            values: Some(vec![42]),
        }),
    }]);
    assert!(restarts_after_exit(&c, &spec, 42));
    assert!(!restarts_after_exit(&c, &spec, 1));
    c.restart_policy_rules.as_mut().unwrap()[0]
        .exit_codes
        .as_mut()
        .unwrap()
        .operator = "NotIn".to_owned();
    assert!(restarts_after_exit(&c, &spec, 1));
    assert!(!restarts_after_exit(&c, &spec, 42));
}

#[test]
fn deleted_pods_restart_nothing() {
    let mut p = pod("Always", &[], &["a", "b"]);
    p.metadata.deletion_timestamp = Some(api::time(5));
    let status = status(vec![
        record("a", State::Running, 0),
        record("b", State::Exited, 1),
    ]);
    assert!(compute_default(&p, &status).containers_to_start.is_empty());
}

#[test]
fn ephemeral_containers_start_once() {
    let mut p = pod("Always", &[], &["a"]);
    let debug = EphemeralContainer {
        name: "debug".to_owned(),
        ..EphemeralContainer::default()
    };
    p.spec.as_mut().unwrap().ephemeral_containers = Some(vec![debug]);
    let running = status(vec![record("a", State::Running, 0)]);
    assert_eq!(
        compute_default(&p, &running).ephemeral_containers_to_start,
        [0]
    );
    let both = status(vec![
        record("debug", State::Exited, 0),
        record("a", State::Running, 0),
    ]);
    assert!(
        compute_default(&p, &both)
            .ephemeral_containers_to_start
            .is_empty()
    );
}
