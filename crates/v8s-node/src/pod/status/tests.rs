use k8s_openapi::api::core::v1::{ContainerUser, LinuxContainerUser, PodReadinessGate, Probe};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

use super::*;
use crate::cri::v1;
use crate::pod::runtime_pod::container_hash;

#[derive(Default)]
struct Probes {
    readiness: HashMap<String, ProbeOutcome>,
    startup: HashMap<String, ProbeOutcome>,
}

impl ProbeView for Probes {
    fn liveness(&self, _: &str) -> Option<ProbeOutcome> {
        None
    }
    fn startup(&self, id: &str) -> Option<ProbeOutcome> {
        self.startup.get(id).copied()
    }
    fn readiness(&self, id: &str) -> Option<ProbeOutcome> {
        self.readiness.get(id).copied()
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
            generation: Some(3),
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

fn record(name: &str, state: State, exit_code: i32) -> ContainerRecord {
    ContainerRecord {
        id: format!("id-{name}"),
        name: name.to_owned(),
        sandbox_id: "s1".to_owned(),
        state,
        created_at: 1_000_000_000,
        started_at: 2_000_000_000,
        finished_at: if state == State::Exited {
            3_000_000_000
        } else {
            0
        },
        exit_code,
        image: "busybox".to_owned(),
        image_ref: "sha256:busybox".to_owned(),
        reason: if state == State::Exited {
            if exit_code == 0 { "Completed" } else { "Error" }.to_owned()
        } else {
            String::new()
        },
        message: String::new(),
        hash: container_hash(&container(name)),
        restart_count: 0,
        resources: None,
        user: None,
        stop_signal: None,
    }
}

fn runtime(containers: Vec<ContainerRecord>) -> RuntimePod {
    RuntimePod {
        ips: vec!["10.0.0.5".to_owned()],
        sandboxes: vec![v1::PodSandboxStatus {
            id: "s1".to_owned(),
            state: v1::PodSandboxState::SandboxReady.into(),
            network: Some(v1::PodSandboxNetworkStatus {
                ip: "10.0.0.5".to_owned(),
                additional_ips: Vec::new(),
            }),
            linux: Some(v1::LinuxPodSandboxStatus {
                namespaces: Some(v1::Namespace {
                    options: Some(v1::NamespaceOption {
                        network: v1::NamespaceMode::Pod.into(),
                        ..v1::NamespaceOption::default()
                    }),
                }),
            }),
            ..v1::PodSandboxStatus::default()
        }],
        containers,
    }
}

struct Case<'a> {
    pod: &'a Pod,
    runtime: &'a RuntimePod,
    old: PodStatus,
    terminal: bool,
    probes: Probes,
    failures: HashMap<String, StartFailure>,
    restarting_all: bool,
    recursive_read_only: Option<bool>,
}

impl<'a> Case<'a> {
    fn new(pod: &'a Pod, runtime: &'a RuntimePod) -> Self {
        Self {
            pod,
            runtime,
            old: PodStatus::default(),
            terminal: false,
            probes: Probes::default(),
            failures: HashMap::new(),
            restarting_all: false,
            recursive_read_only: Some(false),
        }
    }

    fn generate(&self) -> PodStatus {
        let host: IpAddr = "192.168.1.7".parse().unwrap();
        generate(&Inputs {
            pod: self.pod,
            runtime: self.runtime,
            old: &self.old,
            terminal: self.terminal,
            probes: &self.probes,
            start_failures: &self.failures,
            host_ips: &[host],
            runtime_name: "containerd",
            failed: None,
            allocations: None,
            restarting_all: self.restarting_all,
            recursive_read_only: self.recursive_read_only,
        })
    }
}

fn cond<'a>(status: &'a PodStatus, type_: &str) -> &'a PodCondition {
    status
        .conditions
        .as_ref()
        .unwrap()
        .iter()
        .find(|c| c.type_ == type_)
        .unwrap()
}

fn cs<'a>(status: &'a PodStatus, name: &str) -> &'a ContainerStatus {
    status
        .container_statuses
        .iter()
        .chain(&status.init_container_statuses)
        .flatten()
        .find(|c| c.name == name)
        .unwrap()
}

#[test]
fn pending_pod_without_sandbox() {
    let p = pod("Always", &[], &["b", "a"]);
    let rt = RuntimePod::default();
    let status = Case::new(&p, &rt).generate();
    assert_eq!(status.phase.as_deref(), Some("Pending"));
    assert_eq!(status.host_ip.as_deref(), Some("192.168.1.7"));
    assert_eq!(status.pod_ip, None);
    assert_eq!(status.qos_class.as_deref(), Some("BestEffort"));
    let names: Vec<_> = status
        .container_statuses
        .as_ref()
        .unwrap()
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["a", "b"]);
    let waiting = cs(&status, "a")
        .state
        .as_ref()
        .unwrap()
        .waiting
        .as_ref()
        .unwrap();
    assert_eq!(waiting.reason.as_deref(), Some("ContainerCreating"));
    let sandbox = cond(&status, "PodReadyToStartContainers");
    assert_eq!(sandbox.status, "False");
    assert_eq!(sandbox.reason.as_deref(), Some("PodSandboxNotReady"));
    assert_eq!(cond(&status, "Initialized").status, "True");
    let ready = cond(&status, "Ready");
    assert_eq!(ready.status, "False");
    assert_eq!(ready.reason.as_deref(), Some("ContainersNotReady"));
    assert_eq!(
        ready.message.as_deref(),
        Some("containers with unready status: [b a]")
    );
    assert_eq!(cond(&status, "PodScheduled").status, "True");
    assert_eq!(ready.observed_generation, Some(3));
    let types: Vec<_> = status
        .conditions
        .as_ref()
        .unwrap()
        .iter()
        .map(|c| c.type_.as_str())
        .collect();
    assert_eq!(
        types,
        [
            "PodReadyToStartContainers",
            "Initialized",
            "Ready",
            "ContainersReady",
            "PodScheduled"
        ]
    );
}

#[test]
fn running_pod_is_ready_without_probes() {
    let p = pod("Always", &[], &["a"]);
    let rt = runtime(vec![record("a", State::Running, 0)]);
    let status = Case::new(&p, &rt).generate();
    assert_eq!(status.phase.as_deref(), Some("Running"));
    assert_eq!(status.pod_ip.as_deref(), Some("10.0.0.5"));
    let a = cs(&status, "a");
    assert_eq!(a.container_id.as_deref(), Some("containerd://id-a"));
    assert_eq!(a.image_id, "sha256:busybox");
    assert_eq!(a.started, Some(true));
    assert!(a.ready);
    assert!(
        a.state
            .as_ref()
            .unwrap()
            .running
            .as_ref()
            .unwrap()
            .started_at
            .is_some()
    );
    assert_eq!(cond(&status, "Ready").status, "True");
    assert_eq!(cond(&status, "ContainersReady").status, "True");
    assert_eq!(cond(&status, "PodReadyToStartContainers").status, "True");
}

#[test]
fn probes_gate_started_and_ready() {
    let mut p = pod("Always", &[], &["a"]);
    {
        let c = &mut p.spec.as_mut().unwrap().containers[0];
        c.startup_probe = Some(Probe::default());
        c.readiness_probe = Some(Probe::default());
    }
    let rt = runtime(vec![record("a", State::Running, 0)]);
    let mut case = Case::new(&p, &rt);
    let status = case.generate();
    assert_eq!(cs(&status, "a").started, Some(false));
    assert!(!cs(&status, "a").ready);
    assert_eq!(status.phase.as_deref(), Some("Running"));

    case.probes
        .startup
        .insert("id-a".to_owned(), ProbeOutcome::Success);
    let status = case.generate();
    assert_eq!(cs(&status, "a").started, Some(true));
    assert!(!cs(&status, "a").ready);

    case.probes
        .readiness
        .insert("id-a".to_owned(), ProbeOutcome::Success);
    let status = case.generate();
    assert!(cs(&status, "a").ready);
    assert_eq!(cond(&status, "Ready").status, "True");

    // After an agent restart there are no results yet: the same container keeps its state.
    case.old = status;
    case.probes = Probes::default();
    let status = case.generate();
    assert_eq!(cs(&status, "a").started, Some(true));
    assert!(cs(&status, "a").ready);

    case.probes
        .readiness
        .insert("id-a".to_owned(), ProbeOutcome::Failure);
    let status = case.generate();
    assert!(!cs(&status, "a").ready);
    assert_eq!(cond(&status, "Ready").status, "False");
}

#[test]
fn readiness_gates_hold_the_pod_back() {
    let mut p = pod("Always", &[], &["a"]);
    p.spec.as_mut().unwrap().readiness_gates = Some(vec![PodReadinessGate {
        condition_type: "example.com/gate".to_owned(),
    }]);
    let rt = runtime(vec![record("a", State::Running, 0)]);
    let status = Case::new(&p, &rt).generate();
    let ready = cond(&status, "Ready");
    assert_eq!(ready.reason.as_deref(), Some("ReadinessGatesNotReady"));
    assert_eq!(
        ready.message.as_deref(),
        Some("corresponding condition of pod readiness gate \"example.com/gate\" does not exist.")
    );
    assert_eq!(cond(&status, "ContainersReady").status, "True");

    p.status = Some(PodStatus {
        conditions: Some(vec![PodCondition {
            type_: "example.com/gate".to_owned(),
            status: "True".to_owned(),
            ..PodCondition::default()
        }]),
        ..PodStatus::default()
    });
    let status = Case::new(&p, &rt).generate();
    assert_eq!(cond(&status, "Ready").status, "True");
    assert_eq!(cond(&status, "example.com/gate").status, "True");
}

#[test]
fn phases_by_restart_policy_and_exit_codes() {
    // (policy, exit codes of two exited containers, terminal, phase)
    let cases = [
        ("Always", [0, 0], false, "Running"),
        ("Always", [0, 1], false, "Running"),
        ("OnFailure", [0, 0], false, "Succeeded"),
        ("OnFailure", [0, 1], false, "Running"),
        ("Never", [0, 0], false, "Succeeded"),
        ("Never", [0, 1], false, "Failed"),
        ("Always", [0, 0], true, "Succeeded"),
        ("Always", [0, 137], true, "Failed"),
    ];
    for (policy, codes, terminal, want) in cases {
        let p = pod(policy, &[], &["a", "b"]);
        let rt = runtime(vec![
            record("a", State::Exited, codes[0]),
            record("b", State::Exited, codes[1]),
        ]);
        let mut case = Case::new(&p, &rt);
        case.terminal = terminal;
        let status = case.generate();
        assert_eq!(status.phase.as_deref(), Some(want), "{policy} {codes:?}");
        if want == "Succeeded" {
            let ready = cond(&status, "Ready");
            assert_eq!(ready.status, "False");
            assert_eq!(ready.reason.as_deref(), Some("PodCompleted"));
            assert_eq!(
                cond(&status, "Initialized").reason.as_deref(),
                Some("PodCompleted")
            );
        }
        if want == "Failed" {
            assert_eq!(
                cond(&status, "ContainersReady").reason.as_deref(),
                Some("PodFailed")
            );
        }
    }
    let p = pod("Never", &[], &["a", "b"]);
    let rt = runtime(vec![
        record("a", State::Running, 0),
        record("b", State::Exited, 1),
    ]);
    assert_eq!(
        Case::new(&p, &rt).generate().phase.as_deref(),
        Some("Running")
    );
}

#[test]
fn terminal_phase_is_never_left() {
    let mut p = pod("Always", &[], &["a"]);
    let rt = runtime(vec![record("a", State::Running, 0)]);
    let mut case = Case::new(&p, &rt);
    case.old.phase = Some("Succeeded".to_owned());
    assert_eq!(case.generate().phase.as_deref(), Some("Succeeded"));
    p.status = Some(PodStatus {
        phase: Some("Failed".to_owned()),
        reason: Some("Evicted".to_owned()),
        ..PodStatus::default()
    });
    let status = Case::new(&p, &rt).generate();
    assert_eq!(status.phase.as_deref(), Some("Failed"));
}

#[test]
fn restarted_container_shows_its_last_state_and_waiting_reason() {
    let p = pod("Always", &[], &["a"]);
    let mut newest = record("a", State::Running, 0);
    newest.id = "id-a2".to_owned();
    newest.created_at = 5_000_000_000;
    newest.restart_count = 1;
    let rt = runtime(vec![newest, record("a", State::Exited, 2)]);
    let status = Case::new(&p, &rt).generate();
    let a = cs(&status, "a");
    assert_eq!(a.restart_count, 1);
    assert!(a.state.as_ref().unwrap().running.is_some());
    let last = a.last_state.as_ref().unwrap().terminated.as_ref().unwrap();
    assert_eq!(last.exit_code, 2);
    assert_eq!(last.reason.as_deref(), Some("Error"));
    assert_eq!(last.container_id.as_deref(), Some("containerd://id-a"));

    // Exited and waiting for its back-off to pass.
    let rt = runtime(vec![record("a", State::Exited, 2)]);
    let mut case = Case::new(&p, &rt);
    case.failures.insert(
        "a".to_owned(),
        StartFailure {
            reason: "CrashLoopBackOff".to_owned(),
            message: "back-off 10s restarting failed container=a pod=p_ns(uid)".to_owned(),
        },
    );
    let status = case.generate();
    let a = cs(&status, "a");
    let waiting = a.state.as_ref().unwrap().waiting.as_ref().unwrap();
    assert_eq!(waiting.reason.as_deref(), Some("CrashLoopBackOff"));
    assert_eq!(
        a.last_state
            .as_ref()
            .unwrap()
            .terminated
            .as_ref()
            .unwrap()
            .exit_code,
        2
    );
    // Exited containers of a restarting pod count as stopped, so the pod stays Running.
    assert_eq!(status.phase.as_deref(), Some("Running"));
}

#[test]
fn image_pull_failure_keeps_the_pod_pending() {
    let p = pod("Always", &[], &["a"]);
    let rt = runtime(vec![]);
    let mut case = Case::new(&p, &rt);
    case.failures.insert(
        "a".to_owned(),
        StartFailure {
            reason: "ErrImagePull".to_owned(),
            message: "boom".to_owned(),
        },
    );
    let status = case.generate();
    assert_eq!(status.phase.as_deref(), Some("Pending"));
    let waiting = cs(&status, "a")
        .state
        .as_ref()
        .unwrap()
        .waiting
        .clone()
        .unwrap();
    assert_eq!(waiting.reason.as_deref(), Some("ErrImagePull"));
    assert_eq!(waiting.message.as_deref(), Some("boom"));
}

#[test]
fn init_containers_drive_initialized_and_phase() {
    let p = pod("Always", &["i1", "i2"], &["a"]);
    let rt = runtime(vec![
        record("i2", State::Running, 0),
        record("i1", State::Exited, 0),
    ]);
    let status = Case::new(&p, &rt).generate();
    assert_eq!(status.phase.as_deref(), Some("Pending"));
    let init = cond(&status, "Initialized");
    assert_eq!(init.status, "False");
    assert_eq!(init.reason.as_deref(), Some("ContainersNotInitialized"));
    assert_eq!(
        init.message.as_deref(),
        Some("containers with incomplete status: [i2]")
    );
    assert!(cs(&status, "i1").ready);
    assert!(!cs(&status, "i2").ready);
    let waiting = cs(&status, "a")
        .state
        .as_ref()
        .unwrap()
        .waiting
        .clone()
        .unwrap();
    assert_eq!(waiting.reason.as_deref(), Some("PodInitializing"));
    let order: Vec<_> = status
        .init_container_statuses
        .as_ref()
        .unwrap()
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(order, ["i1", "i2"]);

    // A failed init container fails a pod that never restarts.
    let never = pod("Never", &["i1"], &["a"]);
    let rt = runtime(vec![record("i1", State::Exited, 1)]);
    assert_eq!(
        Case::new(&never, &rt).generate().phase.as_deref(),
        Some("Failed")
    );

    // The runtime forgot the init containers of an initialised pod.
    let rt = runtime(vec![record("a", State::Running, 0)]);
    let status = Case::new(&p, &rt).generate();
    assert_eq!(status.phase.as_deref(), Some("Running"));
    let i1 = cs(&status, "i1")
        .state
        .as_ref()
        .unwrap()
        .terminated
        .clone()
        .unwrap();
    assert_eq!(i1.reason.as_deref(), Some("Completed"));
    assert_eq!(cond(&status, "Initialized").status, "True");
}

#[test]
fn vanished_running_container_is_recorded_as_terminated() {
    let p = pod("Always", &[], &["a"]);
    let rt = runtime(vec![record("a", State::Running, 0)]);
    let mut case = Case::new(&p, &rt);
    let running = case.generate();
    let gone = runtime(vec![]);
    case.runtime = &gone;
    case.old = running;
    let status = case.generate();
    let a = cs(&status, "a");
    assert_eq!(a.restart_count, 1);
    let last = a.last_state.as_ref().unwrap().terminated.as_ref().unwrap();
    assert_eq!(last.exit_code, 137);
    assert_eq!(last.reason.as_deref(), Some("ContainerStatusUnknown"));
}

#[test]
fn containers_removed_for_a_restart_of_all_wait_to_run_again() {
    let mut p = pod("Never", &["init"], &["source", "other"]);
    let spec = p.spec.as_mut().unwrap();
    spec.containers[0].restart_policy = Some("Never".to_owned());
    spec.containers[0].restart_policy_rules = Some(
        serde_json::from_value(serde_json::json!([{"action": "RestartAllContainers",
            "exitCodes": {"operator": "In", "values": [42]}}]))
        .unwrap(),
    );
    let before = runtime(vec![
        record("init", State::Exited, 0),
        record("source", State::Running, 0),
        record("other", State::Running, 0),
    ]);
    let mut case = Case::new(&p, &before);
    let running = case.generate();
    assert_eq!(cond(&running, "AllContainersRestarting").status, "False");

    // The source has exited and the removal has begun.
    let half = runtime(vec![
        record("init", State::Exited, 0),
        record("source", State::Exited, 42),
    ]);
    case.runtime = &half;
    case.old = running;
    case.restarting_all = true;
    let status = case.generate();
    let restarting = cond(&status, "AllContainersRestarting");
    assert_eq!(restarting.status, "True");
    assert_eq!(
        restarting.reason.as_deref(),
        Some("RestartAllContainersStarted")
    );
    assert_eq!(status.phase.as_deref(), Some("Running"));

    let gone = runtime(vec![]);
    case.runtime = &gone;
    case.old = status;
    let status = case.generate();
    assert_eq!(cond(&status, "AllContainersRestarting").status, "False");
    assert_eq!(status.phase.as_deref(), Some("Running"));
    for name in ["init", "source", "other"] {
        let container = cs(&status, name);
        assert_eq!(container.restart_count, 1, "{name}");
        assert!(
            container.state.as_ref().unwrap().waiting.is_some(),
            "{name}"
        );
        let last = container.last_state.as_ref().unwrap();
        let last = last.terminated.as_ref().unwrap();
        assert_eq!(last.exit_code, 137);
        assert_eq!(last.reason.as_deref(), Some("RestartingAllContainers"));
    }

    // Until they run again they keep telling so, and the pod stays what it was.
    case.old = status;
    case.restarting_all = false;
    let status = case.generate();
    assert_eq!(status.phase.as_deref(), Some("Running"));
    for name in ["init", "source", "other"] {
        let container = cs(&status, name);
        assert_eq!(container.restart_count, 1, "{name}");
        assert!(container.last_state.as_ref().unwrap().terminated.is_some());
    }
}

#[test]
fn host_network_pods_report_the_node_address() {
    let mut p = pod("Always", &[], &["a"]);
    p.spec.as_mut().unwrap().host_network = Some(true);
    let mut rt = runtime(vec![record("a", State::Running, 0)]);
    rt.ips.clear();
    rt.sandboxes[0].network.as_mut().unwrap().ip.clear();
    rt.sandboxes[0]
        .linux
        .as_mut()
        .unwrap()
        .namespaces
        .as_mut()
        .unwrap()
        .options
        .as_mut()
        .unwrap()
        .network = v1::NamespaceMode::Node.into();
    let status = Case::new(&p, &rt).generate();
    assert_eq!(status.pod_ip.as_deref(), Some("192.168.1.7"));
    assert_eq!(status.pod_ips.unwrap()[0].ip, "192.168.1.7");
    assert_eq!(status.host_ips.unwrap()[0].ip, "192.168.1.7");
}

#[test]
fn volume_mounts_are_told_as_they_are_in_force() {
    let mount = |path: &str, mode: Option<&str>| VolumeMount {
        name: "v".to_owned(),
        mount_path: path.to_owned(),
        read_only: mode.map(|_| true),
        recursive_read_only: mode.map(str::to_owned),
        ..VolumeMount::default()
    };
    let told = |path: &str, mode: Option<&str>| VolumeMountStatus {
        name: "v".to_owned(),
        mount_path: path.to_owned(),
        read_only: mode.map(|_| true),
        recursive_read_only: mode.map(str::to_owned),
        ..VolumeMountStatus::default()
    };
    let mut p = pod("Always", &[], &["a"]);
    p.spec.as_mut().unwrap().containers[0].volume_mounts = Some(vec![
        mount("/rw", None),
        mount("/ro", Some("Disabled")),
        mount("/possible", Some("IfPossible")),
    ]);
    let with = |last: &str| {
        Some(vec![
            told("/rw", None),
            told("/ro", Some("Disabled")),
            told("/possible", Some(last)),
        ])
    };

    // Before there is a container, for a new one, and for one that is known already.
    let none = RuntimePod::default();
    let running = runtime(vec![record("a", State::Running, 0)]);
    for rt in [&none, &running] {
        for (supported, mounts) in [
            (Some(true), with("Enabled")),
            (Some(false), with("Disabled")),
            (None, None),
        ] {
            let mut case = Case::new(&p, rt);
            case.recursive_read_only = supported;
            assert_eq!(cs(&case.generate(), "a").volume_mounts, mounts);
        }
    }
    let mut case = Case::new(&p, &running);
    case.recursive_read_only = Some(true);
    case.old = case.generate();
    case.recursive_read_only = None;
    assert_eq!(cs(&case.generate(), "a").volume_mounts, with("Enabled"));

    // Another container is not told of by what held for the one before it.
    let mut again = record("a", State::Running, 0);
    again.id = "id-again".to_owned();
    let again = runtime(vec![again]);
    let mut next = Case::new(&p, &again);
    next.old = case.generate();
    assert_eq!(cs(&next.generate(), "a").volume_mounts, with("Disabled"));

    let p = pod("Always", &[], &["a"]);
    assert_eq!(
        cs(&Case::new(&p, &none).generate(), "a").volume_mounts,
        None
    );
}

#[test]
fn agent_failed_pods_carry_reason_and_message() {
    let p = pod("Always", &[], &["a"]);
    let rt = RuntimePod::default();
    let case = Case::new(&p, &rt);
    let status = generate(&Inputs {
        pod: case.pod,
        runtime: case.runtime,
        old: &case.old,
        terminal: true,
        probes: &case.probes,
        start_failures: &case.failures,
        host_ips: &[],
        runtime_name: "containerd",
        failed: Some((
            "DeadlineExceeded",
            "Pod was active on the node longer than the specified deadline",
        )),
        allocations: None,
        restarting_all: false,
        recursive_read_only: Some(false),
    });
    assert_eq!(status.phase.as_deref(), Some("Failed"));
    assert_eq!(status.reason.as_deref(), Some("DeadlineExceeded"));
    assert_eq!(cond(&status, "Ready").reason.as_deref(), Some("PodFailed"));
}

#[test]
fn the_user_of_a_container_is_told_as_far_as_the_runtime_tells_it() {
    let p = pod("Always", &[], &["a"]);
    let linux = |supplemental_groups: &[i64]| v1::ContainerUser {
        linux: Some(v1::LinuxContainerUser {
            uid: 0,
            gid: 0,
            supplemental_groups: supplemental_groups.to_vec(),
        }),
    };
    let told = |supplemental_groups: Option<Vec<i64>>| ContainerUser {
        linux: Some(LinuxContainerUser {
            uid: 0,
            gid: 0,
            supplemental_groups,
        }),
    };
    for (user, want) in [
        (None, None),
        (
            Some(v1::ContainerUser::default()),
            Some(ContainerUser::default()),
        ),
        (Some(linux(&[])), Some(told(None))),
        (Some(linux(&[10])), Some(told(Some(vec![10])))),
    ] {
        let mut running = record("a", State::Running, 0);
        running.user = user;
        let rt = runtime(vec![running]);
        assert_eq!(cs(&Case::new(&p, &rt).generate(), "a").user, want);
    }
}

#[test]
fn a_pod_of_whose_containers_nothing_is_known_is_not_ready() {
    let told = |condition: PodCondition| {
        let reason = condition.reason.unwrap_or_default();
        (condition.status, reason, condition.message)
    };
    let unknown = ("False".to_owned(), UNKNOWN_STATUSES.to_owned(), None);
    let p = pod("Always", &["i"], &["a"]);
    let spec = p.spec.as_ref().unwrap();
    for type_ in ["Ready", "ContainersReady"] {
        let condition = containers_ready(spec, &[], "Running", type_, None);
        assert_eq!(told(condition), unknown);
    }
    assert_eq!(told(pod_ready(spec, &[], &[], "Running", None)), unknown);
    assert_eq!(told(initialized(spec, &[], "Pending", None)), unknown);
    let without_init = pod("Always", &[], &["a"]);
    let spec = without_init.spec.as_ref().unwrap();
    assert_eq!(initialized(spec, &[], "Pending", None).status, "True");
}

#[test]
fn finalize_keeps_transition_and_start_times() {
    let p = pod("Always", &[], &["a"]);
    let rt = RuntimePod::default();
    let mut first = Case::new(&p, &rt).generate();
    finalize(&mut first, &PodStatus::default(), Some(3), &api::time(100));
    assert_eq!(first.start_time, Some(api::time(100)));
    assert_eq!(first.observed_generation, Some(3));
    assert_eq!(
        cond(&first, "Ready").last_transition_time,
        Some(api::time(100))
    );

    let rt = runtime(vec![record("a", State::Running, 0)]);
    let mut second = Case::new(&p, &rt).generate();
    finalize(&mut second, &first, Some(4), &api::time(200));
    assert_eq!(second.start_time, Some(api::time(100)));
    assert_eq!(second.observed_generation, Some(4));
    assert_eq!(
        cond(&second, "Ready").last_transition_time,
        Some(api::time(200))
    );
    assert_eq!(
        cond(&second, "PodScheduled").last_transition_time,
        Some(api::time(100))
    );
}
