use serde_json::{Value, json};

use super::*;
use crate::api;
use crate::stats::{
    ContainerStats, MemoryStats, NodeStats, PodReference, ProcessStats, RlimitStats, RuntimeStats,
    Unsure, VolumeStats,
};

const MI: u64 = 1024 * 1024;
const GI: u64 = 1024 * MI;
const LOW: i32 = -1;
const HIGH: i32 = 1;

fn pod(name: &str, priority: i32, spec: Value) -> Arc<Pod> {
    let mut spec = spec;
    spec["priority"] = json!(priority);
    Arc::new(
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "default", "uid": name},
            "spec": spec,
        }))
        .unwrap(),
    )
}

fn with_requests(name: &str, priority: i32, memory: &str, storage: &str) -> Arc<Pod> {
    let mut requests = serde_json::Map::new();
    if !memory.is_empty() {
        requests.insert("memory".to_owned(), json!(memory));
    }
    if !storage.is_empty() {
        requests.insert("ephemeral-storage".to_owned(), json!(storage));
    }
    pod(
        name,
        priority,
        json!({"containers": [{"name": "c", "image": "i", "resources": {"requests": requests}}],
            "volumes": [{"name": "v", "emptyDir": {}}]}),
    )
}

fn fs(used: u64, inodes: u64) -> FsStats {
    FsStats {
        time: api::time(0),
        available_bytes: None,
        capacity_bytes: None,
        used_bytes: Some(used),
        inodes_free: None,
        inodes: None,
        inodes_used: Some(inodes),
    }
}

fn pod_stats(pod: &Pod) -> PodStats {
    PodStats {
        pod_ref: PodReference {
            name: pod.metadata.name.clone().unwrap(),
            namespace: "default".to_owned(),
            uid: pod.metadata.uid.clone().unwrap(),
        },
        ..PodStats::default()
    }
}

fn memory(available: Option<u64>, working_set: u64) -> MemoryStats {
    MemoryStats {
        time: api::time(0),
        available_bytes: available,
        usage_bytes: None,
        working_set_bytes: Some(working_set),
        rss_bytes: None,
        page_faults: None,
        major_page_faults: None,
        psi: None,
    }
}

fn memory_stats(pod: &Pod, working_set: u64) -> PodStats {
    PodStats {
        memory: Some(memory(None, working_set)),
        ..pod_stats(pod)
    }
}

fn disk_stats(pod: &Pod, rootfs: u64, logs: u64, volume: u64) -> PodStats {
    PodStats {
        containers: vec![ContainerStats {
            name: "c".to_owned(),
            rootfs: Some(fs(rootfs, rootfs / MI)),
            logs: Some(fs(logs, logs / MI)),
            ..ContainerStats::default()
        }],
        volumes: vec![VolumeStats {
            name: "v".to_owned(),
            claim: None,
            fs: fs(volume, volume / MI),
            unmeasurable: false,
        }],
        ..pod_stats(pod)
    }
}

fn names(pods: &[Arc<Pod>]) -> Vec<&str> {
    pods.iter()
        .map(|p| p.metadata.name.as_deref().unwrap())
        .collect()
}

fn summary(pods: Vec<PodStats>) -> Summary {
    Summary {
        pods,
        ..Summary::default()
    }
}

#[test]
fn memory_ranking_puts_overusers_first_then_priority_then_excess() {
    let above_low_high = with_requests("above-low-high", LOW, "", "");
    let above_low_low = with_requests("above-low-low", LOW, "", "");
    let above_high_high = with_requests("above-high-high", HIGH, "100Mi", "");
    let above_high_low = with_requests("above-high-low", HIGH, "100Mi", "");
    let below_low_high = with_requests("below-low-high", LOW, "1Gi", "");
    let below_low_low = with_requests("below-low-low", LOW, "1Gi", "");
    let below_high_high = with_requests("below-high-high", HIGH, "1Gi", "");
    let below_high_low = with_requests("below-high-low", HIGH, "1Gi", "");
    let summary = summary(vec![
        memory_stats(&above_low_high, 500 * MI),
        memory_stats(&above_low_low, 50 * MI),
        memory_stats(&above_high_high, 600 * MI),
        memory_stats(&above_high_low, 150 * MI),
        memory_stats(&below_low_high, 800 * MI),
        memory_stats(&below_low_low, 200 * MI),
        memory_stats(&below_high_high, 800 * MI),
        memory_stats(&below_high_low, 200 * MI),
    ]);
    let no_stats = with_requests("no-stats", HIGH, "1Gi", "");
    let mut pods = vec![
        below_high_low,
        below_high_high,
        below_low_low,
        below_low_high,
        above_high_low,
        above_high_high,
        above_low_low,
        above_low_high,
        no_stats,
    ];
    rank(&mut pods, &summary, Ranking::Memory);
    assert_eq!(
        names(&pods),
        [
            "no-stats",
            "above-low-high",
            "above-low-low",
            "above-high-high",
            "above-high-low",
            "below-low-high",
            "below-low-low",
            "below-high-high",
            "below-high-low",
        ]
    );
}

#[test]
fn process_ranking_is_priority_then_count() {
    let low_high = pod("low-high", LOW, json!({"containers": []}));
    let low_low = pod("low-low", LOW, json!({"containers": []}));
    let high_high = pod("high-high", HIGH, json!({"containers": []}));
    let high_low = pod("high-low", HIGH, json!({"containers": []}));
    let processes = |pod: &Pod, count| PodStats {
        process: Some(ProcessStats {
            process_count: Some(count),
        }),
        ..pod_stats(pod)
    };
    let summary = summary(vec![
        processes(&low_high, 20),
        processes(&low_low, 6),
        processes(&high_high, 20),
        processes(&high_low, 5),
    ]);
    let mut pods = vec![high_low, high_high, low_low, low_high];
    rank(&mut pods, &summary, Ranking::Pids);
    assert_eq!(
        names(&pods),
        ["low-high", "low-low", "high-high", "high-low"]
    );
}

#[test]
fn disk_ranking_counts_the_parts_on_the_pressed_filesystem() {
    let above_low_high = with_requests("above-low-high", LOW, "", "");
    let above_low_low = with_requests("above-low-low", LOW, "", "");
    let above_high = with_requests("above-high", HIGH, "", "100Mi");
    let below_low = with_requests("below-low", LOW, "", "1Gi");
    let below_high = with_requests("below-high", HIGH, "", "1Gi");
    let summary = summary(vec![
        disk_stats(&above_low_high, 200 * MI, 100 * MI, 200 * MI),
        disk_stats(&above_low_low, 10 * MI, 10 * MI, 30 * MI),
        disk_stats(&above_high, 200 * MI, 200 * MI, 200 * MI),
        disk_stats(&below_low, 300 * MI, 300 * MI, 200 * MI),
        disk_stats(&below_high, 100 * MI, 100 * MI, 100 * MI),
    ]);
    let all = [
        below_high.clone(),
        below_low.clone(),
        above_high.clone(),
        above_low_low.clone(),
        above_low_high.clone(),
    ];
    let mut pods = all.to_vec();
    rank(
        &mut pods,
        &summary,
        Ranking::of(Signal::NodeFsAvailable, false),
    );
    assert_eq!(
        names(&pods),
        [
            "above-low-high",
            "above-low-low",
            "above-high",
            "below-low",
            "below-high"
        ]
    );

    assert_eq!(
        Ranking::of(Signal::NodeFsAvailable, true),
        Ranking::Disk(
            DiskParts {
                rootfs: false,
                logs: true,
                volumes: true
            },
            Resource::EphemeralStorage
        )
    );
    assert_eq!(
        Ranking::of(Signal::ImageFsInodesFree, true),
        Ranking::Disk(
            DiskParts {
                rootfs: true,
                logs: false,
                volumes: false
            },
            Resource::Inodes
        )
    );

    // Nothing requests inodes: every pod that holds one exceeds, priority decides, then
    // the count less the storage request.
    let mut pods = all.to_vec();
    rank(
        &mut pods,
        &summary,
        Ranking::of(Signal::NodeFsInodesFree, false),
    );
    assert_eq!(
        names(&pods),
        [
            "above-low-high",
            "above-low-low",
            "below-low",
            "above-high",
            "below-high"
        ]
    );
}

#[test]
fn the_first_is_certain_when_no_other_can_hold_more() {
    let hog = with_requests("hog", LOW, "", "");
    let slow = with_requests("slow", LOW, "", "");
    let important = with_requests("important", HIGH, "", "");
    let ranking = Ranking::of(Signal::NodeFsAvailable, false);
    let judge = |hog_logs: u64, held: u64, unsure: Unsure, unsure_pod: &Pod| {
        let mut summary = summary(vec![
            disk_stats(&hog, 0, hog_logs, 0),
            disk_stats(&slow, 0, MI, 0),
            disk_stats(&important, 0, MI, 0),
        ]);
        summary.node.fs = Some(FsStats {
            available_bytes: Some(GI - held),
            capacity_bytes: Some(GI),
            ..fs(0, 0)
        });
        let uid = unsure_pod.metadata.uid.as_deref().unwrap();
        let stats = summary.pods.iter_mut().find(|p| p.pod_ref.uid == uid);
        stats.unwrap().unsure = unsure;
        let mut pods = vec![important.clone(), slow.clone(), hog.clone()];
        rank(&mut pods, &summary, ranking);
        assert_eq!(names(&pods), ["hog", "slow", "important"]);
        is_first_certain(&pods, &summary, ranking)
    };
    let layers = Unsure {
        layers: true,
        directories: false,
    };
    let directories = Unsure {
        layers: false,
        directories: true,
    };
    assert!(judge(100 * MI, 900 * MI, Unsure::default(), &slow));
    for unsure in [layers, directories] {
        assert!(!judge(100 * MI, 900 * MI, unsure, &slow));
        // The rest of the filesystem has no room for a pod that holds more.
        assert!(judge(600 * MI, 900 * MI, unsure, &slow));
        // It would come later whatever it holds, or is the first already.
        assert!(judge(100 * MI, 900 * MI, unsure, &important));
        assert!(judge(100 * MI, 900 * MI, unsure, &hog));
    }
}

#[test]
fn a_volume_that_cannot_be_measured_puts_its_pod_first() {
    let hidden = with_requests("hidden", LOW, "", "1Gi");
    let big = with_requests("big", LOW, "", "");
    let important = with_requests("important", HIGH, "", "");
    let of = |unmeasurable: &Pod| {
        let mut stats = vec![
            disk_stats(&hidden, 0, 0, MI),
            disk_stats(&big, 0, 0, GI),
            disk_stats(&important, 0, 0, MI),
        ];
        let uid = unmeasurable.metadata.uid.as_deref();
        let stats_of = stats.iter_mut().find(|p| Some(&*p.pod_ref.uid) == uid);
        stats_of.unwrap().volumes[0].unmeasurable = true;
        summary(stats)
    };
    let first = |unmeasurable: &Pod, dedicated_image_fs: bool, signal: Signal| {
        let ranking = Ranking::of(signal, dedicated_image_fs);
        let mut pods = vec![important.clone(), big.clone(), hidden.clone()];
        rank(&mut pods, &of(unmeasurable), ranking);
        names(&pods)[0].to_owned()
    };
    for signal in [Signal::NodeFsAvailable, Signal::NodeFsInodesFree] {
        assert_eq!(first(&hidden, false, signal), "hidden");
        assert_eq!(first(&important, false, signal), "big", "priority stays");
    }

    // It does not make up for others whose use is not known.
    let ranking = Ranking::of(Signal::NodeFsAvailable, false);
    let mut summary = of(&important);
    summary.node.fs = Some(FsStats {
        available_bytes: Some(0),
        capacity_bytes: Some(4 * GI),
        ..fs(0, 0)
    });
    summary.pods[0].unsure.directories = true;
    let mut pods = vec![important.clone(), big.clone(), hidden.clone()];
    rank(&mut pods, &summary, ranking);
    assert!(!is_first_certain(&pods, &summary, ranking));
}

#[test]
fn volumes_from_elsewhere_do_not_count_as_disk_usage() {
    let claim = json!({"claimName": "data"});
    let database = pod(
        "database",
        LOW,
        json!({"containers": [], "volumes": [{"name": "v", "persistentVolumeClaim": claim}]}),
    );
    let scratch = with_requests("scratch", LOW, "", "");
    let summary = summary(vec![
        disk_stats(&database, 0, 10 * MI, GI),
        disk_stats(&scratch, 0, 10 * MI, 20 * MI),
    ]);
    let mut pods = vec![database, scratch];
    for signal in [Signal::NodeFsAvailable, Signal::NodeFsInodesFree] {
        rank(&mut pods, &summary, Ranking::of(signal, false));
        assert_eq!(names(&pods), ["scratch", "database"]);
        pods.reverse();
    }
}

#[test]
fn requests_follow_the_pod_level_then_containers_and_init_containers() {
    let request = |spec: Value| pod_request(&pod("p", 0, spec), Resource::Memory).value();
    let container = |name: &str, memory: &str| json!({"name": name, "image": "i", "resources": {"requests": {"memory": memory}}});
    let mi = 1024 * 1024;
    assert_eq!(request(json!({"containers": []})), 0);
    assert_eq!(
        request(json!({"containers": [container("a", "100Mi"), container("b", "50Mi")]})),
        150 * mi
    );
    assert_eq!(
        request(json!({
            "initContainers": [container("i", "1Gi")],
            "containers": [container("a", "100Mi")],
        })),
        1024 * mi
    );
    let mut sidecar = container("s", "200Mi");
    sidecar["restartPolicy"] = json!("Always");
    assert_eq!(
        request(json!({
            "initContainers": [sidecar, container("i", "250Mi")],
            "containers": [container("a", "100Mi")],
        })),
        450 * mi
    );
    assert_eq!(
        request(json!({
            "containers": [container("a", "100Mi")],
            "overhead": {"memory": "10Mi"},
        })),
        110 * mi
    );
    assert_eq!(
        request(
            json!({"containers": [{"name": "a", "image": "i"}], "overhead": {"memory": "10Mi"}})
        ),
        0,
        "overhead counts only on top of a request"
    );
    assert_eq!(
        request(json!({
            "resources": {"requests": {"memory": "1Gi"}},
            "containers": [container("a", "100Mi")],
        })),
        1024 * mi
    );
}

fn observations(entries: &[(Signal, i64, i64)]) -> Observations {
    entries
        .iter()
        .map(|(signal, available, capacity)| {
            (
                *signal,
                Observation {
                    available: *available,
                    capacity: *capacity,
                },
            )
        })
        .collect()
}

#[test]
fn thresholds_are_met_below_their_value_and_held_until_the_minimum_is_reclaimed() {
    let gi = i64::try_from(GI).unwrap();
    let hard = Threshold {
        signal: Signal::MemoryAvailable,
        value: Amount::Absolute(GI),
        grace_period: Duration::ZERO,
        min_reclaim: Some(Amount::Absolute(500 * MI)),
    };
    let cases: [(&str, bool, i64, bool); 5] = [
        ("above value", false, 2 * gi, false),
        ("below value", false, gi / 2, true),
        ("at value", false, gi, false),
        (
            "above value, below value plus reclaim",
            true,
            gi + gi / 4,
            true,
        ),
        ("above value plus reclaim", true, 2 * gi, false),
    ];
    for (name, enforce, available, expected) in cases {
        let observed = observations(&[(Signal::MemoryAvailable, available, 4 * gi)]);
        let met = thresholds_met(&[hard], &observed, enforce);
        assert_eq!(!met.is_empty(), expected, "{name}");
    }
    assert!(
        thresholds_met(&[hard], &Observations::new(), false).is_empty(),
        "no observation, no verdict"
    );

    let percent = Threshold::hard(Signal::NodeFsAvailable, Amount::percent(10));
    let met = |available| {
        let observed = observations(&[(Signal::NodeFsAvailable, available, 1000)]);
        !thresholds_met(&[percent], &observed, false).is_empty()
    };
    assert!(met(99));
    assert!(!met(100));
}

#[tokio::test(start_paused = true)]
async fn grace_periods_and_transition_periods() {
    let soft = Threshold {
        grace_period: Duration::from_secs(30),
        ..Threshold::hard(Signal::MemoryAvailable, Amount::Absolute(GI))
    };
    let hard = Threshold::hard(Signal::NodeFsAvailable, Amount::percent(10));
    let start = Instant::now();
    let later = start + Duration::from_secs(20);
    let first = first_observed_at(&[soft, hard], &HashMap::new(), start);
    assert_eq!(met_grace_period(&first, start), [hard]);
    let kept = first_observed_at(&[soft], &first, later);
    assert_eq!(kept[&soft], start, "the first sighting stays");
    assert!(met_grace_period(&kept, later).is_empty());
    assert_eq!(
        met_grace_period(&kept, start + Duration::from_secs(30)),
        [soft]
    );
    assert!(first_observed_at(&[], &kept, later).is_empty());

    let seen = pressures_last_observed(&[soft, hard], PressuresSeen::new(), start);
    let seen = pressures_last_observed(&[hard], seen, later);
    let period = Duration::from_secs(300);
    assert_eq!(
        pressures_since(&seen, period, start + Duration::from_secs(299)),
        [Pressure::Memory, Pressure::Disk]
    );
    assert_eq!(
        pressures_since(&seen, period, start + Duration::from_secs(300)),
        [Pressure::Disk]
    );
    assert!(pressures_since(&seen, period, later + period).is_empty());
}

#[test]
fn memory_is_reclaimed_first() {
    let mut thresholds = [
        Threshold::hard(Signal::NodeFsAvailable, Amount::percent(10)),
        Threshold::hard(Signal::PidAvailable, Amount::Absolute(100)),
        Threshold::hard(Signal::AllocatableMemoryAvailable, Amount::Absolute(1)),
        Threshold::hard(Signal::ImageFsInodesFree, Amount::percent(5)),
        Threshold::hard(Signal::MemoryAvailable, Amount::Absolute(1)),
    ];
    by_eviction_priority(&mut thresholds);
    let signals: Vec<Signal> = thresholds.iter().map(|t| t.signal).collect();
    assert_eq!(
        signals,
        [
            Signal::AllocatableMemoryAvailable,
            Signal::MemoryAvailable,
            Signal::NodeFsAvailable,
            Signal::PidAvailable,
            Signal::ImageFsInodesFree,
        ]
    );
}

#[test]
fn defaults_and_what_they_reserve() {
    let config = EvictionConfig::default();
    assert_eq!(
        config.hard_reservation(Signal::MemoryAvailable, GI),
        100 * MI
    );
    assert_eq!(config.hard_reservation(Signal::NodeFsAvailable, 1000), 50);
    assert_eq!(config.hard_reservation(Signal::PidAvailable, 1000), 0);
    let effective = config.effective_thresholds(false);
    assert_eq!(effective.len(), 8);
    assert_eq!(
        effective[5],
        Threshold::hard(
            Signal::AllocatableMemoryAvailable,
            Amount::Absolute(100 * MI)
        )
    );
}

#[test]
fn containers_have_the_thresholds_of_the_filesystem_they_are_on() {
    let absolute = |signal, value| Threshold::hard(signal, Amount::Absolute(value));
    let soft = Threshold {
        grace_period: Duration::from_secs(60),
        ..absolute(Signal::ImageFsInodesFree, 4)
    };
    let config = EvictionConfig {
        thresholds: vec![
            absolute(Signal::NodeFsAvailable, 1),
            absolute(Signal::NodeFsInodesFree, 2),
            absolute(Signal::ImageFsAvailable, 3),
            soft,
            absolute(Signal::ContainerFsAvailable, 5),
        ],
        ..EvictionConfig::default()
    };
    let of_containers = |dedicated_image_fs| -> Vec<Threshold> {
        config
            .effective_thresholds(dedicated_image_fs)
            .into_iter()
            .filter(|t| t.signal.is_container_fs())
            .collect()
    };
    assert_eq!(
        of_containers(false),
        [
            absolute(Signal::ContainerFsAvailable, 1),
            absolute(Signal::ContainerFsInodesFree, 2),
        ]
    );
    assert_eq!(
        of_containers(true),
        [
            absolute(Signal::ContainerFsAvailable, 3),
            Threshold {
                signal: Signal::ContainerFsInodesFree,
                ..soft
            },
        ]
    );
}

#[test]
fn signals_are_observed_from_the_summary() {
    let whole = |available: u64, capacity: u64, free: u64, inodes: u64| FsStats {
        time: api::time(0),
        available_bytes: Some(available),
        capacity_bytes: Some(capacity),
        used_bytes: None,
        inodes_free: Some(free),
        inodes: Some(inodes),
        inodes_used: None,
    };
    let summary = Summary {
        node: NodeStats {
            memory: Some(memory(Some(300), 700)),
            system_containers: vec![ContainerStats {
                name: PODS_CONTAINER.to_owned(),
                memory: Some(memory(Some(100), 400)),
                ..ContainerStats::default()
            }],
            fs: Some(whole(10, 100, 5, 50)),
            runtime: Some(RuntimeStats {
                image_fs: Some(whole(20, 200, 6, 60)),
                container_fs: Some(whole(30, 300, 7, 70)),
            }),
            rlimit: Some(RlimitStats {
                time: api::time(0),
                max_pid: Some(1000),
                running_processes: Some(250),
            }),
            ..NodeStats::default()
        },
        ..Summary::default()
    };
    assert_eq!(
        observe(&summary),
        observations(&[
            (Signal::MemoryAvailable, 300, 1000),
            (Signal::AllocatableMemoryAvailable, 100, 500),
            (Signal::NodeFsAvailable, 10, 100),
            (Signal::NodeFsInodesFree, 5, 50),
            (Signal::ImageFsAvailable, 20, 200),
            (Signal::ImageFsInodesFree, 6, 60),
            (Signal::ContainerFsAvailable, 30, 300),
            (Signal::ContainerFsInodesFree, 7, 70),
            (Signal::PidAvailable, 750, 1000),
        ])
    );
    assert!(observe(&Summary::default()).is_empty());
}

#[test]
fn admission_under_pressure() {
    let plain = json!({"containers": [{"name": "a", "image": "i"}]});
    let best_effort = pod("be", 0, plain.clone());
    let burstable = with_requests("bu", 0, "10Mi", "");
    let critical = pod("crit", 2_000_000_000, plain.clone());
    let tolerating = |key: &str| {
        let mut spec = plain.clone();
        spec["tolerations"] = json!([{"key": key, "operator": "Exists", "effect": "NoSchedule"}]);
        pod("tol", 0, spec)
    };
    let tolerant = tolerating("node.kubernetes.io/memory-pressure");
    let tolerates_other = tolerating("node.kubernetes.io/disk-pressure");
    assert!(admits(&best_effort, &[]));
    let memory = [Pressure::Memory];
    assert!(!admits(&best_effort, &memory));
    assert!(admits(&burstable, &memory));
    assert!(admits(&tolerant, &memory));
    assert!(!admits(&tolerates_other, &memory));
    assert!(admits(&critical, &memory));
    let disk = [Pressure::Memory, Pressure::Disk];
    assert!(!admits(&burstable, &disk));
    assert!(!admits(&tolerant, &disk));
    assert!(admits(&critical, &disk));
    assert!(!admits(&burstable, &[Pressure::Pid]));
}
