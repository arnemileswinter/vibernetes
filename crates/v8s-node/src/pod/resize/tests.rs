use serde_json::json;

use super::*;
use crate::pod::runtime_pod::ContainerRecord;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("v8s-node-resize-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pod(containers: serde_json::Value, pod_level: Option<serde_json::Value>) -> Pod {
    let mut value = json!({"metadata": {"uid": "u1", "name": "p", "namespace": "ns", "generation": 3},
        "spec": {}});
    value["spec"]["containers"] = containers;
    if let Some(resources) = pod_level {
        value["spec"]["resources"] = resources;
    }
    serde_json::from_value(value).unwrap()
}

fn container(name: &str, cpu: (&str, &str), memory: (&str, &str)) -> serde_json::Value {
    json!({"name": name, "resources": {
        "requests": {"cpu": cpu.0, "memory": memory.0},
        "limits": {"cpu": cpu.1, "memory": memory.1}}})
}

fn running(names: &[&str]) -> RuntimePod {
    RuntimePod {
        containers: names
            .iter()
            .map(|name| ContainerRecord {
                id: format!("id-{name}"),
                name: (*name).to_owned(),
                sandbox_id: "s1".to_owned(),
                state: State::Running,
                created_at: 1,
                started_at: 2,
                finished_at: 0,
                exit_code: 0,
                image: String::new(),
                image_ref: String::new(),
                reason: String::new(),
                message: String::new(),
                hash: 0,
                restart_count: 0,
                resources: None,
                user: None,
                stop_signal: None,
            })
            .collect(),
        ..RuntimePod::default()
    }
}

const MI: i64 = 1 << 20;

#[test]
fn a_container_without_a_limit_takes_the_pods() {
    let pod = pod(
        json!([{"name": "a", "resources": {"requests": {"cpu": "100m"}, "limits": {"memory": "64Mi"}}},
            {"name": "b"}]),
        Some(json!({"limits": {"cpu": "2", "memory": "1Gi"}})),
    );
    let spec = pod.spec.as_ref().unwrap();
    assert_eq!(
        desired_amounts(&pod, &spec.containers[0]),
        Amounts {
            memory_limit: 64 * MI,
            memory_request: 0,
            cpu_limit: 2000,
            cpu_request: 100,
        }
    );
    assert_eq!(
        desired_amounts(&pod, &spec.containers[1]),
        Amounts {
            memory_limit: 1024 * MI,
            memory_request: 0,
            cpu_limit: 2000,
            cpu_request: 0,
        }
    );
}

#[test]
fn shrinking_containers_are_updated_before_growing_ones() {
    let dir = temp("order");
    let allocations = Allocations::load(&dir);
    let before = pod(
        json!([
            container("grow", ("100m", "100m"), ("64Mi", "64Mi")),
            container("shrink", ("400m", "400m"), ("256Mi", "256Mi")),
            container("more", ("100m", "100m"), ("64Mi", "64Mi")),
            container("same", ("100m", "100m"), ("64Mi", "64Mi")),
            container("stopped", ("100m", "100m"), ("64Mi", "64Mi")),
        ]),
        None,
    );
    let status = running(&["grow", "shrink", "more", "same"]);
    // The first look records what the containers run with.
    assert!(plan(&before, &status, &allocations, None).is_empty());
    let after = pod(
        json!([
            container("grow", ("200m", "200m"), ("128Mi", "128Mi")),
            container("shrink", ("200m", "200m"), ("128Mi", "128Mi")),
            container("more", ("100m", "300m"), ("32Mi", "64Mi")),
            container("same", ("100m", "100m"), ("64Mi", "64Mi")),
            container("stopped", ("1", "1"), ("1Gi", "1Gi")),
        ]),
        None,
    );
    let plan = plan(&after, &status, &allocations, None);
    let names = |updates: &[ContainerUpdate]| -> Vec<String> {
        updates.iter().map(|u| u.container.name.clone()).collect()
    };
    // `more` lowers its memory request only and raises its CPU limit only.
    assert_eq!(names(&plan.memory), ["more", "shrink", "grow"]);
    assert_eq!(names(&plan.cpu), ["shrink", "grow", "more"]);
    assert!(plan.restarts.is_empty() && plan.cgroup.is_none());
    assert!(plan.has_updates());
    assert_eq!(
        plan.memory[1].current,
        Amounts {
            memory_limit: 256 * MI,
            memory_request: 256 * MI,
            cpu_limit: 400,
            cpu_request: 400,
        }
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_resize_policy_decides_between_update_and_restart() {
    let dir = temp("policy");
    let allocations = Allocations::load(&dir);
    let with_policy = |cpu: &str, memory: &str| {
        let mut a = container("a", (cpu, cpu), (memory, memory));
        a["resizePolicy"] = json!([
            {"resourceName": "cpu", "restartPolicy": "NotRequired"},
            {"resourceName": "memory", "restartPolicy": "RestartContainer"}]);
        pod(json!([a]), None)
    };
    let status = running(&["a"]);
    assert!(plan(&with_policy("100m", "64Mi"), &status, &allocations, None).is_empty());
    let cpu_only = plan(&with_policy("200m", "64Mi"), &status, &allocations, None);
    assert!(cpu_only.restarts.is_empty());
    assert_eq!(cpu_only.cpu.len(), 1);
    let both = plan(&with_policy("200m", "128Mi"), &status, &allocations, None);
    assert_eq!(both.restarts, ["id-a"]);
    assert!(!both.has_updates() && !both.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_pod_cgroup_follows_the_grant_while_containers_run() {
    let dir = temp("cgroup");
    let allocations = Allocations::load(&dir);
    let small = pod(
        json!([container("a", ("100m", "100m"), ("64Mi", "64Mi"))]),
        None,
    );
    let large = pod(
        json!([container("a", ("200m", "200m"), ("64Mi", "64Mi"))]),
        None,
    );
    let status = running(&["a"]);
    // Nothing is known about the cgroup before a sandbox was created.
    assert!(plan(&small, &status, &allocations, None).is_empty());
    allocations
        .set_cgroup("u1", pod_cgroup(&small, None))
        .unwrap();
    let resize = plan(&large, &status, &allocations, None);
    let (current, desired) = resize.cgroup.clone().unwrap();
    assert_eq!(current.cpu_max, Some((10_000, 100_000)));
    assert_eq!(desired.cpu_max, Some((20_000, 100_000)));
    assert_eq!(resize.cpu.len(), 1);
    assert!(plan(&large, &RuntimePod::default(), &allocations, None).is_empty());
    // What was recorded before huge pages were, or with another limit of processes, is
    // no other size.
    let mut a = container("a", ("100m", "100m"), ("64Mi", "64Mi"));
    a["resources"]["requests"]["hugepages-2Mi"] = json!("4Mi");
    a["resources"]["limits"]["hugepages-2Mi"] = json!("4Mi");
    let with_pages = pod(json!([a]), None);
    assert!(plan(&with_pages, &status, &allocations, Some(100)).is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_resized_container_keeps_its_huge_pages() {
    let mut a = container("a", ("100m", "100m"), ("64Mi", "64Mi"));
    a["resources"]["limits"]["hugepages-2Mi"] = json!("4Mi");
    let p = pod(json!([a]), None);
    let amounts = Amounts {
        cpu_limit: 200,
        cpu_request: 200,
        memory_limit: 128 * MI,
        memory_request: 128 * MI,
    };
    let resized = with_amounts(&p.spec.as_ref().unwrap().containers[0], amounts);
    let resources = container_resources(&p, &resized, 1 << 34, 0, &[2 << 20, 1 << 30]);
    assert_eq!(resources.cpu_quota, 20_000);
    assert_eq!(resources.memory_limit_in_bytes, 128 * MI);
    let huge_pages: Vec<_> = resources
        .hugepage_limits
        .iter()
        .map(|limit| (limit.page_size.as_str(), limit.limit))
        .collect();
    assert_eq!(huge_pages, [("2MB", 4 << 20), ("1GB", 0)]);
}

#[test]
fn memory_limits_stay_above_what_is_in_use() {
    let dir = temp("usage");
    let p = pod(json!([container("a", ("1", "1"), ("64Mi", "64Mi"))]), None);
    let update = |desired: i64, current: i64| ContainerUpdate {
        container: p.spec.as_ref().unwrap().containers[0].clone(),
        id: "id-a".to_owned(),
        desired: Amounts {
            memory_limit: desired,
            ..Amounts::default()
        },
        current: Amounts {
            memory_limit: current,
            ..Amounts::default()
        },
    };
    let cgroup = |memory_max: Option<i64>| PodCgroup {
        memory_max,
        ..PodCgroup::default()
    };
    let check = |from: Option<i64>, to: Option<i64>, updates: &[ContainerUpdate]| {
        check_memory_decrease(&p, &dir, &cgroup(from), &cgroup(to), updates)
    };
    // Growing limits need no usage.
    assert_eq!(check(Some(100), Some(200), &[update(200, 100)]), Ok(()));
    assert_eq!(check(Some(100), None, &[update(0, 100)]), Ok(()));
    assert_eq!(
        check(Some(200), Some(100), &[]),
        Err("unable to read memory usage for pod \"p_ns(u1)\"".to_owned())
    );
    std::fs::write(dir.join("memory.current"), "150\n").unwrap();
    assert_eq!(
        check(Some(200), Some(100), &[]),
        Err("cannot decrease memory limits: attempting to set pod memory limit (100) below current usage (150)".to_owned())
    );
    assert_eq!(check(Some(200), Some(151), &[]), Ok(()));
    // A limit where there was none is a decrease too.
    assert!(check(None, Some(150), &[]).is_err());
    // A container whose usage is unknown is not held back.
    assert_eq!(check(None, None, &[update(100, 200)]), Ok(()));
    std::fs::create_dir(dir.join("cri-containerd-id-a.scope")).unwrap();
    std::fs::write(dir.join("cri-containerd-id-a.scope/memory.current"), "120").unwrap();
    assert_eq!(
        check(None, None, &[update(100, 200)]),
        Err("cannot decrease memory limits: attempting to set container \"a\" memory limit (100) below current usage (120)".to_owned())
    );
    assert_eq!(
        check(Some(200), Some(100), &[update(100, 0)]),
        Err("cannot decrease memory limits: [attempting to set pod memory limit (100) below current usage (150), attempting to set container \"a\" memory limit (100) below current usage (120)]".to_owned())
    );
    assert_eq!(check(None, None, &[update(121, 200)]), Ok(()));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn event_messages_list_what_the_pod_asks_for() {
    let mut value = serde_json::to_value(pod(
        json!([container("a", ("100m", "200m"), ("64Mi", "128Mi")), {"name": "b"}]),
        None,
    ))
    .unwrap();
    value["spec"]["initContainers"] =
        json!([{"name": "i", "resources": {"requests": {"cpu": "1"}}}]);
    value["spec"]["volumes"] = json!([
        {"name": "scratch", "emptyDir": {}},
        {"name": "shm", "emptyDir": {"medium": "Memory", "sizeLimit": "1Gi"}}]);
    let pod: Pod = serde_json::from_value(value).unwrap();
    assert_eq!(
        event_message("Pod resize started", &pod, 3, ""),
        concat!(
            "Pod resize started: {",
            r#""initContainers":[{"name":"i","resources":{"requests":{"cpu":"1"}}}],"#,
            r#""containers":[{"name":"a","resources":{"limits":{"cpu":"200m","memory":"128Mi"},"requests":{"cpu":"100m","memory":"64Mi"}}},{"name":"b","resources":{}}],"#,
            r#""volumes":[{"name":"shm","emptyDir":{"medium":"Memory","sizeLimit":"1Gi"}}],"#,
            r#""generation":3}"#
        )
    );
    let deferred = event_message("Pod resize OutOfcpu", &pod, 4, "no \"room\"");
    assert!(deferred.starts_with("Pod resize OutOfcpu: {"));
    assert!(deferred.ends_with(r#""generation":4,"error":"no \"room\""}"#));
}

#[test]
fn a_resize_is_one_of_containers_or_of_the_pod_as_a_whole() {
    let sized = |cpu, whole: &str| {
        pod(
            json!([container("a", (cpu, cpu), ("1Gi", "1Gi")), {"name": "b"}]),
            Some(json!({"requests": {"cpu": whole}})),
        )
    };
    let granted = sized("1", "2");
    assert_eq!(
        resized_parts(&sized("1000m", "2000m"), &granted),
        (false, false)
    );
    assert_eq!(resized_parts(&sized("2", "2"), &granted), (true, false));
    assert_eq!(resized_parts(&sized("1", "3"), &granted), (false, true));
    assert_eq!(resized_parts(&sized("2", "3"), &granted), (true, true));
    let empty = pod(json!([{"name": "a", "resources": {"limits": {}}}]), None);
    let unset = pod(json!([{"name": "a"}]), None);
    assert_eq!(resized_parts(&empty, &unset), (false, false));
}
