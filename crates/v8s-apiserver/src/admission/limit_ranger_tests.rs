use serde_json::json;

use super::*;

fn q(text: &str) -> Quantity {
    text.parse().unwrap()
}

#[test]
fn ratio_is_exact() {
    assert!(!exceeds_allowed(&q("300m"), &q("3"), &q("100m")));
    assert!(exceeds_allowed(&q("301m"), &q("3"), &q("100m")));
    assert!(!exceeds_allowed(&q("2Gi"), &q("1Gi"), &q("2")));
    assert!(exceeds_allowed(&q("2049Mi"), &q("1Gi"), &q("2")));
    assert!(!exceeds_allowed(&q("4Ei"), &q("2Ei"), &q("2")));
    assert!(exceeds_allowed(&q("4Ei"), &q("1Ei"), &q("2")));
    assert!(exceeds_allowed(&q("1"), &q("1n"), &q("2")));
}

/// A resource list of one resource, or none for an empty quantity.
fn one(resource: &str, quantity: &str) -> Value {
    if quantity.is_empty() {
        json!({})
    } else {
        json!({ resource: quantity })
    }
}

fn container(name: &str, resource: &str, request: &str, limit: &str) -> Value {
    json!({
        "name": name,
        "resources": {"requests": one(resource, request), "limits": one(resource, limit)},
    })
}

fn pod(count: usize, resource: &str, request: &str, limit: &str) -> Value {
    let containers: Vec<Value> = (0..count)
        .map(|i| container(&format!("foo-{i}"), resource, request, limit))
        .collect();
    json!({"metadata": {"name": "p", "namespace": "test"}, "spec": {"containers": containers}})
}

fn with_init(mut pod: Value, resource: &str, init: &[(&str, &str)]) -> Value {
    let containers: Vec<Value> = init
        .iter()
        .enumerate()
        .map(|(i, (request, limit))| container(&format!("init-{i}"), resource, request, limit))
        .collect();
    pod["spec"]["initContainers"] = containers.into();
    pod
}

fn range(kind: &str, resource: &str, min: &str, max: &str, ratio: &str) -> Value {
    json!({"spec": {"limits": [{
        "type": kind,
        "min": one(resource, min),
        "max": one(resource, max),
        "maxLimitRequestRatio": one(resource, ratio),
    }]}})
}

fn errors_of(range: &Value, pod: &Value) -> Vec<String> {
    let mut pod = pod.clone();
    mutate_pod(range, &mut pod);
    let mut errors = Errors::default();
    validate_pod(range, &pod, None, &mut errors);
    errors.texts
}

const CPU: &str = "cpu";
const MEM: &str = "memory";
const DISK: &str = "ephemeral-storage";

#[test]
fn pods_within_limits_pass() {
    let cases = [
        (
            "ctr-min-cpu-request",
            pod(1, CPU, "100m", ""),
            range("Container", CPU, "50m", "", ""),
        ),
        (
            "ctr-min-cpu-request-limit",
            pod(1, CPU, "100m", "200m"),
            range("Container", CPU, "50m", "", ""),
        ),
        (
            "ctr-min-memory-request",
            pod(1, MEM, "60Mi", ""),
            range("Container", MEM, "50Mi", "", ""),
        ),
        (
            "ctr-min-memory-request-limit",
            pod(1, MEM, "60Mi", "100Mi"),
            range("Container", MEM, "50Mi", "", ""),
        ),
        (
            "ctr-max-cpu-request-limit",
            pod(1, CPU, "500m", "1"),
            range("Container", CPU, "", "2", ""),
        ),
        (
            "ctr-max-cpu-limit",
            pod(1, CPU, "", "1"),
            range("Container", CPU, "", "2", ""),
        ),
        (
            "ctr-max-mem-request-limit",
            pod(1, MEM, "250Mi", "500Mi"),
            range("Container", MEM, "", "1Gi", ""),
        ),
        (
            "ctr-max-cpu-ratio",
            pod(1, CPU, "500m", "750m"),
            range("Container", CPU, "", "", "1.5"),
        ),
        (
            "ctr-max-mem-limit",
            pod(1, MEM, "", "500Mi"),
            range("Container", MEM, "", "1Gi", ""),
        ),
        (
            "pod-min-cpu-request",
            pod(2, CPU, "75m", ""),
            range("Pod", CPU, "100m", "", ""),
        ),
        (
            "pod-min-cpu-request-limit",
            pod(2, CPU, "75m", "200m"),
            range("Pod", CPU, "100m", "", ""),
        ),
        (
            "pod-min-memory-request",
            pod(2, MEM, "60Mi", ""),
            range("Pod", MEM, "100Mi", "", ""),
        ),
        (
            "pod-min-memory-request-limit",
            pod(2, MEM, "60Mi", "100Mi"),
            range("Pod", MEM, "100Mi", "", ""),
        ),
        (
            "pod-init-min-memory-request",
            with_init(pod(2, MEM, "60Mi", ""), MEM, &[("100Mi", "")]),
            range("Pod", MEM, "100Mi", "", ""),
        ),
        (
            "pod-init-min-memory-request-limit",
            with_init(pod(2, MEM, "60Mi", "100Mi"), MEM, &[("80Mi", "100Mi")]),
            range("Pod", MEM, "100Mi", "", ""),
        ),
        (
            "pod-max-cpu-request-limit",
            pod(2, CPU, "500m", "1"),
            range("Pod", CPU, "", "2", ""),
        ),
        (
            "pod-max-cpu-limit",
            pod(2, CPU, "", "1"),
            range("Pod", CPU, "", "2", ""),
        ),
        (
            "pod-init-max-cpu-request-limit",
            with_init(pod(2, CPU, "500m", "1"), CPU, &[("1", "2"), ("1", "1")]),
            range("Pod", CPU, "", "2", ""),
        ),
        (
            "pod-init-max-cpu-limit",
            with_init(pod(2, CPU, "", "1"), CPU, &[("", "2"), ("", "2")]),
            range("Pod", CPU, "", "2", ""),
        ),
        (
            "pod-max-mem-request-limit",
            pod(2, MEM, "250Mi", "500Mi"),
            range("Pod", MEM, "", "1Gi", ""),
        ),
        (
            "pod-max-mem-limit",
            pod(2, MEM, "", "500Mi"),
            range("Pod", MEM, "", "1Gi", ""),
        ),
        (
            "pod-max-mem-ratio",
            pod(3, MEM, "300Mi", "450Mi"),
            range("Pod", MEM, "", "2Gi", "1.5"),
        ),
        (
            "ctr-min-storage-request",
            pod(1, DISK, "60Mi", ""),
            range("Container", DISK, "50Mi", "", ""),
        ),
        (
            "ctr-max-storage-request-limit",
            pod(2, DISK, "250Mi", "500Mi"),
            range("Container", DISK, "", "600Mi", ""),
        ),
        (
            "pod-min-storage-request",
            pod(2, DISK, "60Mi", ""),
            range("Pod", DISK, "100Mi", "", ""),
        ),
        (
            "pod-max-storage-ratio",
            pod(3, DISK, "300Mi", "450Mi"),
            range("Pod", DISK, "", "2Gi", "1.5"),
        ),
    ];
    for (name, pod, range) in cases {
        assert_eq!(errors_of(&range, &pod), Vec::<String>::new(), "{name}");
    }
}

#[test]
fn pods_outside_limits_fail() {
    let cases = [
        (
            pod(1, CPU, "40m", ""),
            range("Container", CPU, "50m", "", ""),
            "minimum cpu usage per Container is 50m, but request is 40m",
        ),
        (
            pod(1, CPU, "40m", "200m"),
            range("Container", CPU, "50m", "", ""),
            "minimum cpu usage per Container is 50m, but request is 40m",
        ),
        (
            pod(1, CPU, "", ""),
            range("Container", CPU, "50m", "", ""),
            "minimum cpu usage per Container is 50m.  No request is specified",
        ),
        (
            pod(1, MEM, "40Mi", "100Mi"),
            range("Container", MEM, "50Mi", "", ""),
            "minimum memory usage per Container is 50Mi, but request is 40Mi",
        ),
        (
            pod(1, CPU, "500m", "2500m"),
            range("Container", CPU, "", "2", ""),
            "maximum cpu usage per Container is 2, but limit is 2500m",
        ),
        (
            pod(1, CPU, "", ""),
            range("Container", CPU, "", "2", ""),
            "maximum cpu usage per Container is 2.  No limit is specified",
        ),
        (
            pod(1, CPU, "1250m", "2500m"),
            range("Container", CPU, "", "", "1"),
            "cpu max limit to request ratio per Container is 1, but provided ratio is 2.000000",
        ),
        (
            pod(1, MEM, "250Mi", "2Gi"),
            range("Container", MEM, "", "1Gi", ""),
            "maximum memory usage per Container is 1Gi, but limit is 2Gi",
        ),
        (
            pod(1, CPU, "75m", ""),
            range("Pod", CPU, "100m", "", ""),
            "minimum cpu usage per Pod is 100m, but request is 75m",
        ),
        (
            pod(1, MEM, "60Mi", "100Mi"),
            range("Pod", MEM, "100Mi", "", ""),
            "minimum memory usage per Pod is 100Mi, but request is 60Mi",
        ),
        (
            pod(3, CPU, "500m", "1"),
            range("Pod", CPU, "", "2", ""),
            "maximum cpu usage per Pod is 2, but limit is 3",
        ),
        (
            pod(3, MEM, "", "500Mi"),
            range("Pod", MEM, "", "1Gi", ""),
            "maximum memory usage per Pod is 1Gi, but limit is 1500Mi",
        ),
        (
            with_init(pod(1, MEM, "", "500Mi"), MEM, &[("", "1.5Gi")]),
            range("Pod", MEM, "", "1Gi", ""),
            "maximum memory usage per Pod is 1Gi, but limit is 1536Mi",
        ),
        (
            pod(3, MEM, "250Mi", "500Mi"),
            range("Pod", MEM, "", "2Gi", "1.5"),
            "memory max limit to request ratio per Pod is 1500m, but provided ratio is 2.000000",
        ),
        (
            pod(1, DISK, "", "2Gi"),
            range("Container", DISK, "", "1Gi", ""),
            "maximum ephemeral-storage usage per Container is 1Gi, but limit is 2Gi",
        ),
    ];
    for (pod, range, expected) in cases {
        assert_eq!(errors_of(&range, &pod), [expected]);
    }
}

#[test]
fn sidecars_count_towards_the_pod_and_pod_level_resources_win() {
    let mut sidecar = with_init(pod(1, CPU, "100m", "100m"), CPU, &[("300m", "300m")]);
    sidecar["spec"]["initContainers"][0]["restartPolicy"] = "Always".into();
    assert_eq!(pod_total(&sidecar, "requests")[CPU], q("400m"));

    let mut level = pod(3, CPU, "100m", "200m");
    level["spec"]["resources"] = json!({"requests": {"cpu": "200m"}, "limits": {"cpu": "400m"}});
    assert_eq!(
        errors_of(&range("Pod", CPU, "", "400m", ""), &level),
        Vec::<String>::new()
    );
}

#[test]
fn defaults_fill_what_is_missing_and_say_so() {
    let range = json!({"spec": {"limits": [{
        "type": "Container",
        "default": {"cpu": "75m", "memory": "5Mi"},
        "defaultRequest": {"cpu": "50m", "memory": "5Mi"},
    }]}});
    let mut empty = with_init(pod(1, CPU, "", ""), CPU, &[("", "")]);
    empty["spec"]["containers"][0]
        .as_object_mut()
        .unwrap()
        .remove("resources");
    mutate_pod(&range, &mut empty);
    let expected = json!({"requests": {"cpu": "50m", "memory": "5Mi"}, "limits": {"cpu": "75m", "memory": "5Mi"}});
    assert_eq!(empty["spec"]["containers"][0]["resources"], expected);
    assert_eq!(empty["spec"]["initContainers"][0]["resources"], expected);
    assert_eq!(
        annotation(&empty),
        Some(
            "LimitRanger plugin set: cpu, memory request for container foo-0; cpu, memory limit \
             for container foo-0; cpu, memory request for init container init-0; cpu, memory \
             limit for init container init-0"
        )
    );

    let mut partial = pod(1, CPU, "60m", "");
    mutate_pod(&range, &mut partial);
    assert_eq!(
        partial["spec"]["containers"][0]["resources"],
        json!({"requests": {"cpu": "60m", "memory": "5Mi"}, "limits": {"cpu": "75m", "memory": "5Mi"}})
    );
    assert_eq!(
        annotation(&partial),
        Some(
            "LimitRanger plugin set: memory request for container foo-0; cpu, memory limit for \
             container foo-0"
        )
    );

    let mut full = pod(1, CPU, "1", "1");
    full["spec"]["containers"][0]["resources"] =
        json!({"requests": {"cpu": "1", "memory": "1Mi"}, "limits": {"cpu": "1", "memory": "1Mi"}});
    mutate_pod(&range, &mut full);
    assert_eq!(annotation(&full), None);
}

#[test]
fn claims_are_held_to_their_storage_range() {
    let claim =
        |storage: &str| json!({"spec": {"resources": {"requests": one("storage", storage)}}});
    let range = range("PersistentVolumeClaim", "storage", "1Gi", "2Gi", "");
    let check = |claim: &Value, old: Option<&Value>| {
        let mut errors = Errors::default();
        validate_claim(&range, claim, old, &mut errors);
        errors.texts
    };
    assert!(check(&claim("1Gi"), None).is_empty());
    assert!(check(&claim("2Gi"), None).is_empty());
    assert_eq!(
        check(&claim("500Mi"), None),
        ["minimum storage usage per PersistentVolumeClaim is 1Gi, but request is 500Mi"]
    );
    assert_eq!(
        check(&claim("3Gi"), None),
        ["maximum storage usage per PersistentVolumeClaim is 2Gi, but request is 3Gi"]
    );
    assert_eq!(
        check(&claim(""), None),
        [
            "minimum storage usage per PersistentVolumeClaim is 1Gi.  No request is specified",
            "maximum storage usage per PersistentVolumeClaim is 2Gi.  No request is specified",
        ]
    );
    // An update that leaves an out-of-range request alone is not refused for it.
    assert!(check(&claim("3Gi"), Some(&claim("3Gi"))).is_empty());
    assert_eq!(check(&claim("4Gi"), Some(&claim("3Gi"))).len(), 1);
}

#[test]
fn resize_checks_only_what_changed() {
    let range = range("Container", CPU, "", "1", "");
    let old = pod(1, CPU, "2", "2");
    let mut errors = Errors::default();
    validate_pod(&range, &old, Some(&old), &mut errors);
    assert!(errors.texts.is_empty());
    validate_pod(&range, &pod(1, CPU, "3", "3"), Some(&old), &mut errors);
    assert_eq!(
        errors.texts,
        ["maximum cpu usage per Container is 1, but limit is 3"]
    );
}

#[test]
fn the_errors_of_many_containers_are_the_first_of_them() {
    let pod = pod(5000, CPU, "", "");
    let mut range = range("Container", CPU, "1", "2", "");
    let texts = |range: &Value| {
        let mut errors = Errors::default();
        validate_pod(range, &pod, None, &mut errors);
        errors.texts.len()
    };
    assert_eq!(texts(&range), Reported::MAX_COUNT);

    // What is said of every container alike is said once.
    range["spec"]["limits"][0]["max"] = json!({});
    assert_eq!(texts(&range), 1);
}
