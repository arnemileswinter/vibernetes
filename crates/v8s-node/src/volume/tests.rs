use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::json;

use super::*;
use crate::api::{PERSISTENT_VOLUME_CLAIMS, PERSISTENT_VOLUMES, PODS};
use crate::pod::tests::Api;
use v8s_api::ident::ResourceRef;

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

struct Node {
    api: Arc<Api>,
    clock: Clock,
    root: PathBuf,
    volumes: VolumeManager,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Node {
    fn new() -> Self {
        let clock = Clock::starting_at(1_700_000_000);
        let root = std::env::temp_dir().join(format!(
            "v8s-node-volumes-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let api = Arc::new(Api::new(clock));
        let allocatable = Allocatable {
            cpu_millis: 4000,
            memory_bytes: 4 << 30,
            ephemeral_storage_bytes: 100 << 30,
            pods: 110,
        };
        let volumes = VolumeManager::new(
            api.clone(),
            clock,
            root.clone(),
            "node-1",
            vec!["192.168.1.7".parse().unwrap()],
            allocatable,
            None,
        );
        Self {
            api,
            clock,
            root,
            volumes,
        }
    }

    async fn create(&self, resource: v8s_api::ident::GroupVersionResource, body: Value) {
        self.api
            .create(
                &ResourceScope::namespaced(resource, "default"),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn config_map(&self, name: &str, data: Value) {
        self.create(
            CONFIGMAPS,
            json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": name, "namespace": "default"}, "data": data}),
        )
        .await;
    }

    /// A pod as the API would hold it, with the given volumes and one container that
    /// mounts them all.
    async fn pod(&self, volumes: Value) -> Pod {
        self.pod_named("p", volumes).await
    }

    async fn pod_named(&self, name: &str, volumes: Value) -> Pod {
        let mounts: Vec<Value> = volumes
            .as_array()
            .into_iter()
            .flatten()
            .map(|volume| {
                let name = volume["name"].as_str().unwrap();
                json!({"name": name, "mountPath": format!("/volumes/{name}")})
            })
            .collect();
        let body = json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "default", "labels": {"app": "web"}},
            "spec": {"nodeName": "n1", "serviceAccountName": "builder", "volumes": volumes,
                "containers": [{"name": "a", "image": "busybox:1", "volumeMounts": mounts,
                    "resources": {"limits": {"cpu": "500m", "memory": "64Mi"}}}]}});
        self.api
            .create(
                &ResourceScope::namespaced(PODS, "default"),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap()
            .decode()
            .unwrap()
    }
}

fn read(volume: &MountedVolume, file: &str) -> String {
    std::fs::read_to_string(volume.path.join(file)).unwrap()
}

fn mode(volume: &MountedVolume, file: &str) -> u32 {
    std::fs::metadata(volume.path.join(file))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

fn files(volume: &MountedVolume) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(&volume.path)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with(".."))
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn config_map_volume_follows_the_config_map() {
    let node = Node::new();
    node.config_map("settings", json!({"color": "blue", "size": "large"}))
        .await;
    let pod = node
        .pod(json!([
            {"name": "all", "configMap": {"name": "settings"}},
            {"name": "some", "configMap": {"name": "settings", "defaultMode": 0o400, "optional": true,
                "items": [{"key": "color", "path": "nested/colour"},
                          {"key": "size", "path": "size", "mode": 0o600}]}},
        ]))
        .await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(volumes.refresh_in, None);
    let all = &volumes.by_name["all"];
    assert!(all.read_only);
    assert!(all.path.starts_with(node.root.join("pods")));
    assert!(all.path.ends_with("volumes/kubernetes.io~configmap/all"));
    assert_eq!(files(all), ["color", "size"]);
    assert_eq!(read(all, "color"), "blue");
    assert_eq!(mode(all, "color"), 0o644);
    let some = &volumes.by_name["some"];
    assert_eq!(read(some, "nested/colour"), "blue");
    assert_eq!(mode(some, "nested/colour"), 0o400);
    assert_eq!(mode(some, "size"), 0o600);

    let target = ResourceScope::namespaced(CONFIGMAPS, "default").object("settings");
    let patch = v8s_api::client::Patch::merge(
        json!({"data": {"color": "green", "size": null, "shape": "round"}}).to_string(),
    );
    node.api
        .patch(&target, patch, &WriteOptions::default())
        .await
        .unwrap();
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let all = &volumes.by_name["all"];
    assert_eq!(files(all), ["color", "shape"]);
    assert_eq!(read(all, "color"), "green");
    // A key that an optional volume asks for may be gone.
    assert_eq!(files(&volumes.by_name["some"]), ["nested"]);
}

#[tokio::test]
async fn missing_sources_fail_unless_optional() {
    let node = Node::new();
    node.config_map("settings", json!({"color": "blue"})).await;
    // (volume, error; none when the volume is set up, empty)
    let cases = [
        (
            json!({"configMap": {"name": "absent"}}),
            Some("configmap \"absent\" not found"),
        ),
        (
            json!({"configMap": {"name": "absent", "optional": true}}),
            None,
        ),
        (
            json!({"secret": {"secretName": "absent"}}),
            Some("secret \"absent\" not found"),
        ),
        (
            json!({"secret": {"secretName": "absent", "optional": true}}),
            None,
        ),
        (
            json!({"configMap": {"name": "settings", "items": [{"key": "nope", "path": "x"}]}}),
            Some("configmap references non-existent config key: nope"),
        ),
        (
            json!({"configMap": {"name": "settings", "optional": true,
                "items": [{"key": "nope", "path": "x"}]}}),
            None,
        ),
        (
            json!({"projected": {"sources": [{"secret": {"name": "absent"}}]}}),
            Some("secret \"absent\" not found"),
        ),
        (
            json!({"flocker": {}}),
            Some("this node does not support flocker volumes"),
        ),
    ];
    for (index, (mut volume, want)) in cases.into_iter().enumerate() {
        volume["name"] = json!("v");
        let mut pod = node.pod(json!([volume])).await;
        pod.metadata.uid = Some(format!("uid-{index}"));
        let result = node.volumes.set_up(&pod).await;
        match (result, want) {
            (Ok(volumes), None) => assert!(files(&volumes.by_name["v"]).is_empty()),
            (Err((name, error)), Some(want)) => {
                assert_eq!(name, "v");
                assert_eq!(error.to_string(), want);
            }
            (result, want) => panic!("case {index}: {result:?}, wanted {want:?}"),
        }
        let target = ResourceScope::namespaced(PODS, "default").object("p");
        let gone = v8s_api::client::DeleteOptions {
            grace_period_seconds: Some(0),
            ..Default::default()
        };
        node.api.delete(&target, &gone).await.unwrap();
    }
}

#[tokio::test]
async fn secret_and_downward_api_volumes() {
    let node = Node::new();
    node.create(
        SECRETS,
        // "hunter2"
        json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "login", "namespace": "default"},
            "data": {"password": "aHVudGVyMg=="}}),
    )
    .await;
    let pod = node
        .pod(json!([
            {"name": "login", "secret": {"secretName": "login", "defaultMode": 0o440}},
            {"name": "info", "downwardAPI": {"items": [
                {"path": "name", "fieldRef": {"fieldPath": "metadata.name"}},
                {"path": "labels", "fieldRef": {"fieldPath": "metadata.labels"}, "mode": 0o400},
                {"path": "cpu", "resourceFieldRef": {"containerName": "a", "resource": "limits.cpu", "divisor": "1m"}},
                {"path": "memory", "resourceFieldRef": {"containerName": "a", "resource": "limits.memory"}},
            ]}},
        ]))
        .await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let login = &volumes.by_name["login"];
    assert_eq!(read(login, "password"), "hunter2");
    assert_eq!(mode(login, "password"), 0o440);
    assert!(login.path.ends_with("volumes/kubernetes.io~secret/login"));
    let info = &volumes.by_name["info"];
    assert_eq!(read(info, "name"), "p");
    assert_eq!(read(info, "labels"), "app=\"web\"");
    assert_eq!(mode(info, "labels"), 0o400);
    assert_eq!(read(info, "cpu"), "500");
    assert_eq!(read(info, "memory"), "67108864");
}

#[tokio::test(start_paused = true)]
async fn projected_token_is_replaced_at_four_fifths_of_its_life() {
    let node = Node::new();
    node.config_map("kube-root-ca.crt", json!({"ca.crt": "PEM"}))
        .await;
    let pod = node
        .pod(json!([{"name": "access", "projected": {"defaultMode": 0o444, "sources": [
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 1000, "audience": "api"}},
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"fieldPath": "metadata.namespace"}}]}},
        ]}}]))
        .await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let access = &volumes.by_name["access"];
    assert_eq!(files(access), ["ca.crt", "namespace", "token"]);
    assert_eq!(read(access, "namespace"), "default");
    assert_eq!(mode(access, "token"), 0o444);
    let first = read(access, "token");
    assert_eq!(volumes.refresh_in, Some(Duration::from_secs(800)));
    let request = node.api.token_requests().pop().unwrap();
    assert_eq!(request.0, "builder");
    assert_eq!(request.1["spec"]["audiences"], json!(["api"]));
    assert_eq!(request.1["spec"]["expirationSeconds"], json!(1000));
    assert_eq!(request.1["spec"]["boundObjectRef"]["kind"], json!("Pod"));
    assert_eq!(request.1["spec"]["boundObjectRef"]["name"], json!("p"));
    assert_eq!(
        request.1["spec"]["boundObjectRef"]["uid"],
        json!(pod.metadata.uid)
    );

    tokio::time::advance(Duration::from_secs(799)).await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(read(&volumes.by_name["access"], "token"), first);
    assert_eq!(volumes.refresh_in, Some(Duration::from_secs(1)));
    assert_eq!(node.api.token_requests().len(), 1);

    tokio::time::advance(Duration::from_secs(1)).await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_ne!(read(&volumes.by_name["access"], "token"), first);
    assert_eq!(node.api.token_requests().len(), 2);
    assert_eq!(node.clock.unix_seconds(), 1_700_000_800);

    // A failing request keeps the token that still works.
    node.api.fail_token_requests(true);
    tokio::time::advance(Duration::from_secs(900)).await;
    let second = read(&volumes.by_name["access"], "token");
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(read(&volumes.by_name["access"], "token"), second);
    assert!(volumes.notices.is_empty());
    assert_eq!(volumes.refresh_in, Some(Duration::from_secs(60)));
    tokio::time::advance(Duration::from_secs(60)).await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(volumes.refresh_in, Some(Duration::from_secs(40)));

    // Once it has expired the running pod keeps its volume and is told, and every failure
    // doubles the wait for the next attempt.
    tokio::time::advance(Duration::from_secs(40)).await;
    for wait in [500, 1000, 2000, 4000] {
        let volumes = node.volumes.set_up(&pod).await.unwrap();
        assert_eq!(read(&volumes.by_name["access"], "token"), second);
        let [notice] = volumes.notices.as_slice() else {
            panic!("{:?}", volumes.notices);
        };
        assert_eq!((notice.type_, notice.reason), (WARNING, "FailedMount"));
        assert!(
            notice
                .message
                .starts_with("MountVolume.SetUp failed for volume \"access\" : "),
            "{}",
            notice.message
        );
        assert_eq!(volumes.refresh_in, Some(Duration::from_millis(wait)));
    }
    // Nothing starts on a token that has expired.
    let mut next = pod.clone();
    next.metadata.uid = Some("next".to_owned());
    assert!(node.volumes.set_up(&next).await.is_err());

    // The first attempt after the API is back replaces the token.
    node.api.fail_token_requests(false);
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_ne!(read(&volumes.by_name["access"], "token"), second);
    assert!(volumes.notices.is_empty());
    assert_eq!(volumes.refresh_in, Some(Duration::from_secs(800)));
}

#[test]
fn the_wait_between_attempts_is_bounded() {
    assert_eq!(retry_after(1), Duration::from_millis(500));
    assert_eq!(retry_after(8), Duration::from_secs(64));
    for failures in [9, 10, 100, u32::MAX] {
        assert_eq!(retry_after(failures), Duration::from_secs(122));
    }
}

#[tokio::test(start_paused = true)]
async fn projected_token_is_replaced_when_the_node_has_a_new_identity() {
    let node = Node::new();
    let pod = node
        .pod(json!([{"name": "access", "projected": {"sources": [
            {"serviceAccountToken": {"path": "token", "expirationSeconds": 1000}}]}}]))
        .await;
    let token = |volumes: &PodVolumes| read(&volumes.by_name["access"], "token");
    let first = token(&node.volumes.set_up(&pod).await.unwrap());

    // While the cluster issues none the pod keeps the old one, for a short while.
    node.volumes.identity_changed();
    node.api.fail_token_requests(true);
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(token(&volumes), first);
    assert_eq!(volumes.refresh_in, Some(Duration::from_secs(5)));

    node.api.fail_token_requests(false);
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let second = token(&volumes);
    assert_ne!(second, first);
    assert_eq!(volumes.refresh_in, Some(Duration::from_secs(800)));
    assert_eq!(token(&node.volumes.set_up(&pod).await.unwrap()), second);
}

#[tokio::test]
async fn empty_dir_lives_until_the_pod_has_stopped() {
    let node = Node::new();
    let pod = node
        .pod(json!([{"name": "scratch", "emptyDir": {}}, {"name": "cache", "emptyDir": {"sizeLimit": "1Mi"}}]))
        .await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let scratch = &volumes.by_name["scratch"];
    assert!(!scratch.read_only);
    assert!(
        scratch
            .path
            .ends_with("volumes/kubernetes.io~empty-dir/scratch")
    );
    assert_eq!(mode(scratch, "") & 0o777, 0o777);
    std::fs::write(scratch.path.join("kept"), "data").unwrap();
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(read(&volumes.by_name["scratch"], "kept"), "data");

    // The volumes go when the pod has stopped, the rest of its directory with the pod.
    let uid = pod.metadata.uid.as_deref().unwrap();
    let dir = node.root.join("pods").join(uid);
    for _ in 0..2 {
        node.volumes.release(uid).await.unwrap();
        assert!(!dir.join("volumes").exists());
        assert!(dir.exists());
    }
    node.volumes.tear_down(uid).await.unwrap();
    assert!(!dir.exists());
    node.volumes.tear_down(uid).await.unwrap();
}

#[tokio::test]
async fn empty_dir_has_the_mode_it_asks_for() {
    let node = Node::new();
    let pod = node
        .pod(json!([
            {"name": "open", "emptyDir": {}},
            {"name": "private", "emptyDir": {"mode": 0o700}},
            {"name": "sticky", "emptyDir": {"mode": 0o1777}},
            {"name": "memory", "emptyDir": {"medium": "Memory", "mode": 0o750}},
        ]))
        .await;
    // Root without the right to mount, as in a build sandbox, cannot make the last one.
    let Ok(volumes) = node.volumes.set_up(&pod).await else {
        assert!(sys::is_root());
        return;
    };
    for (name, want) in [
        ("open", 0o777),
        ("private", 0o700),
        ("sticky", 0o1777),
        ("memory", 0o750),
    ] {
        let metadata = std::fs::metadata(&volumes.by_name[name].path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o7777, want, "{name}");
    }
    let uid = pod.metadata.uid.as_deref().unwrap();
    node.volumes.tear_down(uid).await.unwrap();
}

#[tokio::test]
async fn host_path_types_are_checked() {
    let node = Node::new();
    std::fs::create_dir_all(node.root.join("dir")).unwrap();
    std::fs::write(node.root.join("file"), "x").unwrap();
    let at = |name: &str| node.root.join(name).to_string_lossy().into_owned();
    // (path, type, accepted)
    let cases = [
        ("dir", "", true),
        ("absent", "", true),
        ("dir", "Directory", true),
        ("file", "Directory", false),
        ("absent", "Directory", false),
        ("file", "File", true),
        ("dir", "File", false),
        ("made/dir", "DirectoryOrCreate", true),
        ("made-file", "FileOrCreate", true),
        ("absent", "Socket", false),
        ("file", "Socket", false),
        ("dir", "BlockDevice", false),
        ("file", "CharDevice", false),
        ("/dev/null", "CharDevice", true),
        ("/dev/null", "BlockDevice", false),
    ];
    for (path, type_, accepted) in cases {
        let pod = node
            .pod(json!([{"name": "host", "hostPath": {"path": at(path), "type": type_}}]))
            .await;
        let result = node.volumes.set_up(&pod).await;
        assert_eq!(result.is_ok(), accepted, "{path} as {type_:?}");
        if let Ok(volumes) = result {
            assert_eq!(volumes.by_name["host"].path, node.root.join(path));
        }
        let target = ResourceScope::namespaced(PODS, "default").object("p");
        let gone = v8s_api::client::DeleteOptions {
            grace_period_seconds: Some(0),
            ..Default::default()
        };
        node.api.delete(&target, &gone).await.unwrap();
    }
    assert!(node.root.join("made/dir").is_dir());
    assert!(node.root.join("made-file").is_file());
    // Tearing a pod down never touches what a host path points at.
    assert!(node.root.join("dir").is_dir());
}

#[tokio::test]
async fn mounts_carry_the_volume_into_the_container() {
    let node = Node::new();
    node.config_map("settings", json!({"color": "blue"})).await;
    let pod = node
        .pod(json!([{"name": "scratch", "emptyDir": {}}, {"name": "settings", "configMap": {"name": "settings"}}]))
        .await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let container: Container = serde_json::from_value(json!({"name": "a", "volumeMounts": [
        {"name": "scratch", "mountPath": "/work"},
        {"name": "scratch", "mountPath": "/ro", "readOnly": true, "recursiveReadOnly": "Enabled"},
        {"name": "settings", "mountPath": "/etc/settings"},
        {"name": "scratch", "mountPath": "/shared", "readOnly": true,
         "mountPropagation": "HostToContainer"},
        {"name": "scratch", "mountPath": "/possible", "readOnly": true,
         "recursiveReadOnly": "IfPossible"},
    ]}))
    .unwrap();
    let mounts = node
        .volumes
        .container_mounts(&pod, &container, &[], &volumes, &BTreeMap::new(), true)
        .unwrap();
    assert_eq!(mounts.len(), 5);
    assert_eq!(mounts[0].container_path, "/work");
    assert_eq!(
        mounts[0].host_path,
        volumes.by_name["scratch"].path.to_string_lossy()
    );
    assert!(!mounts[0].readonly);
    assert_eq!(
        mounts[0].propagation,
        i32::from(v1::MountPropagation::PropagationPrivate)
    );
    assert!(mounts[1].readonly && mounts[1].recursive_read_only);
    // Content from the API is read-only whatever the mount says.
    assert!(mounts[2].readonly);
    assert!(mounts[3].readonly && !mounts[3].recursive_read_only);
    assert_eq!(
        mounts[3].propagation,
        i32::from(v1::MountPropagation::PropagationHostToContainer)
    );
    assert!(mounts[4].readonly && mounts[4].recursive_read_only);

    // On a runtime that cannot do it, only what is merely wished for is left out.
    let error = node
        .volumes
        .container_mounts(&pod, &container, &[], &volumes, &BTreeMap::new(), false)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "failed to resolve recursive read-only mode: volume \"scratch\" requested recursive \
         read-only mode, but it is not supported by the runtime"
    );
    let mut wishing = container.clone();
    wishing.volume_mounts.as_mut().unwrap().remove(1);
    let mounts = node
        .volumes
        .container_mounts(&pod, &wishing, &[], &volumes, &BTreeMap::new(), false)
        .unwrap();
    assert!(mounts[3].readonly && !mounts[3].recursive_read_only);

    let unknown: Container = serde_json::from_value(
        json!({"name": "a", "volumeMounts": [{"name": "nope", "mountPath": "/x"}]}),
    )
    .unwrap();
    let error = node
        .volumes
        .container_mounts(&pod, &unknown, &[], &volumes, &BTreeMap::new(), true)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "cannot find volume \"nope\" to mount into container \"a\""
    );
}

#[tokio::test]
async fn the_runtime_relabels_what_belongs_to_the_pod() {
    let mut node = Node::new();
    let dir = node.root.join("data");
    std::fs::create_dir_all(&dir).unwrap();
    node.config_map("settings", json!({"color": "blue"})).await;
    let pod = node
        .pod(json!([
            {"name": "scratch", "emptyDir": {}},
            {"name": "settings", "configMap": {"name": "settings"}},
            {"name": "host", "hostPath": {"path": dir}},
        ]))
        .await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let container = &pod.spec.as_ref().unwrap().containers[0];
    for (selinux, want) in [
        (SeLinux::default(), [false, false, false]),
        (selinux::tests::enforcing(), [true, true, false]),
    ] {
        node.volumes.selinux = Box::leak(Box::new(selinux));
        let mounts = node
            .volumes
            .container_mounts(&pod, container, &[], &volumes, &BTreeMap::new(), true)
            .unwrap();
        let relabelled: Vec<bool> = mounts.iter().map(|m| m.selinux_relabel).collect();
        assert_eq!(relabelled, want);
    }
}

#[tokio::test]
async fn sub_path_mounts_need_privileges() {
    let node = Node::new();
    let pod = node.pod(json!([{"name": "scratch", "emptyDir": {}}])).await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let scratch = &volumes.by_name["scratch"].path;
    let container: Container = serde_json::from_value(json!({"name": "a", "volumeMounts": [
        {"name": "scratch", "mountPath": "/data", "subPathExpr": "$(POD_NAME)/logs"},
    ]}))
    .unwrap();
    let env = [("POD_NAME".to_owned(), "p".to_owned())];
    let mounts =
        node.volumes
            .container_mounts(&pod, &container, &env, &volumes, &BTreeMap::new(), true);
    if !sys::is_root() {
        assert!(matches!(mounts, Err(VolumeError::SubPathUnprivileged)));
        return;
    }
    // Root without the right to mount, as in a build sandbox, gets an error instead.
    let Ok(mounts) = mounts else { return };
    assert!(scratch.join("p/logs").is_dir());
    let uid = pod.metadata.uid.as_deref().unwrap();
    let below = node
        .root
        .join("pods")
        .join(uid)
        .join("volume-subpaths/scratch/a");
    assert_eq!(mounts[0].host_path, below.join("0").to_string_lossy());
    std::fs::write(scratch.join("p/logs/line"), "x").unwrap();
    assert!(below.join("0/line").is_file());
    node.volumes.tear_down(uid).await.unwrap();
    assert!(!node.root.join("pods").join(uid).exists());
}

#[test]
fn the_event_names_what_failed() {
    let failed = || csi::CsiError::Invalid("no".to_owned());
    let expand = || VolumeError::Csi(csi::CsiError::Expand(Box::new(failed())));
    let device = |error| VolumeError::Device(Box::new(error));
    for (error, in_use, reason, step) in [
        (failed().into(), false, "FailedMount", "MountVolume.SetUp"),
        (failed().into(), true, "FailedMount", "MountVolume.SetUp"),
        (
            device(failed().into()),
            false,
            "FailedMapVolume",
            "MapVolume.SetUpDevice",
        ),
        // A volume that is to grow before its pod starts is not ready for it.
        (expand(), false, "FailedMount", "MountVolume.SetUp"),
        (
            device(expand()),
            true,
            "VolumeResizeFailed",
            "NodeExpandVolume.NodeExpandVolume",
        ),
    ] {
        let message = format!("{step} failed for volume \"data\" : {error}");
        assert_eq!(error.event("data", in_use), (reason, message));
    }
}

#[test]
fn a_volume_with_another_filesystem_is_to_blame_itself() {
    let volume = ObjectReference {
        kind: Some("PersistentVolume".to_owned()),
        name: Some("pv-1".to_owned()),
        ..ObjectReference::default()
    };
    let error = VolumeError::OtherFilesystem {
        volume: Box::new(volume.clone()),
        source: Box::new(san::SanError::Invalid("wrong fs type".to_owned())),
    };
    let message = "MountVolume failed for volume \"pv-1\" wrong fs type";
    assert_eq!(
        error.filesystem_mismatch(),
        Some((&volume, message.to_owned()))
    );
    assert_eq!(error.event("data", false).0, "FailedMount");
    assert_eq!(VolumeError::Unsupported.filesystem_mismatch(), None);
}

impl Node {
    /// A claim named `name` bound to a volume of the same name with this source.
    async fn bound_claim(&self, name: &str, volume_spec: Value) {
        self.annotated_claim(name, volume_spec, &json!({})).await;
    }

    async fn annotated_claim(&self, name: &str, volume_spec: Value, annotations: &Value) {
        let claim = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": "default"},
            "spec": {"volumeName": name}, "status": {"phase": "Bound"}});
        let scope = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS, "default");
        let created = self
            .api
            .create(
                &scope,
                Bytes::from(claim.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let mut volume = json!({"apiVersion": "v1", "kind": "PersistentVolume",
            "metadata": {"name": name, "annotations": annotations}, "spec": volume_spec});
        volume["spec"]["claimRef"] =
            json!({"namespace": "default", "name": name, "uid": created.meta.uid.to_string()});
        self.api
            .create(
                &ResourceScope::all(PERSISTENT_VOLUMES),
                Bytes::from(volume.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn claim_error(&self, volumes: Value) -> String {
        self.claim_event(volumes).await.1
    }

    /// The reason of the event about the volume that is not ready, and the error.
    async fn claim_event(&self, volumes: Value) -> (&'static str, String) {
        let pod = self.pod(volumes).await;
        let target = ResourceScope::namespaced(PODS, "default").object("p");
        let gone = v8s_api::client::DeleteOptions {
            grace_period_seconds: Some(0),
            ..Default::default()
        };
        self.api.delete(&target, &gone).await.unwrap();
        let (volume, error) = self.volumes.set_up(&pod).await.unwrap_err();
        (error.event(&volume, false).0, error.to_string())
    }
}

#[tokio::test]
async fn volumes_name_the_groups_that_may_use_them() {
    let node = Node::new();
    let mut volumes = Vec::new();
    for (index, group) in ["777", "555", "a", "", "-1", "777", "8"]
        .into_iter()
        .enumerate()
    {
        let name = format!("v{index}");
        node.annotated_claim(
            &name,
            json!({"hostPath": {"path": &node.root}}),
            &json!({"pv.beta.kubernetes.io/gid": group}),
        )
        .await;
        volumes.push(json!({"name": name, "persistentVolumeClaim": {"claimName": name}}));
    }
    let mut pod = node.pod(json!(volumes)).await;
    assert!(node.volumes.extra_groups(&pod).is_empty());
    node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(node.volumes.extra_groups(&pod), [8, 555, 777]);
    pod.spec.as_mut().unwrap().security_context =
        Some(serde_json::from_value(json!({"supplementalGroups": [555]})).unwrap());
    assert_eq!(node.volumes.extra_groups(&pod), [8, 777]);

    // They stay while the API server does not tell about the volumes.
    let target = ResourceRef::cluster(PERSISTENT_VOLUMES, "v6");
    node.api
        .delete(&target, &v8s_api::client::DeleteOptions::default())
        .await
        .unwrap();
    let kept = node.volumes.set_up(&pod).await.unwrap();
    assert!(!kept.notices.is_empty());
    assert_eq!(node.volumes.extra_groups(&pod), [8, 777]);
}

#[tokio::test]
async fn claims_lead_to_the_volumes_they_are_bound_to() {
    let node = Node::new();
    let dir = node.root.join("data");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.to_string_lossy();
    let this_node = json!({"apiVersion": "v1", "kind": "Node",
        "metadata": {"name": "node-1", "labels": {"zone": "a"}}});
    node.api
        .create(
            &ResourceScope::all(crate::api::NODES),
            Bytes::from(this_node.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let on_zone = |zone: &str| {
        json!({"required": {"nodeSelectorTerms": [{"matchExpressions": [
            {"key": "zone", "operator": "In", "values": [zone]}]}]}})
    };
    node.bound_claim(
        "host",
        json!({"hostPath": {"path": path, "type": "Directory"}}),
    )
    .await;
    node.bound_claim(
        "local",
        json!({"local": {"path": path}, "nodeAffinity": on_zone("a")}),
    )
    .await;
    node.bound_claim(
        "elsewhere",
        json!({"local": {"path": path}, "nodeAffinity": on_zone("b")}),
    )
    .await;
    node.bound_claim(
        "not-block",
        json!({"local": {"path": path}, "volumeMode": "Block"}),
    )
    .await;
    node.bound_claim("disk", json!({"cephfs": {"monitors": ["m"]}}))
        .await;
    let claim = |name: &str| json!([{"name": "v", "persistentVolumeClaim": {"claimName": name}}]);

    let pod = node
        .pod(json!([
            {"name": "host", "persistentVolumeClaim": {"claimName": "host", "readOnly": true}},
            {"name": "local", "persistentVolumeClaim": {"claimName": "local"}},
        ]))
        .await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let mounted = |read_only, relabel| MountedVolume {
        path: dir.clone(),
        read_only,
        block: false,
        relabel,
    };
    assert_eq!(volumes.by_name["host"], mounted(true, false));
    assert_eq!(volumes.by_name["local"], mounted(false, true));
    let target = ResourceScope::namespaced(PODS, "default").object("p");
    let gone = v8s_api::client::DeleteOptions {
        grace_period_seconds: Some(0),
        ..Default::default()
    };
    node.api.delete(&target, &gone).await.unwrap();

    assert!(
        node.claim_error(claim("absent"))
            .await
            .contains("not found")
    );
    let (reason, error) = node.claim_event(claim("elsewhere")).await;
    assert_eq!(reason, "FailedMount");
    assert!(
        error.contains("node affinity that does not match"),
        "{error}"
    );
    let (reason, error) = node.claim_event(claim("not-block")).await;
    assert_eq!(reason, "FailedMapVolume");
    assert!(error.contains("is not a block device"), "{error}");
    assert_eq!(
        node.claim_error(claim("disk")).await,
        "this node does not support cephfs volumes"
    );

    let scope = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS, "default");
    let pending = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "pending", "namespace": "default"}, "status": {"phase": "Pending"}});
    node.api
        .create(
            &scope,
            Bytes::from(pending.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let error = node.claim_error(claim("pending")).await;
    assert!(error.contains("is not bound"), "{error}");

    // A volume that was bound again to another claim is not this claim's any more.
    let stolen = json!({"spec": {"claimRef": {"uid": "another"}}});
    node.api
        .patch(
            &ResourceRef::cluster(PERSISTENT_VOLUMES, "host"),
            v8s_api::client::Patch::merge(stolen.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let error = node.claim_error(claim("host")).await;
    assert!(error.contains("bound to another claim"), "{error}");

    // The claim of an ephemeral volume has to be the one made for this pod.
    node.bound_claim("p-scratch", json!({"hostPath": {"path": path}}))
        .await;
    let error = node
        .claim_error(
            json!([{"name": "scratch", "ephemeral": {"volumeClaimTemplate": {
            "spec": {"accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": "1Gi"}}}}}}]),
        )
        .await;
    assert!(error.contains("was not created for the pod"), "{error}");
}

#[tokio::test]
async fn a_ready_volume_outlives_its_source() {
    let node = Node::new();
    let dir = node.root.join("data");
    std::fs::create_dir_all(&dir).unwrap();
    node.config_map("settings", json!({"color": "blue"})).await;
    node.bound_claim("data", json!({"hostPath": {"path": dir.to_string_lossy()}}))
        .await;
    let sources = json!([
        {"name": "settings", "configMap": {"name": "settings"}},
        {"name": "data", "persistentVolumeClaim": {"claimName": "data"}}]);
    let pod = node.pod(sources).await;
    let ready = node.volumes.set_up(&pod).await.unwrap();
    assert!(ready.notices.is_empty());

    // The claim waits for its pod to end; the config map is gone at once.
    let claim = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS, "default").object("data");
    let held = json!({"metadata": {"finalizers": ["kubernetes.io/pvc-protection"]}});
    node.api
        .patch(
            &claim,
            v8s_api::client::Patch::merge(held.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let settings = ResourceScope::namespaced(CONFIGMAPS, "default").object("settings");
    for target in [&claim, &settings] {
        node.api
            .delete(target, &v8s_api::client::DeleteOptions::default())
            .await
            .unwrap();
    }
    let kept = node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(kept.by_name, ready.by_name);
    assert_eq!(read(&kept.by_name["settings"], "color"), "blue");
    let [notice] = kept.notices.as_slice() else {
        panic!("{:?}", kept.notices);
    };
    assert_eq!(notice.reason, "FailedMount");
    assert!(notice.message.contains("not found"), "{}", notice.message);

    // A pod that has yet to start is not given what is gone.
    let mut next = pod.clone();
    next.metadata.uid = Some("next".to_owned());
    let (name, _) = node.volumes.set_up(&next).await.unwrap_err();
    assert_eq!(name, "settings");
}

#[tokio::test]
async fn volumes_no_container_uses_are_left_alone() {
    let node = Node::new();
    let mut pod = node
        .pod(json!([{"name": "scratch", "emptyDir": {}},
            {"name": "absent", "configMap": {"name": "absent"}}]))
        .await;
    let spec = pod.spec.as_mut().unwrap();
    spec.containers[0]
        .volume_mounts
        .as_mut()
        .unwrap()
        .truncate(1);
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    assert_eq!(volumes.by_name.keys().collect::<Vec<_>>(), ["scratch"]);
}

#[tokio::test]
async fn volume_types_without_support_are_named() {
    let node = Node::new();
    let cases = [
        ("rbd", json!({"monitors": ["m"], "image": "i"})),
        ("cephfs", json!({"monitors": ["m"]})),
        ("gitRepo", json!({"repository": "r"})),
        ("flexVolume", json!({"driver": "d"})),
        ("awsElasticBlockStore", json!({"volumeID": "v"})),
    ];
    for (source, body) in cases {
        let error = node.claim_error(json!([{"name": "v", source: body}])).await;
        assert_eq!(
            error,
            format!("this node does not support {source} volumes")
        );
    }
}

#[tokio::test]
async fn devices_are_block_volumes_and_mounts_are_not() {
    let node = Node::new();
    let volume = |block| MountedVolume {
        path: PathBuf::from("/dev/null"),
        read_only: false,
        block,
        relabel: false,
    };
    let volumes = PodVolumes {
        by_name: BTreeMap::from([
            ("raw".to_owned(), volume(true)),
            ("fs".to_owned(), volume(false)),
        ]),
        ..PodVolumes::default()
    };
    let container = |mut body: Value| -> Container {
        body["name"] = json!("a");
        serde_json::from_value(body).unwrap()
    };
    let device = |name: &str| {
        container(json!({"volumeDevices": [{"name": name, "devicePath": "/dev/xvda"}]}))
    };

    assert_eq!(
        node.volumes
            .container_devices(&device("raw"), &volumes)
            .unwrap(),
        [v1::Device {
            container_path: "/dev/xvda".to_owned(),
            host_path: "/dev/null".to_owned(),
            permissions: "mrw".to_owned(),
        }]
    );
    assert!(matches!(
        node.volumes.container_devices(&device("fs"), &volumes),
        Err(VolumeError::DeviceOfMount { .. })
    ));
    assert!(matches!(
        node.volumes.container_devices(&device("absent"), &volumes),
        Err(VolumeError::NotMounted { .. })
    ));
    let mounting = container(json!({"volumeMounts": [{"name": "raw", "mountPath": "/data"}]}));
    assert!(matches!(
        node.volumes.container_mounts(
            &Pod::default(),
            &mounting,
            &[],
            &volumes,
            &BTreeMap::new(),
            true
        ),
        Err(VolumeError::MountOfDevice { .. })
    ));
}

async fn trust_bundle(node: &Node, name: &str, signer: Option<&str>, labels: Value, der: &[u8]) {
    let mut bundle = Vec::new();
    pem::encode("CERTIFICATE", der, &mut bundle);
    let mut spec = json!({"trustBundle": String::from_utf8(bundle).unwrap()});
    if let Some(signer) = signer {
        spec["signerName"] = json!(signer);
    }
    node.api
        .create(
            &ResourceScope::all(crate::api::CLUSTER_TRUST_BUNDLES),
            Bytes::from(
                json!({"apiVersion": "certificates.k8s.io/v1", "kind": "ClusterTrustBundle",
                    "metadata": {"name": name, "labels": labels}, "spec": spec})
                .to_string(),
            ),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn projected_trust_bundles_are_written_and_follow_the_api() {
    let node = Node::new();
    trust_bundle(&node, "root", None, json!({}), b"first anchor").await;
    trust_bundle(
        &node,
        "s:a",
        Some("example.com/s"),
        json!({"use": "yes"}),
        b"second anchor",
    )
    .await;
    let pod = node
        .pod(
            json!([{"name": "trust", "projected": {"defaultMode": 0o440, "sources": [
                {"clusterTrustBundle": {"name": "root", "path": "root.pem"}},
                {"clusterTrustBundle": {"signerName": "example.com/s", "path": "signer/all.pem",
                    "labelSelector": {"matchLabels": {"use": "yes"}}}},
                {"clusterTrustBundle": {"name": "absent", "optional": true, "path": "none.pem"}},
            ]}}]),
        )
        .await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let trust = &volumes.by_name["trust"];
    assert!(
        trust
            .path
            .ends_with("volumes/kubernetes.io~projected/trust")
    );
    assert_eq!(pem::blocks(&read(trust, "root.pem")), [b"first anchor"]);
    assert_eq!(
        pem::blocks(&read(trust, "signer/all.pem")),
        [b"second anchor"]
    );
    assert_eq!(read(trust, "none.pem"), "");
    assert_eq!(mode(trust, "root.pem"), 0o440);

    trust_bundle(
        &node,
        "s:b",
        Some("example.com/s"),
        json!({"use": "yes"}),
        b"third anchor",
    )
    .await;
    let mut updated = false;
    for _ in 0..200 {
        let volumes = node.volumes.set_up(&pod).await.unwrap();
        if pem::blocks(&read(&volumes.by_name["trust"], "signer/all.pem")).len() == 2 {
            updated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(updated, "a new bundle of the signer reaches the volume");

    let blocked = node
        .pod_named(
            "blocked",
            json!([{"name": "trust", "projected": {"sources": [
                {"clusterTrustBundle": {"name": "absent", "path": "ca.pem"}}]}}]),
        )
        .await;
    let (volume, error) = node.volumes.set_up(&blocked).await.unwrap_err();
    assert_eq!(volume, "trust");
    assert!(
        error.to_string().contains("\"absent\" not found"),
        "{error}"
    );
}

#[test]
fn files_belong_to_the_user_their_item_or_volume_names() {
    let data = || BTreeMap::from([("a".to_owned(), vec![1]), ("b".to_owned(), vec![2])]);
    let owners = |items: Value, default_user: Option<i64>| {
        let items: Option<Vec<KeyToPath>> = serde_json::from_value(items).unwrap();
        let mut payload = BTreeMap::new();
        let defaults = FileDefaults::new(Some(0o400), default_user);
        select(
            "secret",
            data(),
            items.as_ref(),
            defaults,
            false,
            &mut payload,
        )
        .unwrap();
        payload
            .into_iter()
            .map(|(path, file)| (path, file.fs_user, file.mode))
            .collect::<Vec<_>>()
    };
    let file = |path: &str, user, mode| (path.to_owned(), user, mode);
    assert_eq!(
        owners(Value::Null, None),
        [file("a", None, 0o400), file("b", None, 0o400)]
    );
    assert_eq!(
        owners(Value::Null, Some(1000)),
        [file("a", Some(1000), 0o400), file("b", Some(1000), 0o400)]
    );
    assert_eq!(
        owners(
            json!([{"key": "a", "path": "x", "user": 0, "mode": 0o440}, {"key": "b", "path": "y"}]),
            Some(1000)
        ),
        [file("x", Some(0), 0o440), file("y", Some(1000), 0o400)]
    );
}

#[tokio::test]
async fn every_api_backed_volume_hands_on_its_users() {
    let node = Node::new();
    node.config_map("settings", json!({"color": "blue"})).await;
    let fields = json!([{"path": "name", "fieldRef": {"fieldPath": "metadata.name"}},
        {"path": "uid", "fieldRef": {"fieldPath": "metadata.uid"}, "user": 7}]);
    let pod = node
        .pod(json!([
            {"name": "settings", "configMap": {"name": "settings", "defaultUser": 5}},
            {"name": "info", "downwardAPI": {"defaultUser": 5, "items": fields}},
            {"name": "all", "projected": {"defaultUser": 5, "sources": [
                {"configMap": {"name": "settings",
                    "items": [{"key": "color", "path": "color", "user": 6}]}},
                {"downwardAPI": {"items": fields}},
                {"serviceAccountToken": {"path": "token", "user": 8}}]}},
        ]))
        .await;
    let volumes = pod.spec.as_ref().unwrap().volumes.as_ref().unwrap();
    let want: [&[(&str, u32)]; 3] = [
        &[("color", 5)],
        &[("name", 5), ("uid", 7)],
        &[("color", 6), ("name", 5), ("token", 8), ("uid", 7)],
    ];
    for (volume, want) in volumes.iter().zip(want) {
        let (_, files, _) = node.volumes.payload(&pod, volume).await.unwrap().unwrap();
        let owners: Vec<_> = files
            .iter()
            .map(|(path, file)| (path.as_str(), file.fs_user.unwrap()))
            .collect();
        assert_eq!(owners, want, "{}", volume.name);
    }
}

#[test]
fn credential_files_belong_to_the_user_that_reads_them() {
    let pod = |security: Value, containers: Value| -> Pod {
        serde_json::from_value(
            json!({"spec": {"securityContext": security, "containers": containers}}),
        )
        .unwrap()
    };
    let projected =
        |value: Value| -> ProjectedVolumeSource { serde_json::from_value(value).unwrap() };
    let plain = json!([{"name": "a"}, {"name": "b"}]);
    let cases = [
        (
            pod(json!({}), plain.clone()),
            json!({"defaultMode": 0o444}),
            None,
            (None, 0o444),
        ),
        (
            pod(json!({}), plain.clone()),
            json!({}),
            None,
            (None, 0o644),
        ),
        (
            pod(json!({"fsGroup": 7}), plain.clone()),
            json!({"defaultMode": 0o444}),
            None,
            (None, 0o600),
        ),
        (
            pod(json!({"runAsUser": 1000}), plain.clone()),
            json!({}),
            None,
            (Some(1000), 0o600),
        ),
        (
            pod(
                json!({"runAsUser": 1000}),
                json!([{"name": "a"}, {"name": "b", "securityContext": {"runAsUser": 2000}}]),
            ),
            json!({}),
            None,
            (None, 0o644),
        ),
        (
            pod(
                json!({}),
                json!([{"name": "a", "securityContext": {"runAsUser": 5}}, {"name": "b"}]),
            ),
            json!({}),
            None,
            (None, 0o644),
        ),
        (
            pod(json!({"runAsUser": 1000}), plain.clone()),
            json!({"defaultUser": 3000}),
            None,
            (Some(3000), 0o600),
        ),
        (
            pod(json!({}), plain),
            json!({"defaultUser": 3000}),
            Some(4000),
            (Some(4000), 0o600),
        ),
    ];
    for (pod, source, user, want) in cases {
        assert_eq!(
            credential_owner_and_mode(&pod, &projected(source.clone()), user),
            want,
            "{source}"
        );
    }
}

#[test]
fn memory_volumes_are_sized_by_the_smallest_limit() {
    let gi = 1 << 30;
    assert_eq!(memory_volume_size(4 * gi, None, None), 4 * gi);
    assert_eq!(memory_volume_size(4 * gi, Some(gi), None), gi);
    assert_eq!(memory_volume_size(4 * gi, Some(gi), Some(2 * gi)), gi);
    assert_eq!(memory_volume_size(4 * gi, Some(2 * gi), Some(gi)), gi);
    assert_eq!(memory_volume_size(4 * gi, Some(8 * gi), Some(0)), 4 * gi);
    assert_eq!(memory_volume_size(4 * gi, None, Some(8 * gi)), 4 * gi);
}

#[tokio::test]
async fn sub_paths_stay_inside_their_volume() {
    let node = Node::new();
    let pod = node.pod(json!([{"name": "scratch", "emptyDir": {}}])).await;
    let volumes = node.volumes.set_up(&pod).await.unwrap();
    let mounts = |container: Value, env: &[(String, String)]| {
        let container: Container = serde_json::from_value(container).unwrap();
        node.volumes
            .container_mounts(&pod, &container, env, &volumes, &BTreeMap::new(), true)
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    // A variable without a value leaves an absolute path behind.
    let expression = json!({"name": "a", "volumeMounts": [
        {"name": "scratch", "mountPath": "/x", "subPathExpr": "$(ANNOTATION)/$(POD_NAME)"}]});
    let env = [
        ("ANNOTATION".to_owned(), String::new()),
        ("POD_NAME".to_owned(), "foo".to_owned()),
    ];
    assert_eq!(
        mounts(expression, &env).unwrap_err(),
        "error SubPath `/foo` must not be an absolute path"
    );
    let backstep = json!({"name": "a", "volumeMounts": [
        {"name": "scratch", "mountPath": "/x", "subPath": "a/../../b"}]});
    assert_eq!(
        mounts(backstep, &[]).unwrap_err(),
        "unable to provision SubPath `a/../../b`: must not contain '..'"
    );
}

#[test]
fn only_a_set_up_without_mounts_of_storage_may_be_abandoned() {
    let pod = |volumes: serde_json::Value| -> Pod {
        serde_json::from_value(json!({"spec": {"containers": [], "volumes": volumes}})).unwrap()
    };
    let settings = json!({"name": "settings", "configMap": {"name": "settings"}});
    assert!(may_be_abandoned(&Pod::default()));
    assert!(may_be_abandoned(&pod(json!([settings]))));
    for storage in [
        json!({"name": "disk", "nfs": {"server": "nas", "path": "/"}}),
        json!({"name": "disk", "persistentVolumeClaim": {"claimName": "disk"}}),
        json!({"name": "disk", "csi": {"driver": "example.org"}}),
    ] {
        assert!(!may_be_abandoned(&pod(json!([settings, storage]))));
    }
}
