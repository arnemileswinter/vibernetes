use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::json;

use super::*;
use crate::api::PODS;
use crate::pod::tests::Api;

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
            vec!["192.168.1.7".parse().unwrap()],
            allocatable,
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

    /// A pod as the API would hold it, with the given volumes and one container.
    async fn pod(&self, volumes: Value) -> Pod {
        let body = json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "default", "labels": {"app": "web"}},
            "spec": {"nodeName": "n1", "serviceAccountName": "builder", "volumes": volumes,
                "containers": [{"name": "a", "image": "busybox:1",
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
            json!({"nfs": {"server": "s", "path": "/"}}),
            Some("this node does not support the volume's type"),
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
    tokio::time::advance(Duration::from_secs(200)).await;
    assert!(node.volumes.set_up(&pod).await.is_err());
}

#[tokio::test]
async fn empty_dir_lives_as_long_as_the_pod() {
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

    let uid = pod.metadata.uid.as_deref().unwrap();
    node.volumes.tear_down(uid).unwrap();
    assert!(!node.root.join("pods").join(uid).exists());
    node.volumes.tear_down(uid).unwrap();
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
        {"name": "scratch", "mountPath": "/ro", "readOnly": true, "recursiveReadOnly": "Enabled",
         "mountPropagation": "HostToContainer"},
        {"name": "settings", "mountPath": "/etc/settings"},
    ]}))
    .unwrap();
    let mounts = node
        .volumes
        .container_mounts(&pod, &container, &[], &volumes)
        .unwrap();
    assert_eq!(mounts.len(), 3);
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
    assert_eq!(
        mounts[1].propagation,
        i32::from(v1::MountPropagation::PropagationHostToContainer)
    );
    // Content from the API is read-only whatever the mount says.
    assert!(mounts[2].readonly);

    let unknown: Container = serde_json::from_value(
        json!({"name": "a", "volumeMounts": [{"name": "nope", "mountPath": "/x"}]}),
    )
    .unwrap();
    let error = node
        .volumes
        .container_mounts(&pod, &unknown, &[], &volumes)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "cannot find volume \"nope\" to mount into container \"a\""
    );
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
    let mounts = node
        .volumes
        .container_mounts(&pod, &container, &env, &volumes);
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
    node.volumes.tear_down(uid).unwrap();
    assert!(!node.root.join("pods").join(uid).exists());
}
