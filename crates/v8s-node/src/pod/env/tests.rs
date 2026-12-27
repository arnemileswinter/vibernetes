use bytes::Bytes;
use k8s_openapi::api::core::v1::PodSpec;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::json;
use v8s_api::client::WriteOptions;
use v8s_api::client::fake::FakeClient;
use v8s_api::ident::GroupVersionResource;

use super::*;

async fn create(
    client: &FakeClient,
    resource: GroupVersionResource,
    ns: &str,
    body: serde_json::Value,
) {
    client
        .create(
            &ResourceScope::namespaced(resource, ns),
            Bytes::from(body.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
}

async fn cluster() -> FakeClient {
    let client = FakeClient::new();
    create(
        &client,
        SERVICES,
        "default",
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "kubernetes", "namespace": "default"},
            "spec": {"clusterIP": "10.96.0.1", "ports": [{"name": "https", "port": 443, "protocol": "TCP"}]}}),
    )
    .await;
    create(
        &client,
        SERVICES,
        "ns",
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "my-db", "namespace": "ns"},
            "spec": {"clusterIP": "fd00::5", "ports": [{"port": 5432}, {"name": "metrics", "port": 9000, "protocol": "UDP"}]}}),
    )
    .await;
    create(
        &client,
        SERVICES,
        "ns",
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "headless", "namespace": "ns"},
            "spec": {"clusterIP": "None", "ports": [{"port": 80}]}}),
    )
    .await;
    create(
        &client,
        CONFIGMAPS,
        "ns",
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm", "namespace": "ns"},
            "data": {"a": "1", "b": "2"}}),
    )
    .await;
    create(
        &client,
        SECRETS,
        "ns",
        json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "sec", "namespace": "ns"},
            "data": {"password": "aHVudGVyMg=="}}),
    )
    .await;
    client
}

fn pod(links: Option<bool>) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some("p".to_owned()),
            namespace: Some("ns".to_owned()),
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            enable_service_links: links,
            ..PodSpec::default()
        }),
        status: None,
    }
}

async fn run(
    client: &FakeClient,
    pod: &Pod,
    container: serde_json::Value,
) -> Result<BTreeMap<String, String>, EnvError> {
    run_with_volumes(client, pod, container, &PodVolumes::default()).await
}

async fn run_with_volumes(
    client: &FakeClient,
    pod: &Pod,
    container: serde_json::Value,
    volumes: &PodVolumes,
) -> Result<BTreeMap<String, String>, EnvError> {
    let container: Container = serde_json::from_value(container).unwrap();
    let allocatable = Allocatable {
        cpu_millis: 2000,
        memory_bytes: 1 << 30,
        ephemeral_storage_bytes: 0,
        pods: 110,
    };
    let context = EnvContext {
        client,
        pod,
        pod_ips: &["10.0.0.9".to_owned()],
        host_ips: &[],
        allocatable: &allocatable,
        volumes,
    };
    resolve(&context, &container)
        .await
        .map(|env| env.into_iter().collect())
}

#[tokio::test]
async fn service_variables_follow_service_links() {
    let client = cluster().await;
    let env = run(&client, &pod(None), json!({"name": "c"}))
        .await
        .unwrap();
    let want = [
        ("KUBERNETES_SERVICE_HOST", "10.96.0.1"),
        ("KUBERNETES_SERVICE_PORT", "443"),
        ("KUBERNETES_SERVICE_PORT_HTTPS", "443"),
        ("KUBERNETES_PORT", "tcp://10.96.0.1:443"),
        ("KUBERNETES_PORT_443_TCP", "tcp://10.96.0.1:443"),
        ("KUBERNETES_PORT_443_TCP_PROTO", "tcp"),
        ("KUBERNETES_PORT_443_TCP_PORT", "443"),
        ("KUBERNETES_PORT_443_TCP_ADDR", "10.96.0.1"),
        ("MY_DB_SERVICE_HOST", "fd00::5"),
        ("MY_DB_SERVICE_PORT", "5432"),
        ("MY_DB_SERVICE_PORT_METRICS", "9000"),
        ("MY_DB_PORT", "tcp://[fd00::5]:5432"),
        ("MY_DB_PORT_5432_TCP", "tcp://[fd00::5]:5432"),
        ("MY_DB_PORT_5432_TCP_PROTO", "tcp"),
        ("MY_DB_PORT_5432_TCP_PORT", "5432"),
        ("MY_DB_PORT_5432_TCP_ADDR", "fd00::5"),
        ("MY_DB_PORT_9000_UDP", "udp://[fd00::5]:9000"),
        ("MY_DB_PORT_9000_UDP_PROTO", "udp"),
        ("MY_DB_PORT_9000_UDP_PORT", "9000"),
        ("MY_DB_PORT_9000_UDP_ADDR", "fd00::5"),
    ];
    let want: BTreeMap<String, String> = want
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    assert_eq!(env, want);

    let env = run(&client, &pod(Some(false)), json!({"name": "c"}))
        .await
        .unwrap();
    assert_eq!(env.len(), 8);
    assert!(env.keys().all(|k| k.starts_with("KUBERNETES_")));
}

#[tokio::test]
async fn a_container_waits_for_the_service_of_the_api_server() {
    let client = FakeClient::new();
    for links in [None, Some(false)] {
        let error = run(&client, &pod(links), json!({"name": "c"}))
            .await
            .unwrap_err();
        assert!(matches!(&error, EnvError::Api(status) if status.is_not_found()));
    }
}

#[tokio::test]
async fn references_and_expansion() {
    let client = cluster().await;
    let container = json!({"name": "c",
    "envFrom": [
        {"configMapRef": {"name": "cm"}},
        {"prefix": "S_", "secretRef": {"name": "sec"}},
        {"configMapRef": {"name": "absent", "optional": true}}
    ],
    "env": [
        {"name": "PLAIN", "value": "x"},
        {"name": "FROM_PLAIN", "value": "$(PLAIN)-$(a)-$(KUBERNETES_SERVICE_PORT)-$(UNSET)-$$(PLAIN)"},
        {"name": "LATER", "value": "$(DEFINED_AFTER)"},
        {"name": "DEFINED_AFTER", "value": "y"},
        {"name": "b", "value": "overridden"},
        {"name": "KUBERNETES_SERVICE_HOST", "value": "mine"},
        {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
        {"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}},
        {"name": "CPU", "valueFrom": {"resourceFieldRef": {"resource": "limits.cpu"}}},
        {"name": "CM_A", "valueFrom": {"configMapKeyRef": {"name": "cm", "key": "a"}}},
        {"name": "PW", "valueFrom": {"secretKeyRef": {"name": "sec", "key": "password"}}},
        {"name": "OPT_KEY", "valueFrom": {"configMapKeyRef": {"name": "cm", "key": "zz", "optional": true}}},
        {"name": "OPT_OBJ", "valueFrom": {"secretKeyRef": {"name": "nope", "key": "k", "optional": true}}},
        {"name": "EMPTY"}
    ]});
    let env = run(&client, &pod(Some(false)), container).await.unwrap();
    let get = |k: &str| env.get(k).map(String::as_str);
    assert_eq!(get("a"), Some("1"));
    assert_eq!(get("b"), Some("overridden"));
    assert_eq!(get("S_password"), Some("hunter2"));
    assert_eq!(get("FROM_PLAIN"), Some("x-1-443-$(UNSET)-$(PLAIN)"));
    assert_eq!(get("LATER"), Some("$(DEFINED_AFTER)"));
    assert_eq!(get("KUBERNETES_SERVICE_HOST"), Some("mine"));
    assert_eq!(get("POD_NAME"), Some("p"));
    assert_eq!(get("POD_IP"), Some("10.0.0.9"));
    assert_eq!(get("CPU"), Some("2"));
    assert_eq!(get("CM_A"), Some("1"));
    assert_eq!(get("PW"), Some("hunter2"));
    assert_eq!(get("EMPTY"), Some(""));
    assert!(!env.contains_key("OPT_KEY"));
    assert!(!env.contains_key("OPT_OBJ"));
}

#[tokio::test]
async fn an_environment_ends_at_what_a_program_takes() {
    let client = cluster().await;
    let chain = |length: usize| {
        let mut env = vec![json!({"name": "V0", "value": "x".repeat(1 << 10)})];
        env.extend((1..=length).map(|n| {
            let twice = format!("$(V{0})$(V{0})", n - 1);
            json!({"name": format!("V{n}"), "value": twice})
        }));
        json!({"name": "c", "env": env})
    };
    let env = run(&client, &pod(None), chain(10)).await.unwrap();
    assert_eq!(env["V10"].len(), 1 << 20);
    let refused = run(&client, &pod(None), chain(40)).await;
    assert!(matches!(refused, Err(EnvError::TooLong(_))));

    let prefix = "p".repeat(1 << 20);
    let source = json!({"prefix": prefix, "configMapRef": {"name": "cm"}});
    let container = json!({"name": "c", "envFrom": vec![source; 4]});
    let refused = run(&client, &pod(None), container).await;
    assert!(matches!(refused, Err(EnvError::TooLong(_))));
}

#[tokio::test]
async fn resource_references_know_the_limits_of_the_pod() {
    let client = cluster().await;
    let mut limited = pod(Some(false));
    limited.spec.as_mut().unwrap().resources =
        Some(serde_json::from_value(json!({"limits": {"memory": "256Mi"}})).unwrap());
    let container = json!({"name": "c", "env": [
        {"name": "MEMORY", "valueFrom": {"resourceFieldRef": {"resource": "limits.memory"}}},
        {"name": "CPU", "valueFrom": {"resourceFieldRef": {"resource": "limits.cpu"}}},
    ]});
    let env = run(&client, &limited, container).await.unwrap();
    assert_eq!(env["MEMORY"], "268435456");
    assert_eq!(env["CPU"], "2");
}

#[tokio::test]
async fn resource_references_may_name_another_container() {
    let client = cluster().await;
    let mut with_other = pod(Some(false));
    let other = json!({"name": "other", "resources": {"limits": {"cpu": "3"}}});
    let spec = with_other.spec.as_mut().unwrap();
    spec.containers = vec![
        serde_json::from_value(other).unwrap(),
        serde_json::from_value(json!({"name": "unlimited"})).unwrap(),
    ];
    let init = json!([
        {"name": "init"},
        {"name": "sidecar", "restartPolicy": "Always"},
        {"name": "limited-init", "resources": {"limits": {"cpu": "4"}}},
    ]);
    spec.init_containers = Some(serde_json::from_value(init).unwrap());
    let container = |name: &str| {
        json!({"name": "c", "env": [{"name": "CPU", "valueFrom":
            {"resourceFieldRef": {"containerName": name, "resource": "limits.cpu"}}}]})
    };
    let cases = [
        ("other", "3"),
        ("unlimited", "2"),
        ("", "2"),
        ("init", "0"),
        ("sidecar", "0"),
        ("limited-init", "4"),
    ];
    for (name, cpus) in cases {
        let env = run(&client, &with_other, container(name)).await.unwrap();
        assert_eq!(env["CPU"], cpus, "{name:?}");
    }
    let error = run(&client, &with_other, container("absent"))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "container absent not found");
}

#[tokio::test]
async fn missing_sources_fail_the_container() {
    let client = cluster().await;
    let p = pod(Some(false));
    let error = run(
        &client,
        &p,
        json!({"name": "c", "envFrom": [{"configMapRef": {"name": "absent"}}]}),
    )
    .await
    .unwrap_err();
    assert!(matches!(&error, EnvError::Api(status) if status.is_not_found()));
    let error = run(
        &client,
        &p,
        json!({"name": "c", "env": [{"name": "X", "valueFrom": {"secretKeyRef": {"name": "sec", "key": "zz"}}}]}),
    )
    .await
    .unwrap_err();
    assert_eq!(error.to_string(), "couldn't find key zz in Secret ns/sec");
}

#[tokio::test]
async fn file_key_references_read_the_volume() {
    use crate::volume::MountedVolume;
    let dir = std::env::temp_dir().join(format!("v8s-node-envfile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("vol/config")).unwrap();
    std::fs::write(dir.join("vol/config/app.env"), "A='one'\nB='two'\n").unwrap();
    std::fs::write(dir.join("vol/broken.env"), "A=one\n").unwrap();
    std::fs::write(dir.join("outside.env"), "A='stolen'\n").unwrap();
    std::os::unix::fs::symlink("../outside.env", dir.join("vol/link.env")).unwrap();
    let mut volumes = PodVolumes::default();
    volumes.by_name.insert(
        "data".to_owned(),
        MountedVolume {
            path: dir.join("vol"),
            read_only: false,
            block: false,
            relabel: false,
        },
    );
    let client = cluster().await;
    let var = |name: &str, path: &str, key: &str, volume: &str, optional: bool| {
        json!({"name": name, "valueFrom": {"fileKeyRef":
            {"volumeName": volume, "path": path, "key": key, "optional": optional}}})
    };
    let run = |env: serde_json::Value| {
        let (client, volumes) = (&client, &volumes);
        async move {
            let container = json!({"name": "c", "env": [env]});
            run_with_volumes(client, &pod(Some(false)), container, volumes).await
        }
    };

    let env = run(var("X", "config/app.env", "B", "data", false))
        .await
        .unwrap();
    assert_eq!(env["X"], "two");
    let env = run(var("X", "config/app.env", "C", "data", true))
        .await
        .unwrap();
    assert!(!env.contains_key("X"));
    let env = run(var("X", "absent.env", "A", "data", true))
        .await
        .unwrap();
    assert!(!env.contains_key("X"));

    let error = |env| async { run(env).await.unwrap_err().to_string() };
    assert!(
        error(var("X", "config/app.env", "C", "data", false))
            .await
            .starts_with("environment variable key \"C\" not found in file")
    );
    assert_eq!(
        error(var("X", "absent.env", "A", "data", false)).await,
        "couldn't parse env file"
    );
    assert_eq!(
        error(var("X", "config/app.env", "A", "other", false)).await,
        "cannot find the volume \"other\" referenced by FileKeyRef"
    );
    assert!(
        error(var("X", "broken.env", "A", "data", false))
            .await
            .starts_with("couldn't parse env file")
    );
    // A link out of the volume is resolved inside it and finds nothing.
    assert_eq!(
        error(var("X", "link.env", "A", "data", false)).await,
        "couldn't parse env file"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
