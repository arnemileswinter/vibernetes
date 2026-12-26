//! What becomes of a number written in every way JSON has, by every way a pod gets into
//! the cluster: it is the integer that is checked, stored and read by the scheduler and
//! the node, or the request is refused.

#![allow(clippy::unwrap_used, reason = "test code")]

use bytes::Bytes;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{Container, Pod};
use serde_json::{Value, json};
use v8s_api::client::Object;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::patch::{APPLY_PATCH_YAML, JSON_PATCH, MERGE_PATCH, STRATEGIC_MERGE_PATCH, yaml};
use v8s_api::status::Status;
use v8s_apiserver::registry::{Registry, UserInfo, WriteOptions, Written, system_user};
use v8s_scheduler::model;
use v8s_store::{Config, Memory, Store};

static PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
static DEPLOYMENTS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "deployments");

#[derive(Debug, Clone, Copy, PartialEq)]
enum Field {
    HostPort,
    RunAsUser,
}

/// What `text` is, written in JSON that is decoded as it came, and by a way that reads
/// values first, as YAML does.
struct Row {
    text: &'static str,
    json: Option<i64>,
    values: Option<i64>,
}

const fn row(text: &'static str, json: Option<i64>, values: Option<i64>) -> Row {
    Row { text, json, values }
}

static HOST_PORTS: [Row; 13] = [
    row("80", Some(80), Some(80)),
    row("80.0", None, Some(80)),
    row("8e1", None, Some(80)),
    row("-0", Some(0), Some(0)),
    row("0.0", None, Some(0)),
    row("80.5", None, None),
    row("80.00000001", None, None),
    row("99999", None, None),
    row("99999.0", None, None),
    row("-5.0", None, None),
    // The port 80 for who keeps the low 32 bits.
    row("4294967376", None, None),
    row("\"80\"", None, None),
    row("true", None, None),
];

static USERS: [Row; 11] = [
    row("1000", Some(1000), Some(1000)),
    row("1000.0", None, Some(1000)),
    row("1e3", None, Some(1000)),
    row("-0", Some(0), Some(0)),
    row("0.0", None, Some(0)),
    row("99999.0", None, Some(99999)),
    row("-5", None, None),
    row("-5.0", None, None),
    row("9223372036854775808", None, None),
    row("\"0\"", None, None),
    row("[0]", None, None),
];

static TOLERATIONS: [Row; 7] = [
    row("30", Some(30), Some(30)),
    row("30.0", None, Some(30)),
    row("3e1", None, Some(30)),
    row("-0", Some(0), Some(0)),
    row("30.00000001", None, None),
    row("9223372036854775808", None, None),
    row("\"30\"", None, None),
];

#[derive(Debug, Clone, Copy)]
enum Way {
    Json,
    Yaml,
    Apply,
    Merge,
    JsonPatch,
    Strategic,
}

impl Way {
    fn expected(self, row: &Row) -> Option<i64> {
        match self {
            Self::Json | Self::Merge | Self::JsonPatch => row.json,
            Self::Yaml | Self::Apply | Self::Strategic => row.values,
        }
    }
}

/// The container as text: a value of `serde_json` would not keep how a number is written.
fn container(field: Field, text: &str) -> String {
    let set = match field {
        Field::HostPort => format!(r#""ports": [{{"containerPort": 1, "hostPort": {text}}}]"#),
        Field::RunAsUser => format!(r#""securityContext": {{"runAsUser": {text}}}"#),
    };
    format!(r#"{{"name": "c", "image": "i", {set}}}"#)
}

fn pod(name: &str, container: &str) -> String {
    format!(
        r#"{{"apiVersion": "v1", "kind": "Pod", "metadata": {{"name": "{name}"}},
            "spec": {{"containers": [{container}]}}}}"#
    )
}

fn deployment(name: &str, container: &str) -> String {
    format!(
        r#"{{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {{"name": "{name}"}},
            "spec": {{"selector": {{"matchLabels": {{"app": "a"}}}}, "template": {{
                "metadata": {{"labels": {{"app": "a"}}}},
                "spec": {{"containers": [{container}]}}}}}}}}"#
    )
}

struct Cluster {
    registry: Registry,
    user: UserInfo,
}

impl Cluster {
    async fn new() -> Self {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        Self {
            registry,
            user: system_user("test"),
        }
    }

    /// Writes `object` called `name` with `container` in it, or puts the container into
    /// one that is there. The stored bytes.
    async fn write(
        &self,
        way: Way,
        gvr: &GroupVersionResource,
        name: &str,
        object: fn(&str, &str) -> String,
        container: &str,
    ) -> Result<Bytes, Status> {
        let scope = ResourceScope::namespaced(gvr.clone(), "default");
        let whole = object(name, container);
        let options = WriteOptions {
            field_manager: Some("test".to_owned()),
            ..WriteOptions::default()
        };
        let create = async |body: &[u8]| {
            let created = self.registry.create(&self.user, &scope, body, &options);
            created.await.map(|written: Written| written.object)
        };
        let (content_type, body) = match way {
            Way::Json => return create(whole.as_bytes()).await,
            // As the handler makes JSON of a YAML body.
            Way::Yaml => {
                let value = yaml::to_value(whole.as_bytes()).unwrap();
                return create(value.to_string().as_bytes()).await;
            }
            Way::Apply => (APPLY_PATCH_YAML, whole),
            Way::Merge | Way::Strategic => {
                let content_type = match way {
                    Way::Merge => MERGE_PATCH,
                    _ => STRATEGIC_MERGE_PATCH,
                };
                let patch = format!(
                    r#"{{"spec": {{"template": {{"spec": {{"containers": [{container}]}}}}}}}}"#
                );
                (content_type, patch)
            }
            Way::JsonPatch => {
                let patch = format!(
                    r#"[{{"op": "replace", "path": "/spec/template/spec/containers/0",
                        "value": {container}}}]"#
                );
                (JSON_PATCH, patch)
            }
        };
        if !matches!(way, Way::Apply) {
            create(object(name, r#"{"name": "c", "image": "i"}"#).as_bytes())
                .await
                .unwrap();
        }
        let target = scope.object(name);
        let patched = self.registry.patch(
            &self.user,
            &target,
            content_type,
            body.as_bytes(),
            None,
            &options,
        );
        patched.await.map(|written| written.object)
    }
}

/// The node drops every update of a pod it cannot read, the mark that it is deleted too.
#[tokio::test]
async fn a_toleration_added_to_a_running_pod_leaves_it_readable() {
    let cluster = Cluster::new().await;
    for (at, row) in TOLERATIONS.iter().enumerate() {
        for (content_type, expected) in [
            (MERGE_PATCH, row.json),
            (JSON_PATCH, row.json),
            (STRATEGIC_MERGE_PATCH, row.values),
        ] {
            let case = format!("{} by {content_type}", row.text);
            let patches = [MERGE_PATCH, JSON_PATCH, STRATEGIC_MERGE_PATCH];
            let kind = patches
                .iter()
                .position(|kind| *kind == content_type)
                .unwrap();
            let name = format!("t{at}-{kind}");
            let plain = pod(&name, r#"{"name": "c", "image": "i"}"#);
            let scope = ResourceScope::namespaced(PODS.clone(), "default");
            let options = WriteOptions::default();
            let created =
                cluster
                    .registry
                    .create(&cluster.user, &scope, plain.as_bytes(), &options);
            created.await.unwrap();

            let toleration = format!(
                r#"{{"key": "k", "operator": "Exists", "effect": "NoExecute",
                    "tolerationSeconds": {}}}"#,
                row.text
            );
            let patch = if content_type == JSON_PATCH {
                format!(
                    r#"[{{"op": "add", "path": "/spec/tolerations", "value": [{toleration}]}}]"#
                )
            } else {
                format!(r#"{{"spec": {{"tolerations": [{toleration}]}}}}"#)
            };
            let target = scope.object(name);
            let patched = cluster.registry.patch(
                &cluster.user,
                &target,
                content_type,
                patch.as_bytes(),
                None,
                &options,
            );
            assert_eq!(patched.await.is_ok(), expected.is_some(), "{case}");

            let bytes = cluster.registry.get(&target).unwrap();
            let node: Pod = serde_json::from_slice(&bytes)
                .unwrap_or_else(|error| panic!("{case}, the node: {error}"));
            let added = node.spec.unwrap().tolerations.into_iter().flatten().next();
            let seconds = added.map(|toleration| toleration.toleration_seconds.unwrap());
            assert_eq!(seconds, expected, "{case}");
            let scheduled = model::Pod::decode(&Object::from_bytes(bytes).unwrap());
            assert!(scheduled.is_ok(), "{case}, the scheduler: {scheduled:?}");
        }
    }
}

/// The value as the types of the node hold it; what is absent is zero in Go.
fn typed(field: Field, container: &Container) -> i64 {
    match field {
        Field::HostPort => container
            .ports
            .iter()
            .flatten()
            .find_map(|port| port.host_port)
            .unwrap_or(0)
            .into(),
        Field::RunAsUser => container
            .security_context
            .as_ref()
            .and_then(|context| context.run_as_user)
            .unwrap_or(-1),
    }
}

/// What is stored as the number, from the bare JSON.
fn stored(field: Field, container: &Value) -> &Value {
    match field {
        Field::HostPort => &container["ports"][0]["hostPort"],
        Field::RunAsUser => &container["securityContext"]["runAsUser"],
    }
}

fn rows() -> impl Iterator<Item = (Field, &'static Row)> {
    let ports = HOST_PORTS.iter().map(|row| (Field::HostPort, row));
    ports.chain(USERS.iter().map(|row| (Field::RunAsUser, row)))
}

#[tokio::test]
async fn a_pod_holds_the_integer_everybody_reads_or_is_refused() {
    let cluster = Cluster::new().await;
    for (at, (field, row)) in rows().enumerate() {
        for way in [Way::Json, Way::Yaml, Way::Apply] {
            let case = format!("{field:?} {} by {way:?}", row.text);
            let name = format!("p{at}-{way:?}").to_lowercase();
            let container = container(field, row.text);
            let written = cluster.write(way, &PODS, &name, pod, &container).await;
            let Some(expected) = way.expected(row) else {
                assert!(written.is_err(), "{case}: {written:?}");
                let target = ResourceScope::namespaced(PODS.clone(), "default").object(name);
                assert!(cluster.registry.get(&target).is_err(), "{case}");
                continue;
            };
            let bytes = written.unwrap_or_else(|status| panic!("{case}: {}", status.message));

            let object: Value = serde_json::from_slice(&bytes).unwrap();
            let number = stored(field, &object["spec"]["containers"][0]);
            assert_eq!(*number, json!(expected), "{case}");

            let node: Pod = serde_json::from_slice(&bytes)
                .unwrap_or_else(|error| panic!("{case}, the node: {error}"));
            let containers = node.spec.unwrap().containers;
            assert_eq!(typed(field, &containers[0]), expected, "{case}");

            let object = Object::from_bytes(bytes).unwrap();
            let scheduled = model::Pod::decode(&object);
            assert!(scheduled.is_ok(), "{case}, the scheduler: {scheduled:?}");
        }
    }
}

#[tokio::test]
async fn a_pod_template_holds_the_integer_everybody_reads_or_is_refused() {
    let cluster = Cluster::new().await;
    for (at, (field, row)) in rows().enumerate() {
        for way in [
            Way::Json,
            Way::Yaml,
            Way::Apply,
            Way::Merge,
            Way::JsonPatch,
            Way::Strategic,
        ] {
            let case = format!("{field:?} {} by {way:?}", row.text);
            let name = format!("d{at}-{way:?}").to_lowercase();
            let container = container(field, row.text);
            let written = cluster
                .write(way, &DEPLOYMENTS, &name, deployment, &container)
                .await;
            let Some(expected) = way.expected(row) else {
                assert!(written.is_err(), "{case}: {written:?}");
                continue;
            };
            let bytes = written.unwrap_or_else(|status| panic!("{case}: {}", status.message));

            let object: Value = serde_json::from_slice(&bytes).unwrap();
            let container = &object["spec"]["template"]["spec"]["containers"][0];
            assert_eq!(*stored(field, container), json!(expected), "{case}");

            let decoded: Deployment =
                serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("{case}: {error}"));
            let template = decoded.spec.unwrap().template;
            let containers = template.spec.unwrap().containers;
            assert_eq!(typed(field, &containers[0]), expected, "{case}");
        }
    }
}
