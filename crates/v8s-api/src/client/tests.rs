use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::cache::{Change, ObjectKey, Store, reflect};
use super::fake::FakeClient;
use super::*;
use crate::ident::GroupVersionResource;
use crate::status::Reason;
use crate::time::Time;

const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
const DEPLOYMENTS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "deployments");

fn pods(namespace: &str) -> ResourceScope {
    ResourceScope::namespaced(PODS, namespace)
}

fn pod(namespace: &str, name: &str) -> ResourceRef {
    ResourceRef::namespaced(PODS, namespace, name)
}

fn body(value: &Value) -> Bytes {
    serde_json::to_vec(value).unwrap().into()
}

fn value(object: &Object) -> Value {
    object.decode().unwrap()
}

async fn create(client: &FakeClient, scope: &ResourceScope, object: Value) -> Object {
    client
        .create(scope, body(&object), &WriteOptions::default())
        .await
        .unwrap()
}

async fn create_pod(client: &FakeClient, name: &str, labels: Value) -> Object {
    let object = json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "labels": labels}, "spec": {"containers": []}});
    create(client, &pods("default"), object).await
}

async fn update(client: &FakeClient, target: &ResourceRef, object: &Value) -> Result<Object> {
    client
        .update(target, body(object), &WriteOptions::default())
        .await
}

async fn next(stream: &mut WatchStream) -> Option<Result<WatchEvent>> {
    poll_fn(|cx| stream.as_mut().poll_next(cx)).await
}

async fn next_event(stream: &mut WatchStream) -> WatchEvent {
    next(stream).await.unwrap().unwrap()
}

fn is_pending(stream: &mut WatchStream) -> bool {
    let waker = std::task::Waker::noop();
    stream
        .as_mut()
        .poll_next(&mut std::task::Context::from_waker(waker))
        .is_pending()
}

fn names(list: &ObjectList) -> Vec<&str> {
    list.items.iter().map(|o| &*o.meta.name).collect()
}

fn name_and_revision(event: &WatchEvent) -> (&'static str, String, String) {
    let (kind, object) = match event {
        WatchEvent::Added(o) => ("ADDED", o),
        WatchEvent::Modified(o) => ("MODIFIED", o),
        WatchEvent::Deleted(o) => ("DELETED", o),
        WatchEvent::Bookmark { resource_version } => {
            return ("BOOKMARK", String::new(), resource_version.clone());
        }
    };
    (
        kind,
        object.meta.name.to_string(),
        object.meta.resource_version.to_string(),
    )
}

#[tokio::test]
async fn create_fills_in_server_owned_metadata() {
    let client = FakeClient::new();
    client.set_now(Time::from_unix(1_715_000_000));
    let created = create(
        &client,
        &pods("default"),
        json!({"kind": "Pod", "metadata": {"name": "a", "uid": "mine", "generation": 9,
               "selfLink": "/x", "deletionTimestamp": "2020-01-01T00:00:00Z",
               "resourceVersion": "77"}}),
    )
    .await;
    let meta = &created.meta;
    assert_eq!(&*meta.namespace, "default");
    assert_eq!(&*meta.resource_version, "1");
    assert_eq!(meta.generation, 1);
    assert_eq!(
        meta.creation_timestamp,
        Some(Time::from_unix(1_715_000_000))
    );
    assert_eq!(meta.deletion_timestamp, None);
    assert!(meta.uid.len() == 36 && &*meta.uid != "mine");
    assert!(value(&created)["metadata"].get("selfLink").is_none());
    assert_eq!(client.get(&pod("default", "a")).await.unwrap(), created);
    assert_eq!(client.revision(), 1);

    let other = create(
        &client,
        &pods("default"),
        json!({"metadata": {"name": "b"}}),
    )
    .await;
    assert_ne!(other.meta.uid, created.meta.uid);
    assert_eq!(&*other.meta.resource_version, "2");
}

#[tokio::test]
async fn create_rejects_duplicates_missing_names_and_foreign_namespaces() {
    let client = FakeClient::new();
    let scope = pods("default");
    let options = WriteOptions::default();
    create_pod(&client, "a", json!({})).await;

    let duplicate = client
        .create(&scope, body(&json!({"metadata": {"name": "a"}})), &options)
        .await;
    let duplicate = duplicate.unwrap_err();
    assert!(duplicate.is_already_exists());
    assert_eq!(duplicate.message, "pods \"a\" already exists");

    let nameless = client
        .create(&scope, body(&json!({"kind": "Pod"})), &options)
        .await;
    assert_eq!(
        nameless.unwrap_err().message,
        "Pod \"\" is invalid: metadata.name: Required value: name or generateName is required"
    );

    let foreign = json!({"metadata": {"name": "x", "namespace": "other"}});
    let foreign = client
        .create(&scope, body(&foreign), &options)
        .await
        .unwrap_err();
    assert!(foreign.is_bad_request());

    for garbage in [&b"not json"[..], b"[]"] {
        let status = client
            .create(&scope, Bytes::copy_from_slice(garbage), &options)
            .await
            .unwrap_err();
        assert!(status.is_bad_request());
    }
    let dry = WriteOptions {
        dry_run: true,
        ..WriteOptions::default()
    };
    assert!(
        client
            .create(&scope, body(&json!({"metadata": {"name": "d"}})), &dry)
            .await
            .is_err()
    );
    assert_eq!(client.revision(), 1);
}

#[tokio::test]
async fn generate_name_yields_distinct_names() {
    let client = FakeClient::new();
    let template = json!({"metadata": {"generateName": "web-"}});
    let a = create(&client, &pods("default"), template.clone()).await;
    let b = create(&client, &pods("default"), template).await;
    assert!(a.meta.name.starts_with("web-") && a.meta.name.len() == 9);
    assert_ne!(a.meta.name, b.meta.name);
    assert_eq!(&*a.meta.generate_name, "web-");
}

#[tokio::test]
async fn the_same_name_in_another_namespace_or_resource_is_another_object() {
    let client = FakeClient::new();
    create_pod(&client, "a", json!({})).await;
    create(&client, &pods("other"), json!({"metadata": {"name": "a"}})).await;
    let deployments = ResourceScope::namespaced(DEPLOYMENTS, "default");
    create(&client, &deployments, json!({"metadata": {"name": "a"}})).await;
    assert_eq!(client.revision(), 3);

    let missing = client.get(&pod("default", "nope")).await.unwrap_err();
    assert!(missing.is_not_found());
    assert_eq!(missing.message, "pods \"nope\" not found");
    let missing = client.get(&deployments.object("nope")).await.unwrap_err();
    assert_eq!(missing.message, "deployments.apps \"nope\" not found");
}

#[tokio::test]
async fn update_is_optimistic() {
    let client = FakeClient::new();
    let target = pod("default", "a");
    let created = create_pod(&client, "a", json!({})).await;

    let mut first = value(&created);
    first["metadata"]["labels"] = json!({"v": "1"});
    let updated = update(&client, &target, &first).await.unwrap();
    assert_eq!(&*updated.meta.resource_version, "2");
    assert_eq!(updated.meta.labels.get("v"), Some("1"));

    let mut stale = value(&created);
    stale["metadata"]["labels"] = json!({"v": "stale"});
    let conflict = update(&client, &target, &stale).await.unwrap_err();
    assert!(conflict.is_conflict());
    assert_eq!(
        conflict.message,
        "Operation cannot be fulfilled on pods \"a\": the object has been modified; please \
         apply your changes to the latest version and try again"
    );

    stale["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    let forced = update(&client, &target, &stale).await.unwrap();
    assert_eq!(forced.meta.labels.get("v"), Some("stale"));

    let mut wrong_uid = value(&forced);
    wrong_uid["metadata"]["uid"] = json!("someone-else");
    assert!(
        update(&client, &target, &wrong_uid)
            .await
            .unwrap_err()
            .is_conflict()
    );

    let mut wrong_name = value(&forced);
    wrong_name["metadata"]["name"] = json!("b");
    assert!(
        update(&client, &target, &wrong_name)
            .await
            .unwrap_err()
            .is_bad_request()
    );

    let missing = update(&client, &pod("default", "zz"), &json!({}))
        .await
        .unwrap_err();
    assert!(missing.is_not_found());
}

#[tokio::test]
async fn update_keeps_server_owned_fields_and_counts_spec_generations() {
    let client = FakeClient::new();
    client.set_now(Time::from_unix(100));
    let target = pod("default", "a");
    let created = create_pod(&client, "a", json!({})).await;

    let replacement = json!({"metadata": {"labels": {"x": "y"}, "generation": 40,
        "creationTimestamp": "1999-01-01T00:00:00Z"}, "spec": {"containers": []}});
    let relabelled = update(&client, &target, &replacement).await.unwrap();
    assert_eq!(relabelled.meta.uid, created.meta.uid);
    assert_eq!(
        relabelled.meta.creation_timestamp,
        Some(Time::from_unix(100))
    );
    assert_eq!(&*relabelled.meta.namespace, "default");
    assert_eq!(relabelled.meta.generation, 1);

    let mut respecced = value(&relabelled);
    respecced["spec"] = json!({"containers": [{"name": "c"}]});
    let respecced = update(&client, &target, &respecced).await.unwrap();
    assert_eq!(respecced.meta.generation, 2);

    let unchanged = update(&client, &target, &value(&respecced)).await.unwrap();
    assert_eq!(unchanged, respecced);
    assert_eq!(client.revision(), 3);
}

#[tokio::test]
async fn status_subresource_changes_only_the_status() {
    let client = FakeClient::new();
    let created = create_pod(&client, "a", json!({"app": "web"})).await;
    let status = pod("default", "a").subresource("status");

    let attempt = json!({"metadata": {"labels": {"app": "changed"}},
        "spec": {"containers": [{"name": "ignored"}]}, "status": {"phase": "Running"}});
    let updated = update(&client, &status, &attempt).await.unwrap();
    let updated_value = value(&updated);
    assert_eq!(updated_value["status"], json!({"phase": "Running"}));
    assert_eq!(updated_value["spec"], json!({"containers": []}));
    assert_eq!(updated.meta.labels.get("app"), Some("web"));
    assert_eq!(updated.meta.generation, 1);
    assert_eq!(client.get(&status).await.unwrap(), updated);

    let mut stale = value(&created);
    stale["status"] = json!({"phase": "Failed"});
    assert!(
        update(&client, &status, &stale)
            .await
            .unwrap_err()
            .is_conflict()
    );

    let patched = client
        .patch(
            &status,
            Patch::merge(r#"{"status":{"hostIP":"10.0.0.1"},"spec":null}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let patched = value(&patched);
    assert_eq!(
        patched["status"],
        json!({"phase": "Running", "hostIP": "10.0.0.1"})
    );
    assert_eq!(patched["spec"], json!({"containers": []}));

    let scale = pod("default", "a").subresource("scale");
    assert_eq!(
        client.get(&scale).await.unwrap_err().reason,
        Reason::NotFound
    );
    assert!(update(&client, &scale, &json!({})).await.is_err());
}

#[tokio::test]
async fn merge_patch_follows_rfc_7386() {
    let client = FakeClient::new();
    let target = pod("default", "a");
    create_pod(&client, "a", json!({"keep": "1", "drop": "2"})).await;
    let options = WriteOptions::default();

    let patch = r#"{"metadata":{"labels":{"drop":null,"new":"3"}},"spec":{"nodeName":"n1"}}"#;
    let patched = client
        .patch(&target, Patch::merge(patch), &options)
        .await
        .unwrap();
    assert_eq!(
        patched.meta.labels.iter().collect::<Vec<_>>(),
        [("keep", "1"), ("new", "3")]
    );
    assert_eq!(
        value(&patched)["spec"],
        json!({"containers": [], "nodeName": "n1"})
    );
    assert_eq!(patched.meta.generation, 2);

    let guarded = r#"{"metadata":{"resourceVersion":"1"},"spec":{"nodeName":"n2"}}"#;
    assert!(
        client
            .patch(&target, Patch::merge(guarded), &options)
            .await
            .unwrap_err()
            .is_conflict()
    );

    for patch in [
        Patch::apply("{}", false),
        Patch {
            patch_type: PatchType::Json,
            body: Bytes::from_static(b"[]"),
            force: false,
        },
        Patch {
            patch_type: PatchType::StrategicMerge,
            body: Bytes::from_static(b"{}"),
            force: false,
        },
    ] {
        let status = client.patch(&target, patch, &options).await.unwrap_err();
        assert!(status.is_unsupported_media_type());
    }
    assert!(
        client
            .patch(&target, Patch::merge("3"), &options)
            .await
            .unwrap_err()
            .is_bad_request()
    );
    assert!(
        client
            .patch(&pod("default", "zz"), Patch::merge("{}"), &options)
            .await
            .unwrap_err()
            .is_not_found()
    );
}

#[tokio::test]
async fn delete_removes_at_once_without_finalizers() {
    let client = FakeClient::new();
    let target = pod("default", "a");
    let created = create_pod(&client, "a", json!({})).await;

    let wrong_uid = DeleteOptions {
        preconditions: Preconditions {
            uid: Some("other".to_owned()),
            resource_version: None,
        },
        ..DeleteOptions::default()
    };
    let refused = client.delete(&target, &wrong_uid).await.unwrap_err();
    assert!(refused.is_conflict());
    assert!(
        refused
            .message
            .contains("Precondition failed: UID in precondition: other")
    );
    let wrong_revision = DeleteOptions {
        preconditions: Preconditions {
            uid: None,
            resource_version: Some("9".to_owned()),
        },
        ..DeleteOptions::default()
    };
    assert!(
        client
            .delete(&target, &wrong_revision)
            .await
            .unwrap_err()
            .is_conflict()
    );

    let exact = DeleteOptions {
        preconditions: Preconditions {
            uid: Some(created.meta.uid.to_string()),
            resource_version: Some("1".to_owned()),
        },
        ..DeleteOptions::default()
    };
    assert_eq!(client.delete(&target, &exact).await.unwrap(), None);
    assert!(client.get(&target).await.unwrap_err().is_not_found());
    assert!(
        client
            .delete(&target, &DeleteOptions::default())
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert_eq!(client.revision(), 2);
}

#[tokio::test]
async fn delete_with_a_grace_period_waits_for_the_final_deletion() {
    let client = FakeClient::new();
    client.set_now(Time::from_unix(500));
    let target = pod("default", "a");
    create_pod(&client, "a", json!({})).await;
    let graceful = |seconds| DeleteOptions {
        grace_period_seconds: Some(seconds),
        ..DeleteOptions::default()
    };

    let pending = client
        .delete(&target, &graceful(30))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.meta.deletion_timestamp, Some(Time::from_unix(530)));
    assert_eq!(pending.meta.deletion_grace_period_seconds, Some(30));

    client.set_now(Time::from_unix(510));
    let same = client
        .delete(&target, &graceful(60))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(same, pending);
    let same = client
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(same, pending);

    let shorter = client.delete(&target, &graceful(5)).await.unwrap().unwrap();
    assert_eq!(shorter.meta.deletion_timestamp, Some(Time::from_unix(515)));
    assert_eq!(shorter.meta.deletion_grace_period_seconds, Some(5));

    assert!(
        client
            .delete(&target, &graceful(0))
            .await
            .unwrap()
            .is_none()
    );
    assert!(client.get(&target).await.unwrap_err().is_not_found());
}

#[tokio::test]
async fn delete_waits_for_finalizers() {
    let client = FakeClient::new();
    client.set_now(Time::from_unix(500));
    let target = pod("default", "a");
    let object =
        json!({"metadata": {"name": "a", "finalizers": ["example.com/a", "example.com/b"]}});
    create(&client, &pods("default"), object).await;

    let pending = client
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.meta.deletion_timestamp, Some(Time::from_unix(500)));
    assert_eq!(pending.meta.deletion_grace_period_seconds, Some(0));
    assert_eq!(&*pending.meta.resource_version, "2");

    client.set_now(Time::from_unix(900));
    let again = client
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again, pending);

    let mut one_left = value(&pending);
    one_left["metadata"]["finalizers"] = json!(["example.com/b"]);
    one_left["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("deletionTimestamp");
    let one_left = update(&client, &target, &one_left).await.unwrap();
    assert!(one_left.meta.is_deleting());
    assert_eq!(&*one_left.meta.finalizers, [Box::from("example.com/b")]);

    let patch = Patch::merge(r#"{"metadata":{"finalizers":null}}"#);
    client
        .patch(&target, patch, &WriteOptions::default())
        .await
        .unwrap();
    assert!(client.get(&target).await.unwrap_err().is_not_found());
    assert_eq!(client.revision(), 4);
}

#[tokio::test]
async fn propagation_policies_add_their_finalizers() {
    let client = FakeClient::new();
    for (name, policy, finalizer) in [
        (
            "fg",
            PropagationPolicy::Foreground,
            Some("foregroundDeletion"),
        ),
        ("orphan", PropagationPolicy::Orphan, Some("orphan")),
        ("bg", PropagationPolicy::Background, None),
    ] {
        create_pod(&client, name, json!({})).await;
        let options = DeleteOptions {
            propagation_policy: Some(policy),
            ..DeleteOptions::default()
        };
        let left = client
            .delete(&pod("default", name), &options)
            .await
            .unwrap();
        match finalizer {
            Some(finalizer) => {
                let left = left.unwrap();
                assert!(left.meta.is_deleting());
                assert_eq!(&*left.meta.finalizers, [Box::from(finalizer)]);
            }
            None => assert_eq!(left, None),
        }
    }
}

#[tokio::test]
async fn list_filters_by_scope_and_selectors() {
    let client = FakeClient::new();
    create_pod(&client, "b", json!({"app": "web", "tier": "front"})).await;
    create_pod(&client, "a", json!({"app": "web"})).await;
    create_pod(&client, "c", json!({"app": "db"})).await;
    create(
        &client,
        &pods("other"),
        json!({"metadata": {"name": "d", "labels": {"app": "web"}},
        "spec": {"nodeName": "n1"}}),
    )
    .await;
    create(
        &client,
        &ResourceScope::namespaced(DEPLOYMENTS, "default"),
        json!({"metadata": {"name": "dep"}}),
    )
    .await;

    let list = |scope: ResourceScope, labels: Option<&str>, fields: Option<&str>| {
        let options = ListOptions {
            label_selector: labels.map(str::to_owned),
            field_selector: fields.map(str::to_owned),
            ..ListOptions::default()
        };
        let client = &client;
        async move { client.list(&scope, &options).await }
    };

    let all = list(pods("default"), None, None).await.unwrap();
    assert_eq!(names(&all), ["a", "b", "c"]);
    assert_eq!(all.resource_version, "5");
    assert_eq!(all.continue_token, None);
    assert_eq!(
        names(&list(ResourceScope::all(PODS), None, None).await.unwrap()),
        ["a", "b", "c", "d"]
    );
    assert_eq!(
        names(&list(pods("default"), Some("app=web"), None).await.unwrap()),
        ["a", "b"]
    );
    assert_eq!(
        names(
            &list(pods("default"), Some("app in (db),!tier"), None)
                .await
                .unwrap()
        ),
        ["c"]
    );
    assert_eq!(
        names(&list(pods("default"), Some("app!=web"), None).await.unwrap()),
        ["c"]
    );
    assert_eq!(
        names(
            &list(pods("default"), None, Some("metadata.name=b"))
                .await
                .unwrap()
        ),
        ["b"]
    );
    assert_eq!(
        names(
            &list(ResourceScope::all(PODS), None, Some("spec.nodeName=n1"))
                .await
                .unwrap()
        ),
        ["d"]
    );
    assert_eq!(
        names(
            &list(
                ResourceScope::all(PODS),
                Some("app=web"),
                Some("spec.nodeName!=n1")
            )
            .await
            .unwrap()
        ),
        ["a", "b"]
    );
    assert_eq!(
        names(
            &list(
                ResourceScope::all(PODS),
                None,
                Some("metadata.namespace=other")
            )
            .await
            .unwrap()
        ),
        ["d"]
    );
    assert!(
        list(pods("default"), Some("app in"), None)
            .await
            .unwrap_err()
            .is_bad_request()
    );
    assert!(
        list(pods("default"), None, Some("a>b"))
            .await
            .unwrap_err()
            .is_bad_request()
    );
}

#[tokio::test]
async fn list_pages_with_continue_tokens() {
    let client = FakeClient::new();
    for name in ["a", "b", "c", "d", "e"] {
        create_pod(
            &client,
            name,
            json!({"odd": if name == "b" || name == "d" { "no" } else { "yes" }}),
        )
        .await;
    }
    let scope = pods("default");
    let mut options = ListOptions {
        limit: Some(2),
        ..ListOptions::default()
    };
    let first = client.list(&scope, &options).await.unwrap();
    assert_eq!(names(&first), ["a", "b"]);
    assert_eq!(first.remaining_item_count, Some(3));
    options.continue_token = first.continue_token;
    let second = client.list(&scope, &options).await.unwrap();
    assert_eq!(names(&second), ["c", "d"]);
    assert_eq!(second.remaining_item_count, Some(1));
    options.continue_token = second.continue_token;
    let third = client.list(&scope, &options).await.unwrap();
    assert_eq!(names(&third), ["e"]);
    assert_eq!(
        (third.continue_token, third.remaining_item_count),
        (None, None)
    );

    let filtered = ListOptions {
        limit: Some(2),
        label_selector: Some("odd=yes".to_owned()),
        ..ListOptions::default()
    };
    let page = client.list(&scope, &filtered).await.unwrap();
    assert_eq!(names(&page), ["a", "c"]);
    assert!(page.continue_token.is_some());
    assert_eq!(page.remaining_item_count, None);

    let broken = ListOptions {
        continue_token: Some("nonsense".to_owned()),
        ..ListOptions::default()
    };
    assert!(
        client
            .list(&scope, &broken)
            .await
            .unwrap_err()
            .is_bad_request()
    );
}

#[tokio::test]
async fn list_resource_version_semantics() {
    let client = FakeClient::new();
    create_pod(&client, "a", json!({})).await;
    create_pod(&client, "b", json!({})).await;
    let scope = pods("default");
    let at = |version: &str, matching| ListOptions {
        resource_version: Some(version.to_owned()),
        resource_version_match: matching,
        ..ListOptions::default()
    };
    for options in [
        at("0", None),
        at("", None),
        at("1", None),
        at("2", Some(ResourceVersionMatch::Exact)),
        at("1", Some(ResourceVersionMatch::NotOlderThan)),
    ] {
        assert_eq!(
            client
                .list(&scope, &options)
                .await
                .unwrap()
                .resource_version,
            "2"
        );
    }
    let future = client.list(&scope, &at("3", None)).await.unwrap_err();
    assert!(future.is_timeout());
    assert_eq!(
        future.message,
        "Timeout: Too large resource version: 3, current: 2"
    );
    assert!(
        future
            .cause(crate::status::CAUSE_RESOURCE_VERSION_TOO_LARGE)
            .is_some()
    );
    let past = client
        .list(&scope, &at("1", Some(ResourceVersionMatch::Exact)))
        .await
        .unwrap_err();
    assert!(past.is_resource_expired());
    assert!(
        client
            .list(&scope, &at("x", None))
            .await
            .unwrap_err()
            .is_bad_request()
    );
}

#[tokio::test]
async fn watch_delivers_current_state_then_changes_in_order() {
    let client = FakeClient::new();
    create_pod(&client, "a", json!({})).await;
    let mut watch = client
        .watch(&pods("default"), &WatchOptions::default())
        .await
        .unwrap();
    assert_eq!(
        name_and_revision(&next_event(&mut watch).await),
        ("ADDED", "a".into(), "1".into())
    );
    assert!(is_pending(&mut watch));

    create_pod(&client, "b", json!({})).await;
    create(
        &client,
        &pods("other"),
        json!({"metadata": {"name": "elsewhere"}}),
    )
    .await;
    client
        .patch(
            &pod("default", "a"),
            Patch::merge(r#"{"metadata":{"labels":{"x":"y"}}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    client
        .delete(&pod("default", "b"), &DeleteOptions::default())
        .await
        .unwrap();

    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(name_and_revision(&next_event(&mut watch).await));
    }
    assert_eq!(
        seen,
        [
            ("ADDED", "b".to_owned(), "2".to_owned()),
            ("MODIFIED", "a".to_owned(), "4".to_owned()),
            ("DELETED", "b".to_owned(), "5".to_owned()),
        ]
    );
    assert!(is_pending(&mut watch));

    let mut everywhere = client
        .watch(&ResourceScope::all(PODS), &WatchOptions::default())
        .await
        .unwrap();
    let mut initial = [
        next_event(&mut everywhere).await,
        next_event(&mut everywhere).await,
    ];
    initial.sort_by_key(|e| name_and_revision(e).1);
    assert_eq!(name_and_revision(&initial[0]).1, "a");
    assert_eq!(name_and_revision(&initial[1]).1, "elsewhere");
}

#[tokio::test]
async fn watch_resumes_from_a_revision() {
    let client = FakeClient::new();
    create_pod(&client, "a", json!({})).await;
    create_pod(&client, "b", json!({})).await;
    client
        .delete(&pod("default", "a"), &DeleteOptions::default())
        .await
        .unwrap();

    let from = |revision: &str| WatchOptions {
        resource_version: Some(revision.to_owned()),
        ..WatchOptions::default()
    };
    let mut watch = client.watch(&pods("default"), &from("1")).await.unwrap();
    assert_eq!(
        name_and_revision(&next_event(&mut watch).await),
        ("ADDED", "b".into(), "2".into())
    );
    assert_eq!(
        name_and_revision(&next_event(&mut watch).await),
        ("DELETED", "a".into(), "3".into())
    );
    assert!(is_pending(&mut watch));

    let mut current = client.watch(&pods("default"), &from("3")).await.unwrap();
    assert!(is_pending(&mut current));

    let ahead = client
        .watch(&pods("default"), &from("9"))
        .await
        .err()
        .unwrap();
    assert!(ahead.is_timeout());

    client.compact();
    let gone = client
        .watch(&pods("default"), &from("1"))
        .await
        .err()
        .unwrap();
    assert!(gone.is_resource_expired() && gone.requires_relist());
    assert_eq!(gone.message, "too old resource version: 1 (3)");
    assert!(client.watch(&pods("default"), &from("3")).await.is_ok());
}

#[tokio::test]
async fn filtered_watch_sees_objects_enter_and_leave_the_selection() {
    let client = FakeClient::new();
    create_pod(&client, "a", json!({"app": "web"})).await;
    create_pod(&client, "b", json!({"app": "db"})).await;
    let options = WatchOptions {
        label_selector: Some("app=web".to_owned()),
        ..WatchOptions::default()
    };
    let mut watch = client.watch(&pods("default"), &options).await.unwrap();
    assert_eq!(name_and_revision(&next_event(&mut watch).await).1, "a");

    let relabel = |name: &'static str, app: &'static str| {
        let patch = Patch::merge(format!(r#"{{"metadata":{{"labels":{{"app":"{app}"}}}}}}"#));
        let client = &client;
        async move {
            client
                .patch(&pod("default", name), patch, &WriteOptions::default())
                .await
                .unwrap()
        }
    };
    relabel("b", "web").await;
    relabel("a", "db").await;
    relabel("a", "cache").await;
    relabel("b", "web").await;
    client
        .patch(
            &pod("default", "b"),
            Patch::merge(r#"{"spec":{"nodeName":"n"}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    client
        .delete(&pod("default", "a"), &DeleteOptions::default())
        .await
        .unwrap();
    client
        .delete(&pod("default", "b"), &DeleteOptions::default())
        .await
        .unwrap();

    let mut seen = Vec::new();
    for _ in 0..4 {
        let event = next_event(&mut watch).await;
        let (kind, name, _) = name_and_revision(&event);
        seen.push((kind, name));
    }
    assert_eq!(
        seen,
        [
            ("ADDED", "b".to_owned()),
            ("DELETED", "a".to_owned()),
            ("MODIFIED", "b".to_owned()),
            ("DELETED", "b".to_owned()),
        ]
    );
    assert!(is_pending(&mut watch));

    let replay = WatchOptions {
        resource_version: Some("2".to_owned()),
        ..options
    };
    let mut replayed = client.watch(&pods("default"), &replay).await.unwrap();
    for expected in &seen {
        let event = next_event(&mut replayed).await;
        let (kind, name, _) = name_and_revision(&event);
        assert_eq!((kind, name), *expected);
    }
}

#[tokio::test]
async fn watches_end_when_closed_or_too_far_behind() {
    let client = FakeClient::new();
    let options = WatchOptions {
        allow_bookmarks: true,
        ..WatchOptions::default()
    };
    let mut watch = client.watch(&pods("default"), &options).await.unwrap();
    let mut plain = client
        .watch(&pods("default"), &WatchOptions::default())
        .await
        .unwrap();
    create_pod(&client, "a", json!({})).await;
    client.send_bookmarks();
    assert_eq!(name_and_revision(&next_event(&mut watch).await).0, "ADDED");
    assert_eq!(
        next_event(&mut watch).await,
        WatchEvent::Bookmark {
            resource_version: "1".to_owned()
        }
    );
    assert_eq!(name_and_revision(&next_event(&mut plain).await).0, "ADDED");
    assert!(is_pending(&mut plain));

    client.close_watches();
    assert!(next(&mut watch).await.is_none());

    let mut slow = client
        .watch(
            &pods("default"),
            &WatchOptions {
                resource_version: Some("1".to_owned()),
                ..WatchOptions::default()
            },
        )
        .await
        .unwrap();
    let mut delivered = 0;
    for i in 0..1100 {
        let patch = Patch::merge(format!(r#"{{"metadata":{{"labels":{{"i":"{i}"}}}}}}"#));
        client
            .patch(&pod("default", "a"), patch, &WriteOptions::default())
            .await
            .unwrap();
    }
    while let Some(event) = next(&mut slow).await {
        event.unwrap();
        delivered += 1;
    }
    assert_eq!(delivered, 1024);
    let resumed = WatchOptions {
        resource_version: Some("1025".to_owned()),
        ..WatchOptions::default()
    };
    let mut resumed = client.watch(&pods("default"), &resumed).await.unwrap();
    assert_eq!(name_and_revision(&next_event(&mut resumed).await).2, "1026");
    let too_old = WatchOptions {
        resource_version: Some("5".to_owned()),
        ..WatchOptions::default()
    };
    assert!(
        client
            .watch(&pods("default"), &too_old)
            .await
            .err()
            .unwrap()
            .is_resource_expired()
    );
}

#[tokio::test]
async fn binding_and_eviction() {
    let client = FakeClient::new();
    create_pod(&client, "a", json!({})).await;
    let options = WriteOptions::default();
    let binding = pod("default", "a").subresource("binding");
    let request = body(&json!({"target": {"kind": "Node", "name": "n1"}}));
    let answer = client
        .create_subresource(&binding, request.clone(), &options)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&answer).unwrap()["status"],
        "Success"
    );
    let bound = client.get(&pod("default", "a")).await.unwrap();
    assert_eq!(value(&bound)["spec"]["nodeName"], "n1");

    let again = client
        .create_subresource(&binding, request, &options)
        .await
        .unwrap_err();
    assert!(again.is_conflict());
    assert!(
        again
            .message
            .ends_with("pod a is already assigned to node \"n1\"")
    );

    let eviction = pod("default", "a").subresource("eviction");
    client
        .create_subresource(&eviction, body(&json!({})), &options)
        .await
        .unwrap();
    assert!(
        client
            .get(&pod("default", "a"))
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert!(
        client
            .create_subresource(&eviction, body(&json!({})), &options)
            .await
            .unwrap_err()
            .is_not_found()
    );
    let unknown = pod("default", "a").subresource("frobnicate");
    assert!(
        client
            .create_subresource(&unknown, body(&json!({})), &options)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn delete_collection_deletes_the_selection() {
    let client = FakeClient::new();
    create_pod(&client, "a", json!({"app": "web"})).await;
    create_pod(&client, "b", json!({"app": "db"})).await;
    create(
        &client,
        &pods("default"),
        json!({"metadata": {"name": "c",
        "labels": {"app": "web"}, "finalizers": ["example.com/x"]}}),
    )
    .await;
    let selection = ListOptions {
        label_selector: Some("app=web".to_owned()),
        ..ListOptions::default()
    };
    client
        .delete_collection(&pods("default"), &selection, &DeleteOptions::default())
        .await
        .unwrap();
    let left = client
        .list(&pods("default"), &ListOptions::default())
        .await
        .unwrap();
    assert_eq!(names(&left), ["b", "c"]);
    assert!(left.items[1].meta.is_deleting());
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct ConfigMap {
    metadata: Metadata,
    #[serde(default)]
    data: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    resource_version: String,
}

#[tokio::test]
async fn typed_layer_round_trips() {
    let client = FakeClient::new();
    let scope = ResourceScope::namespaced(
        GroupVersionResource::from_static("", "v1", "configmaps"),
        "default",
    );
    let api: Typed<'_, ConfigMap> = Typed::new(&client, scope.clone());
    let options = WriteOptions::default();
    let mut config = ConfigMap {
        metadata: Metadata {
            name: "cm".to_owned(),
            resource_version: String::new(),
        },
        data: [("k".to_owned(), "v".to_owned())].into(),
    };
    let created = api.create(&config, &options).await.unwrap();
    assert_eq!(created.metadata.resource_version, "1");
    assert_eq!(api.get("cm").await.unwrap(), created);

    config.data.insert("k2".to_owned(), "v2".to_owned());
    let updated = api.update("cm", &config, &options).await.unwrap();
    assert_eq!(updated.data.len(), 2);
    assert!(
        api.update("cm", &created, &options)
            .await
            .unwrap_err()
            .is_conflict()
    );
    api.update_status("cm", &updated, &options).await.unwrap();
    let patched = api
        .patch("cm", Patch::merge(r#"{"data":{"k":null}}"#), &options)
        .await
        .unwrap();
    assert_eq!(patched.data.keys().collect::<Vec<_>>(), ["k2"]);

    let list = api.list(&ListOptions::default()).await.unwrap();
    assert_eq!(list.items, [patched]);
    assert_eq!(list.resource_version, "3");

    let ill_typed = body(&json!({"metadata": {"name": 5}}));
    assert!(client.create(&scope, ill_typed, &options).await.is_err());
    api.delete("cm", &DeleteOptions::default()).await.unwrap();
    assert!(api.get("cm").await.unwrap_err().is_not_found());

    let pods_as_config: Typed<'_, ConfigMap> = Typed::new(&client, pods("default"));
    create(
        &client,
        &pods("default"),
        json!({"metadata": {"name": "p"}, "data": 3}),
    )
    .await;
    assert!(
        pods_as_config
            .get("p")
            .await
            .unwrap_err()
            .is_internal_error()
    );
}

#[test]
fn futures_can_move_between_threads() {
    fn assert_send<T: Send>(_: &T) {}
    let client = Arc::new(FakeClient::new());
    let mut source = list_watch(&client, ListWatchOptions::default());
    assert_send(&source.next());
    let store = Store::<ObjectKey>::default();
    let (sender, _changes) = mpsc::channel(1);
    assert_send(&reflect(
        list_watch(&client, ListWatchOptions::default()),
        &store,
        sender,
    ));
    let queue = queue::WorkQueue::<ObjectKey>::default();
    assert_send(&queue.get());
    let api: Typed<'_, Value> = Typed::new(&*client, pods("default"));
    assert_send(&api.get("a"));
}

fn list_watch(client: &Arc<FakeClient>, options: ListWatchOptions) -> ListWatch {
    ListWatch::new(
        Arc::clone(client) as Arc<dyn Client>,
        pods("default"),
        options,
    )
}

fn applied(event: ListWatchEvent) -> (String, String) {
    match event {
        ListWatchEvent::Apply(o) => (o.meta.name.to_string(), o.meta.resource_version.to_string()),
        other => panic!("expected an apply, got {other:?}"),
    }
}

fn replaced(event: ListWatchEvent) -> Vec<String> {
    match event {
        ListWatchEvent::Replace(objects) => {
            objects.iter().map(|o| o.meta.name.to_string()).collect()
        }
        other => panic!("expected a replace, got {other:?}"),
    }
}

#[tokio::test]
async fn list_watch_gives_state_then_changes_without_gaps_or_repeats() {
    let client = Arc::new(FakeClient::new());
    for name in ["a", "b", "c"] {
        create_pod(&client, name, json!({})).await;
    }
    let mut source = list_watch(
        &client,
        ListWatchOptions {
            page_size: 2,
            ..ListWatchOptions::default()
        },
    );
    assert_eq!(source.scope(), &pods("default"));
    assert_eq!(replaced(source.next().await.unwrap()), ["a", "b", "c"]);

    create_pod(&client, "d", json!({})).await;
    assert_eq!(
        applied(source.next().await.unwrap()),
        ("d".to_owned(), "4".to_owned())
    );

    // The watch ends; changes made meanwhile arrive after resuming, exactly once.
    client.close_watches();
    create_pod(&client, "e", json!({})).await;
    client
        .delete(&pod("default", "a"), &DeleteOptions::default())
        .await
        .unwrap();
    assert_eq!(
        applied(source.next().await.unwrap()),
        ("e".to_owned(), "5".to_owned())
    );
    match source.next().await.unwrap() {
        ListWatchEvent::Delete(o) => {
            assert_eq!((&*o.meta.name, &*o.meta.resource_version), ("a", "6"));
        }
        other => panic!("expected a delete, got {other:?}"),
    }
}

#[tokio::test]
async fn list_watch_tells_how_far_it_is() {
    let client = Arc::new(FakeClient::new());
    create_pod(&client, "a", json!({})).await;
    let mut source = list_watch(&client, ListWatchOptions::default());
    assert_eq!(source.position(), None);
    source.next().await.unwrap();
    assert_eq!(source.position(), Some("1"));

    // A request for bookmarks reaches a watch that is open, as it is from here on.
    create_pod(&client, "b", json!({})).await;
    source.next().await.unwrap();
    let elsewhere = json!({"metadata": {"name": "c"}});
    create(&client, &pods("other"), elsewhere).await;
    client.request_bookmarks();
    assert_eq!(source.advance().await.unwrap(), None);
    assert_eq!(source.position(), Some("3"));
}

#[tokio::test]
async fn list_watch_lists_again_when_its_revision_is_gone() {
    let client = Arc::new(FakeClient::new());
    create_pod(&client, "a", json!({})).await;
    let mut source = list_watch(&client, ListWatchOptions::default());
    assert_eq!(replaced(source.next().await.unwrap()), ["a"]);

    client.close_watches();
    create_pod(&client, "b", json!({})).await;
    client
        .delete(&pod("default", "a"), &DeleteOptions::default())
        .await
        .unwrap();
    client.compact();
    assert_eq!(replaced(source.next().await.unwrap()), ["b"]);
    create_pod(&client, "c", json!({})).await;
    assert_eq!(applied(source.next().await.unwrap()).0, "c");
}

#[tokio::test]
async fn list_watch_resumes_from_bookmarks() {
    let client = Arc::new(FakeClient::new());
    let mut source = list_watch(
        &client,
        ListWatchOptions {
            label_selector: Some("mine=yes".to_owned()),
            ..ListWatchOptions::default()
        },
    );
    assert!(replaced(source.next().await.unwrap()).is_empty());

    // Open the watch, then let unrelated writes push the history past the listed revision.
    let pending = tokio::time::timeout(Duration::from_millis(20), source.next()).await;
    assert!(pending.is_err());
    for i in 0..3 {
        create_pod(&client, &format!("other-{i}"), json!({})).await;
    }
    client.send_bookmarks();
    create_pod(&client, "last-before-close", json!({})).await;
    let pending = tokio::time::timeout(Duration::from_millis(20), source.next()).await;
    assert!(pending.is_err());
    client.send_bookmarks();
    let pending = tokio::time::timeout(Duration::from_millis(20), source.next()).await;
    assert!(pending.is_err());
    client.close_watches();
    client.compact();

    // Without the bookmark the resume point would be revision 0 and force a new list.
    create_pod(&client, "wanted", json!({"mine": "yes"})).await;
    assert_eq!(applied(source.next().await.unwrap()).0, "wanted");
}

#[tokio::test]
async fn list_watch_reports_errors_and_continues_afterwards() {
    let client = Arc::new(FakeClient::new());
    let mut broken = list_watch(
        &client,
        ListWatchOptions {
            label_selector: Some("a in".to_owned()),
            ..ListWatchOptions::default()
        },
    );
    assert!(broken.next().await.unwrap_err().is_bad_request());
    assert!(broken.next().await.unwrap_err().is_bad_request());
}

#[tokio::test(start_paused = true)]
async fn reflector_keeps_a_store_current_and_reports_changes() {
    let client = Arc::new(FakeClient::new());
    create_pod(&client, "a", json!({})).await;
    create_pod(&client, "b", json!({})).await;
    let store = Arc::new(Store::default());
    let (sender, mut changes) = mpsc::channel(8);
    let task = tokio::spawn({
        let store = Arc::clone(&store);
        let source = list_watch(&client, ListWatchOptions::default());
        async move { reflect(source, &store, sender).await }
    });

    assert!(!store.has_synced());
    store.wait_synced().await;
    assert!(store.has_synced());
    assert_eq!(store.len(), 2);
    let key = |name: &str| ObjectKey::new("default", name);
    assert!(matches!(changes.recv().await.unwrap(), Change::Added { key: k, .. } if k == key("a")));
    assert!(matches!(changes.recv().await.unwrap(), Change::Added { key: k, .. } if k == key("b")));

    client
        .patch(
            &pod("default", "a"),
            Patch::merge(r#"{"metadata":{"labels":{"x":"y"}}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    match changes.recv().await.unwrap() {
        Change::Updated { key: k, old, new } => {
            assert_eq!(k, key("a"));
            assert_eq!(
                (&*old.meta.resource_version, &*new.meta.resource_version),
                ("1", "3")
            );
            assert_eq!(store.get(&k).unwrap(), new);
        }
        other => panic!("{other:?}"),
    }
    client
        .delete(&pod("default", "b"), &DeleteOptions::default())
        .await
        .unwrap();
    let deleted = changes.recv().await.unwrap();
    assert_eq!(deleted.key(), &key("b"));
    assert!(matches!(deleted, Change::Deleted { .. }));
    assert!(store.get(&key("b")).is_none());

    // A gap that cannot be replayed is closed by a list; only the differences are reported.
    client.close_watches();
    client.compact();
    create_pod(&client, "c", json!({})).await;
    client
        .delete(&pod("default", "a"), &DeleteOptions::default())
        .await
        .unwrap();
    client.compact();
    let mut seen = [changes.recv().await.unwrap(), changes.recv().await.unwrap()];
    seen.sort_by_key(|c| c.key().clone());
    assert!(matches!(&seen[0], Change::Deleted { key: k, .. } if *k == key("a")));
    assert!(matches!(&seen[1], Change::Added { key: k, .. } if *k == key("c")));
    assert_eq!(store.list().len(), 1);

    drop(changes);
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn reflector_retries_with_backoff_and_stops_with_its_receiver() {
    let client = Arc::new(FakeClient::new());
    let store = Arc::new(Store::<ObjectKey>::default());
    let (sender, changes) = mpsc::channel(1);
    let task = tokio::spawn({
        let store = Arc::clone(&store);
        let options = ListWatchOptions {
            field_selector: Some("broken".to_owned()),
            ..ListWatchOptions::default()
        };
        let source = list_watch(&client, options);
        async move { reflect(source, &store, sender).await }
    });
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(!store.has_synced());
    assert!(!task.is_finished());
    drop(changes);
    task.await.unwrap();
}

#[tokio::test]
async fn store_replace_reports_only_differences() {
    let client = FakeClient::new();
    let a = create_pod(&client, "a", json!({})).await;
    let b = create_pod(&client, "b", json!({})).await;
    let c = create(&client, &pods("other"), json!({"metadata": {"name": "c"}})).await;
    let store = Store::default();
    assert!(store.is_empty());
    assert_eq!(store.replace(vec![a.clone(), b.clone()]).len(), 2);
    assert!(store.replace(vec![a.clone(), b.clone()]).is_empty());

    let a2 = client
        .patch(
            &pod("default", "a"),
            Patch::merge(r#"{"spec":{"x":1}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let changes = store.replace(vec![a2.clone(), c.clone()]);
    assert_eq!(
        changes,
        [
            Change::Deleted {
                key: ObjectKey::of(&b),
                old: b.clone()
            },
            Change::Updated {
                key: ObjectKey::of(&a),
                old: a,
                new: a2.clone()
            },
            Change::Added {
                key: ObjectKey::of(&c),
                new: c.clone()
            },
        ]
    );
    assert_eq!(store.list(), [a2.clone(), c.clone()]);
    let in_default = ObjectKey::new("default", "")..ObjectKey::new("default\0", "");
    assert_eq!(store.range(in_default), std::slice::from_ref(&a2));
    assert_eq!(
        store.select(|o| &*o.meta.namespace == "other"),
        std::slice::from_ref(&c)
    );
    assert!(store.delete(&b).is_none());
    assert!(matches!(store.delete(&c), Some(Change::Deleted { .. })));
    assert!(matches!(store.apply(c.clone()), Change::Added { .. }));
    assert!(matches!(store.apply(c), Change::Updated { .. }));
    assert_eq!(ObjectKey::of(&a2).to_string(), "default/a");
    assert_eq!(ObjectKey::new("", "node-1").to_string(), "node-1");

    let by_uid: Store<Box<str>> = Store::new(|o| o.meta.uid.clone());
    by_uid.apply(a2.clone());
    assert_eq!(by_uid.get(&*a2.meta.uid).unwrap(), a2);
}

#[tokio::test]
async fn metadata_only_list_and_watch_deliver_partial_object_metadata() {
    let client = Arc::new(FakeClient::new());
    create(
        &client,
        &pods("default"),
        json!({"metadata": {"name": "a"}, "spec": {"nodeName": "n"}}),
    )
    .await;
    let mut source = list_watch(
        &client,
        ListWatchOptions {
            metadata_only: true,
            ..ListWatchOptions::default()
        },
    );
    let ListWatchEvent::Replace(items) = source.next().await.unwrap() else {
        panic!("expected the state first");
    };
    assert_eq!(&*items[0].meta.kind, "PartialObjectMetadata");
    assert_eq!(&*items[0].meta.name, "a");
    let value: serde_json::Value = items[0].decode().unwrap();
    assert!(value.get("spec").is_none());

    create(
        &client,
        &pods("default"),
        json!({"metadata": {"name": "b"}, "spec": {"nodeName": "n"}}),
    )
    .await;
    let ListWatchEvent::Apply(object) = source.next().await.unwrap() else {
        panic!("expected a change");
    };
    assert_eq!(&*object.meta.name, "b");
    assert_eq!(&*object.meta.api_version, "meta.k8s.io/v1");
    assert!(
        object
            .decode::<serde_json::Value>()
            .unwrap()
            .get("spec")
            .is_none()
    );
}

#[tokio::test]
async fn the_fake_passes_the_shared_client_checks() {
    super::conformance::check(&FakeClient::new(), "default", "run1")
        .await
        .unwrap();
}
