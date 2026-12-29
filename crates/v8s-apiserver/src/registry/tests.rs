use std::time::Duration;

use serde_json::{Value, json};
use v8s_api::client::{DeleteOptions, Preconditions, PropagationPolicy};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::patch::{APPLY_PATCH_YAML, JSON_PATCH, MERGE_PATCH, STRATEGIC_MERGE_PATCH};
use v8s_api::status::{Reason, Status};
use v8s_store::{Config, Expect, Limit, Memory, Op, Store, Volatile};

use super::write::encode;
use super::*;
use crate::admission::{NamespaceLifecycle, Step};

static CONFIGMAPS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "configmaps");
static EVENTS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "events");
static SECRETS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "secrets");
static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");
static LEASES: GroupVersionResource =
    GroupVersionResource::from_static("coordination.k8s.io", "v1", "leases");
static DEPLOYMENTS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "deployments");

struct Fixture {
    registry: Registry,
    user: UserInfo,
}

async fn fixture_with(config: Config) -> Fixture {
    fixture_on(Memory::new(), config).await
}

/// A server that starts on `disk`.
async fn fixture_on(disk: Memory, config: Config) -> Fixture {
    let store = Store::open(Box::new(disk), Registry::store_config(config)).unwrap();
    let registry = Registry::new(store);
    registry.set_admission(std::sync::Arc::new(Chain::new(vec![Step::sync(
        NamespaceLifecycle,
    )])));
    registry.bootstrap().await.unwrap();
    Fixture {
        registry,
        user: system_user("test"),
    }
}

async fn fixture() -> Fixture {
    fixture_with(Config::default()).await
}

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn scope(gvr: &GroupVersionResource) -> ResourceScope {
    ResourceScope::namespaced(gvr.clone(), "default")
}

fn target(gvr: &GroupVersionResource, name: &str) -> ResourceRef {
    scope(gvr).object(name)
}

impl Fixture {
    async fn create(&self, gvr: &GroupVersionResource, body: Value) -> Result<Value, Status> {
        self.registry
            .create(
                &self.user,
                &scope(gvr),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
    }

    async fn update(&self, target: &ResourceRef, body: &Value) -> Result<Value, Status> {
        self.registry
            .update(
                &self.user,
                target,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
    }

    async fn configmap(&self, name: &str, labels: Value) -> Value {
        self.create(
            &CONFIGMAPS,
            json!({"metadata": {"name": name, "labels": labels}, "data": {"k": "v"}}),
        )
        .await
        .unwrap()
    }

    fn get(&self, target: &ResourceRef) -> Result<Value, Status> {
        self.registry.get(target).map(|bytes| parse(&bytes))
    }

    fn names(&self, options: &ListOptions) -> Vec<String> {
        let list = self.registry.list(&scope(&CONFIGMAPS), options).unwrap();
        list.items
            .iter()
            .map(|b| parse(b)["metadata"]["name"].as_str().unwrap().to_owned())
            .collect()
    }
}

fn name_of(event: &WatchEvent) -> (&'static str, String) {
    let (kind, bytes) = match event {
        WatchEvent::Added(b) => ("ADDED", b),
        WatchEvent::Modified(b) => ("MODIFIED", b),
        WatchEvent::Deleted(b) => ("DELETED", b),
        WatchEvent::Bookmark { .. } => return ("BOOKMARK", String::new()),
        WatchEvent::Error(status) => return ("ERROR", status.message.clone()),
    };
    (
        kind,
        parse(bytes)["metadata"]["name"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
}

async fn next(watch: &mut Watch) -> (&'static str, String) {
    let event = tokio::time::timeout(Duration::from_secs(5), watch.next())
        .await
        .expect("watch event in time")
        .expect("watch still open");
    name_of(&event)
}

#[tokio::test]
async fn create_sets_server_fields_and_get_returns_stored_bytes() {
    let f = fixture().await;
    let created = f.configmap("a", json!({"app": "x"})).await;
    let meta = &created["metadata"];
    assert_eq!(created["kind"], "ConfigMap");
    assert_eq!(created["apiVersion"], "v1");
    assert_eq!(meta["namespace"], "default");
    assert_eq!(meta["uid"].as_str().unwrap().len(), 36);
    assert!(meta["creationTimestamp"].as_str().unwrap().ends_with('Z'));
    assert!(
        meta["resourceVersion"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert!(meta.get("generation").is_none());
    assert_eq!(f.get(&target(&CONFIGMAPS, "a")).unwrap(), created);

    let again = f
        .create(&CONFIGMAPS, json!({"metadata": {"name": "a"}}))
        .await;
    assert_eq!(again.unwrap_err().reason, Reason::AlreadyExists);
    let missing = f.get(&target(&CONFIGMAPS, "nope")).unwrap_err();
    assert_eq!(missing.message, "configmaps \"nope\" not found");
}

#[tokio::test]
async fn create_checks_type_namespace_and_validity() {
    let f = fixture().await;
    let wrong_kind = f.create(
        &CONFIGMAPS,
        json!({"kind": "Secret", "metadata": {"name": "a"}}),
    );
    assert_eq!(wrong_kind.await.unwrap_err().code, 400);
    let wrong_version = f.create(
        &CONFIGMAPS,
        json!({"apiVersion": "v2", "metadata": {"name": "a"}}),
    );
    assert!(
        wrong_version
            .await
            .unwrap_err()
            .message
            .contains("does not match")
    );
    let other_namespace = f.create(
        &CONFIGMAPS,
        json!({"metadata": {"name": "a", "namespace": "other"}}),
    );
    assert_eq!(other_namespace.await.unwrap_err().code, 400);
    let wrong_type = f.create(
        &CONFIGMAPS,
        json!({"metadata": {"name": "a"}, "data": {"k": 1}}),
    );
    assert_eq!(wrong_type.await.unwrap_err().code, 400);

    let invalid = f
        .create(&CONFIGMAPS, json!({"metadata": {"name": "Not_Valid"}}))
        .await
        .unwrap_err();
    assert_eq!((invalid.code, invalid.reason), (422, Reason::Invalid));
    let empty_key = f
        .create(
            &CONFIGMAPS,
            json!({"metadata": {"name": "a"}, "data": {"": "v"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(empty_key.reason, Reason::Invalid);

    let scope = ResourceScope::namespaced(CONFIGMAPS.clone(), "absent");
    let no_namespace = f
        .registry
        .create(
            &f.user,
            &scope,
            br#"{"metadata":{"name":"a"}}"#,
            &WriteOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(no_namespace.message, "namespaces \"absent\" not found");
    let with_version = f.create(
        &CONFIGMAPS,
        json!({"metadata": {"name": "a", "resourceVersion": "5"}}),
    );
    assert_eq!(with_version.await.unwrap_err().code, 400);
}

#[tokio::test]
async fn generate_name_appends_a_suffix() {
    let f = fixture().await;
    let body = json!({"metadata": {"generateName": "cm-"}});
    let a = f.create(&CONFIGMAPS, body.clone()).await.unwrap();
    let b = f.create(&CONFIGMAPS, body).await.unwrap();
    let name = a["metadata"]["name"].as_str().unwrap();
    assert!(name.starts_with("cm-") && name.len() == 8);
    assert_ne!(a["metadata"]["name"], b["metadata"]["name"]);
}

#[tokio::test]
async fn unknown_fields_warn_or_fail_and_are_dropped() {
    let f = fixture().await;
    let body = br#"{"metadata":{"name":"a"},"data":{"k":"v"},"bogus":1,"data":{"k":"w"}}"#;
    let options = |field_validation| WriteOptions {
        field_validation,
        ..WriteOptions::default()
    };
    let strict = f
        .registry
        .create(
            &f.user,
            &scope(&CONFIGMAPS),
            body,
            &options(FieldValidation::Strict),
        )
        .await
        .unwrap_err();
    assert_eq!(strict.code, 400);
    assert!(
        strict.message.contains("strict decoding error"),
        "{}",
        strict.message
    );
    assert!(strict.message.contains("unknown field \"bogus\""));
    assert!(strict.message.contains("duplicate field \"data\""));

    let warned = f
        .registry
        .create(
            &f.user,
            &scope(&CONFIGMAPS),
            body,
            &options(FieldValidation::Warn),
        )
        .await
        .unwrap();
    assert_eq!(warned.warnings.len(), 2);
    let stored = parse(&warned.object);
    assert!(stored.get("bogus").is_none());
    assert_eq!(stored["data"]["k"], "w");
}

#[tokio::test]
async fn update_is_optimistic_and_guards_identity() {
    let f = fixture().await;
    let created = f.configmap("a", json!({})).await;
    let at = target(&CONFIGMAPS, "a");

    let mut changed = created.clone();
    changed["data"]["k"] = "w".into();
    let updated = f.update(&at, &changed).await.unwrap();
    assert_eq!(updated["data"]["k"], "w");
    assert_ne!(
        updated["metadata"]["resourceVersion"],
        created["metadata"]["resourceVersion"]
    );
    assert_eq!(updated["metadata"]["uid"], created["metadata"]["uid"]);

    let stale = f.update(&at, &changed).await.unwrap_err();
    assert_eq!(stale.reason, Reason::Conflict);
    assert!(
        stale
            .message
            .starts_with("Operation cannot be fulfilled on configmaps \"a\"")
    );

    let unconditional = json!({"metadata": {"name": "a"}, "data": {"k": "x"}});
    let replaced = f.update(&at, &unconditional).await.unwrap();
    assert_eq!(replaced["data"]["k"], "x");
    assert_eq!(
        replaced["metadata"]["creationTimestamp"],
        created["metadata"]["creationTimestamp"]
    );

    let same = f.update(&at, &unconditional).await.unwrap();
    assert_eq!(
        same["metadata"]["resourceVersion"],
        replaced["metadata"]["resourceVersion"]
    );

    let other_uid = json!({"metadata": {"name": "a", "uid": "0000"}});
    assert_eq!(
        f.update(&at, &other_uid).await.unwrap_err().reason,
        Reason::Conflict
    );
    let renamed = json!({"metadata": {"name": "b"}});
    assert_eq!(f.update(&at, &renamed).await.unwrap_err().code, 400);
    let (zz, body) = (
        target(&CONFIGMAPS, "zz"),
        json!({"metadata": {"name": "zz"}}),
    );
    assert_eq!(f.update(&zz, &body).await.unwrap_err().code, 404);
}

#[tokio::test]
async fn immutable_configmaps_and_secret_rules() {
    let f = fixture().await;
    f.create(
        &CONFIGMAPS,
        json!({"metadata": {"name": "frozen"}, "immutable": true, "data": {"k": "v"}}),
    )
    .await
    .unwrap();
    let change = json!({"metadata": {"name": "frozen"}, "immutable": true, "data": {"k": "w"}});
    let refused = f
        .update(&target(&CONFIGMAPS, "frozen"), &change)
        .await
        .unwrap_err();
    assert!(
        refused
            .message
            .contains("field is immutable when `immutable` is set")
    );

    let secret = f
        .create(
            &SECRETS,
            json!({"metadata": {"name": "s"}, "stringData": {"user": "admin"}}),
        )
        .await
        .unwrap();
    assert_eq!(secret["type"], "Opaque");
    assert_eq!(secret["data"]["user"], "YWRtaW4=");
    assert!(secret.get("stringData").is_none());
    let retyped = json!({"metadata": {"name": "s"}, "type": "kubernetes.io/tls"});
    let refused = f
        .update(&target(&SECRETS, "s"), &retyped)
        .await
        .unwrap_err();
    assert!(refused.message.contains("type: Invalid value"));
    let tls = f.create(
        &SECRETS,
        json!({"metadata": {"name": "t"}, "type": "kubernetes.io/tls"}),
    );
    assert!(
        tls.await
            .unwrap_err()
            .message
            .contains("data[tls.crt]: Required value")
    );
}

#[tokio::test]
async fn generation_follows_the_spec_and_status_is_isolated() {
    let f = fixture().await;
    let deployment = |replicas: i64| {
        json!({
            "metadata": {"name": "d"},
            "spec": {
                "replicas": replicas,
                "selector": {"matchLabels": {"app": "d"}},
                "template": {
                    "metadata": {"labels": {"app": "d"}},
                    "spec": {"containers": [{"name": "c", "image": "i"}]},
                },
            },
            "status": {"replicas": 5},
        })
    };
    let created = f.create(&DEPLOYMENTS, deployment(1)).await.unwrap();
    assert_eq!(created["metadata"]["generation"], 1);
    assert_eq!(created["status"], json!({}));
    let at = target(&DEPLOYMENTS, "d");

    let mut body = deployment(1);
    body["metadata"]["labels"] = json!({"a": "b"});
    let labelled = f.update(&at, &body).await.unwrap();
    assert_eq!(labelled["metadata"]["generation"], 1);
    assert_eq!(labelled["status"], json!({}));

    body["spec"]["replicas"] = 2.into();
    body["metadata"]["generation"] = 40.into();
    let scaled = f.update(&at, &body).await.unwrap();
    assert_eq!(scaled["metadata"]["generation"], 2);

    let mut status = deployment(7);
    status["status"]["replicas"] = 2.into();
    let reported = f
        .update(&at.clone().subresource("status"), &status)
        .await
        .unwrap();
    assert_eq!(reported["status"]["replicas"], 2);
    assert_eq!(reported["spec"]["replicas"], 2);
    assert_eq!(reported["metadata"]["generation"], 2);
    assert_eq!(f.update(&at, &body).await.unwrap()["status"]["replicas"], 2);

    let no_status = target(&CONFIGMAPS, "x").subresource("status");
    let body = json!({"metadata": {"name": "x"}});
    assert_eq!(f.update(&no_status, &body).await.unwrap_err().code, 404);
}

#[tokio::test]
async fn delete_honours_preconditions_and_finalizers() {
    let f = fixture().await;
    let created = f
        .create(
            &CONFIGMAPS,
            json!({"metadata": {"name": "a", "finalizers": ["example.com/hold"]}}),
        )
        .await
        .unwrap();
    let at = target(&CONFIGMAPS, "a");
    let wrong_uid = DeleteOptions {
        preconditions: Preconditions {
            uid: Some("nope".into()),
            resource_version: None,
        },
        ..DeleteOptions::default()
    };
    let refused = f
        .registry
        .delete(&f.user, &at, &wrong_uid)
        .await
        .unwrap_err();
    assert_eq!(refused.reason, Reason::Conflict);
    let wrong_version = DeleteOptions {
        preconditions: Preconditions {
            uid: None,
            resource_version: Some("1".into()),
        },
        ..DeleteOptions::default()
    };
    assert!(
        f.registry
            .delete(&f.user, &at, &wrong_version)
            .await
            .is_err()
    );

    let dry = DeleteOptions {
        dry_run: true,
        ..DeleteOptions::default()
    };
    assert!(f.registry.delete(&f.user, &at, &dry).await.unwrap().pending);
    assert!(
        f.get(&at).unwrap()["metadata"]
            .get("deletionTimestamp")
            .is_none()
    );

    let held = f
        .registry
        .delete(&f.user, &at, &DeleteOptions::default())
        .await
        .unwrap();
    assert!(held.pending);
    let marked = parse(&held.object);
    assert!(marked["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(marked["metadata"]["deletionGracePeriodSeconds"], 0);
    let again = f
        .registry
        .delete(&f.user, &at, &DeleteOptions::default())
        .await
        .unwrap();
    assert_eq!(again.object, held.object);

    let mut more = marked.clone();
    more["metadata"]["finalizers"] = json!(["example.com/hold", "example.com/more"]);
    assert_eq!(
        f.update(&at, &more).await.unwrap_err().reason,
        Reason::Invalid
    );

    let mut released = marked;
    released["metadata"]["finalizers"] = json!([]);
    let last = f.update(&at, &released).await.unwrap();
    assert_eq!(last["metadata"]["uid"], created["metadata"]["uid"]);
    assert_eq!(f.get(&at).unwrap_err().code, 404);
}

#[tokio::test]
async fn propagation_policy_becomes_a_finalizer() {
    let f = fixture().await;
    f.configmap("a", json!({})).await;
    let foreground = DeleteOptions {
        propagation_policy: Some(PropagationPolicy::Foreground),
        ..DeleteOptions::default()
    };
    let at = target(&CONFIGMAPS, "a");
    let result = f.registry.delete(&f.user, &at, &foreground).await.unwrap();
    assert!(result.pending);
    assert_eq!(
        parse(&result.object)["metadata"]["finalizers"],
        json!(["foregroundDeletion"])
    );
    let background = DeleteOptions {
        propagation_policy: Some(PropagationPolicy::Background),
        ..DeleteOptions::default()
    };
    assert!(
        !f.registry
            .delete(&f.user, &at, &background)
            .await
            .unwrap()
            .pending
    );
}

#[tokio::test]
async fn namespaces_terminate_through_finalize() {
    let f = fixture().await;
    let scope = ResourceScope::all(NAMESPACES.clone());
    let options = WriteOptions::default();
    let created = f
        .registry
        .create(
            &f.user,
            &scope,
            br#"{"metadata":{"name":"team"}}"#,
            &options,
        )
        .await
        .unwrap();
    let namespace = parse(&created.object);
    assert_eq!(namespace["spec"]["finalizers"], json!(["kubernetes"]));
    assert_eq!(namespace["status"]["phase"], "Active");
    assert_eq!(
        namespace["metadata"]["labels"]["kubernetes.io/metadata.name"],
        "team"
    );

    let at = scope.object("team");
    let deleted = f
        .registry
        .delete(&f.user, &at, &DeleteOptions::default())
        .await
        .unwrap();
    assert!(deleted.pending && deleted.returns_object);
    let terminating = parse(&deleted.object);
    assert_eq!(terminating["status"]["phase"], "Terminating");
    assert!(
        terminating["metadata"]
            .get("deletionGracePeriodSeconds")
            .is_none()
    );

    let inside = ResourceScope::namespaced(CONFIGMAPS.clone(), "team");
    let refused = f
        .registry
        .create(&f.user, &inside, br#"{"metadata":{"name":"a"}}"#, &options)
        .await
        .unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.details.unwrap().causes[0].cause_type,
        "NamespaceTerminating"
    );

    let mut finalized = terminating;
    finalized["spec"]["finalizers"] = json!([]);
    let body = finalized.to_string();
    let finalize = at.clone().subresource("finalize");
    f.registry
        .update(&f.user, &finalize, body.as_bytes(), &options)
        .await
        .unwrap();
    // Nothing holds the namespace any longer, so the update that says so removes it.
    assert_eq!(f.registry.get(&at).unwrap_err().code, 404);

    let immortal = f
        .registry
        .delete(&f.user, &scope.object("default"), &DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(immortal.code, 403);
}

#[tokio::test]
async fn a_namespace_that_does_not_fit_the_resource_is_refused() {
    let f = fixture().await;
    f.configmap("a", json!({})).await;
    let nowhere = ResourceScope::all(CONFIGMAPS.clone());
    let (options, delete) = (WriteOptions::default(), DeleteOptions::default());
    let everything = ListOptions::default();
    let revision = f.registry.revision();

    let missing = nowhere.object("a");
    let empty = ResourceScope::namespaced(CONFIGMAPS.clone(), "").object("a");
    let superfluous = target(&NAMESPACES, "default");
    for at in [&missing, &empty, &superfluous] {
        let body = json!({"metadata": {"name": &*at.name, "labels": {"b": "c"}}}).to_string();
        let body = body.as_bytes();
        let finalize = at.clone().subresource("finalize");
        let refusals = [
            f.registry.get(at).err(),
            f.registry.update(&f.user, at, body, &options).await.err(),
            f.registry
                .patch(&f.user, at, MERGE_PATCH, body, None, &options)
                .await
                .err(),
            f.registry
                .patch(&f.user, at, APPLY_PATCH_YAML, body, None, &options)
                .await
                .err(),
            f.registry
                .create_subresource(&f.user, &finalize, body, &options)
                .await
                .err(),
            f.registry.delete(&f.user, at, &delete).await.err(),
            f.registry.delete_unreadable(at, false).await.err(),
        ];
        for (i, refused) in refusals.into_iter().enumerate() {
            assert_eq!(refused, Some(not_served()), "{at:?} {i}");
        }
    }

    let inside = scope(&NAMESPACES);
    let body = json!({"metadata": {"name": "b"}}).to_string();
    let body = body.as_bytes();
    let refusals = [
        f.registry.list(&inside, &everything).err(),
        f.registry.list_served(&inside, &everything).await.err(),
        f.registry.cursor(&inside, &everything).err(),
        f.registry.watch(&inside, &everything).await.err(),
        f.registry
            .create(&f.user, &inside, body, &options)
            .await
            .err(),
        f.registry
            .delete_collection(&f.user, &inside, &everything, &delete)
            .await
            .err(),
    ];
    for (i, refused) in refusals.into_iter().enumerate() {
        assert_eq!(refused, Some(not_served()), "{i}");
    }
    let created = f.registry.create(&f.user, &nowhere, body, &options).await;
    assert_eq!(created.err().map(|status| status.code), Some(400));

    assert_eq!(f.registry.revision(), revision);
    assert!(
        !f.registry
            .list(&nowhere, &everything)
            .unwrap()
            .items
            .is_empty()
    );
}

#[tokio::test]
async fn an_account_that_expects_enforcement_can_go_with_its_namespace() {
    const ENFORCE: &str = "kubernetes.io/enforce-mountable-secrets";
    let f = fixture().await;
    let accounts = GroupVersionResource::from_static("", "v1", "serviceaccounts");
    let all = ResourceScope::all(NAMESPACES.clone());
    let inside = ResourceScope::namespaced(accounts, "team");
    let (team, at) = (all.object("team"), inside.object("a"));
    let create = async |scope: &ResourceScope, body: Value| {
        let (body, options) = (body.to_string(), WriteOptions::default());
        let created = f.registry.create(&f.user, scope, body.as_bytes(), &options);
        parse(&created.await.unwrap().object)
    };
    create(&all, json!({"metadata": {"name": "team"}})).await;
    let hold = json!(["example.com/hold", "example.com/more"]);
    let held = json!({"metadata": {"name": "a", "finalizers": hold}});
    let mut account = create(&inside, held).await;

    // No write through the API stores the annotation.
    account["metadata"]["annotations"] = json!({ENFORCE: "true"});
    let stored = encode(&account).unwrap();
    let put = Op::Put {
        key: f.registry.resource(&at.gvr).unwrap().key(Some("team"), "a"),
        value: stored.bytes.clone(),
        revision_at: Some(stored.rv_offset),
        expect: Expect::Any,
        ttl: None,
    };
    f.registry.commit(vec![put]).await.unwrap();

    let mut released = f.get(&at).unwrap();
    released["metadata"]["finalizers"] = json!(["example.com/hold"]);
    let refused = f.update(&at, &released).await.unwrap_err();
    assert_eq!(refused.reason, Reason::Invalid);

    let options = DeleteOptions::default();
    let deleted = f.registry.delete(&f.user, &team, &options).await.unwrap();
    let mut namespace = parse(&deleted.object);
    f.registry
        .delete_collection(&f.user, &inside, &ListOptions::default(), &options)
        .await
        .unwrap();
    let mut going = f.get(&at).unwrap();
    assert!(going["metadata"]["deletionTimestamp"].is_string());

    let mut changed = going.clone();
    changed["metadata"]["annotations"][ENFORCE] = "false".into();
    let refused = f.update(&at, &changed).await.unwrap_err();
    assert_eq!(refused.reason, Reason::Invalid);

    going["metadata"]["finalizers"] = json!(["example.com/hold"]);
    f.update(&at, &going).await.unwrap();
    let release = br#"{"metadata":{"finalizers":null}}"#;
    let write = WriteOptions::default();
    f.registry
        .patch(&f.user, &at, MERGE_PATCH, release, None, &write)
        .await
        .unwrap();
    assert_eq!(f.get(&at).unwrap_err().code, 404);

    namespace["spec"]["finalizers"] = json!([]);
    let finalize = team.clone().subresource("finalize");
    f.update(&finalize, &namespace).await.unwrap();
    assert_eq!(f.get(&team).unwrap_err().code, 404);
}

#[tokio::test]
async fn a_deleted_account_is_not_given_the_annotation() {
    let f = fixture().await;
    let accounts = GroupVersionResource::from_static("", "v1", "serviceaccounts");
    let held = json!({"metadata": {"name": "a", "finalizers": ["example.com/hold"]}});
    f.create(&accounts, held).await.unwrap();
    let at = target(&accounts, "a");
    let options = DeleteOptions::default();
    f.registry.delete(&f.user, &at, &options).await.unwrap();
    let mut account = f.get(&at).unwrap();
    account["metadata"]["annotations"] = json!({"kubernetes.io/enforce-mountable-secrets": "true"});
    let refused = f.update(&at, &account).await.unwrap_err();
    assert_eq!(refused.reason, Reason::Invalid);
}

#[tokio::test]
async fn only_an_apply_of_what_is_missing_asks_for_the_right_to_create() {
    let f = fixture().await;
    let user = UserInfo {
        name: "jane".to_owned(),
        ..UserInfo::default()
    };
    let options = WriteOptions {
        field_manager: Some("test".to_owned()),
        ..WriteOptions::default()
    };
    let events = GroupVersionResource::from_static("events.k8s.io", "v1", "events");
    for (gvr, api_version, kind) in [
        (&CONFIGMAPS, "v1", "ConfigMap"),
        (&events, "events.k8s.io/v1", "Event"),
    ] {
        let at = target(gvr, "missing");
        let body = json!({
            "apiVersion": api_version,
            "kind": kind,
            "metadata": {"name": "missing"},
        })
        .to_string();
        let answer = async |content_type: &str, body: &str| {
            let body = body.as_bytes();
            let patch = f
                .registry
                .patch(&user, &at, content_type, body, None, &options);
            patch.await.unwrap_err()
        };
        for content_type in [MERGE_PATCH, STRATEGIC_MERGE_PATCH] {
            assert_eq!(answer(content_type, &body).await.code, 404, "{kind}");
        }
        assert_eq!(answer(JSON_PATCH, "[]").await.code, 404, "{kind}");
        let refused = answer(APPLY_PATCH_YAML, &body).await;
        assert_eq!(refused.code, 403, "{kind}");
        let group = &gvr.group;
        let expected = format!(
            "cannot create resource \"{}\" in API group \"{group}\"",
            gvr.resource
        );
        assert!(refused.message.contains(&expected), "{}", refused.message);
        assert_eq!(f.get(&at).unwrap_err().code, 404);
    }
}

#[tokio::test]
async fn a_write_that_changes_nothing_replaces_a_stale_envelope_once() {
    use crate::encryption::Rules;
    use v8s_crypto::alg::Aead;
    use v8s_crypto::seal::{Keyring, SealingKey};

    let key = |id, fill| SealingKey::new(id, Aead::XChaCha20Poly1305, &[fill; 32]).unwrap();
    let sealer = |ring| std::sync::Arc::new(Rules::builtin(std::sync::Arc::new(ring)));
    let f = fixture_with(Config {
        sealer: Some(sealer(Keyring::new(key("a", 1)))),
        ..Config::default()
    })
    .await;
    let body = json!({"metadata": {"name": "s"}, "stringData": {"k": "v"}});
    f.create(&SECRETS, body).await.unwrap();
    let at = target(&SECRETS, "s");
    let version = |object: &Value| object["metadata"]["resourceVersion"].clone();
    let created = f.get(&at).unwrap();
    let same = f.update(&at, &created).await.unwrap();
    assert_eq!(version(&same), version(&created));

    let rotated = Keyring::new(key("b", 2)).with_retired(key("a", 1)).unwrap();
    let store = &f.registry.inner.store;
    store.use_sealer(sealer(rotated)).await.unwrap();
    assert!(store.is_stale(b"/core/secrets/default/s"));
    let written = f.update(&at, &created).await.unwrap();
    assert_ne!(version(&written), version(&created));
    let again = f.update(&at, &written).await.unwrap();
    assert_eq!(version(&again), version(&written));
    assert!(!store.is_stale(b"/core/secrets/default/s"));
}

#[tokio::test]
async fn dry_run_persists_nothing() {
    let f = fixture().await;
    let dry = WriteOptions {
        dry_run: true,
        ..WriteOptions::default()
    };
    let before = f.registry.revision();
    let written = f
        .registry
        .create(
            &f.user,
            &scope(&CONFIGMAPS),
            br#"{"metadata":{"name":"a"}}"#,
            &dry,
        )
        .await
        .unwrap();
    let object = parse(&written.object);
    assert!(object["metadata"]["uid"].is_string());
    assert!(object["metadata"].get("resourceVersion").is_none());
    assert_eq!(f.registry.revision(), before);
    assert_eq!(f.get(&target(&CONFIGMAPS, "a")).unwrap_err().code, 404);

    f.configmap("b", json!({})).await;
    let at = target(&CONFIGMAPS, "b");
    let body = br#"{"metadata":{"name":"b"},"data":{"k":"changed"}}"#;
    let updated = f.registry.update(&f.user, &at, body, &dry).await.unwrap();
    assert_eq!(parse(&updated.object)["data"]["k"], "changed");
    assert_eq!(f.get(&at).unwrap()["data"]["k"], "v");
}

#[tokio::test]
async fn list_selects_by_labels_and_fields() {
    let f = fixture().await;
    f.configmap("a", json!({"tier": "web"})).await;
    f.configmap("b", json!({"tier": "db"})).await;
    f.configmap("c", json!({"tier": "web"})).await;
    let with = |label: Option<&str>, field: Option<&str>| ListOptions {
        label_selector: label.map(str::to_owned),
        field_selector: field.map(str::to_owned),
        ..ListOptions::default()
    };
    assert_eq!(f.names(&with(Some("tier=web"), None)), ["a", "c"]);
    assert_eq!(f.names(&with(Some("tier in (db)"), None)), ["b"]);
    assert_eq!(f.names(&with(None, Some("metadata.name=b"))), ["b"]);
    assert_eq!(
        f.names(&with(Some("tier=web"), Some("metadata.name!=a"))),
        ["c"]
    );
    assert_eq!(
        f.names(&with(Some("tier=web"), Some("metadata.name=b"))),
        [""; 0]
    );

    let unknown = f
        .registry
        .list(&scope(&CONFIGMAPS), &with(None, Some("data.k=v")));
    assert_eq!(
        unknown.unwrap_err().message,
        "field label not supported: data.k"
    );
    let bad = f
        .registry
        .list(&scope(&CONFIGMAPS), &with(Some("a in"), None));
    assert_eq!(bad.unwrap_err().code, 400);

    f.create(
        &SECRETS,
        json!({"metadata": {"name": "s"}, "type": "example.com/t"}),
    )
    .await
    .unwrap();
    f.create(&SECRETS, json!({"metadata": {"name": "o"}}))
        .await
        .unwrap();
    let typed = f
        .registry
        .list(&scope(&SECRETS), &with(None, Some("type=example.com/t")))
        .unwrap();
    assert_eq!(typed.items.len(), 1);

    let everywhere = f
        .registry
        .list(&ResourceScope::all(CONFIGMAPS.clone()), &with(None, None))
        .unwrap();
    // Beside those of the test, the ones every cluster starts with.
    let ours = everywhere
        .items
        .iter()
        .filter(|item| parse(item)["metadata"]["namespace"] != "kube-system");
    assert_eq!(ours.count(), 3);
}

#[tokio::test]
async fn a_long_list_is_read_in_pages_at_one_revision() {
    let config = Config {
        max_snapshots: 2,
        ring_max_events: 2,
        ..Config::default()
    };
    let f = fixture_with(config).await;
    for i in 0..600 {
        f.configmap(&format!("cm-{i:03}"), json!({})).await;
    }
    let scope = scope(&CONFIGMAPS);
    let mut cursor = f.registry.cursor(&scope, &ListOptions::default()).unwrap();
    let first = cursor.next_page().await.unwrap().unwrap();
    assert_eq!((first.len(), cursor.is_done()), (512, false));
    assert!(cursor.continue_token().is_none() && cursor.remaining().is_none());
    let revision = cursor.revision();

    // What is written meanwhile is not in the list.
    f.configmap("cm-600", json!({})).await;
    let second = cursor.next_page().await.unwrap().unwrap();
    assert_eq!((second.len(), cursor.is_done()), (88, true));
    assert_eq!(cursor.revision(), revision);
    assert!(cursor.next_page().await.unwrap().is_none());
    assert_eq!(parse(&second[87])["metadata"]["name"], "cm-599");

    // Read again from its start, it is the same list.
    cursor.rewind();
    assert_eq!(cursor.next_page().await.unwrap().unwrap(), first);

    // A list that stops at its limit says where it goes on once it has been read.
    let limited = ListOptions {
        limit: Some(550),
        ..ListOptions::default()
    };
    let mut limited = f.registry.cursor(&scope, &limited).unwrap();
    assert_eq!(limited.next_page().await.unwrap().unwrap().len(), 512);
    assert!(!limited.is_done() && limited.continue_token().is_none());
    assert_eq!(limited.next_page().await.unwrap().unwrap().len(), 38);
    assert!(limited.is_done() && limited.continue_token().is_some());
    assert_eq!(limited.remaining(), Some(51));

    // The store pins two past revisions and its ring reaches two changes back. Two
    // more lists at later revisions take the pins, and the first list fails as an
    // expired continue token does.
    cursor.rewind();
    for name in ["cm-601", "cm-602"] {
        f.configmap(name, json!({})).await;
        let page = ListOptions {
            limit: Some(1),
            ..ListOptions::default()
        };
        f.registry.list(&scope, &page).unwrap();
    }
    let expired = cursor.next_page().await.unwrap_err();
    assert_eq!((expired.code, expired.reason), (410, Reason::Expired));
    assert!(
        expired.message.starts_with("too old resource version: "),
        "{}",
        expired.message
    );
}

#[tokio::test]
async fn what_remains_is_counted_at_the_revision_of_the_list() {
    let f = fixture().await;
    for i in 0..7 {
        f.configmap(&format!("cm-{i}"), json!({})).await;
    }
    let scope = scope(&CONFIGMAPS);
    let page = |token: Option<String>| ListOptions {
        limit: Some(2),
        continue_token: token,
        ..ListOptions::default()
    };
    let first = f.registry.list(&scope, &page(None)).unwrap();
    assert_eq!(first.remaining, Some(5));

    // One more, and then two fewer, than the list has.
    f.configmap("cm-7", json!({})).await;
    let second = page(first.continue_token);
    assert_eq!(f.registry.list(&scope, &second).unwrap().remaining, Some(3));
    for name in ["cm-4", "cm-5", "cm-6"] {
        let at = target(&CONFIGMAPS, name);
        f.registry
            .delete(&f.user, &at, &DeleteOptions::default())
            .await
            .unwrap();
    }
    let mut cursor = f.registry.cursor(&scope, &second).unwrap();
    assert_eq!(cursor.next_page().await.unwrap().unwrap().len(), 2);
    assert_eq!(cursor.remaining(), Some(3));
    cursor.rewind();
    assert_eq!(cursor.remaining(), None);
    cursor.next_page().await.unwrap();
    assert_eq!(cursor.remaining(), Some(3));
    let third = page(cursor.continue_token());
    assert_eq!(f.registry.list(&scope, &third).unwrap().remaining, Some(1));

    let now = f.registry.list(&scope, &page(None)).unwrap();
    assert_eq!(now.remaining, Some(3));
}

#[tokio::test]
async fn list_pages_are_consistent_and_expire() {
    let config = Config {
        snapshot_ttl: Duration::from_millis(50),
        ..Config::default()
    };
    let f = fixture_with(config).await;
    for i in 0..5 {
        f.configmap(&format!("cm-{i}"), json!({"odd": (i % 2).to_string()}))
            .await;
    }
    let page = |limit, token: Option<String>| ListOptions {
        limit: Some(limit),
        continue_token: token,
        ..ListOptions::default()
    };
    let scope = scope(&CONFIGMAPS);
    let first = f.registry.list(&scope, &page(2, None)).unwrap();
    assert_eq!((first.items.len(), first.remaining), (2, Some(3)));
    f.configmap("cm-9", json!({})).await;
    let second = f
        .registry
        .list(&scope, &page(2, first.continue_token.clone()))
        .unwrap();
    assert_eq!(second.revision, first.revision);
    assert_eq!(second.remaining, Some(1));
    let third = f
        .registry
        .list(&scope, &page(2, second.continue_token.clone()))
        .unwrap();
    assert_eq!(third.items.len(), 1);
    assert!(third.continue_token.is_none() && third.remaining.is_none());

    let filtered = ListOptions {
        label_selector: Some("odd=0".into()),
        ..page(2, None)
    };
    let even = f.registry.list(&scope, &filtered).unwrap();
    assert_eq!(even.items.len(), 2);
    assert!(even.continue_token.is_some() && even.remaining.is_none());

    tokio::time::sleep(Duration::from_millis(80)).await;
    f.configmap("cm-a", json!({})).await;
    let token = second.continue_token.unwrap();
    let expired = f
        .registry
        .list(&scope, &page(2, Some(token.clone())))
        .unwrap_err();
    assert_eq!((expired.code, expired.reason), (410, Reason::Expired));
    let fresh = inconsistent_continue(&token).unwrap();
    let rest = f.registry.list(&scope, &page(10, Some(fresh))).unwrap();
    assert_eq!(rest.items.len(), 3);
    assert!(rest.revision > first.revision);

    assert_eq!(
        f.registry
            .list(&scope, &page(2, Some("!!".into())))
            .unwrap_err()
            .code,
        400
    );
}

#[tokio::test]
async fn list_resource_version_rules() {
    // A store that keeps little of its past: revision 1 is long gone.
    let config = Config {
        ring_max_events: 2,
        ..Config::default()
    };
    let f = fixture_with(config).await;
    f.configmap("a", json!({})).await;
    let current = f.registry.revision();
    let scope = scope(&CONFIGMAPS);
    let at = |version: &str, version_match: Option<&str>| ListOptions {
        resource_version: Some(version.to_owned()),
        resource_version_match: version_match.map(str::to_owned),
        ..ListOptions::default()
    };
    assert_eq!(
        f.registry.list(&scope, &at("0", None)).unwrap().revision,
        current
    );
    assert_eq!(
        f.registry.list(&scope, &at("1", None)).unwrap().revision,
        current
    );
    assert_eq!(
        f.registry
            .list(&scope, &at("1", Some("NotOlderThan")))
            .unwrap()
            .revision,
        current
    );
    let exact = f
        .registry
        .list(&scope, &at(&current.to_string(), Some("Exact")))
        .unwrap();
    assert_eq!(exact.revision, current);
    let old = f
        .registry
        .list(&scope, &at("1", Some("Exact")))
        .unwrap_err();
    assert_eq!(old.code, 410);
    let future = f.registry.list(&scope, &at("999999", None)).unwrap_err();
    assert_eq!((future.code, future.reason), (504, Reason::Timeout));
    assert_eq!(
        future.details.unwrap().causes[0].cause_type,
        "ResourceVersionTooLarge"
    );

    for bad in [
        at("0", Some("Exact")),
        at("", Some("Exact")),
        at("1", Some("Sometimes")),
    ] {
        assert_eq!(f.registry.list(&scope, &bad).unwrap_err().code, 422);
    }
    let not_for_list = ListOptions {
        send_initial_events: Some(true),
        ..ListOptions::default()
    };
    assert_eq!(
        f.registry.list(&scope, &not_for_list).unwrap_err().code,
        422
    );
    assert_eq!(
        f.registry.list(&scope, &at("abc", None)).unwrap_err().code,
        400
    );
}

#[tokio::test]
async fn watch_replays_state_then_follows_changes_in_order() {
    let f = fixture().await;
    let a = f.configmap("a", json!({})).await;
    let scope = scope(&CONFIGMAPS);
    let mut from_now = f
        .registry
        .watch(&scope, &ListOptions::default())
        .await
        .unwrap();
    assert_eq!(next(&mut from_now).await, ("ADDED", "a".into()));

    let resume = ListOptions {
        resource_version: Some(
            a["metadata"]["resourceVersion"]
                .as_str()
                .unwrap()
                .to_owned(),
        ),
        ..ListOptions::default()
    };
    let mut resumed = f.registry.watch(&scope, &resume).await.unwrap();

    f.configmap("b", json!({})).await;
    let at = target(&CONFIGMAPS, "b");
    f.update(&at, &json!({"metadata": {"name": "b"}, "data": {"k": "2"}}))
        .await
        .unwrap();
    let deleted = f
        .registry
        .delete(&f.user, &at, &DeleteOptions::default())
        .await
        .unwrap();
    for watch in [&mut from_now, &mut resumed] {
        assert_eq!(next(watch).await, ("ADDED", "b".into()));
        assert_eq!(next(watch).await, ("MODIFIED", "b".into()));
        let last = tokio::time::timeout(Duration::from_secs(5), watch.next()).await;
        assert_eq!(
            last.unwrap(),
            Some(WatchEvent::Deleted(deleted.object.clone()))
        );
    }
    let revision = parse(&deleted.object)["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse::<u64>();
    assert_eq!(revision.unwrap(), f.registry.revision());
}

#[tokio::test]
async fn watch_selector_turns_changes_into_transitions() {
    let f = fixture().await;
    let scope = scope(&CONFIGMAPS);
    let options = ListOptions {
        label_selector: Some("watch=yes".into()),
        resource_version: Some(f.registry.revision().to_string()),
        ..ListOptions::default()
    };
    let mut watch = f.registry.watch(&scope, &options).await.unwrap();
    let at = target(&CONFIGMAPS, "a");
    let label = |value: &str, data: &str| json!({"metadata": {"name": "a", "labels": {"watch": value}}, "data": {"k": data}});
    f.configmap("a", json!({"watch": "no"})).await;
    f.update(&at, &label("yes", "1")).await.unwrap();
    f.update(&at, &label("yes", "2")).await.unwrap();
    let left = f.update(&at, &label("no", "3")).await.unwrap();
    f.update(&at, &label("no", "4")).await.unwrap();
    f.update(&at, &label("yes", "5")).await.unwrap();
    f.registry
        .delete(&f.user, &at, &DeleteOptions::default())
        .await
        .unwrap();

    assert_eq!(next(&mut watch).await.0, "ADDED");
    assert_eq!(next(&mut watch).await.0, "MODIFIED");
    let Some(WatchEvent::Deleted(bytes)) = watch.next().await else {
        panic!("expected the object to leave the selection");
    };
    let seen = parse(&bytes);
    assert_eq!(seen["data"]["k"], "2");
    assert_eq!(
        seen["metadata"]["resourceVersion"],
        left["metadata"]["resourceVersion"]
    );
    assert_eq!(next(&mut watch).await.0, "ADDED");
    assert_eq!(next(&mut watch).await.0, "DELETED");
}

#[tokio::test]
async fn watch_list_ends_initial_events_with_a_bookmark() {
    let f = fixture().await;
    f.configmap("a", json!({})).await;
    let scope = scope(&CONFIGMAPS);
    let options = ListOptions {
        send_initial_events: Some(true),
        resource_version_match: Some("NotOlderThan".into()),
        resource_version: Some("0".into()),
        allow_watch_bookmarks: true,
        ..ListOptions::default()
    };
    let mut watch = f.registry.watch(&scope, &options).await.unwrap();
    assert_eq!(next(&mut watch).await, ("ADDED", "a".into()));
    let bookmark = watch.next().await.unwrap();
    let expected = WatchEvent::Bookmark {
        revision: f.registry.revision(),
        initial_events_end: true,
    };
    assert_eq!(bookmark, expected);
    f.configmap("b", json!({})).await;
    assert_eq!(next(&mut watch).await, ("ADDED", "b".into()));

    let without_match = ListOptions {
        resource_version_match: None,
        ..options.clone()
    };
    assert_eq!(
        f.registry
            .watch(&scope, &without_match)
            .await
            .err()
            .unwrap()
            .code,
        422
    );
    let match_alone = ListOptions {
        send_initial_events: None,
        ..options
    };
    assert_eq!(
        f.registry
            .watch(&scope, &match_alone)
            .await
            .err()
            .unwrap()
            .code,
        422
    );
}

#[tokio::test]
async fn a_watch_list_needs_no_revision_and_can_leave_out_what_exists() {
    let f = fixture().await;
    f.configmap("a", json!({})).await;
    let scope = scope(&CONFIGMAPS);
    let options = |send, version: Option<&str>| ListOptions {
        send_initial_events: Some(send),
        resource_version_match: Some("NotOlderThan".into()),
        resource_version: version.map(Into::into),
        allow_watch_bookmarks: true,
        ..ListOptions::default()
    };
    for version in [None, Some(""), Some("0"), Some("1")] {
        let mut watch = f
            .registry
            .watch(&scope, &options(true, version))
            .await
            .unwrap();
        assert_eq!(next(&mut watch).await, ("ADDED", "a".into()), "{version:?}");
        assert_eq!(next(&mut watch).await.0, "BOOKMARK", "{version:?}");
    }
    let mut from_now = Vec::new();
    for version in [None, Some("0")] {
        let options = options(false, version);
        from_now.push(f.registry.watch(&scope, &options).await.unwrap());
    }
    f.configmap("b", json!({})).await;
    for watch in &mut from_now {
        assert_eq!(next(watch).await, ("ADDED", "b".into()));
    }
    let ahead = f
        .registry
        .watch(&scope, &options(true, Some("99999")))
        .await
        .err()
        .unwrap();
    assert_eq!(ahead.code, 504);
    assert_eq!(
        ahead.details.unwrap().causes[0].cause_type,
        "ResourceVersionTooLarge"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_watch_gets_bookmarks_when_asked() {
    let f = fixture().await;
    let options = ListOptions {
        allow_watch_bookmarks: true,
        resource_version: Some(f.registry.revision().to_string()),
        ..ListOptions::default()
    };
    let mut watch = f
        .registry
        .watch(&scope(&CONFIGMAPS), &options)
        .await
        .unwrap();
    let event = watch.next().await.unwrap();
    let expected = WatchEvent::Bookmark {
        revision: f.registry.revision(),
        initial_events_end: false,
    };
    assert_eq!(event, expected);
}

#[tokio::test]
async fn watch_from_a_forgotten_revision_reports_expiry_as_an_event() {
    let config = Config {
        ring_max_events: 2,
        ..Config::default()
    };
    let f = fixture_with(config).await;
    for name in ["a", "b", "c", "d"] {
        f.configmap(name, json!({})).await;
    }
    let options = ListOptions {
        resource_version: Some("1".into()),
        ..ListOptions::default()
    };
    let mut watch = f
        .registry
        .watch(&scope(&CONFIGMAPS), &options)
        .await
        .unwrap();
    let Some(WatchEvent::Error(status)) = watch.next().await else {
        panic!("expected an error event");
    };
    assert_eq!((status.code, status.reason), (410, Reason::Expired));
    assert!(status.message.starts_with("too old resource version: 1 ("));
    assert!(watch.next().await.is_none());

    let future = ListOptions {
        resource_version: Some("99999".into()),
        ..ListOptions::default()
    };
    assert_eq!(
        f.registry
            .watch(&scope(&CONFIGMAPS), &future)
            .await
            .err()
            .unwrap()
            .code,
        504
    );
}

const SHARES: [&str; 2] = [
    "shardRange(object.metadata.uid, '0x0000000000000000', '0x8000000000000000')",
    "shardRange(object.metadata.uid, '0x8000000000000000', '0x10000000000000000')",
];

fn share(index: usize) -> ListOptions {
    ListOptions {
        shard_selector: Some(SHARES[index].into()),
        ..ListOptions::default()
    }
}

#[tokio::test]
async fn shares_of_a_collection_are_listed_watched_and_deleted_apart() {
    let f = fixture().await;
    let scope = scope(&CONFIGMAPS);
    let mut watches = Vec::new();
    for index in [0, 1] {
        watches.push(f.registry.watch(&scope, &share(index)).await.unwrap());
    }
    for index in 0..40 {
        f.configmap(&format!("cm-{index:02}"), json!({})).await;
    }
    let [lower, upper] = [0, 1].map(|index| f.names(&share(index)));
    assert!(!lower.is_empty() && !upper.is_empty());
    let mut together = [lower.clone(), upper.clone()].concat();
    together.sort();
    assert_eq!(together, f.names(&ListOptions::default()));
    for (watch, names) in watches.iter_mut().zip([&lower, &upper]) {
        for name in names {
            assert_eq!(next(watch).await, ("ADDED", name.clone()));
        }
    }
    let limited = ListOptions {
        limit: Some(1),
        ..share(0)
    };
    let page = f.registry.list(&scope, &limited).unwrap();
    assert_eq!((page.items.len(), page.remaining), (1, None));

    let deleted = f
        .registry
        .delete_collection(&f.user, &scope, &share(0), &DeleteOptions::default())
        .await
        .unwrap();
    assert_eq!(deleted.len(), lower.len());
    assert_eq!(f.names(&ListOptions::default()), upper);

    let broken = ListOptions {
        shard_selector: Some("shardRange(object.metadata.name, '0x0', '0x1')".into()),
        ..ListOptions::default()
    };
    assert_eq!(f.registry.list(&scope, &broken).unwrap_err().code, 400);
    assert_eq!(
        f.registry.watch(&scope, &broken).await.err().unwrap().code,
        400
    );
}

#[tokio::test]
async fn delete_collection_removes_the_selection() {
    let f = fixture().await;
    f.configmap("a", json!({"batch": "1"})).await;
    f.configmap("b", json!({"batch": "1"})).await;
    f.configmap("c", json!({"batch": "2"})).await;
    let selection = ListOptions {
        label_selector: Some("batch=1".into()),
        ..ListOptions::default()
    };
    let deleted = f
        .registry
        .delete_collection(
            &f.user,
            &scope(&CONFIGMAPS),
            &selection,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.len(), 2);
    assert_eq!(f.names(&ListOptions::default()), ["c"]);
}

#[tokio::test]
async fn patches_and_applies_record_who_manages_what() {
    let f = fixture().await;
    f.configmap("a", json!({})).await;
    let at = target(&CONFIGMAPS, "a");
    let options = WriteOptions {
        field_manager: Some("patcher".to_owned()),
        ..WriteOptions::default()
    };
    let merge = br#"{"data":{"added":"yes"}}"#;
    let written = f
        .registry
        .patch(&f.user, &at, MERGE_PATCH, merge, None, &options)
        .await
        .unwrap();
    let object = parse(&written.object);
    assert!(!written.created);
    assert_eq!(object["data"], json!({"k": "v", "added": "yes"}));
    let managers = object["metadata"]["managedFields"].as_array().unwrap();
    let patcher = managers.iter().find(|m| m["manager"] == "patcher").unwrap();
    assert_eq!(patcher["operation"], "Update");
    assert_eq!(patcher["fieldsV1"]["f:data"]["f:added"], json!({}));

    let strategic = br#"{"data":{"k":null}}"#;
    let written = f
        .registry
        .patch(
            &f.user,
            &at,
            STRATEGIC_MERGE_PATCH,
            strategic,
            None,
            &options,
        )
        .await
        .unwrap();
    assert_eq!(parse(&written.object)["data"], json!({"added": "yes"}));

    let applier = WriteOptions {
        field_manager: Some("applier".to_owned()),
        ..WriteOptions::default()
    };
    let body = b"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  added: mine\n";
    let conflict = f
        .registry
        .patch(&f.user, &at, APPLY_PATCH_YAML, body, None, &applier)
        .await
        .unwrap_err();
    assert_eq!(conflict.code, 409);
    let forced = f
        .registry
        .patch(&f.user, &at, APPLY_PATCH_YAML, body, Some(true), &applier)
        .await
        .unwrap();
    let object = parse(&forced.object);
    assert_eq!(object["data"]["added"], "mine");
    let managers = object["metadata"]["managedFields"].as_array().unwrap();
    assert!(
        managers
            .iter()
            .any(|m| m["manager"] == "applier" && m["operation"] == "Apply")
    );

    let fresh = target(&CONFIGMAPS, "applied");
    let body =
        br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"applied"},"data":{"x":"1"}}"#;
    let created = f
        .registry
        .patch(&f.user, &fresh, APPLY_PATCH_YAML, body, None, &applier)
        .await
        .unwrap();
    assert!(created.created);
    assert!(parse(&created.object)["metadata"]["uid"].is_string());
    let missing = target(&CONFIGMAPS, "missing");
    let absent = f
        .registry
        .patch(&f.user, &missing, MERGE_PATCH, merge, None, &options)
        .await
        .unwrap_err();
    assert_eq!(absent.code, 404);
    let unnamed = f
        .registry
        .patch(
            &f.user,
            &at,
            APPLY_PATCH_YAML,
            body,
            None,
            &WriteOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(unnamed.code, 422);
}

#[tokio::test]
async fn a_restart_keeps_who_holds_a_lease_and_forgets_the_nodes() {
    let lease = |name: &str, holder: &str, renewed: &str| {
        json!({
            "metadata": {"name": name},
            "spec": {
                "holderIdentity": holder,
                "leaseDurationSeconds": 15,
                "acquireTime": "2026-01-01T00:00:00.000000Z",
                "renewTime": renewed,
            },
        })
    };
    let disk = Memory::new();
    let before = fixture_on(disk.clone(), Config::default()).await;
    let app = target(&LEASES, "app");
    let mut held = before
        .create(&LEASES, lease("app", "a", "2026-01-01T00:00:00.000000Z"))
        .await
        .unwrap();
    for second in 1..=3 {
        held["spec"]["renewTime"] = json!(format!("2026-01-01T00:00:0{second}.000000Z"));
        held = before.update(&app, &held).await.unwrap();
    }
    let nodes = ResourceScope::namespaced(LEASES.clone(), "kube-node-lease");
    let node = lease("n1", "n1", "2026-01-01T00:00:00.000000Z").to_string();
    let options = WriteOptions::default();
    before
        .registry
        .create(&before.user, &nodes, node.as_bytes(), &options)
        .await
        .unwrap();
    let newest = before.registry.revision();

    // The first server is not told to stop.
    let after = fixture_on(disk, Config::default()).await;
    assert!(after.registry.revision() > newest);
    assert_eq!(after.get(&app).unwrap(), held);
    assert_eq!(after.get(&nodes.object("n1")).unwrap_err().code, 404);

    // Nobody takes the lease for a missing one, and its holder renews it as if nothing was.
    let taken = after
        .create(&LEASES, lease("app", "b", "2026-01-01T00:00:04.000000Z"))
        .await
        .unwrap_err();
    assert_eq!(taken.reason, Reason::AlreadyExists);
    held["spec"]["renewTime"] = json!("2026-01-01T00:00:05.000000Z");
    let renewed = after.update(&app, &held).await.unwrap();
    assert_eq!(renewed["spec"], held["spec"]);
    let stale = after.update(&app, &held).await.unwrap_err();
    assert_eq!(stale.reason, Reason::Conflict);
}

#[tokio::test]
async fn events_are_volatile_leases_bounded_and_secrets_sealed() {
    let f = fixture().await;
    let catalog = f.registry.catalog();
    let class = |gvr: GroupVersionResource| catalog.get(&gvr).unwrap().strategy.storage_class();
    assert_eq!(
        class(GroupVersionResource::from_static("", "v1", "events")),
        StorageClass::Volatile(Limit::Shared(32 << 20))
    );
    assert_eq!(
        class(GroupVersionResource::from_static(
            "events.k8s.io",
            "v1",
            "events"
        )),
        StorageClass::Volatile(Limit::Shared(32 << 20))
    );
    assert_eq!(
        class(LEASES.clone()),
        StorageClass::Bounded(Limit::Group(4 << 20))
    );
    let config = Registry::store_config(Config::default());
    let kept = |key: &str| {
        let class = Volatile::of(&config.volatile, key.as_bytes()).unwrap();
        (class.limit, class.on_disk)
    };
    let node = "/coordination.k8s.io/leases/kube-node-lease/n";
    assert_eq!(kept(node), (Limit::None, false));
    let other = "/coordination.k8s.io/leases/kube-node-lease-2/n";
    assert_eq!(kept(other), (Limit::Group(4 << 20), true));
    assert_eq!(kept("/core/events/a/n"), (Limit::Shared(32 << 20), false));
    assert_eq!(class(SECRETS.clone()), StorageClass::Sealed);
    assert_eq!(class(CONFIGMAPS.clone()), StorageClass::Durable);
    assert!(
        catalog
            .get(&GroupVersionResource::from_static("", "v2", "configmaps"))
            .is_none()
    );
    assert!(
        catalog
            .get(&GroupVersionResource::from_static(
                "certificates.k8s.io",
                "v1beta1",
                "clustertrustbundles"
            ))
            .is_none()
    );

    let event = f
        .create(
            &EVENTS,
            json!({"metadata": {"name": "e"}, "involvedObject": {"namespace": "default"}}),
        )
        .await
        .unwrap();
    assert!(event["metadata"]["resourceVersion"].is_string());
}

#[tokio::test]
async fn bootstrap_completes_the_default_policy_but_respects_opt_outs() {
    let f = fixture().await;
    let roles =
        GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "clusterroles");
    let at = |name: &str| ResourceScope::all(roles.clone()).object(name);
    let options = WriteOptions::default();
    let strip = |name: &'static str, opt_out: bool| {
        let f = &f;
        let options = &options;
        async move {
            let mut role = parse(&f.registry.get(&at(name)).unwrap());
            let rules = role["rules"].as_array().unwrap().len();
            assert!(rules > 1, "{name}");
            role["rules"].as_array_mut().unwrap().truncate(1);
            role["rules"].as_array_mut().unwrap().push(json!({
                "apiGroups": ["example.com"], "resources": ["widgets"], "verbs": ["get"],
            }));
            if opt_out {
                role["metadata"]["annotations"]["rbac.authorization.kubernetes.io/autoupdate"] =
                    "false".into();
            }
            let body = serde_json::to_vec(&role).unwrap();
            f.registry
                .update(&f.user, &at(name), &body, options)
                .await
                .unwrap();
            rules
        }
    };
    let completed = strip("system:node", false).await;
    strip("system:kube-scheduler", true).await;
    f.registry.bootstrap().await.unwrap();
    let rules = |name: &str| {
        parse(&f.registry.get(&at(name)).unwrap())["rules"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(rules("system:node"), completed + 1);
    assert_eq!(rules("system:kube-scheduler"), 2);
    let revision = f.registry.revision();
    f.registry.bootstrap().await.unwrap();
    assert_eq!(f.registry.revision(), revision);
}

#[tokio::test]
async fn bootstrap_makes_its_own_policy_objects_exact_and_removes_the_retired() {
    let f = fixture().await;
    let rbac = |resource: &'static str| {
        GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", resource)
    };
    let cluster = |resource: &'static str| ResourceScope::all(rbac(resource));
    let system = |resource: &'static str| ResourceScope::namespaced(rbac(resource), "kube-system");
    let options = WriteOptions::default();
    let create = |scope: ResourceScope, body: Value| {
        let f = &f;
        let options = &options;
        async move {
            let body = serde_json::to_vec(&body).unwrap();
            f.registry
                .create(&f.user, &scope, &body, options)
                .await
                .unwrap();
        }
    };
    let nodes = json!({
        "apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "system:nodes",
    });
    let binding = |name: &str, role: &str| {
        json!({
            "metadata": {"name": name},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role,
            },
            "subjects": [nodes.clone()],
        })
    };
    let labelled = |name: &str| {
        json!({
            "metadata": {
                "name": name,
                "labels": {"kubernetes.io/bootstrapping": "rbac-defaults"},
            },
            "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
        })
    };

    // What a cluster installed from an earlier policy still holds.
    create(
        cluster("clusterroles"),
        json!({
            "metadata": {"name": "vibernetes:pod-network"},
            "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}],
        }),
    )
    .await;
    create(
        cluster("clusterrolebindings"),
        binding("vibernetes:pod-network", "vibernetes:pod-network"),
    )
    .await;
    create(
        cluster("clusterrolebindings"),
        binding("vibernetes:node-proxier", "system:node-proxier"),
    )
    .await;
    // Dropped from the policy later, known by their label alone.
    create(cluster("clusterroles"), labelled("vibernetes:dropped")).await;
    create(system("roles"), labelled("vibernetes:dropped")).await;
    // Not the policy's: another prefix, or the prefix without the label.
    create(cluster("clusterroles"), labelled("example:mine")).await;
    let mut unlabelled = labelled("vibernetes:mine");
    unlabelled["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("labels");
    create(cluster("clusterroles"), unlabelled).await;

    let widen = |target: ResourceRef, field: &'static str, entry: Value, opt_out: bool| {
        let f = &f;
        let options = &options;
        async move {
            let mut object = parse(&f.registry.get(&target).unwrap());
            object[field].as_array_mut().unwrap().push(entry);
            if opt_out {
                object["metadata"]["annotations"]["rbac.authorization.kubernetes.io/autoupdate"] =
                    "false".into();
            }
            object["metadata"].as_object_mut().unwrap().remove("labels");
            let body = serde_json::to_vec(&object).unwrap();
            f.registry
                .update(&f.user, &target, &body, options)
                .await
                .unwrap();
        }
    };
    let mesh = system("rolebindings").object("vibernetes:mesh-secret");
    let network = cluster("clusterroles").object("vibernetes:node-network");
    let network_binding = cluster("clusterrolebindings").object("vibernetes:node-network");
    let admins = cluster("clusterrolebindings").object("vibernetes:cluster-admins");
    let secrets = json!({"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]});
    let before = |target: &ResourceRef| parse(&f.registry.get(target).unwrap());
    let (mesh_was, network_was, binding_was) =
        (before(&mesh), before(&network), before(&network_binding));
    widen(mesh.clone(), "subjects", nodes.clone(), false).await;
    widen(network.clone(), "rules", secrets, false).await;
    widen(network_binding.clone(), "subjects", nodes.clone(), false).await;
    widen(admins.clone(), "subjects", nodes.clone(), true).await;

    f.registry.bootstrap().await.unwrap();

    for (scope, name) in [
        (cluster("clusterroles"), "vibernetes:pod-network"),
        (cluster("clusterrolebindings"), "vibernetes:pod-network"),
        (cluster("clusterrolebindings"), "vibernetes:node-proxier"),
        (cluster("clusterroles"), "vibernetes:dropped"),
        (system("roles"), "vibernetes:dropped"),
    ] {
        let gone = f.registry.get(&scope.object(name)).unwrap_err();
        assert!(gone.is_not_found(), "{} {name}", scope.gvr.resource);
    }
    for name in ["example:mine", "vibernetes:mine", "system:node-proxier"] {
        assert!(
            f.registry
                .get(&cluster("clusterroles").object(name))
                .is_ok(),
            "{name}"
        );
    }
    let after = |target: &ResourceRef| parse(&f.registry.get(target).unwrap());
    assert_eq!(after(&mesh)["subjects"], mesh_was["subjects"]);
    assert_eq!(after(&network)["rules"], network_was["rules"]);
    assert_eq!(after(&network_binding)["subjects"], binding_was["subjects"]);
    for target in [&mesh, &network, &network_binding] {
        assert_eq!(
            after(target)["metadata"]["labels"]["kubernetes.io/bootstrapping"],
            "rbac-defaults"
        );
        assert!(!after(target).to_string().contains("system:nodes"));
    }
    assert!(
        after(&admins)["subjects"]
            .as_array()
            .unwrap()
            .contains(&nodes)
    );

    let revision = f.registry.revision();
    f.registry.bootstrap().await.unwrap();
    assert_eq!(f.registry.revision(), revision);
}

fn grouped_event(name: &str, controller: &str) -> Value {
    json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {"name": name},
        "eventTime": "2026-01-01T00:00:00.000000Z",
        "note": "said",
        "reportingController": controller,
        "reportingInstance": "ctl-0",
        "action": "Testing",
        "reason": "Tested",
        "type": "Normal",
        "regarding": {"kind": "Pod", "name": "p"},
    })
}

#[tokio::test]
async fn event_selectors_span_the_names_of_both_groups() {
    let f = fixture().await;
    let events = GroupVersionResource::from_static("events.k8s.io", "v1", "events");
    f.create(&events, grouped_event("new", "ctl"))
        .await
        .unwrap();
    for selector in [
        "source=ctl",
        "reportingComponent=ctl",
        "involvedObject.kind=Pod",
    ] {
        let options = ListOptions {
            field_selector: Some(selector.to_owned()),
            ..ListOptions::default()
        };
        let found = f.registry.list(&scope(&events), &options).unwrap();
        assert_eq!(found.items.len(), 1, "{selector}");
    }
}

#[tokio::test]
async fn events_of_both_groups_are_the_same_objects() {
    let f = fixture().await;
    let grouped = GroupVersionResource::from_static("events.k8s.io", "v1", "events");
    let core = GroupVersionResource::from_static("", "v1", "events");
    let mut watch = f
        .registry
        .watch(&scope(&grouped), &ListOptions::default())
        .await
        .unwrap();
    let mut dated = grouped_event("e", "ctl");
    dated["deprecatedCount"] = 2.into();
    let refused = f.create(&grouped, dated).await.unwrap_err();
    assert_eq!(refused.code, 422);
    let new = grouped_event("e", "ctl");
    let created = f.create(&grouped, new).await.unwrap();
    assert_eq!(created["apiVersion"], "events.k8s.io/v1");
    assert_eq!(created["note"], "said");
    assert!(created.get("message").is_none());

    let seen = parse(&f.registry.get(&target(&core, "e")).unwrap());
    assert_eq!(seen["apiVersion"], "v1");
    assert_eq!(seen["message"], "said");
    assert_eq!(seen["involvedObject"], json!({"kind": "Pod", "name": "p"}));
    assert_eq!(seen["reportingComponent"], "ctl");
    assert!(seen.get("note").is_none());
    assert_eq!(seen["metadata"]["uid"], created["metadata"]["uid"]);

    let options = WriteOptions::default();
    let patched = f
        .registry
        .patch(
            &f.user,
            &target(&core, "e"),
            MERGE_PATCH,
            br#"{"message":"core","count":2}"#,
            None,
            &options,
        )
        .await
        .unwrap();
    assert_eq!(parse(&patched.object)["message"], "core");
    let patched = f
        .registry
        .patch(
            &f.user,
            &target(&grouped, "e"),
            MERGE_PATCH,
            br#"{"series":{"count":2,"lastObservedTime":"2026-01-01T00:00:05.000000Z"}}"#,
            None,
            &options,
        )
        .await
        .unwrap();
    assert_eq!(parse(&patched.object)["series"]["count"], 2);
    let refused = f
        .registry
        .patch(
            &f.user,
            &target(&grouped, "e"),
            MERGE_PATCH,
            br#"{"note":"grouped"}"#,
            None,
            &options,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, 422);
    let listed = f
        .registry
        .list(&scope(&grouped), &ListOptions::default())
        .unwrap();
    assert_eq!(parse(&listed.items[0])["note"], "core");
    assert_eq!(parse(&listed.items[0])["deprecatedCount"], 2);
    assert_eq!(
        parse(&f.registry.get(&target(&core, "e")).unwrap())["series"]["count"],
        2
    );

    let WatchEvent::Added(added) = watch.next().await.unwrap() else {
        panic!("expected the creation");
    };
    assert_eq!(parse(&added)["regarding"]["name"], "p");
    f.registry
        .delete(&f.user, &target(&grouped, "e"), &DeleteOptions::default())
        .await
        .unwrap();
    assert_eq!(f.registry.get(&target(&core, "e")).unwrap_err().code, 404);
}

#[tokio::test]
async fn a_resource_registered_at_run_time_is_served_like_a_built_in_one() {
    let f = fixture().await;
    let widgets = GroupVersionResource::new("example.com", "v1", "widgets");
    let schema = v8s_api::schema::OwnedSchema::from_openapi(&json!({
        "type": "object",
        "properties": {"spec": {"type": "object", "properties": {"size": {"type": "integer"}}}},
    }))
    .unwrap();
    let info = ResourceInfo::dynamic(
        widgets.clone(),
        v8s_api::ident::GroupVersionKind::new("example.com", "v1", "Widget"),
        true,
        Arc::new(schema),
        Arc::new(strategy::Plain),
        &[],
        &["create", "delete", "get", "list", "update", "watch"],
    );
    let resource = widgets.group_resource();
    assert!(
        f.registry
            .catalog()
            .set_dynamic(&resource, vec![Arc::new(info)])
    );
    assert!(
        !f.registry
            .catalog()
            .set_dynamic(&CONFIGMAPS.group_resource(), Vec::new())
    );

    let created = f
        .create(
            &widgets,
            json!({"metadata": {"name": "w"}, "spec": {"size": 1, "unknown": 2}}),
        )
        .await
        .unwrap();
    assert_eq!(created["apiVersion"], "example.com/v1");
    assert_eq!(created["kind"], "Widget");
    assert_eq!(created["spec"], json!({"size": 1}));
    assert!(f.registry.get(&target(&widgets, "w")).is_ok());
    assert!(f.registry.catalog().iter().any(|info| info.gvr == widgets));

    assert!(f.registry.catalog().set_dynamic(&resource, Vec::new()));
    assert_eq!(
        f.registry.get(&target(&widgets, "w")).unwrap_err().code,
        404
    );
}

#[tokio::test]
async fn bootstrap_makes_the_mesh_secret_once() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let f = fixture().await;
    let secrets = GroupVersionResource::from_static("", "v1", "secrets");
    let mesh = ResourceScope::namespaced(secrets, "kube-system").object("vibernetes-mesh");
    let first = f.get(&mesh).unwrap();
    let key = STANDARD
        .decode(first["data"]["psk"].as_str().unwrap())
        .unwrap();
    assert_eq!(key.len(), 32);
    assert_ne!(key, [0; 32]);
    f.registry.bootstrap().await.unwrap();
    assert_eq!(f.get(&mesh).unwrap()["data"]["psk"], first["data"]["psk"]);
}

#[tokio::test]
async fn bootstrap_creates_the_objects_strategies_name() {
    let f = fixture().await;
    let classes = GroupVersionResource::from_static("scheduling.k8s.io", "v1", "priorityclasses");
    let class = f
        .get(&ResourceScope::all(classes).object("system-node-critical"))
        .unwrap();
    assert_eq!(class["value"], 2_000_001_000_i64);
    f.registry.bootstrap().await.unwrap();
}

#[test]
fn the_served_group_versions_are_those_upstream_enables_by_default() {
    let mut served: Vec<String> = super::Catalog::builtin()
        .iter()
        .map(|info| {
            if info.gvr.group.is_empty() {
                info.gvr.version.to_string()
            } else {
                format!("{}/{}", info.gvr.group, info.gvr.version)
            }
        })
        .collect();
    served.sort();
    served.dedup();
    assert_eq!(
        served,
        [
            "admissionregistration.k8s.io/v1",
            "apiextensions.k8s.io/v1",
            "apiregistration.k8s.io/v1",
            "apps/v1",
            "authentication.k8s.io/v1",
            "authorization.k8s.io/v1",
            "autoscaling/v1",
            "autoscaling/v2",
            "batch/v1",
            "certificates.k8s.io/v1",
            "coordination.k8s.io/v1",
            "discovery.k8s.io/v1",
            "events.k8s.io/v1",
            "flowcontrol.apiserver.k8s.io/v1",
            "networking.k8s.io/v1",
            "node.k8s.io/v1",
            "policy/v1",
            "rbac.authorization.k8s.io/v1",
            "resource.k8s.io/v1",
            "scheduling.k8s.io/v1",
            "storage.k8s.io/v1",
            "storagemigration.k8s.io/v1",
            "v1",
        ]
    );
}

#[tokio::test]
async fn an_event_of_the_other_group_is_decoded_as_it_came() {
    let f = fixture().await;
    let grouped = GroupVersionResource::from_static("events.k8s.io", "v1", "events");
    let mut float = grouped_event("float", "ctl");
    float["series"] = json!({"count": 2.0, "lastObservedTime": "2026-01-01T00:00:00.000000Z"});
    let refused = f.create(&grouped, float).await.unwrap_err();
    assert_eq!(refused.code, 400);
    assert!(
        refused.message.contains("series.count"),
        "{}",
        refused.message
    );

    let twice = grouped_event("twice", "ctl")
        .to_string()
        .replacen('{', r#"{"note": "unsaid","#, 1);
    let create = async |field_validation| {
        let options = WriteOptions {
            field_validation,
            ..WriteOptions::default()
        };
        f.registry
            .create(&f.user, &scope(&grouped), twice.as_bytes(), &options)
            .await
    };
    let refused = create(FieldValidation::Strict).await.unwrap_err();
    assert!(
        refused.message.contains(r#"duplicate field "note""#),
        "{}",
        refused.message
    );
    let written = create(FieldValidation::Warn).await.unwrap();
    assert_eq!(written.warnings, [r#"duplicate field "note""#]);
    assert_eq!(parse(&written.object)["note"], "said");
}

/// The same value is judged and stored, whatever else the body says.
#[tokio::test]
async fn what_is_no_value_of_its_type_never_passes_for_one_that_is_not_set() {
    let f = fixture().await;
    let pods = GroupVersionResource::from_static("", "v1", "pods");
    let create = async |name: &str, spec: &str| {
        let body = format!(
            r#"{{"metadata": {{"name": "{name}"}}, "spec": {{"containers": [
                {{"name": "c", "image": "i"}}], {spec}}}}}"#
        );
        let options = WriteOptions::default();
        f.registry
            .create(&f.user, &scope(&pods), body.as_bytes(), &options)
            .await
    };
    for (name, spec) in [
        ("bool-as-text", r#""hostNetwork": "true""#),
        ("bool-as-number", r#""hostNetwork": 1"#),
        ("text-as-number", r#""nodeName": 5"#),
        ("null-in-texts", r#""securityContext": {"sysctls": [null]}"#),
        (
            "null-in-integers",
            r#""securityContext": {"supplementalGroups": [null]}"#,
        ),
        (
            "float-in-integers",
            r#""securityContext": {"supplementalGroups": [0.0]}"#,
        ),
    ] {
        let refused = create(name, spec).await.unwrap_err();
        assert_eq!(refused.code, 400, "{name}: {}", refused.message);
    }

    // A null is a field left out, and the last of a repeated field is the only one.
    let written = create("null", r#""hostNetwork": null"#).await.unwrap();
    assert!(parse(&written.object)["spec"].get("hostNetwork").is_none());
    let twice = r#""priorityClassName": "a", "priorityClassName": """#;
    let written = create("twice", twice).await.unwrap();
    assert_eq!(
        written.warnings,
        [r#"duplicate field "spec.priorityClassName""#]
    );
    assert_ne!(parse(&written.object)["spec"]["priorityClassName"], "a");
    // Names are told apart by case, as strict decoding upstream does.
    let written = create("case", r#""HostNetwork": true"#).await.unwrap();
    assert_eq!(written.warnings, [r#"unknown field "spec.HostNetwork""#]);
    let spec = &parse(&written.object)["spec"];
    assert!(spec.get("hostNetwork").is_none() && spec.get("HostNetwork").is_none());
}

fn in_group(group: &'static str, resource: &'static str) -> GroupVersionResource {
    GroupVersionResource::from_static(group, "v1", resource)
}

/// One object of every namespaced kind whose status a client may leave out, without
/// one, and the status upstream serves it with before anything has reported.
fn objects_without_a_status() -> Vec<(GroupVersionResource, Value, Value)> {
    let meta = json!({"name": "fresh"});
    let labels = json!({"app": "fresh"});
    let selector = json!({"matchLabels": labels});
    let template = json!({
        "metadata": {"labels": labels},
        "spec": {"containers": [{"name": "c", "image": "i"}]},
    });
    let workload = json!({"selector": selector, "template": template});
    let run_once = json!({"spec": {
        "restartPolicy": "Never",
        "containers": [{"name": "c", "image": "i"}],
    }});
    let mut stateful = workload.clone();
    stateful["serviceName"] = "fresh".into();
    let backend = json!({"service": {"name": "fresh", "port": {"number": 80}}});
    let claim = json!({
        "accessModes": ["ReadWriteOnce"],
        "resources": {"requests": {"storage": "1Gi"}},
    });
    let of = |group, resource, spec: Value, status: Value| {
        let object = json!({"metadata": meta, "spec": spec});
        (in_group(group, resource), object, status)
    };
    vec![
        of(
            "batch",
            "cronjobs",
            json!({"schedule": "0 0 1 * *", "jobTemplate": {"spec": {"template": run_once}}}),
            json!({}),
        ),
        of("batch", "jobs", json!({"template": run_once}), json!({})),
        of("apps", "deployments", workload.clone(), json!({})),
        of(
            "apps",
            "replicasets",
            workload.clone(),
            json!({"replicas": 0}),
        ),
        of(
            "apps",
            "statefulsets",
            stateful,
            json!({"replicas": 0, "availableReplicas": 0}),
        ),
        of(
            "apps",
            "daemonsets",
            workload,
            json!({
                "currentNumberScheduled": 0,
                "numberMisscheduled": 0,
                "desiredNumberScheduled": 0,
                "numberReady": 0,
            }),
        ),
        of(
            "",
            "replicationcontrollers",
            json!({"selector": labels, "template": template}),
            json!({"replicas": 0}),
        ),
        of(
            "networking.k8s.io",
            "ingresses",
            json!({"defaultBackend": backend}),
            json!({"loadBalancer": {}}),
        ),
        of(
            "policy",
            "poddisruptionbudgets",
            json!({"minAvailable": 1, "selector": selector}),
            json!({
                "disruptionsAllowed": 0,
                "currentHealthy": 0,
                "desiredHealthy": 0,
                "expectedPods": 0,
            }),
        ),
        of(
            "",
            "resourcequotas",
            json!({"hard": {"pods": "1"}}),
            json!({}),
        ),
        of(
            "",
            "services",
            json!({"ports": [{"port": 80}], "clusterIP": "None"}),
            json!({"loadBalancer": {}}),
        ),
        of(
            "",
            "persistentvolumeclaims",
            claim,
            json!({"phase": "Pending"}),
        ),
    ]
}

#[tokio::test]
async fn an_object_is_served_with_a_status_before_anything_reports_one() {
    let f = fixture().await;
    let version = |object: &Value| object["metadata"]["resourceVersion"].clone();
    for (gvr, body, status) in objects_without_a_status() {
        let resource = gvr.resource.as_str();
        let created = f.create(&gvr, body).await.unwrap();
        assert_eq!(created["status"], status, "{resource}");
        let owners = created["metadata"]["managedFields"].as_array().unwrap();
        assert!(
            owners
                .iter()
                .all(|m| m["fieldsV1"].get("f:status").is_none()),
            "{resource}: {owners:?}"
        );

        let at = target(&gvr, "fresh");
        assert_eq!(f.get(&at).unwrap(), created, "{resource}");
        let list = f.registry.list(&scope(&gvr), &ListOptions::default());
        let items = list.unwrap().items;
        assert_eq!(items.len(), 1, "{resource}");
        assert_eq!(parse(&items[0]), created, "{resource}");
        let mut watch = f
            .registry
            .watch(&scope(&gvr), &ListOptions::default())
            .await
            .unwrap();
        match watch.next().await {
            Some(WatchEvent::Added(bytes)) => assert_eq!(parse(&bytes), created, "{resource}"),
            _ => panic!("{resource}: the watch does not start with the object"),
        }

        // The first update completes a Job from its template, as reading one does upstream.
        let settled = f.update(&at, &created).await.unwrap();
        assert_eq!(settled["status"], status, "{resource}");
        let again = f.update(&at, &settled).await.unwrap();
        assert_eq!(version(&again), version(&settled), "{resource}");
        let through_status = at.clone().subresource("status");
        let reported = f.update(&through_status, &settled).await.unwrap();
        assert_eq!(version(&reported), version(&settled), "{resource}");
    }
}

#[tokio::test]
async fn an_object_stored_without_a_status_gets_one_with_its_next_write() {
    let f = fixture().await;
    let (gvr, body, status) = objects_without_a_status().swap_remove(0);
    let version = |object: &Value| object["metadata"]["resourceVersion"].clone();
    let at = target(&gvr, "fresh");
    let (f, gvr, at) = (&f, &gvr, &at);
    let strip = |mut object: Value| async move {
        object.as_object_mut().unwrap().remove("status");
        let stored = encode(&object).unwrap();
        let put = Op::Put {
            key: f
                .registry
                .resource(gvr)
                .unwrap()
                .key(Some("default"), "fresh"),
            value: stored.bytes.clone(),
            revision_at: Some(stored.rv_offset),
            expect: Expect::Any,
            ttl: None,
        };
        f.registry.commit(vec![put]).await.unwrap();
        let bare = f.get(at).unwrap();
        assert!(bare.get("status").is_none());
        bare
    };

    let bare = strip(f.create(gvr, body).await.unwrap()).await;
    let written = f.update(at, &bare).await.unwrap();
    assert_eq!(written["status"], status);
    assert_ne!(version(&written), version(&bare));
    let again = f.update(at, &written).await.unwrap();
    assert_eq!(version(&again), version(&written));

    let bare = strip(again).await;
    let through_status = at.clone().subresource("status");
    let reported = f.update(&through_status, &bare).await.unwrap();
    assert_eq!(reported["status"], status);
}

#[tokio::test]
async fn a_custom_object_is_not_given_a_status() {
    let f = fixture().await;
    let widgets = GroupVersionResource::new("example.com", "v1", "widgets");
    let schema = v8s_api::schema::OwnedSchema::from_openapi(&json!({
        "type": "object",
        "properties": {
            "spec": {"type": "object", "properties": {"size": {"type": "integer"}}},
            "status": {"type": "object", "properties": {"seen": {"type": "integer"}}},
        },
    }))
    .unwrap();
    let info = ResourceInfo::dynamic(
        widgets.clone(),
        v8s_api::ident::GroupVersionKind::new("example.com", "v1", "Widget"),
        true,
        Arc::new(schema),
        Arc::new(strategy::Plain),
        &["status"],
        &["create", "get", "update"],
    );
    let resource = widgets.group_resource();
    assert!(
        f.registry
            .catalog()
            .set_dynamic(&resource, vec![Arc::new(info)])
    );
    let body = json!({"metadata": {"name": "w"}, "spec": {"size": 1}});
    let created = f.create(&widgets, body).await.unwrap();
    assert!(created.get("status").is_none());
    let at = target(&widgets, "w");
    let mut changed = created;
    changed["spec"]["size"] = 2.into();
    let updated = f.update(&at, &changed).await.unwrap();
    assert!(updated.get("status").is_none());
    let through_status = at.subresource("status");
    let reported = f.update(&through_status, &updated).await.unwrap();
    assert!(reported.get("status").is_none());
}

#[test]
fn a_server_without_a_leader_asks_the_client_to_retry() {
    let status = store_error(&TxnError::Following);
    assert_eq!(status.code, 503);
    assert_eq!(status.reason, Reason::ServiceUnavailable);
    assert_eq!(status.retry_after_seconds(), Some(1));
    assert_eq!(
        serde_json::to_value(&status).unwrap()["details"],
        json!({"retryAfterSeconds": 1})
    );
}
