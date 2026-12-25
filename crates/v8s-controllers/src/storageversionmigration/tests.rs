use std::sync::Mutex;

use serde_json::json;
use v8s_api::client::ListWatchEvent;
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::discovery::Discovered;
use crate::serviceaccount::tests::{context, create, list};

static CONFIGMAPS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "configmaps");
static WIDGETS: GroupVersionResource =
    GroupVersionResource::from_static("example.com", "v1", "widgets");

struct Resources(Mutex<Discovered>);

impl Discovery for Resources {
    fn preferred_resources(&self) -> Discovered {
        self.0.lock().unwrap().clone()
    }
}

fn resource(gvr: &GroupVersionResource, kind: &str, verbs: Verbs) -> ApiResource {
    ApiResource {
        gvr: gvr.clone(),
        kind: kind.into(),
        namespaced: true,
        verbs,
    }
}

fn migration(name: &str, group: &str, resource: &str) -> Value {
    json!({
        "apiVersion": "storagemigration.k8s.io/v1",
        "kind": "StorageVersionMigration",
        "metadata": {"name": name},
        "spec": {"resource": {"group": group, "resource": resource}},
    })
}

struct Fixture {
    client: Arc<FakeClient>,
    ctx: Context,
    controller: Arc<StorageVersionMigrationController>,
}

impl Fixture {
    fn new(resources: Vec<ApiResource>) -> Self {
        let client = Arc::new(FakeClient::new());
        let ctx = context(&client);
        let discovered = Discovered {
            resources,
            failures: Vec::new(),
        };
        let discovery = Arc::new(Resources(Mutex::new(discovered)));
        let controller = StorageVersionMigrationController::new(&ctx, discovery);
        Self {
            client,
            ctx,
            controller,
        }
    }

    /// Syncs the migration `name` once against what the API holds now.
    async fn sync(&self, name: &str) -> Result<(), Error> {
        let objects = list(&self.client, MIGRATIONS).await;
        self.ctx
            .informers
            .informer(&MIGRATIONS)
            .apply(ListWatchEvent::Replace(objects));
        self.controller.reconcile(&ObjectKey::new("", name)).await
    }

    async fn status(&self, name: &str) -> Value {
        let target = ResourceRef::cluster(MIGRATIONS, name);
        let stored: Value = self.client.get(&target).await.unwrap().decode().unwrap();
        status_of(&stored)
    }

    async fn definition_status(&self) -> Value {
        let target = ResourceRef::cluster(DEFINITIONS, "widgets.example.com");
        let stored: Value = self.client.get(&target).await.unwrap().decode().unwrap();
        status_of(&stored)
    }
}

fn condition<'a>(status: &'a Value, kind: &str) -> &'a Value {
    conditions(status)
        .iter()
        .find(|condition| condition["type"] == kind)
        .unwrap_or(&Value::Null)
}

#[tokio::test]
async fn a_migration_rewrites_what_was_stored_before_it_and_succeeds() {
    let f = Fixture::new(vec![resource(&CONFIGMAPS, "ConfigMap", Verbs::ALL)]);
    for name in ["a", "b"] {
        let body = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}});
        create(&f.client, CONFIGMAPS.clone(), Some("default"), &body).await;
    }
    create(
        &f.client,
        MIGRATIONS,
        None,
        &migration("m", "", "configmaps"),
    )
    .await;

    f.sync("m").await.unwrap();
    let status = f.status("m").await;
    assert!(is_true(&status, RUNNING));
    assert_eq!(
        condition(&status, RUNNING)["message"],
        "The migration is running"
    );
    assert!(status["resourceVersion"].is_null());

    f.sync("m").await.unwrap();
    let checkpoint = f.status("m").await["resourceVersion"].clone();
    assert!(
        checkpoint
            .as_str()
            .is_some_and(|rv| rv.parse::<u64>().is_ok())
    );

    f.sync("m").await.unwrap();
    let status = f.status("m").await;
    assert!(is_true(&status, SUCCEEDED));
    assert_eq!(condition(&status, SUCCEEDED)["reason"], SUCCEEDED_REASON);
    assert_eq!(
        condition(&status, RUNNING)["message"],
        "The migration is running, 2 objects verified migrated"
    );
    assert_eq!(status["resourceVersion"], checkpoint);

    f.sync("m").await.unwrap();
    let status = f.status("m").await;
    assert!(is_true(&status, SUCCEEDED) && !is_true(&status, RUNNING));
    assert_eq!(condition(&status, RUNNING)["reason"], COMPLETED_REASON);
    // Nothing is left to do.
    f.sync("m").await.unwrap();
    assert_eq!(f.status("m").await, status);
}

#[tokio::test]
async fn one_migration_of_a_resource_runs_at_a_time() {
    let f = Fixture::new(vec![resource(&CONFIGMAPS, "ConfigMap", Verbs::ALL)]);
    create(
        &f.client,
        MIGRATIONS,
        None,
        &migration("first", "", "configmaps"),
    )
    .await;
    f.sync("first").await.unwrap();
    create(
        &f.client,
        MIGRATIONS,
        None,
        &migration("second", "", "configmaps"),
    )
    .await;

    f.sync("second").await.unwrap();
    assert!(!is_true(&f.status("second").await, RUNNING));

    for _ in 0..3 {
        f.sync("first").await.unwrap();
    }
    assert!(!is_true(&f.status("first").await, RUNNING));
    f.sync("second").await.unwrap();
    assert!(is_true(&f.status("second").await, RUNNING));
}

#[tokio::test]
async fn a_resource_that_cannot_be_rewritten_fails_the_migration() {
    let read_only = Verbs::LIST.union(Verbs::GET);
    let f = Fixture::new(vec![resource(&CONFIGMAPS, "ConfigMap", read_only)]);
    create(
        &f.client,
        MIGRATIONS,
        None,
        &migration("m", "", "configmaps"),
    )
    .await;
    f.sync("m").await.unwrap();
    f.sync("m").await.unwrap();
    let status = f.status("m").await;
    assert!(is_true(&status, FAILED));
    assert_eq!(condition(&status, FAILED)["reason"], FAILED_REASON);
    assert!(
        condition(&status, FAILED)["message"]
            .as_str()
            .unwrap()
            .contains("does not support discovery operations")
    );
}

#[tokio::test]
async fn the_definition_of_a_custom_resource_tells_of_its_migration() {
    let f = Fixture::new(vec![resource(&WIDGETS, "Widget", Verbs::ALL)]);
    let definition = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "widgets.example.com"},
        "spec": {"group": "example.com", "versions": [
            {"name": "v1beta1", "served": true, "storage": false},
            {"name": "v1", "served": true, "storage": true},
        ]},
        "status": {"storedVersions": ["v1beta1", "v1"]},
    });
    create(&f.client, DEFINITIONS, None, &definition).await;
    create(
        &f.client,
        MIGRATIONS,
        None,
        &migration("m", "example.com", "widgets"),
    )
    .await;

    f.sync("m").await.unwrap();
    let migrating = f.definition_status().await;
    assert_eq!(condition(&migrating, STORAGE_MIGRATING)["status"], "True");
    assert_eq!(
        condition(&migrating, STORAGE_MIGRATING)["message"],
        "Migration m is running"
    );

    for _ in 0..3 {
        f.sync("m").await.unwrap();
    }
    assert!(is_true(&f.status("m").await, SUCCEEDED));
    let done = f.definition_status().await;
    assert_eq!(condition(&done, STORAGE_MIGRATING)["status"], "False");
    assert_eq!(
        condition(&done, STORAGE_MIGRATING)["reason"],
        "MigrationSucceeded"
    );
    assert_eq!(done["storedVersions"], json!(["v1"]));
}

fn state<'a>(status: &'a str, reason: &'a str, message: &'a str) -> Condition<'a> {
    Condition {
        kind: RUNNING,
        status,
        reason,
        message,
        observed_generation: None,
    }
}

#[test]
fn the_running_message_tells_the_progress() {
    assert_eq!(running_message(None, None), "The migration is running");
    assert_eq!(
        running_message(Some((2, 5)), None),
        "The migration is running, 2/5 objects not yet migrated"
    );
    assert_eq!(
        running_message(Some((0, 5)), None),
        "The migration is running, 5 objects verified migrated"
    );
    assert_eq!(
        running_message(Some((0, 0)), Some("busy")),
        "The migration is running; transient error: busy"
    );
}

#[test]
fn only_objects_written_before_the_checkpoint_are_candidates() {
    assert_eq!(written_by("7", "10"), Some(true));
    assert_eq!(written_by("10", "10"), Some(true));
    assert_eq!(written_by("11", "10"), Some(false));
    assert_eq!(written_by("abc", "10"), None);
}

#[test]
fn a_condition_moves_its_transition_time_only_with_its_status() {
    let mut status = json!({});
    assert!(set_condition(
        &mut status,
        &state("True", "A", "first"),
        "t1"
    ));
    assert!(is_true(&status, RUNNING));
    assert!(!set_condition(
        &mut status,
        &state("True", "A", "first"),
        "t2"
    ));
    assert!(set_condition(
        &mut status,
        &state("True", "A", "second"),
        "t2"
    ));
    assert_eq!(status["conditions"][0]["lastTransitionTime"], "t1");
    assert!(set_condition(
        &mut status,
        &state("False", "B", "done"),
        "t3"
    ));
    assert_eq!(status["conditions"][0]["lastTransitionTime"], "t3");
    assert!(!is_true(&status, RUNNING));
    assert_eq!(conditions(&status).len(), 1);
}

#[test]
fn a_finished_migration_is_terminal() {
    let mut status = json!({});
    assert!(!is_terminal(&status));
    set_condition(&mut status, &failed("no"), "t1");
    assert!(is_terminal(&status));
}

#[test]
fn a_migration_names_a_group_and_a_resource() {
    let migration = json!({"spec": {"resource": {"group": "apps", "resource": "deployments"}}});
    assert_eq!(target(&migration), ("apps", "deployments"));
    let gvr = GroupVersionResource::from_static("apps", "v1", "deployments");
    assert_eq!(api_version(&gvr), "apps/v1");
    let pods = GroupVersionResource::from_static("", "v1", "pods");
    assert_eq!(api_version(&pods), "v1");
}
