use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::serviceaccount::tests::{context, create, fill};

const NS: &str = "n";
const NAME: &str = "robot-token";

/// The day `days` before the one the clock of the tests starts on.
fn ago(days: i64) -> String {
    day(before(days))
}

fn before(days: i64) -> Time {
    Time::from_unix(crate::framework::testing::START - days * DAY_SECONDS)
}

/// A generated token everything allows to clean up, unless a test changes a part of it.
struct Case {
    /// What the ConfigMap says; `None` without one.
    since: Option<Value>,
    created: Time,
    account: Option<Value>,
    kind: &'static str,
    metadata: Value,
    pod: Option<Value>,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            since: Some(json!({"since": ago(1000)})),
            created: before(900),
            account: Some(json!({"secrets": [{"name": "other"}, {"name": NAME}]})),
            kind: SECRET_TYPE,
            metadata: json!({"annotations": {NAME_ANNOTATION: "robot"}}),
            pod: None,
        }
    }
}

impl Case {
    fn labelled(labels: &Value) -> Self {
        Self {
            metadata: json!({"annotations": {NAME_ANNOTATION: "robot"}, "labels": labels}),
            ..Self::default()
        }
    }

    /// The labels of the Secret after a sweep, `None` when it is gone.
    async fn sweep(self) -> Option<Value> {
        let client = Arc::new(FakeClient::new());
        let ctx = context(&client);
        client.set_now(self.created);
        if let Some(data) = self.since {
            let body = json!({"metadata": {"name": TRACKING_CONFIG_MAP}, "data": data});
            create(&client, CONFIG_MAPS, Some(TRACKING_NAMESPACE), &body).await;
        }
        let mut account = self.account;
        if let Some(account) = &mut account {
            account["metadata"] = json!({"name": "robot"});
            create(&client, SERVICE_ACCOUNTS, Some(NS), account).await;
        }
        let mut metadata = self.metadata;
        metadata["name"] = json!(NAME);
        let secret = json!({"metadata": metadata, "type": self.kind});
        create(&client, SECRETS, Some(NS), &secret).await;
        if let Some(spec) = self.pod {
            let pod = json!({"metadata": {"name": "p"}, "spec": spec});
            create(&client, PODS.clone(), Some(NS), &pod).await;
        }
        client.set_now(before(0));
        let cleaner = LegacyServiceAccountTokenCleaner::new(&ctx);
        fill(&client, &ctx, SERVICE_ACCOUNTS).await;
        fill(&client, &ctx, PODS.clone()).await;
        cleaner.sweep().await.unwrap();
        labels(&client).await
    }
}

async fn labels(client: &FakeClient) -> Option<Value> {
    let target = ResourceRef::namespaced(SECRETS, NS, NAME);
    let secret: Value = client.get(&target).await.ok()?.decode().unwrap();
    Some(secret["metadata"]["labels"].clone())
}

fn marked_today() -> Option<Value> {
    Some(json!({INVALID_SINCE_LABEL: ago(0)}))
}

#[tokio::test(start_paused = true)]
async fn an_unused_generated_token_is_marked_invalid_first() {
    assert_eq!(Case::default().sweep().await, marked_today());
    let mark = json!({LAST_USED_LABEL: ago(366)});
    assert_eq!(
        Case::labelled(&mark).sweep().await,
        Some(json!({LAST_USED_LABEL: ago(366), INVALID_SINCE_LABEL: ago(0)}))
    );
    // A mark that names no day does not count as one.
    let mark = json!({INVALID_SINCE_LABEL: format!("{}-1", ago(800))});
    assert_eq!(Case::labelled(&mark).sweep().await, marked_today());
}

#[tokio::test(start_paused = true)]
async fn a_token_goes_after_it_was_invalid_for_a_year() {
    let marked = |days: i64| Case::labelled(&json!({INVALID_SINCE_LABEL: ago(days)}));
    assert_eq!(marked(366).sweep().await, None);
    for days in [0, 1, 364, 365] {
        let kept = json!({INVALID_SINCE_LABEL: ago(days)});
        assert_eq!(marked(days).sweep().await, Some(kept), "{days}");
    }
    let used_long_ago = json!({LAST_USED_LABEL: ago(800), INVALID_SINCE_LABEL: ago(400)});
    assert_eq!(Case::labelled(&used_long_ago).sweep().await, None);
}

/// Every condition is tried with a token that would otherwise be deleted.
async fn assert_kept(case: Case, why: &str) {
    let mut case = case;
    if case.metadata["labels"].get(INVALID_SINCE_LABEL).is_none() {
        case.metadata["labels"][INVALID_SINCE_LABEL] = json!(ago(700));
    }
    let labels = case.metadata["labels"].clone();
    assert_eq!(case.sweep().await, Some(labels), "{why}");
}

#[tokio::test(start_paused = true)]
async fn nothing_is_cleaned_up_before_use_was_tracked_for_a_year() {
    for (since, why) in [
        (None, "no ConfigMap"),
        (Some(json!({})), "no day"),
        (Some(json!({"since": ""})), "an empty day"),
        (Some(json!({"since": "2022-12-27-1"})), "no such day"),
        (Some(json!({"since": ago(0)})), "since today"),
        // Tracking began in the course of that day.
        (Some(json!({"since": ago(365)})), "a day short"),
    ] {
        let case = Case {
            since,
            ..Case::default()
        };
        assert_kept(case, why).await;
    }
    let long_enough = Case {
        since: Some(json!({"since": ago(366)})),
        ..Case::labelled(&json!({INVALID_SINCE_LABEL: ago(700)}))
    };
    assert_eq!(long_enough.sweep().await, None);
}

#[tokio::test(start_paused = true)]
async fn what_is_young_used_or_going_already_is_kept() {
    for days in [0, 364, 365] {
        let case = Case {
            created: before(days),
            ..Case::default()
        };
        assert_kept(case, "created within the year").await;
        let used = Case::labelled(&json!({LAST_USED_LABEL: ago(days)}));
        assert_kept(used, "used within the year").await;
    }
    let garbled = Case::labelled(&json!({LAST_USED_LABEL: "2022-12-27-1"}));
    assert_kept(garbled, "used on a day nobody can read").await;
}

#[tokio::test(start_paused = true)]
async fn a_secret_being_deleted_is_not_touched() {
    let sweep = Sweep::at(before(0), before(1000)).unwrap();
    let mut secret = json!({
        "metadata": {
            "namespace": NS,
            "name": NAME,
            "creationTimestamp": before(900).to_string(),
        },
        "type": SECRET_TYPE,
    });
    let object = |value: &Value| Object::from_bytes(value.to_string().into()).unwrap();
    assert!(sweep.is_unused(&object(&secret)));
    secret["metadata"]["deletionTimestamp"] = json!(before(1).to_string());
    assert!(!sweep.is_unused(&object(&secret)));
}

#[tokio::test(start_paused = true)]
async fn only_tokens_generated_for_their_account_are_cleaned_up() {
    let opaque = Case {
        kind: "Opaque",
        ..Case::default()
    };
    assert_kept(opaque, "not a token").await;
    for (account, why) in [
        (None, "no such account"),
        (Some(json!({})), "an account that lists nothing"),
        (
            Some(json!({"secrets": [{"name": "other"}]})),
            "a token a user made",
        ),
    ] {
        let case = Case {
            account,
            ..Case::default()
        };
        assert_kept(case, why).await;
    }
    for (annotations, why) in [
        (json!({}), "names no account"),
        (json!({NAME_ANNOTATION: ""}), "names no account"),
        (
            json!({NAME_ANNOTATION: "robot", UID_ANNOTATION: "earlier"}),
            "names an earlier account",
        ),
    ] {
        let case = Case {
            metadata: json!({"annotations": annotations}),
            ..Case::default()
        };
        assert_kept(case, why).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_token_a_pod_refers_to_is_kept() {
    let volume = |source: Value| json!({"volumes": [{"name": "v"}, source]});
    let by_name = json!({"secretRef": {"name": NAME}});
    let from = json!([{"envFrom": [{"prefix": "x"}, by_name]}]);
    let key = json!([{"env": [
        {"name": "A", "value": "b"},
        {"name": "B", "valueFrom": {"secretKeyRef": {"name": NAME, "key": "token"}}},
    ]}]);
    for spec in [
        json!({"imagePullSecrets": [{"name": "other"}, {"name": NAME}]}),
        json!({"containers": from}),
        json!({"containers": key}),
        json!({"initContainers": from}),
        json!({"initContainers": key}),
        json!({"ephemeralContainers": from}),
        json!({"ephemeralContainers": key}),
        volume(json!({"secret": {"secretName": NAME}})),
        volume(json!({"azureFile": {"secretName": NAME}})),
        volume(json!({"cephfs": by_name})),
        volume(json!({"cinder": by_name})),
        volume(json!({"flexVolume": by_name})),
        volume(json!({"iscsi": by_name})),
        volume(json!({"rbd": by_name})),
        volume(json!({"scaleIO": by_name})),
        volume(json!({"storageos": by_name})),
        volume(json!({"csi": {"nodePublishSecretRef": {"name": NAME}}})),
        volume(json!({"projected": {"sources": [
            {"configMap": {"name": NAME}},
            {"secret": {"name": NAME}},
        ]}})),
    ] {
        let why = spec.to_string();
        let case = Case {
            pod: Some(spec),
            ..Case::default()
        };
        assert_kept(case, &why).await;
    }
    let elsewhere = Case {
        pod: Some(volume(json!({"secret": {"secretName": "other"}}))),
        ..Case::labelled(&json!({INVALID_SINCE_LABEL: ago(700)}))
    };
    assert_eq!(elsewhere.sweep().await, None);
}

#[tokio::test(start_paused = true)]
async fn a_secret_that_changed_since_it_was_read_is_not_deleted() {
    let client = Arc::new(FakeClient::new());
    let ctx = context(&client);
    let body = json!({"metadata": {"name": NAME}, "type": SECRET_TYPE});
    let read = create(&client, SECRETS, Some(NS), &body).await;
    let used = json!({"metadata": {"labels": {LAST_USED_LABEL: ago(0)}}});
    let target = ResourceRef::namespaced(SECRETS, NS, NAME);
    client
        .patch(
            &target,
            Patch::merge(used.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let cleaner = LegacyServiceAccountTokenCleaner::new(&ctx);
    cleaner.delete(&read).await.unwrap();
    assert_eq!(
        labels(&client).await,
        Some(json!({LAST_USED_LABEL: ago(0)}))
    );
}
