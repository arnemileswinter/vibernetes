use std::sync::Arc;

use serde_json::{Value, json};
use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceRef, ResourceScope};

use super::*;
use crate::admission::Step;
use crate::admission::tests::{CONFIGMAPS, Fixture};
use crate::registry::WriteOptions;

/// Counts objects, one per create, under `count/<resource>` and a `size` taken from
/// the object's `data.size`, so growth on update can be charged too.
pub(in crate::admission) struct Counting;

impl QuotaEvaluator for Counting {
    fn handles(&self, charge: &Charge<'_>) -> bool {
        charge.resource.resource == "configmaps" && charge.subresource.is_empty()
    }

    fn usage(&self, resource: &GroupResource, object: &Value) -> Result<ResourceList, String> {
        let size = object["data"]["size"].as_str().unwrap_or("0");
        Ok(ResourceList::from([
            (format!("count/{}", resource.resource), "1".parse().unwrap()),
            (
                "requests.storage".to_owned(),
                size.parse().map_err(|_| "bad size".to_owned())?,
            ),
        ]))
    }

    fn matches(&self, _: &GroupResource, quota: &Value, object: &Value) -> Result<bool, String> {
        Ok(quota["spec"]["scopes"].as_array().is_none_or(Vec::is_empty)
            || object["metadata"]["labels"]["scoped"] == "yes")
    }

    fn matching_resources(&self, resource: &GroupResource, names: &[String]) -> Vec<String> {
        let count = format!("count/{}", resource.resource);
        names
            .iter()
            .filter(|name| **name == count || *name == "requests.storage")
            .cloned()
            .collect()
    }

    fn constraints(
        &self,
        _: &GroupResource,
        required: &[String],
        object: &Value,
    ) -> Result<(), String> {
        if required.iter().any(|name| name == "requests.storage")
            && object["data"]["size"].is_null()
        {
            return Err("must specify size".to_owned());
        }
        Ok(())
    }

    /// An object is in the scope its label `scope` names.
    fn uncovered_scopes(
        &self,
        _: &GroupResource,
        limited: &[LimitedScope],
        quotas: &[Value],
        object: &Value,
    ) -> Result<Vec<LimitedScope>, String> {
        let is_covered = |scope: &str| {
            quotas
                .iter()
                .filter_map(|quota| quota["spec"]["scopes"].as_array())
                .flatten()
                .any(|s| s == scope)
        };
        Ok(limited
            .iter()
            .filter(|limited| object["metadata"]["labels"]["scope"] == limited.scope_name.as_str())
            .filter(|limited| !is_covered(&limited.scope_name))
            .cloned()
            .collect())
    }
}

static QUOTAS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "resourcequotas");

async fn quota_fixture(hard: Value, used: Option<Value>) -> Arc<Fixture> {
    let f = Fixture::new(vec![Step::asynchronous(ResourceQuota::new(
        Arc::new(Counting),
        ResourceQuotaConfiguration::default(),
    ))])
    .await;
    let created = f
        .create(
            &QUOTAS,
            Some("default"),
            json!({"metadata": {"name": "q"}, "spec": {"hard": hard}}),
        )
        .await
        .unwrap();
    if let Some(used) = used {
        let mut with_status = created;
        with_status["status"] = json!({"hard": hard, "used": used});
        f.registry
            .update(
                &f.user,
                &ResourceRef::namespaced(QUOTAS.clone(), "default", "q").subresource("status"),
                with_status.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }
    Arc::new(f)
}

fn used(f: &Fixture) -> Value {
    let bytes = f
        .registry
        .get(&ResourceRef::namespaced(QUOTAS.clone(), "default", "q"))
        .unwrap();
    serde_json::from_slice::<Value>(&bytes).unwrap()["status"]["used"].clone()
}

fn sized(name: &str, size: &str) -> Value {
    json!({"metadata": {"name": name}, "data": {"size": size}})
}

#[tokio::test]
async fn quota_is_charged_in_the_store_and_enforced() {
    let hard = json!({"count/configmaps": "3", "requests.storage": "10"});
    // The namespace already holds kube-root-ca.crt or not; usage starts from what the
    // status says, as the usage controller would have written it.
    let f = quota_fixture(
        hard,
        Some(json!({"count/configmaps": "0", "requests.storage": "0"})),
    )
    .await;
    f.create(&CONFIGMAPS, Some("default"), sized("a", "4"))
        .await
        .unwrap();
    assert_eq!(
        used(&f),
        json!({"count/configmaps": "1", "requests.storage": "4"})
    );

    let refused = f
        .create(&CONFIGMAPS, Some("default"), sized("b", "7"))
        .await
        .unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "configmaps \"b\" is forbidden: exceeded quota: q, requested: requests.storage=7, used: requests.storage=4, \
         limited: requests.storage=10"
    );
    assert_eq!(
        used(&f),
        json!({"count/configmaps": "1", "requests.storage": "4"})
    );

    let refused = f
        .create(
            &CONFIGMAPS,
            Some("default"),
            json!({"metadata": {"name": "c"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        refused.message,
        "configmaps \"c\" is forbidden: failed quota: q: must specify size"
    );

    // Growth is charged, shrinking is left to the usage controller.
    let grown = f
        .update(&CONFIGMAPS, Some("default"), sized("a", "6"))
        .await
        .unwrap();
    assert_eq!(
        used(&f),
        json!({"count/configmaps": "1", "requests.storage": "6"})
    );
    let mut shrunk = grown;
    shrunk["data"]["size"] = "1".into();
    f.update(&CONFIGMAPS, Some("default"), shrunk)
        .await
        .unwrap();
    assert_eq!(
        used(&f),
        json!({"count/configmaps": "1", "requests.storage": "6"})
    );

    // A dry run is checked but not charged.
    let scope = ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
    let dry = WriteOptions {
        dry_run: true,
        ..WriteOptions::default()
    };
    f.registry
        .create(
            &f.user,
            &scope,
            sized("d", "1").to_string().as_bytes(),
            &dry,
        )
        .await
        .unwrap();
    assert_eq!(
        used(&f),
        json!({"count/configmaps": "1", "requests.storage": "6"})
    );
    let refused = f
        .registry
        .create(
            &f.user,
            &scope,
            sized("d", "9").to_string().as_bytes(),
            &dry,
        )
        .await
        .unwrap_err();
    assert!(
        refused.message.contains("exceeded quota: q"),
        "{}",
        refused.message
    );

    // Other namespaces and resources without a matching quota are free.
    f.create(&CONFIGMAPS, Some("kube-system"), sized("x", "100"))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_quota_without_usage_refuses_what_it_limits() {
    // Until the usage controller has published the limits, a quota limits nothing.
    let f = quota_fixture(json!({"count/configmaps": "3"}), None).await;
    f.create(&CONFIGMAPS, Some("default"), sized("early", "1"))
        .await
        .unwrap();
    let f = quota_fixture(json!({"count/configmaps": "3"}), Some(json!({}))).await;
    let refused = f
        .create(&CONFIGMAPS, Some("default"), sized("a", "1"))
        .await
        .unwrap_err();
    assert_eq!(
        refused.message,
        "configmaps \"a\" is forbidden: status unknown for quota: q, resources: count/configmaps"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_creates_never_exceed_the_quota() {
    let f = quota_fixture(
        json!({"count/configmaps": "5"}),
        Some(json!({"count/configmaps": "0"})),
    )
    .await;
    let mut tasks = Vec::new();
    for i in 0..24 {
        let f = Arc::clone(&f);
        tasks.push(tokio::spawn(async move {
            f.create(&CONFIGMAPS, Some("default"), sized(&format!("c{i}"), "1"))
                .await
        }));
    }
    let mut admitted = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => admitted += 1,
            // A writer that lost every retry is turned away with the conflict.
            Err(status) => assert!(status.code == 403 || status.is_conflict(), "{status:?}"),
        }
    }
    assert!((1..=5).contains(&admitted), "{admitted} admitted");
    assert_eq!(used(&f), json!({"count/configmaps": admitted.to_string()}));
}

fn version(object: &Value) -> &str {
    object["metadata"]["resourceVersion"].as_str().unwrap()
}

fn quota(f: &Fixture) -> Value {
    let target = ResourceRef::namespaced(QUOTAS.clone(), "default", "q");
    serde_json::from_slice(&f.registry.get(&target).unwrap()).unwrap()
}

/// A reader that finds the charge finds the object too: the usage controller counts what
/// is stored, and would take a charge back whose object it cannot see yet.
#[tokio::test]
async fn a_charge_is_committed_with_the_write_it_is_for() {
    let f = quota_fixture(
        json!({"count/configmaps": "3", "requests.storage": "10"}),
        Some(json!({"count/configmaps": "0", "requests.storage": "0"})),
    )
    .await;
    let created = f
        .create(&CONFIGMAPS, Some("default"), sized("a", "4"))
        .await
        .unwrap();
    assert_eq!(version(&quota(&f)), version(&created));

    let grown = f
        .update(&CONFIGMAPS, Some("default"), sized("a", "6"))
        .await
        .unwrap();
    assert_ne!(version(&grown), version(&created));
    assert_eq!(version(&quota(&f)), version(&grown));
    assert_eq!(
        used(&f),
        json!({"count/configmaps": "1", "requests.storage": "6"})
    );
}

#[tokio::test]
async fn a_write_that_fails_is_not_charged() {
    let f = quota_fixture(
        json!({"count/configmaps": "3", "requests.storage": "10"}),
        Some(json!({"count/configmaps": "0", "requests.storage": "0"})),
    )
    .await;
    let created = f
        .create(&CONFIGMAPS, Some("default"), sized("a", "4"))
        .await
        .unwrap();
    let before = quota(&f);

    let exists = f
        .create(&CONFIGMAPS, Some("default"), sized("a", "4"))
        .await
        .unwrap_err();
    assert_eq!(exists.code, 409);
    let mut stale = sized("a", "9");
    stale["metadata"]["resourceVersion"] = "1".into();
    let conflict = f
        .update(&CONFIGMAPS, Some("default"), stale)
        .await
        .unwrap_err();
    assert_eq!(conflict.code, 409);
    // An update that changes nothing is no write, so there is nothing to charge with it.
    let mut same = created;
    same["metadata"]["resourceVersion"] = Value::Null;
    f.update(&CONFIGMAPS, Some("default"), same).await.unwrap();

    assert_eq!(quota(&f), before);
}

#[tokio::test]
async fn limited_resources_need_a_quota() {
    let configuration = ResourceQuotaConfiguration::from_value(json!({
        "apiVersion": "apiserver.config.k8s.io/v1",
        "kind": "ResourceQuotaConfiguration",
        "limitedResources": [{
            "resource": "configmaps",
            "matchContains": ["storage"],
            "matchScopes": [{"scopeName": "BestEffort", "operator": "Exists"}],
        }],
    }));
    let plugin = ResourceQuota::new(Arc::new(Counting), configuration.unwrap());
    let f = Fixture::new(vec![Step::asynchronous(plugin)]).await;

    // Nothing of what is limited is used.
    f.create(&CONFIGMAPS, Some("default"), sized("none", "0"))
        .await
        .unwrap();
    let refused = f
        .create(&CONFIGMAPS, Some("default"), sized("some", "1"))
        .await
        .unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "configmaps \"some\" is forbidden: insufficient quota to consume: requests.storage"
    );
    let mut scoped = sized("scoped", "0");
    scoped["metadata"]["labels"] = json!({"scope": "BestEffort"});
    let refused = f
        .create(&CONFIGMAPS, Some("default"), scoped)
        .await
        .unwrap_err();
    assert_eq!(
        refused.message,
        "insufficient quota to match these scopes: [{BestEffort Exists []}]"
    );

    let hard = json!({"requests.storage": "10"});
    let quota = json!({"metadata": {"name": "q"}, "spec": {"hard": hard}});
    let mut quota = f.create(&QUOTAS, Some("default"), quota).await.unwrap();
    quota["status"] = json!({"hard": hard, "used": {"requests.storage": "0"}});
    f.registry
        .update(
            &f.user,
            &ResourceRef::namespaced(QUOTAS.clone(), "default", "q").subresource("status"),
            quota.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    f.create(&CONFIGMAPS, Some("default"), sized("some", "1"))
        .await
        .unwrap();
}
