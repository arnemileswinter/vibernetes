use serde_json::{Value, json};

use super::super::fixture::{Fixture, causes};
use super::{validate_changed, validate_create, validate_status_changed};

fn quota(spec: Value) -> Value {
    let mut object = json!({"metadata": {"name": "abc", "resourceVersion": "1"}});
    object["spec"] = spec;
    object
}

fn texts(errors: &v8s_api::status::field::ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

fn create_errors(spec: Value) -> Vec<String> {
    texts(&validate_create(&quota(spec)))
}

#[test]
fn accepts_valid_specs() {
    let cases = [
        json!({"hard": {
            "cpu": "100", "memory": "10000", "requests.cpu": "100", "requests.memory": "10000",
            "limits.cpu": "100", "limits.memory": "10000", "pods": "10", "services": "0",
            "replicationcontrollers": "10", "resourcequotas": "10", "configmaps": "10",
            "secrets": "10", "count/resourceclaims.resource.k8s.io": "1",
            "gold.deviceclass.resource.k8s.io/devices": "1",
        }}),
        json!({"hard": {"cpu": "100m"}}),
        json!({"hard": {"cpu": "100", "limits.cpu": "200"}, "scopes": ["Terminating"]}),
        json!({"hard": {"cpu": "100"}, "scopes": ["NotTerminating"]}),
        json!({"hard": {"pods": "100"}, "scopes": ["BestEffort"]}),
        json!({"hard": {"cpu": "100"}, "scopes": ["NotBestEffort"]}),
        json!({"hard": {"cpu": "100", "limits.cpu": "200"},
               "scopes": ["CrossNamespacePodAffinity"]}),
        json!({"scopeSelector": {"matchExpressions": [
            {"scopeName": "PriorityClass", "operator": "In", "values": ["cluster-services"]}]}}),
        json!({"hard": {"persistentvolumeclaims": "1"}, "scopes": ["VolumeAttributesClass"]}),
    ];
    for spec in cases {
        assert_eq!(create_errors(spec.clone()), Vec::<String>::new(), "{spec}");
    }
}

#[test]
fn rejects_invalid_specs() {
    let exists = "must be 'Exists' when scope is any of ResourceQuotaScopeTerminating, \
        ResourceQuotaScopeNotTerminating, ResourceQuotaScopeBestEffort, \
        ResourceQuotaScopeNotBestEffort or ResourceQuotaScopeCrossNamespacePodAffinity";
    let cases = [
        (
            json!({"hard": {"storage": "10"}}),
            vec![
                "spec.hard[storage]: Invalid value: \"storage\": must be a standard resource \
                 for quota"
                    .to_owned(),
            ],
        ),
        (
            json!({"hard": {"cpu": "-100", "pods": "-10"}}),
            vec![
                "spec.hard[cpu]: Invalid value: \"-100\": must be greater than or equal to 0"
                    .to_owned(),
                "spec.hard[pods]: Invalid value: \"-10\": must be greater than or equal to 0"
                    .to_owned(),
            ],
        ),
        (
            json!({"hard": {"pods": ".1", "services": ".5"}}),
            vec![
                "spec.hard[pods]: Invalid value: \"100m\": must be an integer".to_owned(),
                "spec.hard[services]: Invalid value: \"500m\": must be an integer".to_owned(),
            ],
        ),
        (
            json!({"hard": {"cpu": "100"}, "scopes": ["Terminating", "NotTerminating"]}),
            vec![
                "spec.scopes: Invalid value: [\"Terminating\",\"NotTerminating\"]: conflicting \
                 scopes"
                    .to_owned(),
            ],
        ),
        (
            json!({"hard": {"pods": "100"}, "scopes": ["BestEffort", "NotBestEffort"]}),
            vec![
                "spec.scopes: Invalid value: [\"BestEffort\",\"NotBestEffort\"]: conflicting \
                 scopes"
                    .to_owned(),
            ],
        ),
        (
            json!({"hard": {"cpu": "100"}, "scopes": ["foo"]}),
            vec!["spec.scopes: Invalid value: [\"foo\"]: unsupported scope".to_owned()],
        ),
        (
            json!({"hard": {"cpu": "100"}, "scopes": ["BestEffort"]}),
            vec![
                "spec.scopes: Invalid value: [\"BestEffort\"]: unsupported scope applied to \
                 resource"
                    .to_owned(),
            ],
        ),
        (
            json!({"scopeSelector": {"matchExpressions": [
                {"scopeName": "CrossNamespacePodAffinity", "operator": "In",
                 "values": ["cluster-services"]}]}}),
            vec![format!(
                "spec.scopeSelector.matchExpressions.operator: Invalid value: \"In\": {exists}"
            )],
        ),
        (
            json!({"scopeSelector": {"matchExpressions": [
                {"scopeName": "PriorityClass", "operator": "In"}]}}),
            vec![
                "spec.scopeSelector.matchExpressions.values: Required value: must be at least \
                 one value when `operator` is 'In' or 'NotIn' for scope selector"
                    .to_owned(),
            ],
        ),
        (
            json!({"scopeSelector": {"matchExpressions": [
                {"scopeName": "PriorityClass", "operator": "Exists", "values": ["a"]}]}}),
            vec![
                "spec.scopeSelector.matchExpressions.values: Invalid value: [\"a\"]: must be no \
                 value when `operator` is 'Exist' or 'DoesNotExist' for scope selector"
                    .to_owned(),
            ],
        ),
        (
            json!({"scopeSelector": {"matchExpressions": [
                {"scopeName": "PriorityClass", "operator": "Near"}]}}),
            vec![
                "spec.scopeSelector.matchExpressions.operator: Invalid value: \"Near\": not a \
                 valid selector operator"
                    .to_owned(),
            ],
        ),
        (
            json!({"hard": {"services": "1"}, "scopeSelector": {"matchExpressions": [
                {"scopeName": "bogus", "operator": "Exists"},
                {"scopeName": "BestEffort", "operator": "Exists"},
                {"scopeName": "NotBestEffort", "operator": "Exists"}]}}),
            vec![
                "spec.scopeSelector.matchExpressions.scopeName: Invalid value: \"bogus\": \
                 unsupported scope"
                    .to_owned(),
                "spec.scopeSelector.matchExpressions: Invalid value: {\"MatchExpressions\":[\
                 {\"ScopeName\":\"bogus\",\"Operator\":\"Exists\",\"Values\":null},\
                 {\"ScopeName\":\"BestEffort\",\"Operator\":\"Exists\",\"Values\":null},\
                 {\"ScopeName\":\"NotBestEffort\",\"Operator\":\"Exists\",\"Values\":null}]}: \
                 unsupported scope applied to resource"
                    .to_owned(),
                "spec.scopeSelector.matchExpressions: Invalid value: {\"MatchExpressions\":[\
                 {\"ScopeName\":\"bogus\",\"Operator\":\"Exists\",\"Values\":null},\
                 {\"ScopeName\":\"BestEffort\",\"Operator\":\"Exists\",\"Values\":null},\
                 {\"ScopeName\":\"NotBestEffort\",\"Operator\":\"Exists\",\"Values\":null}]}: \
                 unsupported scope applied to resource"
                    .to_owned(),
                "spec.scopeSelector.matchExpressions: Invalid value: null: conflicting scopes"
                    .to_owned(),
            ],
        ),
    ];
    for (spec, expected) in cases {
        assert_eq!(create_errors(spec.clone()), expected, "{spec}");
    }
}

#[test]
fn update_keeps_scopes_and_stored_values() {
    let old = quota(json!({"hard": {"pods": "1500m", "cpu": "1"}, "scopes": ["NotBestEffort"]}));
    let same = old.clone();
    assert!(validate_changed(&same, &old).is_empty());
    let grown = quota(json!({"hard": {"pods": "2500m", "cpu": "2"}, "scopes": ["NotBestEffort"]}));
    assert_eq!(
        texts(&validate_changed(&grown, &old)),
        ["spec.hard[pods]: Invalid value: \"2500m\": must be an integer"]
    );
    let rescoped = quota(json!({"hard": {"cpu": "1"}, "scopes": ["NotTerminating"]}));
    assert_eq!(
        texts(&validate_changed(&rescoped, &old)),
        ["spec.scopes: Invalid value: [\"NotTerminating\"]: field is immutable"]
    );
    let reordered_old =
        quota(json!({"hard": {"cpu": "1"}, "scopes": ["NotBestEffort", "Terminating"]}));
    let reordered =
        quota(json!({"hard": {"cpu": "1"}, "scopes": ["Terminating", "NotBestEffort"]}));
    assert!(validate_changed(&reordered, &reordered_old).is_empty());
}

#[test]
fn status_update_rules() {
    let mut old = quota(json!({"hard": {"pods": "1500m"}}));
    old["status"] = json!({"used": {"pods": "500m"}});
    let mut new = old.clone();
    new["status"] = json!({"hard": {"pods": "1500m", "cpu": "1"}, "used": {"pods": "500m"}});
    assert!(validate_status_changed(&new, &old).is_empty());
    new["status"] = json!({"hard": {"pods": "-1", "storage": "1"}, "used": {"pods": "1.5"}});
    assert_eq!(
        texts(&validate_status_changed(&new, &old)),
        [
            "status.hard[pods]: Invalid value: \"-1\": must be greater than or equal to 0",
            "status.hard[storage]: Invalid value: \"storage\": must be a standard resource for \
             quota",
            "status.used[pods]: Invalid value: \"1500m\": must be an integer",
        ]
    );
    new["metadata"]["resourceVersion"] = "".into();
    new["status"] = json!({});
    assert_eq!(
        texts(&validate_status_changed(&new, &old)),
        ["resourceVersion: Required value"]
    );
}

#[tokio::test]
async fn spec_and_status_are_written_separately() {
    let f = Fixture::new("", "resourcequotas").await;
    let created = f
        .create(json!({
            "metadata": {"name": "abc"},
            "spec": {"hard": {"pods": "10"}},
            "status": {"hard": {"pods": "5"}, "used": {"pods": "-1"}},
        }))
        .await
        .unwrap();
    assert_eq!(created["status"], json!({}));

    let mut changed = created.clone();
    changed["status"] = json!({"hard": {"pods": "10"}, "used": {"pods": "3"}});
    changed["spec"]["hard"]["pods"] = "20".into();
    let updated = f.update(Some("status"), &changed).await.unwrap();
    assert_eq!(updated["spec"]["hard"]["pods"], "10");
    assert_eq!(updated["status"]["used"]["pods"], "3");

    let mut changed = updated.clone();
    changed["spec"]["hard"]["pods"] = "20".into();
    changed["status"] = json!({});
    let updated = f.update(None, &changed).await.unwrap();
    assert_eq!(updated["spec"]["hard"]["pods"], "20");
    assert_eq!(updated["status"]["used"]["pods"], "3");

    let mut changed = updated.clone();
    changed["spec"]["scopes"] = json!(["BestEffort"]);
    let refused = f.update(None, &changed).await.unwrap_err();
    assert_eq!(
        causes(&refused),
        ["spec.scopes: Invalid value: [\"BestEffort\"]: field is immutable"]
    );
}
