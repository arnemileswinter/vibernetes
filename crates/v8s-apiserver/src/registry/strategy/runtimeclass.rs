use std::collections::{BTreeSet, HashSet};

use serde_json::json;
use v8s_api::meta::validation::is_dns1123_label;
use v8s_api::status::field::{BadValue, Error, ErrorList, ErrorType, Path};
use v8s_api::value::Value;

use super::access::{at, field, list, string, string_map};
use super::apimachinery::labels;
use super::resources::{RequirementOptions, validate_container_requirements};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct RuntimeClass;

fn validate_handler(object: &Value) -> ErrorList {
    let handler = string(object, "handler");
    if handler.is_empty() {
        return Error::required(&Path::new("handler"), "").into();
    }
    is_dns1123_label(handler)
        .into_iter()
        .map(|message| Error::invalid(&Path::new("handler"), handler, message))
        .collect()
}

fn validate_runtime_class(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(fixed) = at(object, "overhead/podFixed") {
        errors.append(validate_container_requirements(
            &json!({"limits": fixed}),
            &BTreeSet::new(),
            &Path::new("overhead"),
            RequirementOptions::default(),
        ));
    }
    let Some(scheduling) = field(object, "scheduling") else {
        return errors;
    };
    let path = Path::new("scheduling");
    errors.append(labels(
        string_map(scheduling, "nodeSelector"),
        &path.child("nodeSelector"),
    ));
    let mut seen = HashSet::new();
    for (i, toleration) in list(scheduling, "tolerations").iter().enumerate() {
        let key = ["key", "operator", "value", "effect"].map(|k| string(toleration, k));
        if !seen.insert(key) {
            let [key, operator, value, effect] = key.map(Value::from);
            let seconds = toleration
                .get("tolerationSeconds")
                .cloned()
                .unwrap_or_default();
            errors.push(Error {
                error_type: ErrorType::Duplicate,
                field: path.child("tolerations").index(i).to_string(),
                bad_value: BadValue::Omitted,
                detail: format!(
                    "{{\"Key\":{key},\"Operator\":{operator},\"Value\":{value},\
                     \"Effect\":{effect},\"TolerationSeconds\":{seconds}}}"
                ),
            });
        }
    }
    errors
}

impl Strategy for RuntimeClass {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn allow_create_on_update(&self) -> bool {
        true
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new("Handler", "string", ""),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![string(object, "handler").into()]
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = validate_runtime_class(object);
        errors.append(validate_handler(object));
        errors
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = validate_runtime_class(object);
        if string(object, "handler") != string(old, "handler") {
            errors.push(Error::invalid(
                &Path::new("handler"),
                BadValue::Json(Value::Null),
                "field is immutable",
            ));
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::fixture::{Fixture, causes};

    fn class(handler: &str, mut object: Value) -> Value {
        object["metadata"] = json!({"name": "foo"});
        object["handler"] = handler.into();
        object
    }

    #[tokio::test]
    async fn create_rules() {
        let f = Fixture::new("node.k8s.io", "runtimeclasses").await;
        let valid = [
            class("bar", json!({})),
            class(
                "foo-123",
                json!({"overhead": {"podFixed": {"cpu": "10", "memory": "10G"}}}),
            ),
            class(
                "f",
                json!({"scheduling": {
                    "nodeSelector": {"featureA": "enabled", "featureB": "enabled"},
                    "tolerations": [
                        {"key": "valid", "operator": "Exists", "effect": "NoSchedule"},
                        {"key": "valid", "operator": "Exists", "effect": "NoExecute"},
                    ],
                }}),
            ),
        ];
        for (i, mut object) in valid.into_iter().enumerate() {
            object["metadata"]["name"] = format!("valid-{i}").into();
            f.create(object).await.unwrap();
        }
        let label = "a lowercase RFC 1123 label must consist of lower case alphanumeric \
            characters or '-', and must start and end with an alphanumeric character (e.g. \
            'my-name',  or '123-abc', regex used for validation is \
            '[a-z0-9]([-a-z0-9]*[a-z0-9])?')";
        let invalid = [
            (
                class("", json!({})),
                vec!["handler: Required value".to_owned()],
            ),
            (
                class("foo/bar", json!({})),
                vec![format!("handler: Invalid value: \"foo/bar\": {label}")],
            ),
            (
                class("FOO", json!({})),
                vec![format!("handler: Invalid value: \"FOO\": {label}")],
            ),
            (
                class("-foo", json!({})),
                vec![format!("handler: Invalid value: \"-foo\": {label}")],
            ),
            (
                class("bar", json!({"overhead": {"podFixed": {"cpu": "-10"}}})),
                vec![
                    "overhead.limits[cpu]: Invalid value: \"-10\": must be greater than or \
                     equal to 0"
                        .to_owned(),
                ],
            ),
            (
                class(
                    "bar",
                    json!({"scheduling": {"tolerations": [
                        {"key": "valid", "operator": "Exists", "effect": "NoExecute",
                         "tolerationSeconds": 5},
                        {"key": "valid", "operator": "Exists", "effect": "NoExecute",
                         "tolerationSeconds": 10},
                    ]}}),
                ),
                vec![
                    "scheduling.tolerations[1]: Duplicate value: {\"Key\":\"valid\",\
                     \"Operator\":\"Exists\",\"Value\":\"\",\"Effect\":\"NoExecute\",\
                     \"TolerationSeconds\":10}"
                        .to_owned(),
                ],
            ),
        ];
        for (object, expected) in invalid {
            let refused = f.create(object.clone()).await.unwrap_err();
            assert_eq!(causes(&refused), expected, "{object}");
        }
        let refused = f
            .create(class(
                "bar",
                json!({"scheduling": {"nodeSelector": {"not a valid key": "x"}}}),
            ))
            .await
            .unwrap_err();
        assert!(causes(&refused)[0].starts_with("scheduling.nodeSelector: Invalid value: "));
    }

    #[tokio::test]
    async fn handler_is_fixed() {
        let f = Fixture::new("node.k8s.io", "runtimeclasses").await;
        let created = f.create(class("bar", json!({}))).await.unwrap();
        let mut changed = created.clone();
        changed["overhead"] = json!({"podFixed": {"cpu": "1"}});
        let updated = f.update(None, &changed).await.unwrap();
        let mut changed = updated.clone();
        changed["handler"] = "somethingelse".into();
        let refused = f.update(None, &changed).await.unwrap_err();
        assert_eq!(
            causes(&refused),
            ["handler: Invalid value: null: field is immutable"]
        );
    }
}
