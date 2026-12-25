use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, int, is_true, opt_string};
use super::apimachinery::immutable;
use super::{
    AGE_COLUMN, BootstrapObject, Column, Context, Generation, NAME_COLUMN, Strategy, field_at,
};

const SYSTEM_PREFIX: &str = "system-";
const HIGHEST_USER_DEFINABLE_PRIORITY: i64 = 1_000_000_000;
const KNOWN_SYSTEM_CLASSES: [(&str, i64); 2] = [
    ("system-node-critical", 2_000_001_000),
    ("system-cluster-critical", 2_000_000_000),
];

pub struct PriorityClass;

const SYSTEM_CLASSES: [(&str, i64, &str); 2] = [
    (
        "system-node-critical",
        2_000_001_000,
        "Used for system critical pods that must not be moved from their current node.",
    ),
    (
        "system-cluster-critical",
        2_000_000_000,
        "Used for system critical pods that must run in the cluster, but can be moved to \
         another node if necessary.",
    ),
];

pub(super) fn bootstrap_objects() -> Vec<BootstrapObject> {
    SYSTEM_CLASSES
        .iter()
        .map(|&(name, value, description)| BootstrapObject {
            gvr: GroupVersionResource::from_static("scheduling.k8s.io", "v1", "priorityclasses"),
            namespace: None,
            object: json!({
                "metadata": {"name": name},
                "value": value,
                "description": description,
            }),
        })
        .collect()
}

impl Strategy for PriorityClass {
    fn generation(&self) -> Generation {
        Generation::Fixed
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(top) = object.as_object_mut() {
            top.entry("preemptionPolicy")
                .or_insert_with(|| "PreemptLowerPriority".into());
        }
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 5] = [
            NAME_COLUMN,
            Column::new(
                "Value",
                "integer",
                "value represents the integer value of this priority class. This is the actual \
                 priority that pods receive when they have the name of this class in their pod \
                 spec.",
            ),
            Column::new(
                "Global-Default",
                "boolean",
                "globalDefault specifies whether this PriorityClass should be considered as the \
                 default priority for pods that do not have any priority class. Only one \
                 PriorityClass can be marked as `globalDefault`. However, if more than one \
                 PriorityClasses exists with their `globalDefault` field set to true, the \
                 smallest value of such global default PriorityClasses will be used as the \
                 default priority.",
            ),
            AGE_COLUMN,
            Column::new(
                "PreemptionPolicy",
                "string",
                "preemptionPolicy is the Policy for preempting pods with lower priority. One of \
                 Never, PreemptLowerPriority. Defaults to PreemptLowerPriority if unset.",
            ),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![
            int(object, "value").unwrap_or(0).into(),
            is_true(object, "globalDefault").into(),
            opt_string(object, "preemptionPolicy").unwrap_or("").into(),
        ]
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_priority_class(object)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = validate_priority_class(object);
        for key in ["value", "preemptionPolicy"] {
            errors.append(immutable(
                field(object, key),
                field(old, key),
                &Path::new(key),
            ));
        }
        errors
    }
}

/// Why a class with the reserved prefix is not one of the system's own; `None` if it is.
fn system_class_error(name: &str, value: i64, global_default: bool) -> Option<String> {
    let Some((_, known)) = KNOWN_SYSTEM_CLASSES.iter().find(|(n, _)| *n == name) else {
        return Some(format!("{name} is not a known system priority class"));
    };
    if *known != value {
        return Some(format!("value of {name} PriorityClass must be {known}"));
    }
    global_default.then(|| format!("globalDefault of {name} PriorityClass must be false"))
}

fn validate_priority_class(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let name = field_at(object, "metadata.name");
    let value = int(object, "value").unwrap_or(0);
    if name.starts_with(SYSTEM_PREFIX) {
        if let Some(reason) = system_class_error(&name, value, is_true(object, "globalDefault")) {
            errors.push(Error::forbidden(
                &Path::new("metadata").child("name"),
                format!(
                    "priority class names with '{SYSTEM_PREFIX}' prefix are reserved for system \
                     use only. error: {reason}"
                ),
            ));
        }
    } else if value > HIGHEST_USER_DEFINABLE_PRIORITY {
        errors.push(Error::forbidden(
            &Path::new("value"),
            format!(
                "maximum allowed value of a user defined priority is \
                 {HIGHEST_USER_DEFINABLE_PRIORITY}"
            ),
        ));
    }
    match opt_string(object, "preemptionPolicy") {
        None | Some("PreemptLowerPriority" | "Never") => {}
        Some("") => errors.push(Error::required(&Path::new("preemptionPolicy"), "")),
        Some(other) => errors.push(Error::not_supported(
            &Path::new("preemptionPolicy"),
            other,
            &["PreemptLowerPriority", "Never"],
        )),
    }
    errors
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::fixture::{Fixture, causes};
    use super::validate_priority_class;

    #[test]
    fn values_and_reserved_names() {
        let class = |name: &str, value: i64, global: bool| json!({"metadata": {"name": name}, "value": value, "globalDefault": global});
        let valid = [
            class("tier1", 100, false),
            class("tier2", 100, true),
            class("tier3", 1_000_000_000, false),
            class("system-node-critical", 2_000_001_000, false),
            class("system-cluster-critical", 2_000_000_000, false),
            json!({"metadata": {"name": "p"}, "value": 1, "preemptionPolicy": "Never"}),
        ];
        for object in valid {
            assert!(validate_priority_class(&object).is_empty(), "{object}");
        }
        let reserved = "metadata.name: Forbidden: priority class names with 'system-' prefix are \
            reserved for system use only. error: ";
        let invalid = [
            (
                class("tier1", 1_000_000_001, false),
                "value: Forbidden: maximum allowed value of a user defined priority is 1000000000"
                    .to_owned(),
            ),
            (
                class("system-something", 100, false),
                format!("{reserved}system-something is not a known system priority class"),
            ),
            (
                class("system-node-critical", 100, false),
                format!("{reserved}value of system-node-critical PriorityClass must be 2000001000"),
            ),
            (
                class("system-cluster-critical", 2_000_000_000, true),
                format!(
                    "{reserved}globalDefault of system-cluster-critical PriorityClass must be \
                     false"
                ),
            ),
            (
                json!({"metadata": {"name": "p"}, "value": 1, "preemptionPolicy": "Sometimes"}),
                "preemptionPolicy: Unsupported value: \"Sometimes\": supported values: \
                 \"PreemptLowerPriority\", \"Never\""
                    .to_owned(),
            ),
            (
                json!({"metadata": {"name": "p"}, "value": 1, "preemptionPolicy": ""}),
                "preemptionPolicy: Required value".to_owned(),
            ),
        ];
        for (object, expected) in invalid {
            let errors: Vec<String> = validate_priority_class(&object)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(errors, [expected]);
        }
    }

    #[tokio::test]
    async fn value_and_policy_are_fixed() {
        let f = Fixture::new("scheduling.k8s.io", "priorityclasses").await;
        let created = f
            .create(json!({"metadata": {"name": "tier1"}, "value": 100}))
            .await
            .unwrap();
        assert_eq!(created["preemptionPolicy"], "PreemptLowerPriority");
        assert_eq!(created["metadata"]["generation"], 1);

        let mut changed = created.clone();
        changed["description"] = "updated".into();
        changed["globalDefault"] = true.into();
        let updated = f.update(None, &changed).await.unwrap();
        assert_eq!(updated["description"], "updated");

        let mut changed = updated.clone();
        changed["value"] = 101.into();
        changed["preemptionPolicy"] = "Never".into();
        let refused = f.update(None, &changed).await.unwrap_err();
        assert_eq!(
            causes(&refused),
            [
                "value: Invalid value: 101: field is immutable",
                "preemptionPolicy: Invalid value: \"Never\": field is immutable",
            ]
        );
    }
}
