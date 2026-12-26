use std::collections::{BTreeMap, BTreeSet};

use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{default_to, field, is_true, list, opt_string, string, string_map};
use super::apimachinery::{immutable, qualified_name};
use super::podspec::validate_topology_selector_term;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

const MAX_PARAMETERS: usize = 512;
const MAX_PARAMETERS_SIZE: usize = 256 * 1024;
const RECLAIM_POLICIES: [&str; 2] = ["Delete", "Retain"];
const BINDING_MODES: [&str; 2] = ["Immediate", "WaitForFirstConsumer"];

const IS_DEFAULT: &str = "storageclass.kubernetes.io/is-default-class";
const BETA_IS_DEFAULT: &str = "storageclass.beta.kubernetes.io/is-default-class";

pub struct StorageClass;

/// Checks the parameters a provisioner or driver is handed.
pub(super) fn validate_parameters(object: &Value, allow_empty: bool) -> ErrorList {
    let path = Path::new("parameters");
    let mut errors = ErrorList::new();
    let parameters: Vec<(&str, &str)> = string_map(object, "parameters").collect();
    if parameters.len() > MAX_PARAMETERS {
        errors.push(Error::too_long(&path, MAX_PARAMETERS));
        return errors;
    }
    let mut size = 0;
    for (key, value) in &parameters {
        if key.is_empty() {
            errors.push(Error::invalid(&path, *key, "field can not be empty."));
        }
        size += key.len() + value.len();
    }
    if size > MAX_PARAMETERS_SIZE {
        errors.push(Error::too_long(&path, MAX_PARAMETERS_SIZE));
    }
    if !allow_empty && parameters.is_empty() {
        errors.push(Error::required(
            &path,
            "must contain at least one key/value pair",
        ));
    }
    errors
}

fn validate(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let provisioner = string(object, "provisioner");
    if provisioner.is_empty() {
        errors.push(Error::required(&Path::new("provisioner"), ""));
    } else {
        errors.append(qualified_name(
            &provisioner.to_lowercase(),
            &Path::new("provisioner"),
        ));
    }
    errors.append(validate_parameters(object, true));
    if let Some(policy) = opt_string(object, "reclaimPolicy")
        && !policy.is_empty()
        && !RECLAIM_POLICIES.contains(&policy)
    {
        errors.push(Error::not_supported(
            &Path::new("reclaimPolicy"),
            policy,
            &RECLAIM_POLICIES,
        ));
    }
    let mode_path = Path::new("volumeBindingMode");
    match opt_string(object, "volumeBindingMode") {
        None => errors.push(Error::required(&mode_path, "")),
        Some(mode) if !BINDING_MODES.contains(&mode) => {
            errors.push(Error::not_supported(&mode_path, mode, &BINDING_MODES));
        }
        Some(_) => {}
    }
    let mut seen: BTreeSet<BTreeMap<&str, BTreeSet<&str>>> = BTreeSet::new();
    for (i, term) in list(object, "allowedTopologies").iter().enumerate() {
        let at = Path::new("allowedTopologies").index(i);
        let (expressions, found) = validate_topology_selector_term(term, &at);
        errors.append(found);
        if !seen.insert(expressions) {
            errors.push(Error::duplicate(&at.child("matchLabelExpressions"), ""));
        }
    }
    errors
}

fn warnings(object: &Value) -> Vec<String> {
    let annotations = object.pointer("/metadata/annotations");
    if annotations.is_none_or(|all| all.get(BETA_IS_DEFAULT).is_none()) {
        return Vec::new();
    }
    vec![format!(
        "metadata.annotations[{BETA_IS_DEFAULT}]: has no effect; use \
         storageclass.kubernetes.io/is-default-class"
    )]
}

impl Strategy for StorageClass {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 6] = [
            NAME_COLUMN,
            Column::new(
                "Provisioner",
                "string",
                "provisioner indicates the type of the provisioner.",
            ),
            Column::new(
                "ReclaimPolicy",
                "string",
                "reclaimPolicy controls the reclaimPolicy for dynamically provisioned \
                 PersistentVolumes of this storage class. Defaults to Delete.",
            ),
            Column::new(
                "VolumeBindingMode",
                "string",
                "volumeBindingMode indicates how PersistentVolumeClaims should be provisioned and \
                 bound.  When unset, VolumeBindingImmediate is used. This field is only honored \
                 by servers that enable the VolumeScheduling feature.",
            ),
            Column::new(
                "AllowVolumeExpansion",
                "string",
                "allowVolumeExpansion shows whether the storage class allow volume expand.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![
            string(object, "provisioner").into(),
            opt_string(object, "reclaimPolicy")
                .unwrap_or("Delete")
                .into(),
            opt_string(object, "volumeBindingMode")
                .unwrap_or("Immediate")
                .into(),
            is_true(object, "allowVolumeExpansion").into(),
        ]
    }

    fn is_default(&self, object: &Value) -> bool {
        let annotations = object.pointer("/metadata/annotations");
        annotations.is_some_and(|all| string(all, IS_DEFAULT) == "true")
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        default_to(object, "reclaimPolicy", "Delete");
        default_to(object, "volumeBindingMode", "Immediate");
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = validate(object);
        for key in [
            "provisioner",
            "parameters",
            "reclaimPolicy",
            "volumeBindingMode",
        ] {
            errors.append(immutable(
                field(object, key),
                field(old, key),
                &Path::new(key),
            ));
        }
        errors
    }

    fn warnings(&self, _ctx: &Context<'_>, object: &Value, _old: Option<&Value>) -> Vec<String> {
        warnings(object)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn class() -> Value {
        json!({
            "metadata": {"name": "fast"},
            "provisioner": "kubernetes.io/foo-provisioner",
            "reclaimPolicy": "Delete",
            "volumeBindingMode": "Immediate",
        })
    }

    #[test]
    fn the_beta_annotation_of_the_default_class_has_no_effect() {
        let mut class = class();
        assert!(warnings(&class).is_empty());
        class["metadata"]["annotations"] = json!({BETA_IS_DEFAULT: "true"});
        assert_eq!(warnings(&class).len(), 1);
    }

    fn texts(object: &Value) -> Vec<String> {
        validate(object).iter().map(ToString::to_string).collect()
    }

    #[test]
    fn valid_classes_pass() {
        assert_eq!(texts(&class()), [""; 0]);
        let mut retained = class();
        retained["reclaimPolicy"] = "Retain".into();
        retained["parameters"] = json!({"foo-parameter": "free/form/string"});
        retained["allowedTopologies"] = json!([
            {"matchLabelExpressions": [{"key": "zone", "values": ["a", "b"]}]},
            {"matchLabelExpressions": [{"key": "zone", "values": ["c"]}]},
        ]);
        assert_eq!(texts(&retained), [""; 0]);
    }

    #[test]
    fn reports_what_upstream_reports() {
        let cases: [(&str, Value, &str); 6] = [
            ("provisioner", json!(""), "provisioner: Required value"),
            (
                "reclaimPolicy",
                json!("Recycle"),
                "reclaimPolicy: Unsupported value: \"Recycle\": supported values: \"Delete\", \
                 \"Retain\"",
            ),
            (
                "volumeBindingMode",
                json!(null),
                "volumeBindingMode: Required value",
            ),
            (
                "volumeBindingMode",
                json!("Later"),
                "volumeBindingMode: Unsupported value: \"Later\": supported values: \
                 \"Immediate\", \"WaitForFirstConsumer\"",
            ),
            (
                "parameters",
                json!({"": "x"}),
                "parameters: Invalid value: \"\": field can not be empty.",
            ),
            (
                "allowedTopologies",
                json!([{"matchLabelExpressions": [{"key": "zone", "values": []}]}]),
                "allowedTopologies[0].matchLabelExpressions[0].values: Required value",
            ),
        ];
        for (key, value, expected) in cases {
            let mut object = class();
            object[key] = value;
            assert_eq!(texts(&object), [expected], "{key}");
        }
        let mut twice = class();
        twice["allowedTopologies"] = json!([
            {"matchLabelExpressions": [{"key": "zone", "values": ["a"]}]},
            {"matchLabelExpressions": [{"key": "zone", "values": ["a"]}]},
        ]);
        assert_eq!(
            texts(&twice),
            ["allowedTopologies[1].matchLabelExpressions: Duplicate value: \"\""]
        );
    }
}
