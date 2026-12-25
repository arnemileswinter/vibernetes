use serde_json::json;
use v8s_api::meta::validation::{is_dns1035_label, is_dns1123_subdomain};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{list, remove, string};
use super::apimachinery::immutable;
use super::{Column, Context, Strategy, conditions};

const SUCCEEDED: &str = "Succeeded";
const FAILED: &str = "Failed";
const RUNNING: &str = "Running";

pub struct StorageVersionMigration;

fn resource(object: &Value) -> &Value {
    object.pointer("/spec/resource").unwrap_or(&Value::Null)
}

fn status(object: &Value) -> &Value {
    object.get("status").unwrap_or(&Value::Null)
}

fn validate(object: &Value) -> ErrorList {
    let path = Path::new("spec").child("resource");
    let mut errors = ErrorList::new();
    let name = string(resource(object), "resource");
    let messages = is_dns1035_label(name);
    if name.is_empty() {
        let detail = "resource is required to be set";
        errors.push(Error::required(&path.child("resource"), detail));
    } else if !messages.is_empty() {
        errors.push(Error::invalid(
            &path.child("resource"),
            name,
            messages.join(","),
        ));
    }
    let group = string(resource(object), "group");
    let messages = is_dns1123_subdomain(group);
    if !group.is_empty() && !messages.is_empty() {
        errors.push(Error::invalid(
            &path.child("group"),
            group,
            messages.join(","),
        ));
    }
    errors
}

fn validate_update(object: &Value, old: &Value) -> ErrorList {
    let mut errors = validate(object);
    errors.append(immutable(
        object.get("spec"),
        old.get("spec"),
        &Path::new("spec"),
    ));
    errors
}

/// A resource version is a decimal number above zero without leading zeros.
fn is_resource_version(version: &str) -> bool {
    !version.starts_with('0') && !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
}

fn validate_status_update(object: &Value, old: &Value) -> ErrorList {
    let path = Path::new("status");
    let mut errors = ErrorList::new();
    let version = string(status(object), "resourceVersion");
    let version_path = path.child("resourceVersion");
    if !version.is_empty() && !is_resource_version(version) {
        let detail = format!("resource version is not well formed: {version}");
        errors.push(Error::invalid(&version_path, version, detail));
    }
    let conditions = list(status(object), "conditions");
    let conditions_path = path.child("conditions");
    errors.append(conditions::validate(conditions, &conditions_path));
    let stored = string(status(old), "resourceVersion");
    if !stored.is_empty() && stored != version {
        errors.push(Error::invalid(&version_path, version, "field is immutable"));
    }
    let now = |kind| conditions::is_true(conditions, kind);
    let before = |kind| conditions::is_true(list(status(old), "conditions"), kind);
    let mut refuse = |detail: &str| {
        let shown = BadValue::Json(Value::Array(conditions.to_vec()));
        errors.push(Error::invalid(&conditions_path, shown, detail));
    };
    if now(SUCCEEDED) && now(FAILED) {
        refuse("Both success and failed conditions cannot be true at the same time");
    }
    if before(SUCCEEDED) && !now(SUCCEEDED) {
        refuse("Success condition cannot be set to false once it is true");
    }
    if before(FAILED) && !now(FAILED) {
        refuse("Failed condition cannot be set to false once it is true");
    }
    errors
}

impl Strategy for StorageVersionMigration {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            Column::new(
                "Name",
                "string",
                "Name must be unique within a namespace. Is required when creating resources, \
                 although some resources may allow a client to request the generation of an \
                 appropriate name automatically. Name is primarily intended for creation \
                 idempotence and configuration definition. Cannot be updated. More info: \
                 https://kubernetes.io/docs/concepts/overview/working-with-objects/names#names",
            ),
            Column::new(
                "Resource",
                "string",
                "The resource that is being migrated. The migrator sends requests to the \
                 endpoint serving the resource. Immutable.",
            ),
            Column::new(
                "Status",
                "string",
                "Conditions represent the latest available observations of the migration's \
                 current state.",
            ),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let resource = resource(object);
        let shown = match (string(resource, "group"), string(resource, "resource")) {
            ("", name) => name.to_owned(),
            (group, name) => format!("{name}.{group}"),
        };
        let state = list(status(object), "conditions")
            .iter()
            .filter(|condition| string(condition, "status") == "True")
            .map(|condition| string(condition, "type"))
            .rfind(|kind| [RUNNING, FAILED, SUCCEEDED].contains(kind))
            .unwrap_or("Unknown");
        vec![json!(shown), json!(state)]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        match ctx.subresource {
            Some("status") => validate_status_update(object, old),
            _ => validate_update(object, old),
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    fn migration(group: &str, name: &str) -> Value {
        json!({
            "metadata": {"name": "test-svm"},
            "spec": {"resource": {"group": group, "resource": name}},
        })
    }

    fn with_status(version: &str, kinds: &[(&str, &str)]) -> Value {
        let mut object = migration("apps", "deployments");
        let conditions: Vec<Value> = kinds
            .iter()
            .map(|(kind, status)| {
                json!({
                    "type": kind, "status": status, "reason": "Because",
                    "lastTransitionTime": "2024-01-01T00:00:00Z",
                })
            })
            .collect();
        object["status"] = json!({"resourceVersion": version, "conditions": conditions});
        object
    }

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn create_table() {
        let label = is_dns1035_label("Bad_Name").join(",");
        let subdomain = is_dns1123_subdomain("Bad_Group").join(",");
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            ("core resource", migration("", "pods"), vec![]),
            ("grouped resource", migration("apps", "deployments"), vec![]),
            (
                "no resource",
                migration("apps", ""),
                vec![
                    "spec.resource.resource: Required value: resource is required to be set".into(),
                ],
            ),
            (
                "resource that is no label",
                migration("apps", "Bad_Name"),
                vec![format!(
                    "spec.resource.resource: Invalid value: \"Bad_Name\": {label}"
                )],
            ),
            (
                "group that is no subdomain",
                migration("Bad_Group", "pods"),
                vec![format!(
                    "spec.resource.group: Invalid value: \"Bad_Group\": {subdomain}"
                )],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(texts(&validate(&object)), expected, "{name}");
        }
    }

    #[test]
    fn spec_is_immutable() {
        let old = migration("apps", "deployments");
        assert_eq!(texts(&validate_update(&old, &old)), [""; 0]);
        let new = migration("apps", "statefulsets");
        assert_eq!(
            texts(&validate_update(&new, &old)),
            [format!(
                "spec: Invalid value: {}: field is immutable",
                new["spec"]
            )]
        );
    }

    #[test]
    fn status_update_table() {
        let conditions_error = |object: &Value, detail: &str| {
            format!(
                "status.conditions: Invalid value: {}: {detail}",
                object["status"]["conditions"]
            )
        };
        let both = with_status("1", &[(SUCCEEDED, "True"), (FAILED, "True")]);
        let unsucceeded = with_status("1", &[(SUCCEEDED, "False")]);
        let unfailed = with_status("1", &[(FAILED, "False")]);
        let cases: Vec<(&str, Value, Value, Vec<String>)> = vec![
            (
                "running",
                with_status("", &[(RUNNING, "True")]),
                with_status("", &[]),
                vec![],
            ),
            (
                "version set once",
                with_status("12", &[]),
                with_status("", &[]),
                vec![],
            ),
            (
                "version changed",
                with_status("13", &[]),
                with_status("12", &[]),
                vec!["status.resourceVersion: Invalid value: \"13\": field is immutable".into()],
            ),
            (
                "version that is no number",
                with_status("abc", &[]),
                with_status("", &[]),
                vec![
                    "status.resourceVersion: Invalid value: \"abc\": resource version is not \
                     well formed: abc"
                        .into(),
                ],
            ),
            (
                "succeeded and failed",
                both.clone(),
                with_status("1", &[]),
                vec![conditions_error(
                    &both,
                    "Both success and failed conditions cannot be true at the same time",
                )],
            ),
            (
                "success taken back",
                unsucceeded.clone(),
                with_status("1", &[(SUCCEEDED, "True")]),
                vec![conditions_error(
                    &unsucceeded,
                    "Success condition cannot be set to false once it is true",
                )],
            ),
            (
                "failure taken back",
                unfailed.clone(),
                with_status("1", &[(FAILED, "True")]),
                vec![conditions_error(
                    &unfailed,
                    "Failed condition cannot be set to false once it is true",
                )],
            ),
            (
                "malformed condition",
                with_status("1", &[("", "True")]),
                with_status("1", &[]),
                vec!["status.conditions[0].type: Required value: is required".into()],
            ),
        ];
        for (name, new, old, expected) in cases {
            assert_eq!(
                texts(&validate_status_update(&new, &old)),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn cells_show_resource_and_state() {
        let cells = |object: &Value| StorageVersionMigration.cells(object);
        assert_eq!(
            cells(&migration("", "pods")),
            [json!("pods"), json!("Unknown")]
        );
        let done = with_status("1", &[(RUNNING, "False"), (SUCCEEDED, "True")]);
        assert_eq!(
            cells(&done),
            [json!("deployments.apps"), json!("Succeeded")]
        );
    }

    #[tokio::test]
    async fn status_is_written_only_through_its_subresource() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            "storagemigration.k8s.io",
            "v1",
            "storageversionmigrations",
        ));
        let user = system_user("test");
        let options = WriteOptions::default();
        let body = with_status("7", &[(RUNNING, "True")]);
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let mut object: Value = serde_json::from_slice(&created.object).unwrap();
        assert!(object.get("status").is_none());

        object["status"] = body["status"].clone();
        object["spec"]["resource"]["resource"] = "statefulsets".into();
        let target = scope.object("test-svm");
        let refused = registry
            .update(&user, &target, object.to_string().as_bytes(), &options)
            .await
            .unwrap_err();
        assert!(refused.message.contains("field is immutable"));

        let written = registry
            .update(
                &user,
                &target.subresource("status"),
                object.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
        let written: Value = serde_json::from_slice(&written.object).unwrap();
        assert_eq!(written["spec"]["resource"]["resource"], "deployments");
        assert_eq!(written["status"]["resourceVersion"], "7");
    }
}
