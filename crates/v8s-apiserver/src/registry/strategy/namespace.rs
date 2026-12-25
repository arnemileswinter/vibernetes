use v8s_api::meta::validation::{ValidateNameFn, is_qualified_name, name_is_dns_label};
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::{Map, Value};

use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, field_at};

const FINALIZER: &str = "kubernetes";
const STANDARD_FINALIZERS: [&str; 3] = [FINALIZER, "orphan", "foregroundDeletion"];
const NAME_LABEL: &str = "kubernetes.io/metadata.name";

pub struct Namespace;

fn object_at<'a>(object: &'a mut Value, field: &str) -> Option<&'a mut Map<String, Value>> {
    object
        .as_object_mut()?
        .entry(field)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
}

fn spec_finalizers(object: &Value) -> Option<&Value> {
    object.get("spec")?.get("finalizers")
}

fn set_spec_finalizers(object: &mut Value, finalizers: Option<Value>) {
    if let Some(spec) = object_at(object, "spec") {
        match finalizers {
            Some(finalizers) => spec.insert("finalizers".to_owned(), finalizers),
            None => spec.remove("finalizers"),
        };
    }
}

fn label_with_name(object: &mut Value) {
    let name = object.pointer("/metadata/name").cloned();
    let labels = object_at(object, "metadata").and_then(|metadata| {
        metadata
            .entry("labels")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
    });
    if let (Some(labels), Some(name)) = (labels, name) {
        labels.insert(NAME_LABEL.to_owned(), name);
    }
}

fn validate_finalizers(object: &Value, indexed: bool) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("spec").child("finalizers");
    let finalizers = spec_finalizers(object).and_then(Value::as_array);
    for (i, finalizer) in finalizers.into_iter().flatten().enumerate() {
        let name = finalizer.as_str().unwrap_or_default();
        let path = if indexed { path.index(i) } else { path.clone() };
        for message in is_qualified_name(name) {
            errors.push(Error::invalid(&path, name, message));
        }
        if !name.contains('/') && !STANDARD_FINALIZERS.contains(&name) {
            errors.push(Error::invalid(
                &path,
                name,
                "name is neither a standard finalizer name nor is it fully qualified",
            ));
        }
    }
    errors
}

fn validate_status(object: &Value) -> ErrorList {
    let phase = field_at(object, "status.phase");
    let deleting = object
        .pointer("/metadata/deletionTimestamp")
        .is_some_and(|t| !t.is_null());
    let (wanted, detail) = if deleting {
        (
            "Terminating",
            "may only be 'Terminating' if `deletionTimestamp` is not empty",
        )
    } else {
        (
            "Active",
            "may only be 'Active' if `deletionTimestamp` is empty",
        )
    };
    if phase == wanted {
        return ErrorList::new();
    }
    Error::invalid(&Path::new("status").child("Phase"), phase, detail).into()
}

impl Strategy for Namespace {
    fn name_validator(&self) -> ValidateNameFn {
        name_is_dns_label
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn returns_deleted_object(&self) -> bool {
        true
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["status.phase", "name"]
    }

    fn field(&self, object: &Value, name: &str) -> String {
        match name {
            "name" => field_at(object, "metadata.name"),
            _ => field_at(object, name),
        }
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new("Status", "string", "The status of the namespace"),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![object.pointer("/status/phase").cloned().unwrap_or_default()]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(status) = object_at(object, "status") {
            status.clear();
            status.insert("phase".to_owned(), "Active".into());
        }
        let mut finalizers = spec_finalizers(object)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if !finalizers.iter().any(|f| f == FINALIZER) {
            finalizers.push(FINALIZER.into());
        }
        set_spec_finalizers(object, Some(finalizers.into()));
        label_with_name(object);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource != Some("finalize") {
            set_spec_finalizers(object, spec_finalizers(old).cloned());
        }
        label_with_name(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_finalizers(object, false)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, _old: &Value) -> ErrorList {
        match ctx.subresource {
            Some("status") => validate_status(object),
            Some("finalize") => validate_finalizers(object, true),
            _ => validate_finalizers(object, false),
        }
    }

    fn update_subresource(&self, subresource: &str, object: Value, old: &Value) -> Option<Value> {
        if subresource != "finalize" {
            return None;
        }
        let mut result = object;
        if let Some(top) = result.as_object_mut() {
            match old.get("status") {
                Some(status) => top.insert("status".to_owned(), status.clone()),
                None => top.remove("status"),
            };
        }
        Some(result)
    }

    fn begin_delete(&self, object: &mut Value) -> Result<bool, Status> {
        let held = spec_finalizers(object)
            .and_then(Value::as_array)
            .is_some_and(|finalizers| !finalizers.is_empty());
        if held && let Some(status) = object_at(object, "status") {
            status.insert("phase".to_owned(), "Terminating".into());
        }
        Ok(held)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::fixture::{Fixture, causes};
    use super::{validate_finalizers, validate_status};

    fn texts(errors: &v8s_api::status::field::ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn finalizer_names() {
        let with = |finalizers: &[&str]| json!({"spec": {"finalizers": finalizers}});
        for valid in [
            &[][..],
            &["kubernetes"],
            &["example.com/something", "example.com/other"],
            &["orphan", "foregroundDeletion"],
        ] {
            assert!(
                validate_finalizers(&with(valid), false).is_empty(),
                "{valid:?}"
            );
        }
        assert_eq!(
            texts(&validate_finalizers(&with(&["kubernetes", "other"]), true)),
            [
                "spec.finalizers[1]: Invalid value: \"other\": name is neither a standard \
              finalizer name nor is it fully qualified"
            ]
        );
        let errors = texts(&validate_finalizers(&with(&["-bad/x", "bad name"]), false));
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(
            errors
                .iter()
                .all(|e| e.starts_with("spec.finalizers: Invalid value: "))
        );
    }

    #[test]
    fn phase_follows_deletion() {
        let ns = |deleting: bool, phase: &str| {
            let mut object = json!({"metadata": {"name": "foo"}, "status": {"phase": phase}});
            if deleting {
                object["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z".into();
            }
            object
        };
        assert!(validate_status(&ns(false, "Active")).is_empty());
        assert!(validate_status(&ns(true, "Terminating")).is_empty());
        assert_eq!(
            texts(&validate_status(&ns(false, "Terminating"))),
            [
                "status.Phase: Invalid value: \"Terminating\": may only be 'Active' if \
              `deletionTimestamp` is empty"
            ]
        );
        assert_eq!(
            texts(&validate_status(&ns(true, "Active"))),
            [
                "status.Phase: Invalid value: \"Active\": may only be 'Terminating' if \
              `deletionTimestamp` is not empty"
            ]
        );
        assert_eq!(texts(&validate_status(&ns(false, ""))).len(), 1);
    }

    #[tokio::test]
    async fn each_subresource_writes_its_part() {
        let f = Fixture::new("", "namespaces").await;
        let created = f
            .create(json!({
                "metadata": {"name": "foo"},
                "spec": {"finalizers": ["example.com/org"]},
                "status": {"phase": "Terminating"},
            }))
            .await
            .unwrap();
        assert_eq!(
            created["spec"]["finalizers"],
            json!(["example.com/org", "kubernetes"])
        );
        assert_eq!(created["status"], json!({"phase": "Active"}));
        assert_eq!(
            created["metadata"]["labels"]["kubernetes.io/metadata.name"],
            "foo"
        );

        let mut changed = created.clone();
        changed["spec"]["finalizers"] = json!([]);
        changed["status"]["phase"] = "Terminating".into();
        changed["metadata"]["labels"] = json!({"a": "b"});
        let updated = f.update(None, &changed).await.unwrap();
        assert_eq!(updated["spec"], created["spec"]);
        assert_eq!(updated["status"], created["status"]);
        assert_eq!(
            updated["metadata"]["labels"],
            json!({"a": "b", "kubernetes.io/metadata.name": "foo"})
        );

        let mut changed = updated.clone();
        changed["status"]["phase"] = "Terminating".into();
        let refused = f.update(Some("status"), &changed).await.unwrap_err();
        assert_eq!(
            causes(&refused),
            [
                "status.Phase: Invalid value: \"Terminating\": may only be 'Active' if \
              `deletionTimestamp` is empty"
            ]
        );

        let mut changed = updated.clone();
        changed["spec"]["finalizers"] = json!(["bogus"]);
        let refused = f.update(Some("finalize"), &changed).await.unwrap_err();
        assert_eq!(
            causes(&refused),
            [
                "spec.finalizers[0]: Invalid value: \"bogus\": name is neither a standard \
              finalizer name nor is it fully qualified"
            ]
        );
        changed["spec"]["finalizers"] = json!(["kubernetes"]);
        changed["status"]["phase"] = "Terminating".into();
        let finalized = f.update(Some("finalize"), &changed).await.unwrap();
        assert_eq!(finalized["spec"]["finalizers"], json!(["kubernetes"]));
        assert_eq!(finalized["status"], json!({"phase": "Active"}));

        let refused = f
            .create(json!({"metadata": {"name": "bar"}, "spec": {"finalizers": ["nope"]}}))
            .await
            .unwrap_err();
        assert_eq!(
            causes(&refused),
            [
                "spec.finalizers: Invalid value: \"nope\": name is neither a standard finalizer \
              name nor is it fully qualified"
            ]
        );
    }
}
