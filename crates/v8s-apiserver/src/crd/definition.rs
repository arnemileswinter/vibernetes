//! The CustomResourceDefinition resource itself: defaults, validation, and the mark a
//! delete leaves for the cleanup of the definition's instances.

use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use v8s_api::status::Status;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};

use super::rules::CelRules;
use super::types::{CLEANUP_FINALIZER, Definition, Skipped, drop_unreadable_schemas};
use super::{conditions, validation, warnings};
use crate::registry::strategy::{
    CREATED_AT_COLUMN, Column, Context, NAME_COLUMN, Strategy, created_at,
};

pub struct CustomResourceDefinition;

fn object_at<'a>(object: &'a mut Value, field: &str) -> Option<&'a mut Map<String, Value>> {
    object
        .as_object_mut()?
        .entry(field)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
}

fn set_defaults(object: &mut Value) {
    let Some(spec) = object_at(object, "spec") else {
        return;
    };
    if let Some(names) = spec.get_mut("names").and_then(Value::as_object_mut) {
        let kind = names
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let unset = |names: &Map<String, Value>, key: &str| {
            names
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .is_empty()
        };
        if unset(names, "singular") {
            names.insert("singular".to_owned(), kind.to_lowercase().into());
        }
        if unset(names, "listKind") && !kind.is_empty() {
            names.insert("listKind".to_owned(), format!("{kind}List").into());
        }
    }
    if spec.get("conversion").is_none_or(Value::is_null) {
        spec.insert("conversion".to_owned(), json!({"strategy": "None"}));
    }
    if let Some(service) = spec
        .get_mut("conversion")
        .and_then(|c| c.pointer_mut("/webhook/clientConfig/service"))
        .and_then(Value::as_object_mut)
        && service.get("port").is_none_or(Value::is_null)
    {
        service.insert("port".to_owned(), 443.into());
    }
}

/// Records the storage version among the versions objects may be stored in.
fn track_stored_version(object: &mut Value) {
    let storage = object
        .pointer("/spec/versions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|v| v.get("storage").and_then(Value::as_bool) == Some(true))
        .and_then(|v| v.get("name"))
        .cloned();
    let (Some(storage), Some(status)) = (storage, object_at(object, "status")) else {
        return;
    };
    let stored = status
        .entry("storedVersions")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(stored) = stored.as_array_mut()
        && !stored.contains(&storage)
    {
        stored.push(storage);
    }
}

fn parse<S>(object: &Value) -> Result<Definition<S>, ErrorList>
where
    Definition<S>: DeserializeOwned,
{
    serde_json::from_value(object.clone()).map_err(|e| {
        ErrorList::from(Error::invalid(
            &Path::new(""),
            BadValue::Omitted,
            e.to_string(),
        ))
    })
}

impl Strategy for CustomResourceDefinition {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 8] = [
            NAME_COLUMN,
            Column::new("Scope", "string", "Cluster/Namespaced"),
            Column::new("Versions", "string", "Served versions"),
            CREATED_AT_COLUMN,
            Column::new("Group", "string", "API group").wide(),
            Column::new("Kind", "string", "CustomResource kind").wide(),
            Column::new("ShortNames", "string", "Short names").wide(),
            Column::new("Established", "boolean", "Established status").wide(),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let text = |path| {
            let found = object.pointer(path).and_then(Value::as_str);
            Value::from(found.unwrap_or_default())
        };
        let items = |path| {
            let found = object.pointer(path).and_then(Value::as_array);
            found.into_iter().flatten()
        };
        let mut versions: Vec<String> = items("/spec/versions")
            .filter(|version| version["served"] == true)
            .filter_map(|version| {
                let name = version["name"].as_str()?;
                let storage = version["storage"] == true;
                Some(format!("{name}{}", if storage { "(storage)" } else { "" }))
            })
            .collect();
        versions.sort_unstable();
        let short_names: Vec<&str> = items("/spec/names/shortNames")
            .filter_map(Value::as_str)
            .collect();
        let established = items("/status/conditions")
            .any(|condition| condition["type"] == "Established" && condition["status"] == "True");
        vec![
            text("/spec/scope"),
            versions.join(",").into(),
            created_at(object),
            text("/spec/group"),
            text("/spec/names/kind"),
            short_names.join(",").into(),
            established.into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set_defaults(object);
        if let Some(top) = object.as_object_mut() {
            top.insert("status".to_owned(), json!({}));
        }
        track_stored_version(object);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
        if ctx.subresource.is_none() {
            track_stored_version(object);
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        match parse(object) {
            Ok(crd) => validation::validate_create(&crd, object, Some(&CelRules::default())),
            Err(errors) => errors,
        }
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            return match parse::<Skipped>(object) {
                Ok(crd) => validation::validate_status_update(&crd),
                Err(errors) => errors,
            };
        }
        // One stored with schemas that nest too deep can still be changed around them, or
        // it could not be deleted.
        let mut readable = old.clone();
        if drop_unreadable_schemas(&mut readable) && object.get("spec") == old.get("spec") {
            return match (parse::<Skipped>(object), parse::<Skipped>(old)) {
                (Ok(crd), Ok(old)) => validation::validate_api_approval(&crd, Some(&old)),
                (Err(errors), _) | (_, Err(errors)) => errors,
            };
        }
        let rules = CelRules::replacing(old);
        match (parse(object), parse(&readable)) {
            (Ok(crd), Ok(old)) => validation::validate_update(&crd, object, &old, Some(&rules)),
            (Err(errors), _) | (_, Err(errors)) => errors,
        }
    }

    fn warnings(&self, ctx: &Context<'_>, object: &Value, old: Option<&Value>) -> Vec<String> {
        match ctx.subresource {
            None => warnings::of_definition(object, old),
            Some(_) => Vec::new(),
        }
    }

    fn begin_delete(&self, object: &mut Value) -> Result<bool, Status> {
        if object
            .pointer("/metadata/deletionTimestamp")
            .is_some_and(|t| !t.is_null())
        {
            return Ok(false);
        }
        if let Some(metadata) = object_at(object, "metadata") {
            let finalizers = metadata
                .entry("finalizers")
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(finalizers) = finalizers.as_array_mut()
                && !finalizers.iter().any(|f| f == CLEANUP_FINALIZER)
            {
                finalizers.push(CLEANUP_FINALIZER.into());
            }
        }
        conditions::set(
            object,
            &conditions::condition(
                "Terminating",
                "True",
                "InstanceDeletionPending",
                "CustomResourceDefinition marked for deletion; CustomResource deletion will \
                 begin soon",
            ),
            &crate::registry::now().to_string(),
        );
        Ok(false)
    }
}
