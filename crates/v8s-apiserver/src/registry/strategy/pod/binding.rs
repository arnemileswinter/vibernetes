//! `pods/binding`: assigns an unscheduled pod to a node.

use serde_json::json;
use v8s_api::ident::{GroupResource, ResourceRef};
use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::{Map, Value};

use super::super::Context;
use super::super::access::{
    child_mut, existing_mut, field, list, map, remove, set, string, string_map,
};
use super::super::apimachinery::{annotations, labels};
use super::super::podspec::{self, Options};
use super::{SCHEDULED, metadata, spec, update_condition};
use crate::registry::WriteOptions;

const INIT_CONTAINER_ANNOTATIONS: [&str; 4] = [
    "pod.beta.kubernetes.io/init-containers",
    "pod.alpha.kubernetes.io/init-containers",
    "pod.beta.kubernetes.io/init-container-statuses",
    "pod.alpha.kubernetes.io/init-container-statuses",
];

fn validate(binding: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let target = binding.get("target").unwrap_or(&Value::Null);
    let (kind, name) = (string(target, "kind"), string(target, "name"));
    let target_path = Path::new("target");
    if !kind.is_empty() && kind != "Node" {
        errors.push(Error::not_supported(
            &target_path.child("kind"),
            kind,
            &["Node", "<empty>"],
        ));
    }
    if name.is_empty() {
        errors.push(Error::required(&target_path.child("name"), ""));
    } else if kind.is_empty() || kind == "Node" {
        for message in is_dns1123_subdomain(name) {
            errors.push(Error::invalid(&target_path.child("name"), name, message));
        }
    }
    let meta = Path::new("metadata");
    errors.append(annotations(
        string_map(metadata(binding), "annotations"),
        &meta.child("annotations"),
    ));
    errors.append(labels(
        string_map(metadata(binding), "labels"),
        &meta.child("labels"),
    ));
    errors
}

fn merge(pod: &mut Value, key: &str, entries: &Map<String, Value>) {
    let Some(Value::Object(metadata)) = child_mut(pod, "metadata") else {
        return;
    };
    let target = metadata
        .entry(key)
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(target) = target.as_object_mut() {
        for (name, value) in entries {
            target.insert(name.clone(), value.clone());
        }
    }
}

pub(super) async fn bind(
    ctx: &Context<'_>,
    target: &ResourceRef,
    binding: Value,
    options: &WriteOptions,
) -> Result<Value, Status> {
    let name = target.name.as_str();
    if string(metadata(&binding), "name") != name {
        return Err(Status::bad_request(
            "name in URL does not match name in Binding object",
        ));
    }
    if let Some(message) = validate(&binding).aggregate() {
        return Err(Status::internal_error(message));
    }
    let resource = GroupResource::new("", "pods/binding");
    let conflict = |cause: String| Status::conflict(&resource, name, cause);
    let node = string(binding.get("target").unwrap_or(&Value::Null), "name");
    let now = ctx.now;
    let assign = |stored: &Value| -> Result<Value, Status> {
        let (uid, version) = (
            string(metadata(&binding), "uid"),
            string(metadata(&binding), "resourceVersion"),
        );
        if !uid.is_empty() && uid != string(metadata(stored), "uid") {
            return Err(conflict(format!(
                "Precondition failed: UID in precondition: {uid}, UID in object meta: {}",
                string(metadata(stored), "uid")
            )));
        }
        if !version.is_empty() && version != string(metadata(stored), "resourceVersion") {
            return Err(conflict(format!(
                "Precondition failed: ResourceVersion in precondition: {version}, \
                 ResourceVersion in object meta: {}",
                string(metadata(stored), "resourceVersion")
            )));
        }
        if field(metadata(stored), "deletionTimestamp").is_some() {
            return Err(conflict(format!(
                "pod {name} is being deleted, cannot be assigned to a host"
            )));
        }
        let assigned = string(spec(stored), "nodeName");
        if !assigned.is_empty() {
            return Err(conflict(format!(
                "pod {name} is already assigned to node {assigned:?}"
            )));
        }
        if !list(spec(stored), "schedulingGates").is_empty() {
            return Err(conflict(format!(
                "pod {name} has non-empty .spec.schedulingGates"
            )));
        }

        let mut pod = stored.clone();
        if let Some(spec) = child_mut(&mut pod, "spec") {
            set(spec, "nodeName", node);
        }
        if let Some(status) = existing_mut(&mut pod, "status") {
            remove(status, "nominatedNodeName");
        }
        let added = map(metadata(&binding), "annotations");
        merge(&mut pod, "annotations", added);
        if let Some(Value::Object(all)) =
            existing_mut(&mut pod, "metadata").and_then(|m| existing_mut(m, "annotations"))
        {
            all.retain(|key, _| !INIT_CONTAINER_ANNOTATIONS.contains(&key.as_str()));
        }
        merge(&mut pod, "labels", map(metadata(&binding), "labels"));
        update_condition(&mut pod, json!({"type": SCHEDULED, "status": "True"}), now);
        if !added.is_empty() {
            let path = Path::new("metadata").child("annotations");
            let mut errors = podspec::validate_pod_specific_annotation_updates(
                metadata(&pod),
                spec(&pod),
                metadata(stored),
                &path,
                &Options::default(),
            );
            let size: usize = string_map(metadata(&pod), "annotations")
                .map(|(key, value)| key.len() + value.len())
                .sum();
            if size > 256 * 1024 {
                errors.push(Error::too_long(&path, 256 * 1024));
            }
            if !errors.is_empty() {
                return Err(Status::invalid(
                    &v8s_api::ident::GroupKind::new("", "Binding"),
                    "",
                    &errors,
                ));
            }
        }
        Ok(pod)
    };
    let pod = ResourceRef {
        subresource: None,
        ..target.clone()
    };
    let written = ctx.registry.amend(ctx.user, &pod, &assign, options).await?;
    let bound: Value = serde_json::from_slice(&written.object).map_err(Status::internal_error)?;
    Ok(json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {"resourceVersion": string(metadata(&bound), "resourceVersion")},
        "status": "Success",
    }))
}
