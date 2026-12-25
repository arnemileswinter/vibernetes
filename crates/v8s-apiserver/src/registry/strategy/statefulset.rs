use serde_json::json;
use v8s_api::meta::validation::{ValidateNameFn, name_is_dns_label};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{
    at, child_mut, default_to, existing_mut, field, int, list, list_mut, remove, set, string,
};
use super::apimachinery::{
    self, dns1123_label, immutable, nonnegative, not_more_than_100_percent, positive_int_or_percent,
};
use super::deployment::int_or_percent_value;
use super::persistentvolumeclaim;
use super::podspec::{self, Options};
use super::replicaset::{
    validate_collision_count, validate_replica_counts, validate_selector, validate_selector_matches,
};
use super::scale;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct StatefulSet;

#[cfg(test)]
mod tests;

const COLUMNS: [Column; 5] = [
    NAME_COLUMN,
    Column::new("Ready", "string", "Number of the pod with ready state"),
    AGE_COLUMN,
    Column::new(
        "Containers",
        "string",
        "Names of each container in the template.",
    )
    .wide(),
    Column::new(
        "Images",
        "string",
        "Images referenced by each container in the template.",
    )
    .wide(),
];

/// What validation of an update tolerates because the fields are immutable anyway.
#[derive(Clone, Copy, Default)]
struct SetOptions {
    allow_invalid_service_name: bool,
    skip_template: bool,
    skip_claim_templates: bool,
}

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn drop_disabled_fields(object: &mut Value, old: Option<&Value>) {
    if let Some(template) = object.pointer_mut("/spec/template") {
        podspec::drop_disabled_fields(template, old.and_then(|old| at(old, "spec/template")));
    }
}

/// Fills in the defaults of a `StatefulSet`.
pub fn set_defaults(object: &mut Value) {
    let Some(spec) = child_mut(object, "spec") else {
        return;
    };
    default_to(spec, "podManagementPolicy", "OrderedReady");
    if let Some(strategy) = child_mut(spec, "updateStrategy") {
        if string(strategy, "type").is_empty() {
            set(strategy, "type", "RollingUpdate");
            default_to(strategy, "rollingUpdate", json!({}));
        }
        if string(strategy, "type") == "RollingUpdate"
            && let Some(rolling_update) = existing_mut(strategy, "rollingUpdate")
        {
            default_to(rolling_update, "partition", 0);
            default_to(rolling_update, "maxUnavailable", 1);
        }
    }
    if let Some(policy) = child_mut(spec, "persistentVolumeClaimRetentionPolicy") {
        default_to(policy, "whenDeleted", "Retain");
        default_to(policy, "whenScaled", "Retain");
    }
    default_to(spec, "replicas", 1);
    default_to(spec, "revisionHistoryLimit", 10);
    if let Some(pod) = spec.pointer_mut("/template/spec") {
        podspec::set_defaults(pod);
    }
    for claim in list_mut(spec, "volumeClaimTemplates") {
        if let Some(claim_spec) = child_mut(claim, "spec") {
            persistentvolumeclaim::set_spec_defaults(claim_spec);
        }
        if let Some(status) = child_mut(claim, "status") {
            default_to(status, "phase", "Pending");
        }
    }
}

fn validate_update_strategy(strategy: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let rolling_update = field(strategy, "rollingUpdate");
    let only_rolling = |rolling_update: &Value| {
        Error::invalid(
            &path.child("rollingUpdate"),
            rolling_update,
            "only allowed for updateStrategy 'RollingUpdate'",
        )
    };
    match string(strategy, "type") {
        "" => errors.push(Error::required(path, "")),
        "OnDelete" | "Recreate" => {
            if let Some(rolling_update) = rolling_update {
                errors.push(only_rolling(rolling_update));
            }
        }
        "RollingUpdate" => {
            let Some(rolling_update) = rolling_update else {
                return errors;
            };
            let path = path.child("rollingUpdate");
            errors.append(nonnegative(
                int(rolling_update, "partition").unwrap_or(0),
                &path.child("partition"),
            ));
            if let Some(max_unavailable) = field(rolling_update, "maxUnavailable") {
                let path = path.child("maxUnavailable");
                errors.append(positive_int_or_percent(max_unavailable, &path));
                if int_or_percent_value(max_unavailable) == 0 {
                    errors.push(Error::invalid(&path, max_unavailable, "cannot be 0"));
                }
                errors.append(not_more_than_100_percent(max_unavailable, &path));
            }
        }
        _ => errors.push(Error::invalid(
            path,
            strategy,
            "must be 'RollingUpdate', 'OnDelete', or 'Recreate'",
        )),
    }
    errors
}

fn validate_retention_policy(policy: Option<&Value>, path: &Path) -> ErrorList {
    let Some(policy) = policy else {
        return ErrorList::new();
    };
    ["whenDeleted", "whenScaled"]
        .iter()
        .filter(|key| !["Retain", "Delete"].contains(&string(policy, key)))
        .map(|key| {
            Error::not_supported(&path.child(key), string(policy, key), &["Retain", "Delete"])
        })
        .collect()
}

/// The template as its pods will see it: the pod name decides hostname and subdomain,
/// and every claim template is a volume.
fn template_to_validate(spec: &Value) -> Value {
    let mut template = field(spec, "template")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let claims = list(spec, "volumeClaimTemplates");
    let Some(pod_spec) = child_mut(&mut template, "spec") else {
        return template;
    };
    remove(pod_spec, "subdomain");
    remove(pod_spec, "hostname");
    if claims.is_empty() {
        return template;
    }
    let claim_name = |claim: &Value| {
        at(claim, "metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let names: std::collections::BTreeSet<String> = claims.iter().map(claim_name).collect();
    let mut volumes: Vec<Value> = names
        .iter()
        .map(|name| json!({"name": name, "persistentVolumeClaim": {"claimName": name}}))
        .collect();
    volumes.extend(
        list(pod_spec, "volumes")
            .iter()
            .filter(|volume| !names.contains(string(volume, "name")))
            .cloned(),
    );
    set(pod_spec, "volumes", volumes);
    template
}

fn validate_spec(spec: &Value, old_spec: Option<&Value>, options: SetOptions) -> ErrorList {
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    match string(spec, "podManagementPolicy") {
        "" => errors.push(Error::required(&path.child("podManagementPolicy"), "")),
        "OrderedReady" | "Parallel" => {}
        other => errors.push(Error::invalid(
            &path.child("podManagementPolicy"),
            other,
            "must be 'OrderedReady' or 'Parallel'",
        )),
    }
    errors.append(validate_update_strategy(
        field(spec, "updateStrategy").unwrap_or(&Value::Null),
        &path.child("updateStrategy"),
    ));
    errors.append(validate_retention_policy(
        field(spec, "persistentVolumeClaimRetentionPolicy"),
        &path.child("persistentVolumeClaimRetentionPolicy"),
    ));
    if !options.skip_claim_templates {
        let claims_path = path.child("volumeClaimTemplates");
        for (i, claim) in list(spec, "volumeClaimTemplates").iter().enumerate() {
            let claim_path = claims_path.index(i);
            errors.append(persistentvolumeclaim::no_class_annotation(
                claim.get("metadata"),
                &claim_path.child("metadata"),
            ));
            errors.append(persistentvolumeclaim::validate_claim_spec(
                claim.get("spec").unwrap_or(&Value::Null),
                &claim_path.child("spec"),
                persistentvolumeclaim::SpecOptions::default(),
            ));
        }
    }
    for key in ["replicas", "minReadySeconds"] {
        errors.append(nonnegative(int(spec, key).unwrap_or(0), &path.child(key)));
    }
    if let Some(start) = at(spec, "ordinals/start").and_then(Value::as_i64) {
        errors.append(nonnegative(start, &path.child("ordinals.start")));
    }
    let service_name = string(spec, "serviceName");
    if !options.allow_invalid_service_name && !service_name.is_empty() {
        errors.append(dns1123_label(service_name, &path.child("serviceName")));
    }
    let (selector_errors, selector) = validate_selector(spec, &path, "statefulset", "");
    errors.append(selector_errors);
    let template_path = path.child("template");
    if let Some(selector) = selector {
        let template = template_to_validate(spec);
        errors.append(validate_selector_matches(
            &template,
            &selector,
            &template_path,
        ));
        let pod_options = Options::for_template(
            Some(&template),
            old_spec.and_then(|old| field(old, "template")),
        );
        if !options.skip_template {
            errors.append(podspec::validate_template(
                &template,
                &template_path,
                &pod_options,
            ));
        }
        let meta = template.get("metadata").unwrap_or(&Value::Null);
        let annotations = template_path.child("annotations");
        errors.append(apimachinery::labels(
            super::access::string_map(meta, "labels"),
            &template_path.child("labels"),
        ));
        errors.append(apimachinery::annotations(
            super::access::string_map(meta, "annotations"),
            &annotations,
        ));
        errors.append(podspec::validate_pod_specific_annotations(
            meta,
            template.get("spec").unwrap_or(&Value::Null),
            &annotations,
            &pod_options,
        ));
    }
    let pod_spec = at(spec, "template/spec").unwrap_or(&Value::Null);
    let restart_policy = string(pod_spec, "restartPolicy");
    if restart_policy != "Always" {
        errors.push(Error::not_supported(
            &template_path.child("spec").child("restartPolicy"),
            restart_policy,
            &["Always"],
        ));
    }
    if int(pod_spec, "activeDeadlineSeconds").is_some() {
        errors.push(Error::forbidden(
            &template_path.child("spec").child("activeDeadlineSeconds"),
            "activeDeadlineSeconds in StatefulSet is not Supported",
        ));
    }
    errors
}

fn validate_update(object: &Value, old: &Value) -> ErrorList {
    let (new_spec, old_spec) = (spec(object), spec(old));
    let mut options = SetOptions {
        allow_invalid_service_name: true,
        skip_template: false,
        skip_claim_templates: true,
    };
    options.skip_template = !validate_spec(old_spec, None, options).is_empty();
    let path = Path::new("spec");
    let mut errors = validate_spec(new_spec, Some(old_spec), options);
    for key in [
        "selector",
        "volumeClaimTemplates",
        "serviceName",
        "podManagementPolicy",
    ] {
        errors.append(immutable(
            field(new_spec, key),
            field(old_spec, key),
            &path.child(key),
        ));
    }
    errors
}

fn validate_status(object: &Value, old: &Value) -> ErrorList {
    let status = object.get("status").unwrap_or(&Value::Null);
    let mut errors = validate_replica_counts(
        status,
        &Path::new("status"),
        &[
            "replicas",
            "readyReplicas",
            "currentReplicas",
            "updatedReplicas",
            "availableReplicas",
            "observedGeneration",
            "collisionCount",
        ],
        &[
            "readyReplicas",
            "currentReplicas",
            "updatedReplicas",
            "availableReplicas",
        ],
        "status.readyReplicas",
    );
    errors.append(validate_collision_count(object, old));
    errors
}

impl Strategy for StatefulSet {
    fn name_validator(&self) -> ValidateNameFn {
        name_is_dns_label
    }

    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let count = |path: &str| at(object, path).and_then(Value::as_i64).unwrap_or(0);
        let (names, images) =
            podspec::container_cells(at(object, "spec/template").unwrap_or(&Value::Null));
        vec![
            format!(
                "{}/{}",
                count("status/readyReplicas"),
                count("spec/replicas")
            )
            .into(),
            names.into(),
            images.into(),
        ]
    }

    fn foreign_subresources(&self) -> &'static [&'static str] {
        &["scale"]
    }

    fn subresource_view(&self, subresource: &str, object: &Value) -> Option<Value> {
        (subresource == "scale").then(|| scale::view(object, scale::label_selector(object)))
    }

    fn update_subresource(&self, subresource: &str, object: Value, old: &Value) -> Option<Value> {
        (subresource == "scale").then(|| scale::apply(&object, old))
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        drop_disabled_fields(object, None);
        set_defaults(object);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource != Some("status") {
            drop_disabled_fields(object, Some(old));
            set_defaults(object);
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(spec(object), None, SetOptions::default())
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        match ctx.subresource {
            Some("status") => validate_status(object, old),
            _ => validate_update(object, old),
        }
    }
}
