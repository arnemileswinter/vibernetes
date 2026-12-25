use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

use v8s_api::meta::validation::{
    DNS1123_SUBDOMAIN_MAX_LENGTH, is_dns1123_label, is_dns1123_subdomain, is_label_value,
};
use v8s_api::status::field::{BadValue, Error, ErrorList, ErrorType, Path};
use v8s_api::value::Value;

use super::access::{at, existing_mut, int, is_true, list, list_mut, map, remove, set, string};
use super::apimachinery::{legacy_cidr, parse_cidr_sloppy, positive, qualified_name};
use super::configmap::key_errors;
use super::resources::{quantity, validate_quantity_value};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, field_at};

const TAINTS_ANNOTATION: &str = "scheduler.alpha.kubernetes.io/taints";
const PREFER_AVOID_PODS_ANNOTATION: &str = "scheduler.alpha.kubernetes.io/preferAvoidPods";
const ROLE_LABEL_PREFIX: &str = "node-role.kubernetes.io/";
const ROLE_LABEL: &str = "kubernetes.io/role";
const TAINT_EFFECTS: [&str; 3] = ["NoSchedule", "PreferNoSchedule", "NoExecute"];

pub struct Node;

fn null() -> BadValue {
    BadValue::Json(Value::Null)
}

/// A duplicate whose value upstream prints as the JSON of a Go struct without field tags.
fn duplicate_struct(path: &Path, shown: String, detail: &str) -> Error {
    let detail = if detail.is_empty() {
        shown
    } else {
        format!("{shown}: {detail}")
    };
    Error {
        error_type: ErrorType::Duplicate,
        field: path.to_string(),
        bad_value: BadValue::Omitted,
        detail,
    }
}

fn validate_taints(taints: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut seen = HashSet::new();
    for (i, taint) in taints.iter().enumerate() {
        let at = path.index(i);
        let (key, value, effect) = (
            string(taint, "key"),
            string(taint, "value"),
            string(taint, "effect"),
        );
        errors.append(qualified_name(key, &at.child("key")));
        let messages = is_label_value(value);
        if !messages.is_empty() {
            errors.push(Error::invalid(
                &at.child("value"),
                value,
                messages.join(";"),
            ));
        }
        if effect.is_empty() {
            errors.push(Error::required(&at.child("effect"), ""));
        } else if !TAINT_EFFECTS.contains(&effect) {
            errors.push(Error::not_supported(
                &at.child("effect"),
                effect,
                &TAINT_EFFECTS,
            ));
        }
        if !seen.insert((effect, key)) {
            let text = |v: &str| Value::from(v).to_string();
            let added = taint.get("timeAdded").cloned().unwrap_or_default();
            errors.push(duplicate_struct(
                &at,
                format!(
                    "{{\"Key\":{},\"Value\":{},\"Effect\":{},\"TimeAdded\":{added}}}",
                    text(key),
                    text(value),
                    text(effect)
                ),
                "taints must be unique by key and effect pair",
            ));
        }
    }
    errors
}

fn validate_annotations(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("metadata").child("annotations");
    let annotations = object
        .get("metadata")
        .map(|m| map(m, "annotations"))
        .filter(|a| !a.is_empty());
    let Some(annotations) = annotations else {
        return errors;
    };
    let text = |key: &str| annotations.get(key).and_then(Value::as_str).unwrap_or("");
    let taints = text(TAINTS_ANNOTATION);
    if !taints.is_empty() {
        match serde_json::from_str::<Vec<Value>>(taints) {
            Ok(taints) => errors.append(validate_taints(&taints, &path.child(TAINTS_ANNOTATION))),
            Err(e) => errors.push(Error::invalid(&path, TAINTS_ANNOTATION, e.to_string())),
        }
    }
    let avoid = text(PREFER_AVOID_PODS_ANNOTATION);
    if !avoid.is_empty() {
        match serde_json::from_str::<Value>(avoid) {
            Ok(avoid) if avoid.is_object() => {
                let entries = path.child(PREFER_AVOID_PODS_ANNOTATION);
                for (i, entry) in list(&avoid, "preferAvoidPods").iter().enumerate() {
                    let signature = entries.index(i).child("PodSignature");
                    match at(entry, "podSignature/podController") {
                        None => errors.push(Error::required(&signature, "")),
                        Some(controller) if !is_true(controller, "controller") => {
                            errors.push(Error::invalid(
                                &signature.child("PodController").child("Controller"),
                                false,
                                "must point to a controller",
                            ));
                        }
                        Some(_) => {}
                    }
                }
            }
            Ok(_) => errors.push(Error::invalid(
                &path.child("AvoidPods"),
                PREFER_AVOID_PODS_ANNOTATION,
                "json: cannot unmarshal into Go value of type v1.AvoidPods",
            )),
            Err(e) => errors.push(Error::invalid(
                &path.child("AvoidPods"),
                PREFER_AVOID_PODS_ANNOTATION,
                e.to_string(),
            )),
        }
    }
    errors
}

fn status(object: &Value) -> &Value {
    object.get("status").unwrap_or(&Value::Null)
}

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn validate_resources(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    for field in ["capacity", "allocatable"] {
        for (name, value) in map(status(object), field) {
            let path = Path::new("status").child(field).child(name);
            if let Some(quantity) = quantity(value) {
                errors.append(validate_quantity_value(name, &quantity, &path));
            }
        }
    }
    errors
}

fn is_feature_name(name: &str) -> bool {
    let mut segments = name.split('/');
    let alnum = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric());
    let first = segments.next().unwrap_or_default();
    first.starts_with(|c: char| c.is_ascii_uppercase())
        && alnum(first)
        && segments.all(|s| s.starts_with(|c: char| c.is_ascii_alphabetic()) && alnum(s))
}

fn validate_declared_features(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("status").child("declaredFeatures");
    let features: Vec<&str> = super::access::strings(status(object), "declaredFeatures").collect();
    for (i, feature) in features.iter().enumerate() {
        if feature.len() > DNS1123_SUBDOMAIN_MAX_LENGTH {
            errors.push(Error::invalid(
                &path.index(i),
                *feature,
                format!(
                    "invalid feature name {feature:?}: must be no more than \
                     {DNS1123_SUBDOMAIN_MAX_LENGTH} characters"
                ),
            ));
        } else if !is_feature_name(feature) {
            errors.push(Error::invalid(
                &path.index(i),
                *feature,
                format!(
                    "invalid feature name {feature:?}: must start with an UpperCamelCase \
                     segment, with subsequent segments separated by '/' (e.g., MyFeature or \
                     MyFeature/mySubFeature), and contain only alphanumeric characters and \
                     slashes"
                ),
            ));
        }
        if let Some(next) = features.get(i + 1) {
            if feature == next {
                errors.push(Error::duplicate(&path.index(i + 1), *next));
            } else if feature > next {
                errors.push(Error::invalid(
                    &path.index(i + 1),
                    *next,
                    "list must be sorted alphabetically",
                ));
            }
        }
    }
    errors
}

fn pod_cidrs(object: &Value) -> Vec<&str> {
    super::access::strings(spec(object), "podCIDRs").collect()
}

fn validate_node(object: &Value) -> ErrorList {
    let mut errors = validate_annotations(object);
    let taints = list(spec(object), "taints");
    if !taints.is_empty() {
        errors.append(validate_taints(
            taints,
            &Path::new("metadata").child("taints"),
        ));
    }
    errors.append(validate_resources(object));
    if let Some(capacity) = at(object, "status/nodeInfo/swap").and_then(|s| int(s, "capacity")) {
        errors.append(positive(
            capacity,
            &Path::new("metadata")
                .child("nodeSwapStatus")
                .child("capacity"),
        ));
    }
    errors.append(validate_declared_features(object));

    let cidrs = pod_cidrs(object);
    let path = Path::new("spec").child("podCIDRs");
    for (i, cidr) in cidrs.iter().enumerate() {
        errors.append(legacy_cidr(&path.index(i), cidr, true, &[]));
    }
    if cidrs.len() > 1 {
        let families: Option<Vec<bool>> = cidrs
            .iter()
            .map(|c| parse_cidr_sloppy(c).map(|(ip, _)| matches!(ip, IpAddr::V6(_))))
            .collect();
        let dual_stack = match &families {
            Some(families) => families.contains(&true) && families.contains(&false),
            None => {
                errors.push(Error::internal(
                    &path,
                    "invalid PodCIDRs. failed to check with dual stack with error:invalid CIDR \
                     address",
                ));
                false
            }
        };
        if !dual_stack || cidrs.len() > 2 {
            errors.push(Error::invalid(
                &path,
                BadValue::Json(cidrs.iter().copied().collect()),
                "may specify no more than one CIDR for each IP family",
            ));
        }
    }
    errors.append(validate_preemption_policy(object));
    errors
}

fn validate_preemption_policy(object: &Value) -> ErrorList {
    const MAX: usize = 20;
    let mut errors = ErrorList::new();
    let Some(policy) = at(object, "spec/podPreemptionPolicy") else {
        return errors;
    };
    let path = Path::new("spec")
        .child("podPreemptionPolicy")
        .child("disableResizePreemption");
    let keys: Vec<&str> = super::access::strings(policy, "disableResizePreemption").collect();
    if keys.len() > MAX {
        errors.push(Error::too_many(&path, keys.len(), MAX));
        return errors;
    }
    for (i, key) in keys.iter().enumerate() {
        errors.append(qualified_name(key, &path.index(i)));
    }
    for (i, key) in keys.iter().enumerate() {
        if keys.iter().position(|k| k == key) != Some(i) {
            errors.push(Error::duplicate(&path.index(i), *key));
        }
    }
    errors
}

fn validate_config_map_source(source: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    type Check = fn(&str) -> Vec<String>;
    let checks: [(&str, Check); 3] = [
        ("namespace", is_dns1123_label),
        ("name", is_dns1123_subdomain),
        ("kubeletConfigKey", key_errors),
    ];
    for (field, check) in checks {
        let value = string(source, field);
        if value.is_empty() {
            errors.push(Error::required(&path.child(field), ""));
        }
        for message in check(value).into_iter().filter(|_| !value.is_empty()) {
            errors.push(Error::invalid(&path.child(field), value, message));
        }
    }
    errors
}

/// A `NodeConfigSource`, in the spec or in one of the places of the status.
fn validate_config_source(source: &Value, path: &Path, in_status: bool) -> ErrorList {
    let mut errors = ErrorList::new();
    match source.get("configMap").filter(|c| !c.is_null()) {
        Some(config_map) => {
            let path = path.child("configMap");
            for field in ["uid", "resourceVersion"] {
                let set = !string(config_map, field).is_empty();
                if in_status && !set {
                    errors.push(Error::required(&path.child(field), ""));
                } else if !in_status && set {
                    errors.push(Error::forbidden(
                        &path.child(field),
                        format!("{field} must not be set in spec"),
                    ));
                }
            }
            errors.append(validate_config_map_source(config_map, &path));
        }
        None => errors.push(Error::invalid(
            path,
            source,
            "exactly one reference subfield must be non-nil",
        )),
    }
    errors
}

fn validate_node_update(object: &Value, old: &Value) -> ErrorList {
    let mut errors = validate_annotations(object);
    errors.append(validate_resources(object));
    errors.append(validate_declared_features(object));

    let mut seen = HashSet::new();
    for (i, address) in list(status(object), "addresses").iter().enumerate() {
        let (kind, address) = (string(address, "type"), string(address, "address"));
        if !seen.insert((kind, address)) {
            errors.push(duplicate_struct(
                &Path::new("status").child("addresses").index(i),
                format!(
                    "{{\"Type\":{},\"Address\":{}}}",
                    Value::from(kind),
                    Value::from(address)
                ),
                "",
            ));
        }
    }

    let (cidrs, old_cidrs) = (pod_cidrs(object), pod_cidrs(old));
    let path = Path::new("spec").child("podCIDRs");
    if !old_cidrs.is_empty() {
        if cidrs.is_empty() {
            errors.push(Error::invalid(
                &path,
                null(),
                "field cannot be cleared once set",
            ));
        } else if cidrs != old_cidrs {
            errors.push(Error::forbidden(
                &path,
                "node updates may not change podCIDR except from \"\" to valid",
            ));
        }
    }

    let (provider, old_provider) = (
        string(spec(object), "providerID"),
        string(spec(old), "providerID"),
    );
    let path = Path::new("spec").child("providerID");
    if !old_provider.is_empty() && !provider.is_empty() && provider != old_provider {
        errors.push(Error::invalid(
            &path,
            null(),
            "field cannot be modified once set",
        ));
    }
    if !old_provider.is_empty() && provider.is_empty() {
        errors.push(Error::invalid(
            &path,
            null(),
            "field cannot be cleared once set",
        ));
    }

    if let Some(source) = at(object, "spec/configSource") {
        errors.append(validate_config_source(
            source,
            &Path::new("spec").child("configSource"),
            false,
        ));
    }
    if let Some(config) = at(object, "status/config") {
        let path = Path::new("status").child("config");
        for place in ["assigned", "active", "lastKnownGood"] {
            if let Some(source) = config.get(place).filter(|s| !s.is_null()) {
                errors.append(validate_config_source(source, &path.child(place), true));
            }
        }
    }

    let taints = list(spec(object), "taints");
    if !taints.is_empty() {
        errors.append(validate_taints(
            taints,
            &Path::new("metadata").child("taints"),
        ));
    }
    if string(spec(object), "externalID") != string(spec(old), "externalID") {
        errors.push(Error::forbidden(
            &Path::new("spec").child("externalID"),
            "may not be updated",
        ));
    }
    errors
}

/// `podCIDR` mirrors `podCIDRs[0]`, and stands in for the list when that is absent.
fn sync_pod_cidrs(object: &mut Value) {
    let Some(spec) = existing_mut(object, "spec") else {
        return;
    };
    let single = string(spec, "podCIDR").to_owned();
    let first = super::access::strings(spec, "podCIDRs")
        .next()
        .map(str::to_owned);
    match first {
        Some(first) if first != single => set(spec, "podCIDR", first),
        None if !single.is_empty() => set(spec, "podCIDRs", vec![Value::from(single)]),
        _ => {}
    }
}

fn set_defaults(object: &mut Value) {
    sync_pod_cidrs(object);
    let Some(status) = existing_mut(object, "status") else {
        return;
    };
    if status.get("allocatable").is_none_or(Value::is_null)
        && let Some(capacity) = status.get("capacity").filter(|c| !c.is_null()).cloned()
    {
        set(status, "allocatable", capacity);
    }
}

fn uses_cgroup_namespaces(object: &Value) -> bool {
    list(status(object), "runtimeHandlers")
        .iter()
        .any(|h| at(h, "features/cgroupNamespaces").is_some())
}

/// `CgroupNamespacesSupport` is off: the field stays only where it already is.
fn drop_cgroup_namespaces(object: &mut Value, old: Option<&Value>) {
    if old.is_some_and(uses_cgroup_namespaces) {
        return;
    }
    if let Some(status) = existing_mut(object, "status") {
        for handler in list_mut(status, "runtimeHandlers") {
            if let Some(features) = existing_mut(handler, "features") {
                remove(features, "cgroupNamespaces");
            }
        }
    }
}

fn roles(object: &Value) -> String {
    let labels = object.get("metadata").map(|m| map(m, "labels"));
    let mut roles = BTreeSet::new();
    for (key, value) in labels.into_iter().flatten() {
        let value = value.as_str().unwrap_or_default();
        if let Some(role) = key.strip_prefix(ROLE_LABEL_PREFIX) {
            if !role.is_empty() {
                roles.insert(role);
            }
        } else if key == ROLE_LABEL && !value.is_empty() {
            roles.insert(value);
        }
    }
    if roles.is_empty() {
        return "<none>".to_owned();
    }
    roles.into_iter().collect::<Vec<_>>().join(",")
}

fn address(object: &Value, kind: &str) -> String {
    list(status(object), "addresses")
        .iter()
        .find(|a| string(a, "type") == kind)
        .map_or("<none>", |a| string(a, "address"))
        .to_owned()
}

impl Strategy for Node {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["spec.unschedulable"]
    }

    fn field(&self, object: &Value, name: &str) -> String {
        let value = field_at(object, name);
        if name == "spec.unschedulable" && value.is_empty() {
            return "false".to_owned();
        }
        value
    }

    fn columns(&self) -> &'static [Column] {
        const ADDRESSES: &str = "List of addresses reachable to the node. Queried from cloud \
            provider, if available. More info: \
            https://kubernetes.io/docs/reference/node/node-status/#addresses Note: This field is \
            declared as mergeable, but the merge key is not sufficiently unique, which can cause \
            data corruption when it is merged. Callers should instead use a full-replacement \
            patch. See https://pr.k8s.io/79391 for an example. Consumers should assume that \
            addresses can change during the lifetime of a Node. However, there are some \
            exceptions where this may not be possible, such as Pods that inherit a Node's \
            address in its own status or consumers of the downward API (status.hostIP).";
        const COLUMNS: [Column; 10] = [
            NAME_COLUMN,
            Column::new("Status", "string", "The status of the node"),
            Column::new("Roles", "string", "The roles of the node"),
            AGE_COLUMN,
            Column::new("Version", "string", "kubeletVersion reported by the node."),
            Column::new("Internal-IP", "string", ADDRESSES).wide(),
            Column::new("External-IP", "string", ADDRESSES).wide(),
            Column::new(
                "OS-Image",
                "string",
                "osImage reported by the node from /etc/os-release (e.g. Debian GNU/Linux 7 \
                 (wheezy)).",
            )
            .wide(),
            Column::new(
                "Kernel-Version",
                "string",
                "kernelVersion is kernel Version reported by the node from 'uname -r' (e.g. \
                 3.16.0-0.bpo.4-amd64).",
            )
            .wide(),
            Column::new(
                "Container-Runtime",
                "string",
                "containerRuntimeVersion reported by the node through runtime remote API (e.g. \
                 containerd://1.4.2).",
            )
            .wide(),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let ready = list(status(object), "conditions")
            .iter()
            .rfind(|c| string(c, "type") == "Ready");
        let mut state = match ready {
            Some(condition) if string(condition, "status") == "True" => "Ready".to_owned(),
            Some(_) => "NotReady".to_owned(),
            None => "Unknown".to_owned(),
        };
        if is_true(spec(object), "unschedulable") {
            state.push_str(",SchedulingDisabled");
        }
        let info = status(object).get("nodeInfo").unwrap_or(&Value::Null);
        let known = |field: &str| match string(info, field) {
            "" => "<unknown>".to_owned(),
            value => value.to_owned(),
        };
        let mut kernel = known("kernelVersion");
        let architecture = string(info, "architecture");
        if !architecture.is_empty() {
            kernel.push_str(&format!(" ({architecture})"));
        }
        vec![
            state.into(),
            roles(object).into(),
            string(info, "kubeletVersion").into(),
            address(object, "InternalIP").into(),
            address(object, "ExternalIP").into(),
            known("osImage").into(),
            kernel.into(),
            known("containerRuntimeVersion").into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(spec) = existing_mut(object, "spec") {
            remove(spec, "configSource");
        }
        if let Some(status) = existing_mut(object, "status") {
            remove(status, "config");
        }
        drop_cgroup_namespaces(object, None);
        set_defaults(object);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource == Some("status") {
            if at(old, "status/config").is_none()
                && let Some(status) = existing_mut(object, "status")
            {
                remove(status, "config");
            }
        } else if at(old, "spec/configSource").is_none()
            && let Some(spec) = existing_mut(object, "spec")
        {
            remove(spec, "configSource");
        }
        drop_cgroup_namespaces(object, Some(old));
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_node(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        if ctx.subresource != Some("status") {
            errors.append(validate_node(object));
        }
        errors.append(validate_node_update(object, old));
        errors
    }
}

#[cfg(test)]
mod tests;
