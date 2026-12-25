//! What an update of a pod may change, through the pod itself and through each
//! subresource.

use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::super::access::{
    existing_mut, field, int, list, list_mut, map, remove, semantic_eq, set, string, string_map,
};
use super::super::apimachinery::{immutable, legacy_ip, parse_ip_sloppy, qualified_name};
use super::super::podspec::{self, Options, containers};
use super::super::resources;
use super::{
    MIRROR_ANNOTATION, compute_qos, is_restartable_init, metadata, qos, spec, status,
    validate_metadata_and_spec,
};

const UPDATABLE: &str = "`spec.containers[*].image`,`spec.initContainers[*].image`,\
    `spec.activeDeadlineSeconds`,`spec.tolerations` (only additions to existing tolerations),\
    `spec.terminationGracePeriodSeconds` (allow it to be set to 1 if it was previously negative),\
    `spec.schedulingGates` (only deletions of existing scheduling gates),\
    `spec.nodeSelector` (only additions, and only while the pod has scheduling gates),\
    `spec.affinity.nodeAffinity` (only while the pod has scheduling gates)";
const RESIZABLE: [&str; 2] = [resources::CPU, resources::MEMORY];

fn annotation_updates(pod: &Value, old: &Value, options: &Options) -> ErrorList {
    podspec::validate_pod_specific_annotation_updates(
        metadata(pod),
        spec(pod),
        metadata(old),
        &Path::new("metadata").child("annotations"),
        options,
    )
}

/// The fields of `spec` that differ, for the message of a refused update.
fn differing_fields(new: &Value, old: &Value) -> String {
    let (new, old) = (new.as_object(), old.as_object());
    let keys = new
        .into_iter()
        .flat_map(|m| m.keys())
        .chain(old.into_iter().flat_map(|m| m.keys()));
    let mut names: Vec<&str> = keys
        .filter(|key| !semantic_eq(new.and_then(|m| m.get(*key)), old.and_then(|m| m.get(*key))))
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
        .iter()
        .map(|name| format!("  spec.{name}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn validate_container_updates(
    new: &[Value],
    old: &[Value],
    path: &Path,
) -> Result<ErrorList, ErrorList> {
    if new.len() != old.len() {
        return Err(Error::forbidden(path, "pod updates may not add or remove containers").into());
    }
    let mut errors = ErrorList::new();
    for (i, container) in new.iter().enumerate() {
        errors.append(containers::validate_container_image(
            string(container, "image"),
            &path.index(i).child("image"),
        ));
    }
    Ok(errors)
}

fn node_selector_term_only_adds(new: &Value, old: &Value) -> bool {
    ["matchExpressions", "matchFields"].iter().all(|key| {
        let (new, old) = (list(new, key), list(old, key));
        new.len() >= old.len() && new[..old.len()] == *old
    }) && (!(list(old, "matchExpressions").is_empty() && list(old, "matchFields").is_empty())
        || (list(new, "matchExpressions").is_empty() && list(new, "matchFields").is_empty()))
}

fn required_terms(node_affinity: Option<&Value>) -> &[Value] {
    node_affinity
        .and_then(|a| field(a, "requiredDuringSchedulingIgnoredDuringExecution"))
        .map(|required| list(required, "nodeSelectorTerms"))
        .unwrap_or_default()
}

fn validate_node_affinity_mutation(
    path: &Path,
    new: Option<&Value>,
    old: Option<&Value>,
) -> ErrorList {
    let mut errors = ErrorList::new();
    if old
        .and_then(|a| field(a, "requiredDuringSchedulingIgnoredDuringExecution"))
        .is_none()
    {
        return errors;
    }
    let (new_terms, old_terms) = (required_terms(new), required_terms(old));
    let terms_path = path
        .child("requiredDuringSchedulingIgnoredDuringExecution")
        .child("nodeSelectorTerms");
    if !old_terms.is_empty() && old_terms.len() != new_terms.len() {
        errors.push(Error::invalid(
            &terms_path,
            &Value::from(new_terms.to_vec()),
            "no additions/deletions to non-empty NodeSelectorTerms list are allowed",
        ));
        return errors;
    }
    for (i, (new, old)) in new_terms.iter().zip(old_terms).enumerate() {
        if !node_selector_term_only_adds(new, old) {
            errors.push(Error::invalid(
                &terms_path.index(i),
                new,
                "only additions are allowed (no mutations or deletions)",
            ));
        }
    }
    errors
}

fn validate_spec_update(pod: &Value, old: &Value, options: &Options) -> ErrorList {
    let spec_path = Path::new("spec");
    let (new_spec, old_spec) = (spec(pod), spec(old));
    let mut errors = ErrorList::new();
    for kind in ["containers", "initContainers"] {
        match validate_container_updates(
            list(new_spec, kind),
            list(old_spec, kind),
            &spec_path.child(kind),
        ) {
            Ok(found) => errors.append(found),
            Err(found) => {
                errors.append(found);
                return errors;
            }
        }
    }

    let deadline_path = spec_path.child("activeDeadlineSeconds");
    let old_deadline = int(old_spec, "activeDeadlineSeconds");
    match int(new_spec, "activeDeadlineSeconds") {
        Some(deadline) => {
            if !(0..=i64::from(i32::MAX)).contains(&deadline) {
                errors.push(Error::invalid(
                    &deadline_path,
                    deadline,
                    super::super::apimachinery::inclusive_range_error(0, i64::from(i32::MAX)),
                ));
                return errors;
            }
            if old_deadline.is_some_and(|old| old < deadline) {
                errors.push(Error::invalid(
                    &deadline_path,
                    deadline,
                    "must be less than or equal to previous value",
                ));
                return errors;
            }
        }
        None if old_deadline.is_some() => errors.push(Error::invalid(
            &deadline_path,
            &Value::Null,
            "must not update from a positive integer to nil value",
        )),
        None => {}
    }

    errors.append(podspec::validate_only_added_tolerations(
        list(new_spec, "tolerations"),
        list(old_spec, "tolerations"),
        &spec_path.child("tolerations"),
        options,
    ));
    errors.append(podspec::validate_only_deleted_scheduling_gates(
        list(new_spec, "schedulingGates"),
        list(old_spec, "schedulingGates"),
        &spec_path.child("schedulingGates"),
    ));
    if semantic_eq(Some(new_spec), Some(old_spec)) {
        return errors;
    }

    // Undo every change an update may make; what then still differs is refused.
    let mut munged = new_spec.clone();
    for kind in ["containers", "initContainers"] {
        for (container, old) in list_mut(&mut munged, kind)
            .iter_mut()
            .zip(list(old_spec, kind))
        {
            match field(old, "image") {
                Some(image) => set(container, "image", image.clone()),
                None => remove(container, "image"),
            }
        }
    }
    let restore = |munged: &mut Value, key: &str| match field(old_spec, key) {
        Some(value) => set(munged, key, value.clone()),
        None => remove(munged, key),
    };
    restore(&mut munged, "activeDeadlineSeconds");
    restore(&mut munged, "schedulingGates");
    restore(&mut munged, "tolerations");
    if int(old_spec, "terminationGracePeriodSeconds").is_some_and(|old| old < 0)
        && int(&munged, "terminationGracePeriodSeconds") == Some(1)
    {
        restore(&mut munged, "terminationGracePeriodSeconds");
    }
    if !list(old_spec, "schedulingGates").is_empty() {
        if !semantic_eq(munged.get("nodeSelector"), old_spec.get("nodeSelector")) {
            let new_selector = map(&munged, "nodeSelector");
            let only_adds = map(old_spec, "nodeSelector")
                .iter()
                .all(|(key, value)| new_selector.get(key) == Some(value));
            if !only_adds {
                errors.push(Error::invalid(
                    &spec_path.child("nodeSelector"),
                    &Value::Object(new_selector.clone()),
                    "only additions to spec.nodeSelector are allowed (no mutations or deletions)",
                ));
            }
            restore(&mut munged, "nodeSelector");
        }
        let node_affinity = |spec: &Value| {
            field(spec, "affinity")
                .and_then(|a| field(a, "nodeAffinity"))
                .cloned()
        };
        let (new_affinity, old_affinity) = (node_affinity(&munged), node_affinity(old_spec));
        if !semantic_eq(new_affinity.as_ref(), old_affinity.as_ref()) {
            errors.append(validate_node_affinity_mutation(
                &spec_path.child("affinity").child("nodeAffinity"),
                new_affinity.as_ref(),
                old_affinity.as_ref(),
            ));
            let other_affinity = field(&munged, "affinity").is_some_and(|a| {
                field(a, "podAffinity").is_some() || field(a, "podAntiAffinity").is_some()
            });
            match (field(&munged, "affinity").is_some(), old_affinity) {
                (false, None) => {}
                (false, Some(old)) => {
                    set(
                        &mut munged,
                        "affinity",
                        serde_json::json!({"nodeAffinity": old}),
                    );
                }
                (true, _) if field(old_spec, "affinity").is_none() && !other_affinity => {
                    remove(&mut munged, "affinity");
                }
                (true, old) => {
                    if let Some(affinity) = existing_mut(&mut munged, "affinity") {
                        match old {
                            Some(old) => set(affinity, "nodeAffinity", old),
                            None => remove(affinity, "nodeAffinity"),
                        }
                    }
                }
            }
        }
    }
    if !semantic_eq(Some(&munged), Some(old_spec)) {
        errors.push(Error::forbidden(
            &spec_path,
            format!(
                "pod updates may not change fields other than {UPDATABLE}\n{}",
                differing_fields(&munged, old_spec)
            ),
        ));
    }
    errors
}

pub(super) fn validate(pod: &Value, old: &Value, options: &Options) -> ErrorList {
    let mut errors = validate_metadata_and_spec(pod, options);
    errors.append(annotation_updates(pod, old, options));
    errors.append(validate_spec_update(pod, old, options));
    errors
}

fn ips<'a>(status: &'a Value, key: &str) -> Vec<&'a str> {
    list(status, key)
        .iter()
        .map(|ip| string(ip, "ip"))
        .collect()
}

/// At most one address per IP family.
fn one_per_family(addresses: &[&str]) -> bool {
    let families: Vec<Option<bool>> = addresses
        .iter()
        .map(|a| parse_ip_sloppy(a).map(|ip| ip.is_ipv4()))
        .collect();
    addresses.len() <= 2 && (addresses.len() < 2 || families[0] != families[1])
}

fn validate_ips(pod: &Value, old: &Value, key: &str) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("status").child(key);
    let (new, existing) = (ips(status(pod), key), ips(status(old), key));
    for (i, ip) in new.iter().enumerate() {
        errors.append(legacy_ip(&path.index(i), ip, true, &existing));
    }
    if new.len() > 1 && !one_per_family(&new) {
        errors.push(Error::invalid(
            &path,
            field(status(pod), key).unwrap_or(&Value::Null),
            "may specify no more than one IP for each IP family",
        ));
    }
    errors
}

pub(super) fn validate_status(pod: &Value, old: &Value, options: &Options) -> ErrorList {
    let mut errors = annotation_updates(pod, old, options);
    let path = Path::new("status");
    let (new_status, old_status) = (status(pod), status(old));
    for (i, condition) in list(new_status, "conditions").iter().enumerate() {
        let at = path.child("conditions").index(i);
        if let Some(observed) = int(condition, "observedGeneration").filter(|g| *g < 0) {
            errors.push(Error::invalid(
                &at.child("observedGeneration"),
                observed,
                "must be a non-negative integer",
            ));
        }
        let kind = string(condition, "type");
        if !["PodScheduled", "Ready", "Initialized"].contains(&kind) {
            errors.append(qualified_name(kind, &at.child("Type")));
        }
    }
    let nominated = string(new_status, "nominatedNodeName");
    if nominated != string(old_status, "nominatedNodeName") && !nominated.is_empty() {
        for message in is_dns1123_subdomain(nominated) {
            errors.push(Error::invalid(
                &path.child("nominatedNodeName"),
                nominated,
                message,
            ));
        }
        if !string(spec(old), "nodeName").is_empty() {
            errors.push(Error::forbidden(
                &path.child("nominatedNodeName"),
                "may not be set on pods that are already bound to a node",
            ));
        }
    }
    if let Some(observed) = int(new_status, "observedGeneration").filter(|g| *g < 0) {
        errors.push(Error::invalid(
            &path.child("observedGeneration"),
            observed,
            "must be a non-negative integer",
        ));
    }
    errors.append(immutable(
        field(new_status, "qosClass"),
        field(old_status, "qosClass"),
        &path.child("qosClass"),
    ));
    errors.append(validate_ips(pod, old, "podIPs"));
    if let Some(first) = ips(new_status, "hostIPs").first()
        && *first != string(new_status, "hostIP")
    {
        errors.push(Error::invalid(
            &path.child("hostIPs").index(0).child("ip"),
            *first,
            "must be equal to `hostIP`",
        ));
    }
    errors.append(validate_ips(pod, old, "hostIPs"));
    errors
}

/// The stored pod with the ephemeral containers of the request.
pub(super) fn only_ephemeral_containers(object: &Value, old: &Value) -> Value {
    let mut result = old.clone();
    if let Some(spec) = existing_mut(&mut result, "spec") {
        match field(self::spec(object), "ephemeralContainers") {
            Some(containers) => set(spec, "ephemeralContainers", containers.clone()),
            None => remove(spec, "ephemeralContainers"),
        }
    }
    result
}

pub(super) fn validate_ephemeral_containers(
    pod: &Value,
    old: &Value,
    options: &Options,
) -> ErrorList {
    if string_map(metadata(old), "annotations").any(|(key, _)| key == MIRROR_ANNOTATION) {
        return Error::forbidden(
            &Path::new(""),
            "static pods do not support ephemeral containers",
        )
        .into();
    }
    let mut errors = validate_metadata_and_spec(pod, options);
    errors.append(annotation_updates(pod, old, options));
    let path = Path::new("spec").child("ephemeralContainers");
    let new = list(spec(pod), "ephemeralContainers");
    for old in list(spec(old), "ephemeralContainers") {
        let name = string(old, "name");
        match new.iter().find(|c| string(c, "name") == name) {
            None => errors.push(Error::forbidden(
                &path,
                format!("existing ephemeral containers {name:?} may not be removed\n"),
            )),
            Some(new) if !semantic_eq(Some(new), Some(old)) => errors.push(Error::forbidden(
                &path,
                format!("existing ephemeral containers {name:?} may not be changed\n"),
            )),
            Some(_) => {}
        }
    }
    errors
}

/// The stored pod with what a resize may change taken from the request: resources and
/// resize policies of containers that kept their place, pod-level resources, volumes.
pub(super) fn only_resize(object: Value, old: &Value) -> Value {
    let (new_spec, old_spec) = (spec(&object), spec(old));
    let same_count = |kind: &str| list(new_spec, kind).len() == list(old_spec, kind).len();
    if !same_count("containers") || !same_count("initContainers") {
        return object;
    }
    let mut result = old.clone();
    let Some(result_spec) = existing_mut(&mut result, "spec") else {
        return object;
    };
    for key in ["resources", "volumes"] {
        match field(new_spec, key) {
            Some(value) => set(result_spec, key, value.clone()),
            None => remove(result_spec, key),
        }
    }
    for kind in ["containers", "initContainers"] {
        let new = list(new_spec, kind);
        let aligned = new
            .iter()
            .zip(list(old_spec, kind))
            .all(|(new, old)| string(new, "name") == string(old, "name"));
        if !aligned {
            set(result_spec, kind, Value::from(new.to_vec()));
            continue;
        }
        for (container, new) in list_mut(result_spec, kind).iter_mut().zip(new) {
            for key in ["resources", "resizePolicy"] {
                match field(new, key) {
                    Some(value) => set(container, key, value.clone()),
                    None => remove(container, key),
                }
            }
        }
    }
    result
}

fn has_pod_level_resources(pod: &Value) -> bool {
    field(spec(pod), "resources")
        .is_some_and(|r| !map(r, "requests").is_empty() || !map(r, "limits").is_empty())
}

fn resources_removed(new: &Value, old: &Value, kind: &str) -> bool {
    let new = map(new, kind);
    map(old, kind).keys().any(|name| !new.contains_key(name))
}

fn validate_requirements_resize(new: &Value, old: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let (new, old) = (
        new.get("resources").unwrap_or(&Value::Null),
        old.get("resources").unwrap_or(&Value::Null),
    );
    if resources_removed(new, old, "requests") {
        errors.push(Error::forbidden(
            &path.child("requests"),
            "resource requests cannot be removed",
        ));
    }
    if resources_removed(new, old, "limits") {
        errors.push(Error::forbidden(
            &path.child("limits"),
            "resource limits cannot be removed",
        ));
    }
    errors
}

/// Puts the resizable amounts of `old` back into the `resources` of `holder`.
fn drop_resizable(holder: &mut Value, old: &Value) {
    let old_resources = old.get("resources").unwrap_or(&Value::Null);
    let claims = holder
        .get("resources")
        .and_then(|r| field(r, "claims"))
        .cloned();
    let mut munged = serde_json::Map::new();
    for kind in ["limits", "requests"] {
        let given = holder.get("resources").and_then(|r| field(r, kind));
        if given.is_none() && field(old_resources, kind).is_none() {
            continue;
        }
        let mut amounts = given
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for name in RESIZABLE {
            amounts.remove(name);
            if let Some(amount) = map(old_resources, kind).get(name) {
                amounts.insert(name.to_owned(), amount.clone());
            }
        }
        munged.insert(kind.to_owned(), Value::Object(amounts));
    }
    if let Some(claims) = claims {
        munged.insert("claims".to_owned(), claims);
    }
    if munged.is_empty() && field(old, "resources").is_none() {
        remove(holder, "resources");
    } else {
        set(holder, "resources", Value::Object(munged));
    }
}

fn validate_container_order(pod: &Value, old: &Value, spec_path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for kind in ["containers", "initContainers"] {
        let (new, old) = (list(spec(pod), kind), list(spec(old), kind));
        let path = spec_path.child(kind);
        if new.len() != old.len() {
            errors.push(Error::forbidden(
                &path,
                format!("{kind} may not be added or removed on resize"),
            ));
            continue;
        }
        for (i, (new, old)) in new.iter().zip(old).enumerate() {
            if string(new, "name") != string(old, "name") {
                errors.push(Error::forbidden(
                    &path.index(i).child("name"),
                    format!("{kind} may not be renamed or reordered on resize"),
                ));
            }
        }
    }
    errors
}

pub(super) fn validate_resize(pod: &Value, old: &Value, options: &Options) -> ErrorList {
    let root = Path::new("");
    let has_annotation =
        string_map(metadata(old), "annotations").any(|(key, _)| key == MIRROR_ANNOTATION);
    if has_annotation {
        return Error::forbidden(&root, "static pods cannot be resized").into();
    }
    if field(spec(old), "os").is_some_and(|os| string(os, "name") == "windows") {
        return Error::forbidden(&root, "windows pods cannot be resized").into();
    }
    let mut errors = validate_metadata_and_spec(pod, options);
    let spec_path = Path::new("spec");
    if qos(old) != compute_qos(pod) {
        errors.push(Error::invalid(
            &spec_path,
            string(status(pod), "qosClass"),
            "Pod QOS Class may not change as a result of resizing",
        ));
    }

    let order_errors = validate_container_order(pod, old, &spec_path);
    let ordered = order_errors.is_empty();
    errors.append(order_errors);
    let (new_spec, old_spec) = (spec(pod), spec(old));
    let mut munged = new_spec.clone();
    if ordered {
        if has_pod_level_resources(pod) || has_pod_level_resources(old) {
            errors.append(validate_requirements_resize(
                new_spec,
                old_spec,
                &spec_path.child("resources"),
            ));
            drop_resizable(&mut munged, old_spec);
        }
        for kind in ["containers", "initContainers"] {
            let path = spec_path.child(kind);
            let pairs = list(new_spec, kind).iter().zip(list(old_spec, kind));
            for (i, (new, old)) in pairs.enumerate() {
                errors.append(validate_requirements_resize(
                    new,
                    old,
                    &path.index(i).child("resources"),
                ));
                let restarts = list(new, "resizePolicy")
                    .iter()
                    .any(|p| string(p, "restartPolicy") == "RestartContainer");
                if kind == "initContainers"
                    && !is_restartable_init(old)
                    && restarts
                    && !semantic_eq(new.get("resources"), old.get("resources"))
                {
                    errors.push(Error::forbidden(
                        &path.index(i),
                        "non-sidecar init containers with a resize policy of RestartContainer \
                         cannot be resized",
                    ));
                }
                if let Some(container) = list_mut(&mut munged, kind).get_mut(i) {
                    drop_resizable(container, old);
                }
            }
        }
        if list(new_spec, "volumes").len() == list(old_spec, "volumes").len() {
            let volumes = list_mut(&mut munged, "volumes").iter_mut();
            for (i, (volume, old)) in volumes.zip(list(old_spec, "volumes")).enumerate() {
                let old_dir = field(old, "emptyDir");
                let (Some(old_dir), true) =
                    (old_dir, string(volume, "name") == string(old, "name"))
                else {
                    continue;
                };
                let Some(dir) = existing_mut(volume, "emptyDir") else {
                    continue;
                };
                let changed = !semantic_eq(
                    Some(&serde_json::json!({"sizeLimit": dir.get("sizeLimit")})),
                    Some(&serde_json::json!({"sizeLimit": old_dir.get("sizeLimit")})),
                );
                if changed && string(dir, "medium") != "Memory" {
                    errors.push(Error::forbidden(
                        &spec_path
                            .child("volumes")
                            .index(i)
                            .child("emptyDir")
                            .child("sizeLimit"),
                        "sizeLimit is only mutable for memory-backed emptyDir volumes",
                    ));
                }
                match field(old_dir, "sizeLimit") {
                    Some(limit) => set(dir, "sizeLimit", limit.clone()),
                    None => remove(dir, "sizeLimit"),
                }
            }
        }
    }
    if !errors.is_empty() {
        return errors;
    }

    for (new, old) in list(&munged, "containers")
        .iter()
        .zip(list(old_spec, "containers"))
    {
        if !semantic_eq(Some(new), Some(old)) {
            errors.push(Error::forbidden(
                &spec_path,
                "only cpu and memory resources are mutable",
            ));
        }
    }
    let init_pairs = list(&munged, "initContainers")
        .iter()
        .zip(list(old_spec, "initContainers"));
    for (i, (new, old)) in init_pairs.enumerate() {
        if !semantic_eq(Some(new), Some(old)) {
            errors.push(Error::forbidden(
                &spec_path.child("initContainers").index(i),
                "only cpu and memory resources for init or sidecar containers are mutable",
            ));
        }
    }
    let volumes_path = spec_path.child("volumes");
    let (new_volumes, old_volumes) = (list(&munged, "volumes"), list(old_spec, "volumes"));
    if new_volumes.len() != old_volumes.len() {
        errors.push(Error::forbidden(
            &volumes_path,
            "volumes may not be added or removed on resize",
        ));
    } else {
        for (i, (new, old)) in new_volumes.iter().zip(old_volumes).enumerate() {
            if string(new, "name") != string(old, "name") {
                errors.push(Error::forbidden(
                    &volumes_path.index(i).child("name"),
                    "volumes may not be renamed or reordered on resize",
                ));
            } else if !semantic_eq(Some(new), Some(old)) {
                errors.push(Error::forbidden(
                    &volumes_path.index(i),
                    "only sizeLimit of memory-backed emptyDir volumes is mutable on resize",
                ));
            }
        }
    }
    if errors.is_empty() && !semantic_eq(Some(&munged), Some(old_spec)) {
        errors.push(Error::forbidden(
            &spec_path,
            "only cpu and memory resources are mutable",
        ));
    }
    errors
}
