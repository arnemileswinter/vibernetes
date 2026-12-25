//! The claim spec a ResourceClaim and a ResourceClaimTemplate share, and the parts of it
//! the other resource.k8s.io kinds validate the same way.

use std::collections::BTreeSet;

use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{default_to, existing_mut, field, int, list, list_mut, set, string};
use super::apimachinery::{dns1123_label, dns1123_subdomain, qualified_name};
use crate::registry::Registry;
use v8s_api::meta::validation::is_label_value;

pub(super) const EFFECTS: [&str; 3] = ["NoExecute", "NoSchedule", "None"];
const ALLOCATION_MODES: [&str; 2] = ["All", "ExactCount"];
const TOLERATION_OPERATORS: [&str; 2] = ["Equal", "Exists"];
const MAX_REQUESTS: usize = 32;
/// The label a namespace carries when its claims may ask for devices that are in use.
pub(super) const ADMIN_NAMESPACE_LABEL: &str = "resource.kubernetes.io/admin-access";
static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");

/// The first request of a claim spec that asks for admin access, by the path the refusal
/// names.
pub(super) fn admin_request(spec: &Value) -> Option<Path> {
    let requests = list(field(spec, "devices")?, "requests");
    let asks = |request: &Value| {
        field(request, "exactly").is_some_and(|exactly| exactly["adminAccess"] == true)
    };
    let index = requests.iter().position(asks)?;
    let requests = Path::new("spec").child("devices").child("requests");
    Some(requests.index(index).child("adminAccess"))
}

/// Refuses admin access, asked for at `path`, in a namespace that is not labelled for it.
pub(super) fn authorize_admin_access(
    registry: &Registry,
    namespace: &str,
    path: &Path,
) -> ErrorList {
    let target = ResourceRef::cluster(NAMESPACES.clone(), namespace);
    let stored = registry.get(&target).and_then(|bytes| {
        serde_json::from_slice::<Value>(&bytes).map_err(v8s_api::status::Status::internal_error)
    });
    match stored {
        Ok(found) if found["metadata"]["labels"][ADMIN_NAMESPACE_LABEL] == "true" => {
            ErrorList::new()
        }
        Ok(_) => Error::forbidden(
            path,
            format!(
                "admin access to devices requires the `{ADMIN_NAMESPACE_LABEL}: true` label on \
                 the containing namespace"
            ),
        )
        .into(),
        Err(status) => Error::internal(
            path,
            format!(
                "could not retrieve namespace to verify admin access: {}",
                status.message
            ),
        )
        .into(),
    }
}
const MAX_SUBREQUESTS: usize = 8;
const MAX_CONSTRAINTS: usize = 32;
pub(super) const MAX_CONFIG: usize = 32;
const MAX_SELECTORS: usize = 32;
const MAX_POOL_NAME_LENGTH: usize = 253;

fn default_request(request: &mut Value) {
    default_to(request, "allocationMode", "ExactCount");
    let exact = string(request, "allocationMode") == "ExactCount";
    if exact && int(request, "count").unwrap_or(0) == 0 {
        set(request, "count", 1_i64);
    }
}

/// Defaults the requests of a claim spec.
pub(super) fn default_spec(spec: &mut Value) {
    let Some(devices) = existing_mut(spec, "devices") else {
        return;
    };
    for request in list_mut(devices, "requests") {
        if let Some(exactly) = existing_mut(request, "exactly") {
            default_request(exactly);
        }
        for subrequest in list_mut(request, "firstAvailable") {
            if subrequest.is_object() {
                default_request(subrequest);
            }
        }
    }
}

pub(super) fn label_value(value: &str, path: &Path) -> ErrorList {
    is_label_value(value)
        .into_iter()
        .map(|message| Error::invalid(path, value, message))
        .collect()
}

pub(super) fn pool_name(name: &str, path: &Path) -> ErrorList {
    if name.is_empty() {
        return Error::required(path, "").into();
    }
    let mut errors = ErrorList::new();
    if name.len() > MAX_POOL_NAME_LENGTH {
        errors.push(Error::too_long(path, MAX_POOL_NAME_LENGTH));
    }
    for part in name.split('/') {
        errors.append(dns1123_subdomain(part, path));
    }
    errors
}

pub(super) fn selectors(selectors: &[Value], path: &Path) -> ErrorList {
    if selectors.len() > MAX_SELECTORS {
        return Error::too_many(path, selectors.len(), MAX_SELECTORS).into();
    }
    let mut errors = ErrorList::new();
    for (i, selector) in selectors.iter().enumerate() {
        let cel_path = path.index(i).child("cel");
        match field(selector, "cel") {
            None => errors.push(Error::required(&cel_path, "")),
            Some(cel) if string(cel, "expression").is_empty() => {
                errors.push(Error::required(&cel_path.child("expression"), ""));
            }
            Some(_) => {}
        }
    }
    errors
}

fn toleration(toleration: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let key = string(toleration, "key");
    if !key.is_empty() {
        errors.append(qualified_name(key, &path.child("key")));
    }
    let value = string(toleration, "value");
    let operator_path = path.child("operator");
    match string(toleration, "operator") {
        "Exists" => {
            if !value.is_empty() {
                let detail = "must be empty for operator `Exists`";
                errors.push(Error::invalid(&path.child("value"), value, detail));
            }
        }
        "Equal" => errors.append(label_value(value, &path.child("value"))),
        "" => errors.push(Error::required(&operator_path, "")),
        other => errors.push(Error::not_supported(
            &operator_path,
            other,
            &TOLERATION_OPERATORS,
        )),
    }
    let effect = string(toleration, "effect");
    if !effect.is_empty() && !EFFECTS.contains(&effect) {
        errors.push(Error::not_supported(
            &path.child("effect"),
            effect,
            &EFFECTS,
        ));
    }
    errors
}

fn allocation_mode(request: &Value, path: &Path) -> ErrorList {
    let count = int(request, "count").unwrap_or(0);
    let count_path = path.child("count");
    let mode = string(request, "allocationMode");
    match mode {
        "All" if count != 0 => {
            let detail = "must not be specified when allocationMode is 'All'";
            Error::invalid(&count_path, count, detail).into()
        }
        "ExactCount" if count <= 0 => {
            Error::invalid(&count_path, count, "must be greater than zero").into()
        }
        "All" | "ExactCount" => ErrorList::new(),
        other => {
            Error::not_supported(&path.child("allocationMode"), other, &ALLOCATION_MODES).into()
        }
    }
}

/// What an `exactly` request and a `firstAvailable` subrequest have in common.
fn device_request(request: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let class = string(request, "deviceClassName");
    let class_path = path.child("deviceClassName");
    if class.is_empty() {
        errors.push(Error::required(&class_path, ""));
    } else {
        errors.append(dns1123_subdomain(class, &class_path));
    }
    errors.append(selectors(
        list(request, "selectors"),
        &path.child("selectors"),
    ));
    errors.append(allocation_mode(request, path));
    let tolerations_path = path.child("tolerations");
    for (i, item) in list(request, "tolerations").iter().enumerate() {
        errors.append(toleration(item, &tolerations_path.index(i)));
    }
    errors
}

fn request(request: &Value, path: &Path) -> ErrorList {
    let mut errors = dns1123_label(string(request, "name"), &path.child("name"));
    let subrequests = list(request, "firstAvailable");
    let exactly = field(request, "exactly");
    match (exactly, subrequests.is_empty()) {
        (None, true) => {
            let detail = "exactly one of `exactly` or `firstAvailable` is required";
            errors.push(Error::required(path, detail));
        }
        (Some(_), false) => {
            let detail = "exactly one of `exactly` or `firstAvailable` is required, but \
                          multiple fields are set";
            errors.push(Error::invalid(path, BadValue::Json(Value::Null), detail));
        }
        (Some(exactly), true) => errors.append(device_request(exactly, &path.child("exactly"))),
        (None, false) => {
            let subrequests_path = path.child("firstAvailable");
            if subrequests.len() > MAX_SUBREQUESTS {
                errors.push(Error::too_many(
                    &subrequests_path,
                    subrequests.len(),
                    MAX_SUBREQUESTS,
                ));
                return errors;
            }
            let mut seen = BTreeSet::new();
            for (i, subrequest) in subrequests.iter().enumerate() {
                let subrequest_path = subrequests_path.index(i);
                let name = string(subrequest, "name");
                errors.append(dns1123_label(name, &subrequest_path.child("name")));
                errors.append(device_request(subrequest, &subrequest_path));
                if !seen.insert(name) {
                    errors.push(Error::duplicate(&subrequest_path, name));
                }
            }
        }
    }
    errors
}

/// Validates a claim spec at `path`.
pub(super) fn validate_spec(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let devices = field(spec, "devices").unwrap_or(&Value::Null);
    let devices_path = path.child("devices");

    let requests = list(devices, "requests");
    let requests_path = devices_path.child("requests");
    if requests.len() > MAX_REQUESTS {
        errors.push(Error::too_many(
            &requests_path,
            requests.len(),
            MAX_REQUESTS,
        ));
    } else {
        let mut seen = BTreeSet::new();
        for (i, item) in requests.iter().enumerate() {
            let request_path = requests_path.index(i);
            errors.append(request(item, &request_path));
            let name = string(item, "name");
            if !seen.insert(name) {
                errors.push(Error::duplicate(&request_path, name));
            }
        }
    }

    for (key, max) in [("constraints", MAX_CONSTRAINTS), ("config", MAX_CONFIG)] {
        let items = list(devices, key);
        if items.len() > max {
            errors.push(Error::too_many(&devices_path.child(key), items.len(), max));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn messages(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_request_defaults_to_one_device() {
        let mut spec = json!({"devices": {"requests": [
            {"name": "a", "exactly": {"deviceClassName": "gpu"}},
            {"name": "b", "exactly": {"deviceClassName": "gpu", "allocationMode": "All"}},
            {"name": "c", "firstAvailable": [{"name": "s", "deviceClassName": "gpu"}]},
        ]}});
        default_spec(&mut spec);
        let requests = &spec["devices"]["requests"];
        assert_eq!(requests[0]["exactly"]["allocationMode"], "ExactCount");
        assert_eq!(requests[0]["exactly"]["count"], 1);
        assert_eq!(requests[1]["exactly"].get("count"), None);
        assert_eq!(requests[2]["firstAvailable"][0]["count"], 1);
    }

    #[test]
    fn a_defaulted_request_is_valid() {
        let mut spec = json!({"devices": {"requests": [
            {"name": "req-0", "exactly": {"deviceClassName": "dra.example.com"}},
        ]}});
        default_spec(&mut spec);
        let errors = validate_spec(&spec, &Path::new("spec"));
        assert_eq!(messages(&errors), Vec::<String>::new());
    }

    #[test]
    fn a_request_needs_exactly_one_form() {
        let spec = json!({"devices": {"requests": [{"name": "a"}]}});
        let errors = validate_spec(&spec, &Path::new("spec"));
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn request_names_are_unique() {
        let exactly = json!({"deviceClassName": "gpu", "allocationMode": "All"});
        let spec = json!({"devices": {"requests": [
            {"name": "a", "exactly": exactly},
            {"name": "a", "exactly": exactly},
        ]}});
        let errors = validate_spec(&spec, &Path::new("spec"));
        assert_eq!(
            messages(&errors),
            ["spec.devices.requests[1]: Duplicate value: \"a\""]
        );
    }
}
