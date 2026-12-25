//! The claim spec a ResourceClaim and a ResourceClaimTemplate share, and the parts of it
//! the other resource.k8s.io kinds validate the same way.

use std::collections::{BTreeMap, BTreeSet};

use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;
use v8s_cel::device::{MAX_SELECTOR_LENGTH, SELECTOR_COST_LIMIT, check};

use super::access::{
    default_to, existing_mut, field, int, list, list_mut, map, opt_string, remove, set, string,
    strings,
};
use super::apimachinery::{
    NEGATIVE, dns1123_label, dns1123_subdomain, qualified_name, regex_error,
};
use super::csinode::driver_name;
use super::resources::quantity;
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
const MAX_CAPACITIES: usize = 32;
const MAX_IDENTIFIER_LENGTH: usize = 32;
const MAX_BINDING_CONDITIONS: usize = 4;
const MAX_PARAMETERS_LENGTH: usize = 10 * 1024;
const PREPARE: &str = "NodePrepareResources";
const UNPREPARE: &str = "NodeUnprepareResources";
const EVERY_OPERATION: &str = "*";
const NOT_A_REQUEST: &str = "must be the name of a request in the claim or the name of a request \
                             and a subrequest separated by '/'";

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

fn derives_attributes(spec: &Value) -> bool {
    let requests = field(spec, "devices").map_or(&[] as &[Value], |d| list(d, "requests"));
    requests.iter().any(|request| {
        let mut alternatives = field(request, "exactly")
            .into_iter()
            .chain(list(request, "firstAvailable"));
        alternatives.any(|request| !list(request, "derivedAttributes").is_empty())
    })
}

/// Drops the fields of features that are off, unless the stored spec has them.
pub(super) fn drop_disabled_fields(spec: &mut Value, old: Option<&Value>) {
    if old.is_some_and(derives_attributes) {
        return;
    }
    let Some(devices) = existing_mut(spec, "devices") else {
        return;
    };
    for request in list_mut(devices, "requests") {
        if let Some(exactly) = existing_mut(request, "exactly") {
            remove(exactly, "derivedAttributes");
        }
        for subrequest in list_mut(request, "firstAvailable") {
            remove(subrequest, "derivedAttributes");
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

fn identifier(id: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if id.len() > MAX_IDENTIFIER_LENGTH {
        errors.push(Error::too_long(path, MAX_IDENTIFIER_LENGTH));
    }
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if !id.bytes().all(word) || id.bytes().next().is_none_or(|b| b.is_ascii_digit()) {
        let detail = regex_error(
            "a valid C identifier must start with alphabetic character or '_', followed by a \
             string of alphanumeric characters or '_'",
            "[A-Za-z_][A-Za-z0-9_]*",
            &["my_name", "MY_NAME", "MyName"],
        );
        errors.push(Error::invalid(path, id, detail));
    }
    errors
}

/// The name of an attribute or a capacity: an identifier, with the domain it belongs to
/// unless that is the driver's.
pub(super) fn attribute_name(name: &str, path: &Path) -> ErrorList {
    let Some((domain, id)) = name.split_once('/') else {
        return identifier(name, path);
    };
    if id.contains('/') {
        return Error::invalid(path, name, "must not contain more than one slash").into();
    }
    let mut errors = ErrorList::new();
    if domain.is_empty() {
        errors.push(Error::invalid(path, "", "the domain must not be empty"));
    } else {
        errors.append(driver_name(domain, path));
    }
    if id.is_empty() {
        errors.push(Error::invalid(path, "", "the name must not be empty"));
    } else {
        errors.append(identifier(id, path));
    }
    errors
}

/// The entries of a map of capacities by name: how many, their names and amounts.
pub(super) fn capacities(object: &Value, key: &str, path: &Path) -> ErrorList {
    let capacities = map(object, key);
    let path = path.child(key);
    if capacities.len() > MAX_CAPACITIES {
        return Error::too_many(&path, capacities.len(), MAX_CAPACITIES).into();
    }
    let mut errors = ErrorList::new();
    for (name, amount) in capacities {
        errors.append(attribute_name(name, &path));
        errors.append(not_negative(amount, &path.key(name)));
    }
    errors
}

pub(super) fn not_negative(amount: &Value, path: &Path) -> ErrorList {
    match quantity(amount) {
        Some(amount) if amount.sign() < 0 => {
            Error::invalid(path, amount.to_string(), NEGATIVE).into()
        }
        _ => ErrorList::new(),
    }
}

/// The conditions a device's binding waits for and those that fail it: both or neither,
/// each named once.
pub(super) fn binding_conditions(device: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut seen = BTreeMap::new();
    let keys = ["bindingConditions", "bindingFailureConditions"];
    for key in keys {
        let conditions = list(device, key);
        let list_path = path.child(key);
        if conditions.len() > MAX_BINDING_CONDITIONS {
            errors.push(Error::too_many(
                &list_path,
                conditions.len(),
                MAX_BINDING_CONDITIONS,
            ));
            continue;
        }
        for (i, condition) in strings(device, key).enumerate() {
            let condition_path = list_path.index(i);
            errors.append(qualified_name(condition, &condition_path));
            match seen.insert(condition, key) {
                Some(other) if other == key => {
                    errors.push(Error::duplicate(&condition_path, condition));
                }
                Some(_) => {
                    let detail = "bindingFailureConditions must not overlap with \
                                  bindingConditions";
                    errors.push(Error::invalid(&condition_path, condition, detail));
                }
                None => {}
            }
        }
    }
    let [conditions, failures] = keys.map(|key| !list(device, key).is_empty());
    let missing = match (conditions, failures) {
        (false, true) => "bindingConditions are required to use bindingFailureConditions",
        (true, false) => "bindingFailureConditions are required to use bindingConditions",
        _ => return errors,
    };
    let key = if conditions { keys[1] } else { keys[0] };
    let shown = BadValue::Json(Value::Array(Vec::new()));
    errors.push(Error::invalid(&path.child(key), shown, missing));
    errors
}

/// The driver calls a node may skip: preparing only together with undoing it.
pub(super) fn skip_node_operations(object: &Value, path: &Path) -> ErrorList {
    let path = path.child("skipNodeOperations");
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, operation) in strings(object, "skipNodeOperations").enumerate() {
        let operation_path = path.index(i);
        if !seen.insert(operation) {
            errors.push(Error::duplicate(&operation_path, operation));
        }
        let known = [EVERY_OPERATION, PREPARE, UNPREPARE];
        if !known.contains(&operation) {
            errors.push(Error::not_supported(&operation_path, operation, &known));
        }
    }
    if seen.contains(PREPARE) && !seen.contains(UNPREPARE) && !seen.contains(EVERY_OPERATION) {
        let shown = object.get("skipNodeOperations").unwrap_or(&Value::Null);
        let detail = "NodePrepareResources cannot be skipped unless NodeUnprepareResources is \
                      also skipped";
        errors.push(Error::invalid(&path, shown, detail));
    }
    errors
}

/// A JSON object of at most `max` bytes. A stored one may be longer.
pub(super) fn raw_object(value: Option<&Value>, max: Option<usize>, path: &Path) -> ErrorList {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Error::required(path, "").into();
    };
    if let Some(max) = max
        && value.to_string().len() > max
    {
        return Error::too_long(path, max).into();
    }
    if !value.is_object() {
        return Error::invalid(path, "<value omitted>", "must be a valid JSON object").into();
    }
    ErrorList::new()
}

/// One entry of a list of driver configurations.
pub(super) fn configuration(config: &Value, stored: bool, path: &Path) -> ErrorList {
    let path = path.child("opaque");
    let Some(opaque) = field(config, "opaque") else {
        return Error::required(&path, "").into();
    };
    let mut errors = driver_name(string(opaque, "driver"), &path.child("driver"));
    errors.append(raw_object(
        opaque.get("parameters"),
        (!stored).then_some(MAX_PARAMETERS_LENGTH),
        &path.child("parameters"),
    ));
    errors
}

/// The requests of a claim, each with its subrequests, for what refers to them by name.
pub(super) struct RequestNames<'a>(BTreeMap<&'a str, BTreeSet<&'a str>>);

impl<'a> RequestNames<'a> {
    pub(super) fn new(spec: &'a Value) -> Self {
        let requests =
            field(spec, "devices").map_or(&[] as &[Value], |devices| list(devices, "requests"));
        let names = |request: &'a Value| {
            let subrequests = list(request, "firstAvailable").iter();
            let subrequests = subrequests.map(|subrequest| string(subrequest, "name"));
            (string(request, "name"), subrequests.collect())
        };
        Self(requests.iter().map(names).collect())
    }

    /// `request` or `request/subrequest`, both existing.
    pub(super) fn reference(&self, name: &str, path: &Path) -> ErrorList {
        let (request, subrequest) = match name.split_once('/') {
            Some((_, rest)) if rest.contains('/') => {
                return Error::invalid(path, name, NOT_A_REQUEST).into();
            }
            Some((request, subrequest)) => (request, Some(subrequest)),
            None => (name, None),
        };
        let mut errors = dns1123_label(request, path);
        if let Some(subrequest) = subrequest {
            errors.append(dns1123_label(subrequest, path));
        }
        let known = self.0.get(request).is_some_and(|subrequests| {
            subrequest.is_none_or(|subrequest| subrequests.contains(subrequest))
        });
        if !known {
            errors.push(Error::invalid(path, name, NOT_A_REQUEST));
        }
        errors
    }

    /// The `requests` of a constraint or configuration.
    pub(super) fn references(&self, object: &Value, path: &Path) -> ErrorList {
        let path = path.child("requests");
        let count = list(object, "requests").len();
        if count > MAX_REQUESTS {
            return Error::too_many(&path, count, MAX_REQUESTS).into();
        }
        let mut errors = ErrorList::new();
        let mut seen = BTreeSet::new();
        for (i, name) in strings(object, "requests").enumerate() {
            errors.append(self.reference(name, &path.index(i)));
            if !seen.insert(name) {
                errors.push(Error::duplicate(&path.index(i), name));
            }
        }
        errors
    }
}

fn constraint(constraint: &Value, names: &RequestNames<'_>, path: &Path) -> ErrorList {
    let mut errors = names.references(constraint, path);
    let attribute = ["matchAttribute", "distinctAttribute"]
        .into_iter()
        .find_map(|key| Some((key, opt_string(constraint, key)?)));
    let Some((key, name)) = attribute else {
        let detail = "exactly one of \"matchAttribute\" or \"distinctAttribute\" is required, but \
                      multiple fields are set";
        errors.push(Error::required(path, detail));
        return errors;
    };
    let name_path = path.child(key);
    errors.append(attribute_name(name, &name_path));
    if !name.contains('/') {
        let detail = "a fully qualified name must be a domain and a name separated by a slash";
        errors.push(Error::invalid(&name_path, name, detail));
    }
    errors
}

fn selector_expression(expression: &str, path: &Path) -> ErrorList {
    if expression.len() > MAX_SELECTOR_LENGTH {
        return Error::too_long(path, MAX_SELECTOR_LENGTH).into();
    }
    match check(expression) {
        Err(error) => {
            let detail = format!("compilation failed: {}", error.message);
            Error::invalid(path, expression, detail).into()
        }
        Ok(cost) if cost > SELECTOR_COST_LIMIT => {
            Error::forbidden(path, "too complex, exceeds cost limit").into()
        }
        Ok(_) => ErrorList::new(),
    }
}

/// Selectors that are `stored` have been compiled before.
pub(super) fn selectors(selectors: &[Value], stored: bool, path: &Path) -> ErrorList {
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
            Some(_) if stored => {}
            Some(cel) => errors.append(selector_expression(
                string(cel, "expression"),
                &cel_path.child("expression"),
            )),
        }
    }
    errors
}

pub(super) fn tolerations(object: &Value, path: &Path) -> ErrorList {
    let path = path.child("tolerations");
    let mut errors = ErrorList::new();
    for (i, item) in list(object, "tolerations").iter().enumerate() {
        errors.append(toleration(item, &path.index(i)));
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
        false,
        &path.child("selectors"),
    ));
    errors.append(allocation_mode(request, path));
    errors.append(tolerations(request, path));
    if let Some(capacity) = field(request, "capacity") {
        errors.append(capacities(capacity, "requests", &path.child("capacity")));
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

    let names = RequestNames::new(spec);
    for (key, max) in [("constraints", MAX_CONSTRAINTS), ("config", MAX_CONFIG)] {
        let items = list(devices, key);
        let items_path = devices_path.child(key);
        if items.len() > max {
            errors.push(Error::too_many(&items_path, items.len(), max));
            continue;
        }
        for (i, item) in items.iter().enumerate() {
            let item_path = items_path.index(i);
            if key == "constraints" {
                errors.append(constraint(item, &names, &item_path));
            } else {
                errors.append(names.references(item, &item_path));
                errors.append(configuration(item, false, &item_path));
            }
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

    fn problems(devices: &Value) -> Vec<String> {
        messages(&validate_spec(
            &json!({"devices": devices}),
            &Path::new("spec"),
        ))
    }

    #[test]
    fn constraints_and_configurations_name_requests_of_the_claim() {
        let request = json!({"name": "a", "firstAvailable": [
            {"name": "s", "deviceClassName": "gpu", "allocationMode": "All"},
        ]});
        let devices = |requests: Value| {
            json!({
                "requests": [request],
                "constraints": [{"requests": requests, "matchAttribute": "example.com/model"}],
                "config": [{"requests": requests, "opaque": {
                    "driver": "gpu.example.com", "parameters": {},
                }}],
            })
        };
        assert_eq!(
            problems(&devices(json!(["a", "a/s"]))),
            Vec::<String>::new()
        );
        assert_eq!(problems(&devices(json!(["b"]))).len(), 2);
        assert_eq!(problems(&devices(json!(["a/t"]))).len(), 2);
        assert_eq!(problems(&devices(json!(["a", "a"]))).len(), 2);
    }

    #[test]
    fn a_constraint_names_an_attribute_with_its_domain() {
        let devices = |constraint: Value| json!({"constraints": [constraint]});
        let distinct = json!({"distinctAttribute": "example.com/model"});
        assert_eq!(problems(&devices(distinct)), Vec::<String>::new());
        assert_eq!(
            problems(&devices(json!({"matchAttribute": "model"}))).len(),
            1
        );
        assert_eq!(problems(&devices(json!({}))).len(), 1);
    }

    #[test]
    fn a_request_for_capacity_names_it_and_is_not_negative() {
        let devices = |requests: Value| {
            json!({"requests": [{"name": "a", "exactly": {
                "deviceClassName": "gpu",
                "allocationMode": "All",
                "capacity": {"requests": requests},
            }}]})
        };
        assert_eq!(
            problems(&devices(json!({"memory": "1Gi", "example.com/cores": "2"}))),
            Vec::<String>::new()
        );
        assert_eq!(problems(&devices(json!({"memory": "-1"}))).len(), 1);
        assert_eq!(problems(&devices(json!({"a-b": "1"}))).len(), 1);
    }

    #[test]
    fn a_selector_that_does_not_compile_is_refused() {
        let selectors = json!([{"cel": {"expression": "device.driver =="}}]);
        let errors = super::selectors(selectors.as_array().unwrap(), false, &Path::new("s"));
        assert_eq!(errors.len(), 1);
        assert!(messages(&errors)[0].contains("compilation failed: "));
        assert!(super::selectors(selectors.as_array().unwrap(), true, &Path::new("s")).is_empty());
    }

    #[test]
    fn derived_attributes_are_dropped_unless_they_are_stored() {
        let spec = json!({"devices": {"requests": [
            {"name": "a", "exactly": {"derivedAttributes": [{"name": "example.com/a"}]}},
        ]}});
        let mut new = spec.clone();
        drop_disabled_fields(&mut new, None);
        assert_eq!(
            new["devices"]["requests"][0],
            json!({"name": "a", "exactly": {}})
        );
        let mut kept = spec.clone();
        drop_disabled_fields(&mut kept, Some(&spec));
        assert_eq!(kept, spec);
    }

    #[test]
    fn binding_conditions_come_with_failure_conditions() {
        let count = |device: Value| binding_conditions(&device, &Path::new("d")).len();
        let both = json!({"bindingConditions": ["a"], "bindingFailureConditions": ["b"]});
        assert_eq!(count(both), 0);
        assert_eq!(count(json!({"bindingConditions": ["a"]})), 1);
        let same = json!({"bindingConditions": ["a"], "bindingFailureConditions": ["a"]});
        assert_eq!(count(same), 1);
    }

    #[test]
    fn preparing_a_device_is_skipped_only_together_with_undoing_it() {
        let count = |operations: Value| {
            let object = json!({"skipNodeOperations": operations});
            skip_node_operations(&object, &Path::new("d")).len()
        };
        assert_eq!(count(json!(["*"])), 0);
        assert_eq!(count(json!(["NodeUnprepareResources"])), 0);
        assert_eq!(count(json!(["NodePrepareResources"])), 1);
        assert_eq!(count(json!(["Other"])), 1);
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
