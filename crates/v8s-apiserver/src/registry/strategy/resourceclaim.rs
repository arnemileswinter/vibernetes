use std::collections::BTreeSet;

use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, existing_mut, field, list, list_mut, opt_string, remove, string, strings};
use super::apimachinery::{IMMUTABLE, dns1123_label, immutable};
use super::csinode::driver_name;
use super::deviceclaim::{
    MAX_CONFIG, RequestNames, admin_request, authorize_admin_access, binding_conditions,
    capacities, configuration, default_spec, drop_disabled_fields, pool_name, raw_object,
    skip_node_operations, tolerations, validate_spec,
};
use super::podspec::validate_node_selector;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, conditions};
use crate::authz::{Attributes, Authorizer};

const MAX_RESERVED_FOR: usize = 256;
const MAX_RESULTS: usize = 32;
const MAX_DEVICE_CONDITIONS: usize = 8;
const MAX_DEVICE_DATA_LENGTH: usize = 10 * 1024;
const MAX_INTERFACE_NAME_LENGTH: usize = 256;
const MAX_HARDWARE_ADDRESS_LENGTH: usize = 128;
const MAX_IPS: usize = 16;
const CONFIG_SOURCES: [&str; 2] = ["FromClaim", "FromClass"];
const NODE_NAME_KEY: &str = "authentication.kubernetes.io/node-name";
const SERVICE_ACCOUNT_PREFIX: &str = "system:serviceaccount:";

pub struct ResourceClaim;

/// `value` without the fields that hold nothing, which is how two allocation results
/// compare when one was written by a typed client and the other was not.
fn pruned(value: &Value) -> Value {
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), pruned(value)))
                .filter(|(_, value)| !is_empty(value))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(pruned).collect()),
        other => other.clone(),
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Object(fields) => fields.is_empty(),
        Value::Array(items) => items.is_empty(),
        _ => false,
    }
}

fn validate_consumer(consumer: &Value, path: &Path) -> ErrorList {
    ["resource", "name", "uid"]
        .into_iter()
        .filter(|key| string(consumer, key).is_empty())
        .map(|key| Error::required(&path.child(key), ""))
        .collect()
}

fn uuid(uid: &str, path: &Path) -> ErrorList {
    let valid = uid.len() == 36
        && uid.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        });
    if valid {
        return ErrorList::new();
    }
    let detail = "must be a lowercase UUID in 8-4-4-4-12 format";
    Error::invalid(path, uid, detail).into()
}

/// The names that make up a device's identity, in a result or in a reported status.
fn device_id(device: &Value, path: &Path) -> ErrorList {
    let mut errors = driver_name(string(device, "driver"), &path.child("driver"));
    errors.append(pool_name(string(device, "pool"), &path.child("pool")));
    errors.append(dns1123_label(
        string(device, "device"),
        &path.child("device"),
    ));
    if let Some(share) = opt_string(device, "shareID") {
        errors.append(uuid(share, &path.child("shareID")));
    }
    errors
}

/// Validates an allocation that is new.
fn validate_allocation(allocation: &Value, names: &RequestNames<'_>, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let devices = field(allocation, "devices").unwrap_or(&Value::Null);
    let devices_path = path.child("devices");

    let results = list(devices, "results");
    let results_path = devices_path.child("results");
    if results.len() > MAX_RESULTS {
        errors.push(Error::too_many(&results_path, results.len(), MAX_RESULTS));
    } else {
        for (i, result) in results.iter().enumerate() {
            let path = results_path.index(i);
            errors.append(names.reference(string(result, "request"), &path.child("request")));
            errors.append(device_id(result, &path));
            errors.append(binding_conditions(result, &path));
            errors.append(tolerations(result, &path));
            errors.append(skip_node_operations(result, &path));
            errors.append(capacities(result, "consumedCapacity", &path));
        }
    }

    let config = list(devices, "config");
    let config_path = devices_path.child("config");
    if config.len() > 2 * MAX_CONFIG {
        errors.push(Error::too_many(&config_path, config.len(), 2 * MAX_CONFIG));
    } else {
        for (i, entry) in config.iter().enumerate() {
            let path = config_path.index(i);
            let source_path = path.child("source");
            match string(entry, "source") {
                "" => errors.push(Error::required(&source_path, "")),
                source if !CONFIG_SOURCES.contains(&source) => {
                    errors.push(Error::not_supported(&source_path, source, &CONFIG_SOURCES));
                }
                _ => {}
            }
            errors.append(names.references(entry, &path));
            errors.append(configuration(entry, false, &path));
        }
    }

    if let Some(selector) = field(allocation, "nodeSelector") {
        errors.append(validate_node_selector(
            selector,
            false,
            &path.child("nodeSelector"),
        ));
    }
    errors
}

fn interface_address(address: &str, path: &Path) -> ErrorList {
    let Some((ip, prefix)) = v8s_api::cidr::split(address) else {
        let detail = "must be a valid address in CIDR form, (e.g. 10.9.8.7/24 or \
                      2001:db8::1/64)";
        return Error::invalid(path, address, detail).into();
    };
    let canonical = match ip.to_canonical() {
        mapped if mapped != ip => format!("{mapped}/{}", prefix.saturating_sub(96)),
        ip => format!("{ip}/{prefix}"),
    };
    if canonical == address {
        return ErrorList::new();
    }
    let detail = format!("must be in canonical form ({canonical:?})");
    Error::invalid(path, address, detail).into()
}

fn validate_network_data(data: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for (key, max) in [
        ("interfaceName", MAX_INTERFACE_NAME_LENGTH),
        ("hardwareAddress", MAX_HARDWARE_ADDRESS_LENGTH),
    ] {
        if string(data, key).len() > max {
            errors.push(Error::too_long(&path.child(key), max));
        }
    }
    let addresses = list(data, "ips");
    let ips_path = path.child("ips");
    if addresses.len() > MAX_IPS {
        errors.push(Error::too_many(&ips_path, addresses.len(), MAX_IPS));
        return errors;
    }
    let mut seen = BTreeSet::new();
    for (i, address) in strings(data, "ips").enumerate() {
        errors.append(interface_address(address, &ips_path.index(i)));
        if !seen.insert(address) {
            errors.push(Error::duplicate(&ips_path.index(i), address));
        }
    }
    errors
}

/// What the drivers report about the devices the claim has.
fn validate_devices(status: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let allocated: BTreeSet<_> = results(status).iter().map(device_key).collect();
    let mut seen = BTreeSet::new();
    for (i, device) in list(status, "devices").iter().enumerate() {
        let path = path.index(i);
        errors.append(device_id(device, &path));
        let key = device_key(device);
        let shown = key.join("/");
        let shown = shown.trim_end_matches('/');
        if !allocated.contains(&key) {
            let detail = "must be an allocated device in the claim";
            errors.push(Error::invalid(&path, shown, detail));
        }
        if !seen.insert(key) {
            errors.push(Error::duplicate(&path, shown));
        }
        let reported = list(device, "conditions");
        let conditions_path = path.child("conditions");
        if reported.len() > MAX_DEVICE_CONDITIONS {
            errors.push(Error::too_many(
                &conditions_path,
                reported.len(),
                MAX_DEVICE_CONDITIONS,
            ));
        }
        errors.append(conditions::validate(reported, &conditions_path));
        if let Some(data) = field(device, "data") {
            let max = Some(MAX_DEVICE_DATA_LENGTH);
            errors.append(raw_object(Some(data), max, &path.child("data")));
        }
        if let Some(data) = field(device, "networkData") {
            errors.append(validate_network_data(data, &path.child("networkData")));
        }
    }
    errors
}

fn validate_status(object: &Value, old: &Value) -> ErrorList {
    let status = field(object, "status").unwrap_or(&Value::Null);
    let old_status = field(old, "status").unwrap_or(&Value::Null);
    let path = Path::new("status");
    let mut errors = ErrorList::new();

    let reserved = list(status, "reservedFor");
    let reserved_path = path.child("reservedFor");
    if reserved.len() > MAX_RESERVED_FOR {
        errors.push(Error::too_many(
            &reserved_path,
            reserved.len(),
            MAX_RESERVED_FOR,
        ));
    } else {
        let mut seen = BTreeSet::new();
        for (i, consumer) in reserved.iter().enumerate() {
            errors.append(validate_consumer(consumer, &reserved_path.index(i)));
            let uid = string(consumer, "uid");
            if !seen.insert(uid) {
                errors.push(Error::duplicate(&reserved_path.index(i), uid));
            }
        }
    }

    errors.append(validate_devices(status, &path.child("devices")));

    let allocation = status.get("allocation").filter(|v| !v.is_null());
    let old_allocation = old_status.get("allocation").filter(|v| !v.is_null());
    if !reserved.is_empty() {
        if allocation.is_none() {
            let detail = "may not be specified when `allocated` is not set";
            errors.push(Error::forbidden(&reserved_path, detail));
        } else if at(object, "metadata/deletionTimestamp").is_some() {
            let old_reserved = list(old_status, "reservedFor");
            if reserved
                .iter()
                .any(|consumer| !old_reserved.contains(consumer))
            {
                let detail = "new entries may not be added while `deallocationRequested` or \
                              `deletionTimestamp` are set";
                errors.push(Error::forbidden(&reserved_path, detail));
            }
        }
    }
    let allocation_path = path.child("allocation");
    match (allocation, old_allocation) {
        (Some(allocation), Some(old)) if pruned(allocation) != pruned(old) => {
            let shown = BadValue::from(allocation);
            errors.push(Error::invalid(&allocation_path, shown, IMMUTABLE));
        }
        (Some(allocation), None) => {
            let names = RequestNames::new(field(object, "spec").unwrap_or(&Value::Null));
            errors.append(validate_allocation(allocation, &names, &allocation_path));
        }
        _ => {}
    }
    errors
}

fn namespace(object: &Value) -> &str {
    at(object, "metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn status(object: &Value) -> &Value {
    field(object, "status").unwrap_or(&Value::Null)
}

/// The devices the status allocates.
fn results(status: &Value) -> &[Value] {
    at(status, "allocation/devices").map_or(&[], |devices| list(devices, "results"))
}

/// The first device of an allocation that was handed out with admin access.
fn admin_result(status: &Value) -> Option<Path> {
    let index = results(status)
        .iter()
        .position(|result| result["adminAccess"] == true)?;
    let results = Path::new("status")
        .child("allocation")
        .child("devices")
        .child("results");
    Some(results.index(index).child("adminAccess"))
}

/// Refuses an allocation that newly grants admin access in a namespace not labelled for
/// it.
fn authorize_admin_status(ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
    if admin_result(status(old)).is_some() {
        return ErrorList::new();
    }
    match admin_result(status(object)) {
        Some(path) => authorize_admin_access(ctx.registry, namespace(object), &path),
        None => ErrorList::new(),
    }
}

fn same(new: &Value, old: &Value, key: &str) -> bool {
    let held = |status: &Value| pruned(status.get(key).unwrap_or(&Value::Null));
    let (new, old) = (held(new), held(old));
    new == old || (is_empty(&new) && is_empty(&old))
}

/// Whether the requester holds `verb` on a subresource that exists only to be authorized
/// against.
fn allowed(ctx: &Context<'_>, verb: &str, subresource: &str, namespace: &str, name: &str) -> bool {
    ctx.registry
        .authorizer()
        .authorize(&Attributes {
            user: ctx.user,
            verb,
            is_resource_request: true,
            path: "",
            namespace,
            api_group: "resource.k8s.io",
            api_version: "v1",
            resource: "resourceclaims",
            subresource,
            name,
            field_selector: "",
            label_selector: "",
        })
        .is_allowed()
}

/// Changing who a claim is allocated to or reserved for takes the request's verb on
/// `resourceclaims/binding` in every namespace.
fn authorize_binding(ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
    let (new, old) = (status(object), status(old));
    if same(new, old, "allocation") && same(new, old, "reservedFor") {
        return ErrorList::new();
    }
    if allowed(ctx, ctx.verb, "binding", "", "") {
        return ErrorList::new();
    }
    let detail = format!(
        "changing status.allocation or status.reservedFor requires \
         resource=\"resourceclaims/binding\", verb=\"{}\" permission: User {:?} cannot {} \
         resource \"resourceclaims/binding\" in API group \"resource.k8s.io\" at the cluster \
         scope",
        ctx.verb, ctx.user.name, ctx.verb
    );
    Error::forbidden(&Path::new("status").child("allocation"), detail).into()
}

fn device_key(device: &Value) -> [&str; 4] {
    ["driver", "pool", "device", "shareID"].map(|key| string(device, key))
}

fn owned_key(device: &Value) -> [String; 4] {
    device_key(device).map(str::to_owned)
}

/// The drivers whose reported device status differs between the two statuses.
fn modified_drivers<'a>(new: &'a Value, old: &'a Value) -> BTreeSet<&'a str> {
    let (new, old) = (list(new, "devices"), list(old, "devices"));
    let differs = |device: &Value, others: &[Value]| {
        let other = others
            .iter()
            .find(|other| device_key(other) == device_key(device));
        other.is_none_or(|other| pruned(other) != pruned(device))
    };
    let changed = new.iter().filter(|device| differs(device, old));
    let removed = old.iter().filter(|device| {
        !new.iter()
            .any(|other| device_key(other) == device_key(device))
    });
    changed
        .chain(removed)
        .map(|device| string(device, "driver"))
        .collect()
}

/// The one node an allocation is tied to by name, if it is tied that way.
fn allocated_node(status: &Value) -> Option<&str> {
    let [term] = list(at(status, "allocation/nodeSelector")?, "nodeSelectorTerms") else {
        return None;
    };
    let [by_field] = list(term, "matchFields") else {
        return None;
    };
    let [node] = list(by_field, "values") else {
        return None;
    };
    let by_name = list(term, "matchExpressions").is_empty()
        && string(by_field, "key") == "metadata.name"
        && string(by_field, "operator") == "In";
    node.as_str().filter(|_| by_name)
}

/// Whether the requester is a service account whose token is bound to `node`.
fn runs_on(ctx: &Context<'_>, node: Option<&str>) -> bool {
    let bound = ctx.user.extra.get(NODE_NAME_KEY).map(Vec::as_slice);
    let account = ctx
        .user
        .name
        .strip_prefix(SERVICE_ACCOUNT_PREFIX)
        .is_some_and(|rest| rest.split(':').filter(|part| !part.is_empty()).count() == 2);
    match (node, bound) {
        (Some(node), Some([bound])) => account && !node.is_empty() && bound == node,
        _ => false,
    }
}

/// Changing what a driver reports about its devices takes `arbitrary-node:<verb>` on
/// `resourceclaims/driver` named after the driver, or `associated-node:<verb>` for a
/// service account on the node the claim is allocated to.
fn authorize_devices(ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
    let (new, old) = (status(object), status(old));
    let anywhere = format!("arbitrary-node:{}", ctx.verb);
    let on_node = format!("associated-node:{}", ctx.verb);
    let verbs: Vec<&str> = if runs_on(ctx, allocated_node(new)) {
        vec![&on_node, &anywhere]
    } else {
        vec![&anywhere]
    };
    let namespace = namespace(object);
    modified_drivers(new, old)
        .into_iter()
        .filter(|driver| {
            !verbs
                .iter()
                .any(|verb| allowed(ctx, verb, "driver", namespace, driver))
        })
        .map(|driver| {
            let detail = format!(
                "changing status.devices requires resource=\"resourceclaims/driver\", \
                 verb=\"{verbs:?}\" permission: User {:?} cannot {} resource \
                 \"resourceclaims/driver\" in API group \"resource.k8s.io\" in the namespace \
                 {namespace:?} for driver {driver:?}",
                ctx.user.name, anywhere
            );
            Error::forbidden(&Path::new("status").child("devices"), detail)
        })
        .collect()
}

/// Drops the field of a feature that is off unless the stored allocation has it, and what
/// drivers reported about devices the claim no longer has.
fn clean_status(object: &mut Value, old: &Value) {
    let consumes = |result: &Value| !list(result, "consumedCounters").is_empty();
    let kept = results(status(old)).iter().any(consumes);
    let devices: BTreeSet<_> = results(status(object)).iter().map(owned_key).collect();
    let deallocated: BTreeSet<_> = results(status(old))
        .iter()
        .map(owned_key)
        .filter(|key| !devices.contains(key))
        .collect();
    let Some(status) = existing_mut(object, "status") else {
        return;
    };
    if !kept
        && let Some(allocation) = existing_mut(status, "allocation")
        && let Some(devices) = existing_mut(allocation, "devices")
    {
        for result in list_mut(devices, "results") {
            remove(result, "consumedCounters");
        }
    }
    if let Some(reported) = status.get_mut("devices").and_then(Value::as_array_mut) {
        reported.retain(|device| !deallocated.contains(&owned_key(device)));
        if reported.is_empty() {
            remove(status, "devices");
        }
    }
}

impl Strategy for ResourceClaim {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "State",
                "string",
                "A summary of the current state (allocated, pending, reserved, etc.).",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let deleted = at(object, "metadata/deletionTimestamp").is_some();
        let status = object.get("status").unwrap_or(&Value::Null);
        let allocated = field(status, "allocation").is_some();
        let states = [
            ("deleted", deleted),
            ("pending", !deleted && !allocated),
            ("allocated", allocated),
            (
                "reserved",
                allocated && !list(status, "reservedFor").is_empty(),
            ),
        ];
        let states: Vec<_> = states
            .into_iter()
            .filter_map(|(state, holds)| holds.then_some(state))
            .collect();
        vec![states.join(",").into()]
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        if let Some(spec) = existing_mut(object, "spec") {
            drop_disabled_fields(spec, None);
            default_spec(spec);
        }
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if let Some(spec) = existing_mut(object, "spec") {
            drop_disabled_fields(spec, field(old, "spec"));
            default_spec(spec);
        }
        if ctx.subresource == Some("status") {
            clean_status(object, old);
        }
    }

    fn validate(&self, ctx: &Context<'_>, object: &Value) -> ErrorList {
        let spec = field(object, "spec").unwrap_or(&Value::Null);
        let mut errors = match admin_request(spec) {
            Some(path) => authorize_admin_access(ctx.registry, namespace(object), &path),
            None => ErrorList::new(),
        };
        errors.append(validate_spec(spec, &Path::new("spec")));
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            let mut errors = authorize_admin_status(ctx, object, old);
            errors.append(authorize_binding(ctx, object, old));
            if at(object, "status/allocation").is_some() {
                errors.append(authorize_devices(ctx, object, old));
            }
            errors.append(validate_status(object, old));
            errors
        } else {
            immutable(
                field(object, "spec"),
                field(old, "spec"),
                &Path::new("spec"),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::deviceclaim::ADMIN_NAMESPACE_LABEL;
    use super::*;

    #[test]
    fn an_allocation_is_written_once() {
        let old = json!({"status": {"allocation": {"devices": {}}}});
        let same = json!({"status": {"allocation": {}}});
        assert!(validate_status(&same, &old).is_empty());
        let other = json!({"status": {"allocation": {"devices": {"results": [{"request": "a"}]}}}});
        assert_eq!(validate_status(&other, &old).len(), 1);
    }

    #[test]
    fn a_reservation_needs_an_allocation() {
        let consumer = json!({"resource": "pods", "name": "p", "uid": "u"});
        let old = json!({});
        let unallocated = json!({"status": {"reservedFor": [consumer]}});
        assert_eq!(validate_status(&unallocated, &old).len(), 1);
        let allocated = json!({"status": {"allocation": {}, "reservedFor": [consumer]}});
        assert!(validate_status(&allocated, &old).is_empty());
    }

    fn device() -> Value {
        json!({"driver": "gpu.example.com", "pool": "node-a", "device": "gpu-0"})
    }

    fn with_result(more: &Value) -> Value {
        let mut result = device();
        result["request"] = json!("gpu");
        for (key, value) in more.as_object().unwrap() {
            result[key] = value.clone();
        }
        json!({
            "spec": {"devices": {"requests": [{"name": "gpu"}]}},
            "status": {"allocation": {"devices": {"results": [result]}}},
        })
    }

    #[test]
    fn a_new_allocation_names_requests_and_devices() {
        let problems = |more: Value| validate_status(&with_result(&more), &json!({})).len();
        assert_eq!(problems(json!({})), 0);
        assert_eq!(
            problems(json!({
                "shareID": "0f2b7a54-7f0c-4a50-9d6a-111111111111",
                "consumedCapacity": {"memory": "1Gi"},
                "skipNodeOperations": ["*"],
                "bindingConditions": ["example.com/ready"],
                "bindingFailureConditions": ["example.com/failed"],
            })),
            0
        );
        for wrong in [
            json!({"request": "other"}),
            json!({"pool": ""}),
            json!({"device": "GPU"}),
            json!({"shareID": "0F2B7A54-7f0c-4a50-9d6a-111111111111"}),
            json!({"consumedCapacity": {"memory": "-1"}}),
            json!({"skipNodeOperations": ["NodePrepareResources"]}),
            json!({"bindingConditions": ["example.com/ready"]}),
        ] {
            assert_eq!(problems(wrong.clone()), 1, "{wrong}");
        }
    }

    #[test]
    fn a_reported_device_is_one_of_the_claims() {
        let problems = |reported: Value| {
            let mut claim = with_result(&json!({}));
            claim["status"]["devices"] = json!([reported]);
            validate_status(&claim, &claim).len()
        };
        let with = |key: &str, value: Value| {
            let mut device = device();
            device[key] = value;
            device
        };
        assert_eq!(problems(device()), 0);
        assert_eq!(problems(with("device", json!("gpu-1"))), 1);
        assert_eq!(problems(with("data", json!({"a": 1}))), 0);
        assert_eq!(problems(with("data", json!([1]))), 1);
        let ips = |ips: Value| with("networkData", json!({"ips": ips}));
        assert_eq!(problems(ips(json!(["10.9.8.7/24", "2001:db8::1/64"]))), 0);
        assert_eq!(problems(ips(json!(["10.9.8.7"]))), 1);
        assert_eq!(problems(ips(json!(["2001:DB8::1/64"]))), 1);
    }

    #[test]
    fn what_was_reported_goes_with_the_allocation() {
        let mut old = with_result(&json!({}));
        old["status"]["devices"] = json!([device()]);
        let mut kept = old.clone();
        clean_status(&mut kept, &old);
        assert_eq!(kept, old);
        let mut new = old.clone();
        new["status"]["allocation"] = Value::Null;
        clean_status(&mut new, &old);
        assert_eq!(new["status"].get("devices"), None);
    }

    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_api::status::Status;

    use crate::registry::{Registry, UserInfo, WriteOptions, system_user};

    static CLAIMS: GroupVersionResource =
        GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");
    static TEMPLATES: GroupVersionResource =
        GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaimtemplates");
    static NAMESPACES: GroupVersionResource =
        GroupVersionResource::from_static("", "v1", "namespaces");

    async fn registry() -> Registry {
        let config = Registry::store_config(v8s_store::Config::default());
        let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        registry
    }

    fn tenant() -> UserInfo {
        UserInfo {
            name: "system:serviceaccount:default:driver".to_owned(),
            groups: vec!["system:authenticated".to_owned()],
            ..UserInfo::default()
        }
    }

    fn claim(admin: bool) -> Value {
        json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaim",
            "metadata": {"name": "claim"},
            "spec": {"devices": {"requests": [{
                "name": "gpu",
                "exactly": {"deviceClassName": "gpu", "adminAccess": admin},
            }]}},
        })
    }

    async fn create(
        registry: &Registry,
        user: &UserInfo,
        gvr: &GroupVersionResource,
        namespace: &str,
        body: &Value,
    ) -> Result<Value, Status> {
        let scope = if namespace.is_empty() {
            ResourceScope::all(gvr.clone())
        } else {
            ResourceScope::namespaced(gvr.clone(), namespace)
        };
        let written = registry
            .create(
                user,
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await?;
        Ok(serde_json::from_slice(&written.object).unwrap())
    }

    async fn update_status(
        registry: &Registry,
        user: &UserInfo,
        body: &Value,
    ) -> Result<Value, Status> {
        let target = ResourceScope::namespaced(CLAIMS.clone(), "default")
            .object("claim")
            .subresource("status");
        let written = registry
            .update(
                user,
                &target,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await?;
        Ok(serde_json::from_slice(&written.object).unwrap())
    }

    async fn admin_namespace(registry: &Registry) {
        let labelled = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": "admin", "labels": {ADMIN_NAMESPACE_LABEL: "true"}},
        });
        let root = system_user("test");
        create(registry, &root, &NAMESPACES, "", &labelled)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn admin_access_takes_a_namespace_labelled_for_it() {
        let registry = registry().await;
        admin_namespace(&registry).await;
        let user = tenant();
        let refused = create(&registry, &user, &CLAIMS, "default", &claim(true))
            .await
            .unwrap_err();
        assert!(refused.is_invalid(), "{refused:?}");
        assert!(
            refused
                .message
                .contains("spec.devices.requests[0].adminAccess: Forbidden")
        );
        assert!(
            refused
                .message
                .contains("resource.kubernetes.io/admin-access: true")
        );

        create(&registry, &user, &CLAIMS, "default", &claim(false))
            .await
            .unwrap();
        create(&registry, &user, &CLAIMS, "admin", &claim(true))
            .await
            .unwrap();

        let template = |admin: bool| {
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaimTemplate",
                "metadata": {"name": "template"},
                "spec": {"spec": claim(admin)["spec"]},
            })
        };
        let refused = create(&registry, &user, &TEMPLATES, "default", &template(true))
            .await
            .unwrap_err();
        assert!(
            refused.message.contains("adminAccess: Forbidden"),
            "{refused:?}"
        );
        create(&registry, &user, &TEMPLATES, "admin", &template(true))
            .await
            .unwrap();
    }

    fn allocated(mut claim: Value, admin: bool) -> Value {
        claim["status"] = json!({"allocation": {"devices": {"results": [{
            "request": "gpu",
            "driver": "gpu.example.com",
            "pool": "pool",
            "device": "gpu-0",
            "adminAccess": admin,
        }]}}});
        claim
    }

    #[tokio::test]
    async fn an_allocation_grants_admin_access_only_in_a_labelled_namespace() {
        let registry = registry().await;
        let root = system_user("test");
        let stored = create(&registry, &root, &CLAIMS, "default", &claim(false))
            .await
            .unwrap();
        let refused = update_status(&registry, &root, &allocated(stored.clone(), true))
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("status.allocation.devices.results[0].adminAccess: Forbidden"),
            "{refused:?}"
        );
        update_status(&registry, &root, &allocated(stored, false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn allocating_a_claim_takes_the_binding_permission() {
        let registry = registry().await;
        let root = system_user("test");
        let stored = create(&registry, &root, &CLAIMS, "default", &claim(false))
            .await
            .unwrap();
        let refused = update_status(&registry, &tenant(), &allocated(stored.clone(), false))
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("resource=\"resourceclaims/binding\", verb=\"update\""),
            "{refused:?}"
        );
        let untouched = update_status(&registry, &tenant(), &stored).await;
        assert!(untouched.is_ok(), "{untouched:?}");
        update_status(&registry, &root, &allocated(stored, false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn reporting_a_device_takes_the_permission_for_its_driver() {
        let registry = registry().await;
        let root = system_user("test");
        let stored = create(&registry, &root, &CLAIMS, "default", &claim(false))
            .await
            .unwrap();
        let bound = update_status(&registry, &root, &allocated(stored, false))
            .await
            .unwrap();
        let mut reported = bound.clone();
        reported["status"]["devices"] = json!([{
            "driver": "gpu.example.com",
            "pool": "pool",
            "device": "gpu-0",
            "conditions": [],
        }]);
        let refused = update_status(&registry, &tenant(), &reported)
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("resource=\"resourceclaims/driver\""),
            "{refused:?}"
        );
        assert!(
            refused.message.contains("arbitrary-node:update"),
            "{refused:?}"
        );
        update_status(&registry, &root, &reported).await.unwrap();
    }

    #[test]
    fn an_allocation_names_its_node_only_by_a_single_name_field() {
        let by_name = |fields: Value| json!({"allocation": {"nodeSelector": {"nodeSelectorTerms": [fields]}}});
        let tied = by_name(json!({"matchFields": [
            {"key": "metadata.name", "operator": "In", "values": ["node-a"]},
        ]}));
        assert_eq!(allocated_node(&tied), Some("node-a"));
        let labelled = by_name(json!({"matchExpressions": [
            {"key": "zone", "operator": "In", "values": ["a"]},
        ]}));
        assert_eq!(allocated_node(&labelled), None);
        assert_eq!(allocated_node(&json!({})), None);
    }

    #[test]
    fn a_driver_is_asked_about_for_each_device_it_changes_or_drops() {
        let device = |driver: &str, name: &str, data: &str| json!({"driver": driver, "pool": "p", "device": name, "data": {"v": data}});
        let old = json!({"devices": [device("a", "0", "x"), device("b", "0", "x"), device("c", "0", "x")]});
        let new = json!({"devices": [device("a", "0", "x"), device("b", "0", "y"), device("d", "0", "x")]});
        let drivers: Vec<&str> = modified_drivers(&new, &old).into_iter().collect();
        assert_eq!(drivers, ["b", "c", "d"]);
    }
}
