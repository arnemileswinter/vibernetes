mod device;

use std::collections::BTreeSet;

use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{
    at, boolean, existing_mut, field, int, is_true, list, list_mut, map, opt_string, remove,
    semantic_eq, string,
};
use super::apimachinery::{dns1123_label, dns1123_subdomain, immutable};
use super::csinode::driver_name;
use super::deviceclaim::{pool_name, skip_node_operations};
use super::podspec::validate_node_selector;
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

const MAX_DEVICES: usize = 128;
/// The limit when a device has taints, consumes counters or has attributes with several
/// values.
const MAX_ADVANCED_DEVICES: usize = 64;
const MAX_COUNTER_SETS: usize = 8;
const MAX_COUNTERS: usize = 32;
const UNSET_OR_TRUE: &str = "must be either unset or set to true";
const NODE_FIELDS: &str = "`nodeName`, `nodeSelector`, `allNodes`, `perDeviceNodeSelection`";

pub struct ResourceSlice;

fn validate_pool(pool: &Value, path: &Path) -> ErrorList {
    let mut errors = pool_name(string(pool, "name"), &path.child("name"));
    let count = int(pool, "resourceSliceCount").unwrap_or(0);
    if count <= 0 {
        let detail = "must be greater than zero";
        errors.push(Error::invalid(
            &path.child("resourceSliceCount"),
            count,
            detail,
        ));
    }
    let generation = int(pool, "generation").unwrap_or(0);
    if generation < 0 {
        let detail = "must be greater than or equal to zero";
        errors.push(Error::invalid(
            &path.child("generation"),
            generation,
            detail,
        ));
    }
    errors
}

/// Selectors of several slices are merged, which takes one term in each.
fn single_term_selector(selector: &Value, path: &Path) -> ErrorList {
    let mut errors = validate_node_selector(selector, false, path);
    if list(selector, "nodeSelectorTerms").len() != 1 {
        let shown = selector.get("nodeSelectorTerms").unwrap_or(&Value::Null);
        let detail = "must have exactly one node selector term";
        errors.push(Error::invalid(
            &path.child("nodeSelectorTerms"),
            shown,
            detail,
        ));
    }
    errors
}

/// Which nodes the slice is for: exactly one of four fields says so.
fn validate_node_selection(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut set = Vec::new();
    if let Some(name) = opt_string(spec, "nodeName") {
        let name_path = path.child("nodeName");
        if name.is_empty() {
            let detail = "must be either unset or set to a non-empty string";
            errors.push(Error::invalid(&name_path, name, detail));
        } else {
            set.push("`nodeName`");
            errors.append(dns1123_subdomain(name, &name_path));
        }
    }
    if let Some(selector) = field(spec, "nodeSelector") {
        set.push("`nodeSelector`");
        errors.append(single_term_selector(selector, &path.child("nodeSelector")));
    }
    for (key, quoted) in [
        ("allNodes", "`allNodes`"),
        ("perDeviceNodeSelection", "`perDeviceNodeSelection`"),
    ] {
        match spec.get(key).and_then(Value::as_bool) {
            Some(true) => set.push(quoted),
            Some(false) => {
                errors.push(Error::invalid(&path.child(key), false, UNSET_OR_TRUE));
            }
            None => {}
        }
    }
    match set.len() {
        0 => {
            let detail = format!("exactly one of {NODE_FIELDS} is required");
            errors.push(Error::required(path, detail));
        }
        1 => {}
        _ => {
            let detail =
                format!("exactly one of {NODE_FIELDS} is required, but multiple fields are set");
            let shown = format!("{{{}}}", set.join(", "));
            errors.push(Error::invalid(path, shown, detail));
        }
    }
    errors
}

/// Which nodes a device is for, where the slice leaves that to its devices.
fn validate_device_node_selection(device: &Value, per_device: bool, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if !per_device {
        let given = ["nodeName", "nodeSelector", "allNodes"];
        if given.iter().any(|key| field(device, key).is_some()) {
            let detail = "`nodeName`, `nodeSelector` and `allNodes` can only be set if \
                          `perDeviceNodeSelection` is set to true in the ResourceSlice spec";
            errors.push(Error::invalid(path, BadValue::Json(Value::Null), detail));
        }
        return errors;
    }
    let mut set = Vec::new();
    if let Some(name) = opt_string(device, "nodeName") {
        let name_path = path.child("nodeName");
        if name.is_empty() {
            errors.push(Error::invalid(&name_path, name, "must not be empty"));
        } else {
            set.push("`nodeName`");
            errors.append(dns1123_subdomain(name, &name_path));
        }
    }
    if let Some(selector) = field(device, "nodeSelector") {
        set.push("`nodeSelector`");
        errors.append(single_term_selector(selector, &path.child("nodeSelector")));
    }
    match boolean(device, "allNodes") {
        Some(true) => set.push("`allNodes`"),
        Some(false) => {
            errors.push(Error::invalid(
                &path.child("allNodes"),
                false,
                UNSET_OR_TRUE,
            ));
        }
        None => {}
    }
    let detail = "exactly one of `nodeName`, `nodeSelector`, or `allNodes` is required when \
                  `perDeviceNodeSelection` is set to true in the ResourceSlice spec";
    match set.len() {
        0 => errors.push(Error::required(path, detail)),
        1 => {}
        _ => {
            let shown = format!("{{{}}}", set.join(", "));
            errors.push(Error::invalid(path, shown, detail));
        }
    }
    errors
}

/// The counters `object` maps by name: at least one, and each checked by `check`.
fn validate_counters(
    object: &Value,
    path: &Path,
    check: impl Fn(&Value, &Path) -> ErrorList,
) -> ErrorList {
    let path = path.child("counters");
    let counters = map(object, "counters");
    if counters.is_empty() {
        return Error::required(&path, "").into();
    }
    if counters.len() > MAX_COUNTERS {
        return Error::too_many(&path, counters.len(), MAX_COUNTERS).into();
    }
    let mut errors = ErrorList::new();
    for (name, counter) in counters {
        errors.append(dns1123_label(name, &path));
        errors.append(check(counter, &path.key(name)));
    }
    errors
}

/// The name under `key` of a counter set.
fn counter_set_name(object: &Value, key: &str, path: &Path) -> ErrorList {
    let (name, path) = (string(object, key), path.child(key));
    if name.is_empty() {
        return Error::required(&path, "").into();
    }
    dns1123_label(name, &path)
}

fn validate_shared_counters(sets: &[Value], path: &Path) -> ErrorList {
    if sets.len() > MAX_COUNTER_SETS {
        return Error::too_many(path, sets.len(), MAX_COUNTER_SETS).into();
    }
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, set) in sets.iter().enumerate() {
        let set_path = path.index(i);
        errors.append(counter_set_name(set, "name", &set_path));
        errors.append(validate_counters(set, &set_path, device::shared_counter));
        let name = string(set, "name");
        if !seen.insert(name) {
            errors.push(Error::duplicate(&set_path, name));
        }
    }
    errors
}

fn validate_devices(devices: &[Value], path: &Path) -> ErrorList {
    let advanced = devices.iter().any(device::is_advanced);
    let max = if advanced {
        MAX_ADVANCED_DEVICES
    } else {
        MAX_DEVICES
    };
    if devices.len() > max {
        return Error::too_many(path, devices.len(), max).into();
    }
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, device) in devices.iter().enumerate() {
        let device_path = path.index(i);
        let name = string(device, "name");
        errors.append(dns1123_label(name, &device_path.child("name")));
        errors.append(device::validate(device, &device_path));
        if !seen.insert(name) {
            errors.push(Error::duplicate(&device_path, name));
        }
    }
    errors
}

fn validate(object: &Value, old: Option<&Value>) -> ErrorList {
    let spec = field(object, "spec").unwrap_or(&Value::Null);
    let old_spec = old.map(|old| field(old, "spec").unwrap_or(&Value::Null));
    let path = Path::new("spec");
    let pool = field(spec, "pool").unwrap_or(&Value::Null);

    let mut errors = driver_name(string(spec, "driver"), &path.child("driver"));
    errors.append(validate_pool(pool, &path.child("pool")));
    if let Some(old_spec) = old_spec {
        let old_pool = field(old_spec, "pool").unwrap_or(&Value::Null);
        let pool_name_path = path.child("pool").child("name");
        errors.append(immutable(
            field(pool, "name"),
            field(old_pool, "name"),
            &pool_name_path,
        ));
        for key in ["driver", "nodeName"] {
            errors.append(immutable(
                field(spec, key),
                field(old_spec, key),
                &path.child(key),
            ));
        }
    }
    errors.append(validate_node_selection(spec, &path));
    if field(spec, "sharedCounters").is_some() && field(spec, "devices").is_some() {
        let detail = "only one of `sharedCounters` or `devices` is allowed";
        errors.push(Error::invalid(&path, "", detail));
    }
    let devices = list(spec, "devices");
    let devices_path = path.child("devices");
    let changed =
        |key: &str| old_spec.is_none_or(|old_spec| !semantic_eq(spec.get(key), old_spec.get(key)));
    if changed("devices") {
        errors.append(validate_devices(devices, &devices_path));
    }
    if changed("devices") || changed("perDeviceNodeSelection") {
        let per_device = is_true(spec, "perDeviceNodeSelection");
        for (i, device) in devices.iter().enumerate() {
            let device_path = devices_path.index(i);
            errors.append(validate_device_node_selection(
                device,
                per_device,
                &device_path,
            ));
        }
    }
    if changed("sharedCounters") {
        errors.append(validate_shared_counters(
            list(spec, "sharedCounters"),
            &path.child("sharedCounters"),
        ));
    }
    errors.append(skip_node_operations(spec, &path));
    errors
}

/// Calls `visit` with every counter consumption of the slice's devices.
fn for_each_consumption(spec: &mut Value, mut visit: impl FnMut(&mut Value)) {
    for device in list_mut(spec, "devices") {
        for consumption in list_mut(device, "consumesCounters") {
            visit(consumption);
        }
    }
}

/// Drops the fields of features that are off, unless the stored slice uses the feature.
fn drop_disabled_fields(object: &mut Value, old: Option<&Value>) {
    let old = old.map_or(&Value::Null, |old| {
        field(old, "spec").unwrap_or(&Value::Null)
    });
    let consumptions = || {
        let devices = list(old, "devices").iter();
        devices.flat_map(|device| list(device, "consumesCounters"))
    };
    let counters_have = |object: &Value, key: &str| {
        let mut counters = map(object, "counters").values();
        counters.any(|counter| field(counter, key).is_some())
    };
    let shares_capacity = list(old, "sharedCounters")
        .iter()
        .any(|set| counters_have(set, "consumptionPolicy"))
        || consumptions().any(|consumption| counters_have(consumption, "valueFrom"));
    let groups = consumptions().any(|c| !list(c, "compatibilityGroups").is_empty());
    let partition_type = field(old, "partitionTypeAttribute").is_some();

    let Some(spec) = existing_mut(object, "spec") else {
        return;
    };
    let drop_from_counters = |object: &mut Value, key: &str| {
        let counters = object.get_mut("counters").and_then(Value::as_object_mut);
        for (_, counter) in counters.into_iter().flatten() {
            remove(counter, key);
        }
    };
    if !shares_capacity {
        for set in list_mut(spec, "sharedCounters") {
            drop_from_counters(set, "consumptionPolicy");
        }
        for_each_consumption(spec, |consumption| {
            drop_from_counters(consumption, "valueFrom");
        });
    }
    if !groups {
        for_each_consumption(spec, |consumption| {
            remove(consumption, "compatibilityGroups");
        });
    }
    if !partition_type {
        remove(spec, "partitionTypeAttribute");
    }
}

fn warnings(object: &Value) -> Vec<String> {
    let driver = field(object, "spec").map_or("", |spec| string(spec, "driver"));
    if driver == driver.to_lowercase() {
        return Vec::new();
    }
    vec![format!(
        "spec.driver: driver names should be lowercase; {driver:?} contains uppercase characters"
    )]
}

impl Strategy for ResourceSlice {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 5] = [
            NAME_COLUMN,
            Column::new(
                "Node",
                "string",
                "nodeName identifies the node which provides the resources in this pool. A field \
                 selector can be used to list only ResourceSlice objects belonging to a certain \
                 node.",
            ),
            Column::new(
                "Driver",
                "string",
                "driver identifies the DRA driver providing the capacity information. A field \
                 selector can be used to list only ResourceSlice objects with a certain driver \
                 name.",
            ),
            Column::new(
                "Pool",
                "string",
                "name is used to identify the pool. For node-local devices, this is often the \
                 node name, but this is not required.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        ["spec/nodeName", "spec/driver", "spec/pool/name"]
            .map(|path| {
                at(object, path)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into()
            })
            .to_vec()
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["spec.nodeName", "spec.driver", "spec.pool.name"]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        drop_disabled_fields(object, None);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, old: &Value) {
        drop_disabled_fields(object, Some(old));
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, None)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate(object, Some(old))
    }

    fn warnings(&self, _ctx: &Context<'_>, object: &Value, _old: Option<&Value>) -> Vec<String> {
        warnings(object)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn slice() -> Value {
        json!({"spec": {
            "driver": "dra.example.com",
            "pool": {"name": "cluster", "generation": 1, "resourceSliceCount": 1},
            "nodeName": "no-such-node",
        }})
    }

    #[test]
    fn a_driver_in_upper_case_is_warned_of() {
        let mut slice = slice();
        assert!(warnings(&slice).is_empty());
        slice["spec"]["driver"] = json!("DRA.example.com");
        assert!(validate(&slice, None).is_empty());
        assert_eq!(
            warnings(&slice),
            [
                "spec.driver: driver names should be lowercase; \"DRA.example.com\" contains \
                 uppercase characters"
            ]
        );
    }

    #[test]
    fn a_slice_for_one_node_is_valid() {
        assert!(validate(&slice(), None).is_empty());
    }

    #[test]
    fn devices_may_be_added_and_their_names_are_unique() {
        let old = slice();
        let mut new = slice();
        new["spec"]["devices"] = json!([{"name": "device-0"}]);
        assert!(validate(&new, Some(&old)).is_empty());
        new["spec"]["devices"] = json!([{"name": "device-0"}, {"name": "device-0"}]);
        assert_eq!(validate(&new, Some(&old)).len(), 1);
    }

    #[test]
    fn devices_choose_their_nodes_only_where_the_slice_lets_them() {
        let mut own = slice();
        own["spec"]["devices"] = json!([{"name": "device-0", "allNodes": true}]);
        assert_eq!(validate(&own, None).len(), 1);
        own["spec"]["nodeName"] = Value::Null;
        own["spec"]["perDeviceNodeSelection"] = json!(true);
        assert!(validate(&own, None).is_empty());
        own["spec"]["devices"][0]["nodeName"] = json!("node-a");
        assert_eq!(validate(&own, None).len(), 1);
    }

    #[test]
    fn devices_that_are_left_alone_are_not_checked_again() {
        let mut old = slice();
        old["spec"]["devices"] = json!([{"name": "device-0", "attributes": {"a": {}}}]);
        assert_eq!(validate(&old, None).len(), 1);
        let mut new = old.clone();
        new["spec"]["pool"]["generation"] = json!(2);
        assert!(validate(&new, Some(&old)).is_empty());
    }

    #[test]
    fn a_slice_with_taints_holds_fewer_devices() {
        let mut many = slice();
        let mut devices: Vec<Value> = (0..65).map(|i| json!({"name": format!("d{i}")})).collect();
        many["spec"]["devices"] = json!(devices);
        assert!(validate(&many, None).is_empty());
        devices[0]["taints"] = json!([{"key": "a", "effect": "NoSchedule"}]);
        many["spec"]["devices"] = json!(devices);
        assert_eq!(validate(&many, None).len(), 1);
    }

    #[test]
    fn counter_sets_are_named_once_and_hold_counters() {
        let with = |sets: Value| {
            let mut slice = slice();
            slice["spec"]["sharedCounters"] = sets;
            validate(&slice, None).len()
        };
        let set = json!({"name": "a", "counters": {"memory": {"value": "8Gi"}}});
        assert_eq!(with(json!([set])), 0);
        assert_eq!(with(json!([set, set])), 1);
        assert_eq!(with(json!([{"name": "a"}])), 1);
        let negative = json!({"name": "a", "counters": {"memory": {"value": "-1"}}});
        assert_eq!(with(json!([negative])), 1);
    }

    #[test]
    fn fields_of_features_that_are_off_are_dropped_unless_stored() {
        let mut full = slice();
        full["spec"]["partitionTypeAttribute"] = json!("example.com/type");
        full["spec"]["devices"] = json!([{"name": "device-0", "consumesCounters": [{
            "counterSet": "a",
            "compatibilityGroups": ["g"],
            "counters": {"memory": {"valueFrom": {"capacityName": "memory"}}},
        }]}]);
        let mut new = full.clone();
        drop_disabled_fields(&mut new, None);
        assert_eq!(new["spec"].get("partitionTypeAttribute"), None);
        assert_eq!(
            new["spec"]["devices"][0]["consumesCounters"][0],
            json!({"counterSet": "a", "counters": {"memory": {}}})
        );
        let mut kept = full.clone();
        drop_disabled_fields(&mut kept, Some(&full));
        assert_eq!(kept, full);
    }

    #[test]
    fn exactly_one_node_field_is_set() {
        let mut none = slice();
        none["spec"]["nodeName"] = Value::Null;
        assert_eq!(validate(&none, None).len(), 1);
        let mut two = slice();
        two["spec"]["allNodes"] = json!(true);
        assert_eq!(validate(&two, None).len(), 1);
    }

    #[test]
    fn the_driver_and_the_pool_name_are_fixed() {
        let old = slice();
        let mut new = slice();
        new["spec"]["driver"] = json!("other.example.com");
        new["spec"]["pool"]["name"] = json!("other");
        assert_eq!(validate(&new, Some(&old)).len(), 2);
    }
}
