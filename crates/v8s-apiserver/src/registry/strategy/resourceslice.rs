use std::collections::BTreeSet;

use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, int, list, opt_string, string};
use super::apimachinery::{dns1123_label, dns1123_subdomain, immutable};
use super::csinode::driver_name;
use super::deviceclaim::pool_name;
use super::{Context, Strategy};

const MAX_DEVICES: usize = 128;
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
        if list(selector, "nodeSelectorTerms").len() != 1 {
            let terms_path = path.child("nodeSelector").child("nodeSelectorTerms");
            let shown = selector.get("nodeSelectorTerms").unwrap_or(&Value::Null);
            let detail = "must have exactly one node selector term";
            errors.push(Error::invalid(&terms_path, shown, detail));
        }
    }
    for (key, quoted) in [
        ("allNodes", "`allNodes`"),
        ("perDeviceNodeSelection", "`perDeviceNodeSelection`"),
    ] {
        match spec.get(key).and_then(Value::as_bool) {
            Some(true) => set.push(quoted),
            Some(false) => {
                let detail = "must be either unset or set to true";
                errors.push(Error::invalid(&path.child(key), false, detail));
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

fn validate_devices(devices: &[Value], path: &Path) -> ErrorList {
    if devices.len() > MAX_DEVICES {
        return Error::too_many(path, devices.len(), MAX_DEVICES).into();
    }
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, device) in devices.iter().enumerate() {
        let device_path = path.index(i);
        let name = string(device, "name");
        errors.append(dns1123_label(name, &device_path.child("name")));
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
    if old_spec.is_none_or(|old_spec| list(old_spec, "devices") != devices) {
        errors.append(validate_devices(devices, &path.child("devices")));
    }
    errors
}

impl Strategy for ResourceSlice {
    fn selectable_fields(&self) -> &'static [&'static str] {
        &["spec.nodeName", "spec.driver", "spec.pool.name"]
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, None)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate(object, Some(old))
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
