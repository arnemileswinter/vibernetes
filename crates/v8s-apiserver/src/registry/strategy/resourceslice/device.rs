//! What one device of a slice may say: its attributes, its capacity and how much of it a
//! request gets, the counters it takes from, its taints and what it takes of its node.

use std::collections::BTreeSet;

use v8s_api::quantity::Quantity;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::super::access::{field, is_true, list, map, opt_string, string, strings};
use super::super::apimachinery::NEGATIVE;
use super::super::deviceclaim::{attribute_name, binding_conditions, not_negative};
use super::super::devicetaintrule::validate_taint;
use super::super::resources::{CPU, EPHEMERAL_STORAGE, MEMORY, is_huge_page, quantity};
use super::{counter_set_name, validate_counters};

const MAX_ATTRIBUTES_AND_CAPACITIES: usize = 32;
const MAX_ATTRIBUTE_VALUES: usize = 48;
const MAX_VALUE_LENGTH: usize = 64;
const MAX_TAINTS: usize = 16;
const MAX_COUNTER_CONSUMPTIONS: usize = 2;
const MAX_VALID_VALUES: usize = 10;
const MAX_VERSION_DIGITS: usize = 18;
const LISTS: [&str; 4] = ["bools", "ints", "strings", "versions"];
const SCALARS: [&str; 4] = ["bool", "int", "string", "version"];
const NOT_POSITIVE: &str = "must be positive";

/// Whether the device has what lowers the number of devices a slice may hold.
pub(super) fn is_advanced(device: &Value) -> bool {
    let mut attributes = map(device, "attributes").values();
    !list(device, "taints").is_empty()
        || !list(device, "consumesCounters").is_empty()
        || attributes.any(|attribute| LISTS.iter().any(|key| field(attribute, key).is_some()))
}

/// Validates everything but the device's name and nodes.
pub(super) fn validate(device: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let attributes = map(device, "attributes");
    let capacity = map(device, "capacity");
    let entries = attributes.len() + capacity.len();
    if entries > MAX_ATTRIBUTES_AND_CAPACITIES {
        let detail = format!(
            "the total number of attributes and capacities must not exceed \
             {MAX_ATTRIBUTES_AND_CAPACITIES}"
        );
        errors.push(Error::invalid(path, shown(entries), detail));
    }
    let count = |attribute: &Value| {
        let items: usize = LISTS.iter().map(|key| list(attribute, key).len()).sum();
        items.max(1)
    };
    let values: usize = attributes.values().map(count).sum();
    if values > MAX_ATTRIBUTE_VALUES {
        let detail =
            format!("the total number of attribute values must not exceed {MAX_ATTRIBUTE_VALUES}");
        errors.push(Error::invalid(path, shown(values), detail));
    }

    let attributes_path = path.child("attributes");
    for (name, value) in attributes {
        errors.append(attribute_name(name, &attributes_path));
        errors.append(attribute(value, &attributes_path.key(name)));
    }
    let shared = is_true(device, "allowMultipleAllocations");
    let capacity_path = path.child("capacity");
    for (name, value) in capacity {
        errors.append(attribute_name(name, &capacity_path));
        let Some(policy) = field(value, "requestPolicy") else {
            continue;
        };
        let policy_path = capacity_path.key(name).child("requestPolicy");
        if shared {
            errors.append(request_policy(
                &amount(value, "value"),
                policy,
                &policy_path,
            ));
        } else {
            let detail = "allowMultipleAllocations must be true";
            errors.push(Error::forbidden(&policy_path, detail));
        }
    }

    let taints = list(device, "taints");
    let taints_path = path.child("taints");
    if taints.len() > MAX_TAINTS {
        errors.push(Error::too_many(&taints_path, taints.len(), MAX_TAINTS));
    } else {
        for (i, taint) in taints.iter().enumerate() {
            errors.append(validate_taint(taint, None, &taints_path.index(i)));
        }
    }
    errors.append(consumptions(
        list(device, "consumesCounters"),
        &path.child("consumesCounters"),
    ));
    errors.append(binding_conditions(device, path));
    errors.append(node_resources(device, path));
    errors
}

fn shown(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

/// The quantity in the field, zero without one.
fn amount(object: &Value, key: &str) -> Quantity {
    object.get(key).and_then(quantity).unwrap_or_default()
}

fn attribute(attribute: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let set = SCALARS
        .iter()
        .chain(&LISTS)
        .filter(|key| field(attribute, key).is_some())
        .count();
    if let Some(text) = opt_string(attribute, "string") {
        errors.append(text_value(text, &path.child("string")));
    }
    if let Some(version) = opt_string(attribute, "version") {
        errors.append(version_value(version, &path.child("version")));
    }
    for key in LISTS {
        if field(attribute, key).is_some() && list(attribute, key).is_empty() {
            let empty = BadValue::Json(Value::Array(Vec::new()));
            let detail = "must not be empty if specified";
            errors.push(Error::invalid(&path.child(key), empty, detail));
        }
    }
    for (i, text) in strings(attribute, "strings").enumerate() {
        errors.append(text_value(text, &path.child("strings").index(i)));
    }
    for (i, version) in strings(attribute, "versions").enumerate() {
        errors.append(version_value(version, &path.child("versions").index(i)));
    }
    if set != 1 {
        let shown = if set == 0 {
            BadValue::from("")
        } else {
            BadValue::from(attribute)
        };
        errors.push(Error::invalid(
            path,
            shown,
            "exactly one value must be specified",
        ));
    }
    errors
}

fn text_value(text: &str, path: &Path) -> ErrorList {
    if text.len() > MAX_VALUE_LENGTH {
        return Error::too_long(path, MAX_VALUE_LENGTH).into();
    }
    ErrorList::new()
}

fn version_value(version: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if !is_version(version) {
        let detail = "must be a string compatible with semver.org spec 2.0.0, with at most 18 \
                      digits in numbers";
        errors.push(Error::invalid(path, version, detail));
    }
    errors.append(text_value(version, path));
    errors
}

/// A semantic version whose numbers fit an `i64`.
fn is_version(text: &str) -> bool {
    let digits = |id: &str| id.bytes().all(|b| b.is_ascii_digit());
    let number = |id: &str| {
        digits(id)
            && (1..=MAX_VERSION_DIGITS).contains(&id.len())
            && (id.len() == 1 || !id.starts_with('0'))
    };
    let word =
        |id: &str| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let (text, build) = match text.split_once('+') {
        Some((text, build)) => (text, Some(build)),
        None => (text, None),
    };
    let (core, pre_release) = match text.split_once('-') {
        Some((core, pre_release)) => (core, Some(pre_release)),
        None => (text, None),
    };
    core.split('.').count() == 3
        && core.split('.').all(number)
        && pre_release.is_none_or(|ids| {
            ids.split('.')
                .all(|id| number(id) || (word(id) && !digits(id)))
        })
        && build.is_none_or(|ids| ids.split('.').all(word))
}

/// How much of a capacity of `capacity` one request gets.
fn request_policy(capacity: &Quantity, policy: &Value, path: &Path) -> ErrorList {
    let values = list(policy, "validValues");
    let range = field(policy, "validRange");
    if !values.is_empty() && range.is_some() {
        let detail = "exactly one policy can be specified, cannot specify \"validValues\" and \
                      \"validRange\" at the same time";
        return Error::forbidden(path, detail).into();
    }
    let default = policy.get("default").and_then(quantity);
    let missing = |what: &str| -> ErrorList {
        let detail = format!("required when {what} is defined");
        Error::required(&path.child("default"), detail).into()
    };
    if !values.is_empty() {
        return match default {
            Some(default) => valid_values(&default, capacity, values, &path.child("validValues")),
            None => missing("validValues"),
        };
    }
    match (range, default) {
        (Some(range), Some(default)) => {
            valid_range(&default, capacity, range, &path.child("validRange"))
        }
        (Some(_), None) => missing("validRange"),
        (None, _) => ErrorList::new(),
    }
}

fn valid_values(
    default: &Quantity,
    capacity: &Quantity,
    values: &[Value],
    path: &Path,
) -> ErrorList {
    let values: Vec<Quantity> = values.iter().filter_map(quantity).collect();
    let mut errors = ErrorList::new();
    for (i, pair) in values.windows(2).enumerate() {
        if pair[0] > pair[1] {
            let detail = "values must be sorted in ascending order";
            errors.push(Error::invalid(
                &path.index(i + 1),
                pair[1].to_string(),
                detail,
            ));
        }
    }
    if values.len() > MAX_VALID_VALUES {
        errors.push(Error::too_many(path, values.len(), MAX_VALID_VALUES));
    } else {
        for (i, value) in values.iter().enumerate() {
            if value > capacity {
                let detail = format!("option is larger than capacity value: {capacity}");
                errors.push(Error::invalid(&path.index(i), value.to_string(), detail));
            }
            if values[..i].contains(value) {
                errors.push(Error::duplicate(&path.index(i), value.to_string()));
            }
        }
    }
    if !values.contains(default) {
        let detail = "default value is not valid according to the requestPolicy";
        errors.push(Error::invalid(path, default.to_string(), detail));
    }
    errors
}

fn valid_range(default: &Quantity, capacity: &Quantity, range: &Value, path: &Path) -> ErrorList {
    let bound = |key: &str| range.get(key).and_then(quantity);
    let (max, step) = (bound("max"), bound("step"));
    let Some(min) = bound("min") else {
        let detail = "required when validRange is defined";
        return Error::required(&path.child("min"), detail).into();
    };
    let mut errors = ErrorList::new();
    let mut refuse = |key: &str, value: &Quantity, detail: String| {
        errors.push(Error::invalid(&path.child(key), value.to_string(), detail));
    };
    if min > *capacity {
        let detail = format!("min is larger than capacity value: {capacity}");
        refuse("min", &min, detail);
    }
    if *default < min {
        refuse(
            "default",
            default,
            format!("default is less than min: {min}"),
        );
    }
    if let Some(max) = &max {
        if min > *max {
            refuse("max", &min, format!("min is larger than max: {max}"));
        }
        if max > capacity {
            let detail = format!("max is larger than capacity value: {capacity}");
            refuse("max", max, detail);
        }
        if default > max {
            refuse(
                "default",
                default,
                format!("default is more than max: {max}"),
            );
        }
    }

    // Whole numbers are compared as such, anything else in thousandths, which must then
    // hold every amount exactly.
    let amounts = [
        ("default", Some(default)),
        ("min", Some(&min)),
        ("max", max.as_ref()),
        ("step", step.as_ref()),
    ];
    let amounts = || {
        amounts
            .iter()
            .filter_map(|(key, value)| Some((*key, (*value)?)))
    };
    let fractional = amounts().any(|(_, value)| !value.clone().round_up(0));
    if fractional {
        let mut exact = true;
        for (key, value) in amounts() {
            if *value != Quantity::new_milli(value.milli_value(), value.format()) {
                let detail = "value cannot be represented as a milli value";
                refuse(key, value, detail.to_owned());
                exact = false;
            }
        }
        if !exact {
            return errors;
        }
    }
    let Some(step) = &step else {
        return errors;
    };
    if step.sign() <= 0 {
        refuse("step", step, "must be greater than zero".to_owned());
        return errors;
    }
    let mut stepped = min.clone();
    stepped.add(step);
    if stepped > *capacity {
        let detail = format!("one step {stepped} is larger than capacity value: {capacity}");
        refuse("step", step, detail);
    }
    if !fractional {
        let mut exact = true;
        for (key, value) in amounts() {
            if value.sign() < 0 {
                refuse(key, value, NEGATIVE.to_owned());
                exact = false;
            } else if value.cmp_i64(i64::MAX).is_gt() {
                let detail = format!("must not be larger than {}", i64::MAX);
                refuse(key, value, detail);
                exact = false;
            }
        }
        if !exact {
            return errors;
        }
    }
    let count = |value: &Quantity| {
        if fractional {
            value.milli_value()
        } else {
            value.value()
        }
    };
    for value in std::iter::once(default).chain(&max) {
        let above = count(value).wrapping_sub(count(&min));
        if above.checked_rem(count(step)) != Some(0) {
            let detail = format!("value is not a multiple of a given step ({step}) from ({min})");
            refuse("step", value, detail);
        }
    }
    errors
}

/// A counter of a set that devices share.
pub(super) fn shared_counter(counter: &Value, path: &Path) -> ErrorList {
    let mut errors = counter.get("value").map_or_else(ErrorList::new, |value| {
        not_negative(value, &path.child("value"))
    });
    if let Some(policy) = field(counter, "consumptionPolicy") {
        errors.append(request_policy(
            &amount(counter, "value"),
            policy,
            &path.child("consumptionPolicy"),
        ));
    }
    errors
}

/// What a device takes of one counter: an amount, or the value of one of its capacities.
fn counter_requirement(counter: &Value, path: &Path) -> ErrorList {
    let (value, from) = (field(counter, "value"), field(counter, "valueFrom"));
    let mut errors = ErrorList::new();
    match (value, from) {
        (None, None) => {
            let detail = "must specify one of: `value`, `valueFrom`";
            errors.push(Error::invalid(path, "", detail));
        }
        (Some(_), Some(_)) => {
            let detail = "must specify exactly one of: `value`, `valueFrom`";
            errors.push(Error::invalid(path, "{`value`, `valueFrom`}", detail));
        }
        _ => {}
    }
    if let Some(value) = value {
        errors.append(not_negative(value, &path.child("value")));
    }
    if let Some(from) = from {
        let name_path = path.child("valueFrom").child("capacityName");
        match string(from, "capacityName") {
            "" => errors.push(Error::required(&name_path, "")),
            name => errors.append(attribute_name(name, &name_path)),
        }
    }
    errors
}

fn consumptions(consumptions: &[Value], path: &Path) -> ErrorList {
    if consumptions.len() > MAX_COUNTER_CONSUMPTIONS {
        return Error::too_many(path, consumptions.len(), MAX_COUNTER_CONSUMPTIONS).into();
    }
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, consumption) in consumptions.iter().enumerate() {
        let path = path.index(i);
        errors.append(counter_set_name(consumption, "counterSet", &path));
        errors.append(validate_counters(consumption, &path, counter_requirement));
        let set = string(consumption, "counterSet");
        if !seen.insert(set) {
            errors.push(Error::duplicate(&path, set));
        }
    }
    errors
}

/// What using the device takes of its node, by resource.
fn node_resources(device: &Value, path: &Path) -> ErrorList {
    let path = path.child("nodeAllocatableResources");
    let mut errors = ErrorList::new();
    for (resource, taken) in map(device, "nodeAllocatableResources") {
        let path = path.key(resource);
        if ![CPU, MEMORY, EPHEMERAL_STORAGE].contains(&resource.as_str()) && !is_huge_page(resource)
        {
            let detail = "must be a node allocatable resource name";
            errors.push(Error::invalid(&path, resource.as_str(), detail));
        }
        let (mapping, overhead) = (field(taken, "mapping"), field(taken, "overhead"));
        if mapping.is_none() && overhead.is_none() {
            let detail = "at least one of mapping or overhead must be set";
            errors.push(Error::required(&path, detail));
        }
        if let Some(mapping) = mapping {
            errors.append(node_mapping(
                mapping,
                map(device, "capacity").keys().map(String::as_str),
                &path.child("mapping"),
            ));
        }
        if let Some(overhead) = overhead {
            errors.append(node_overhead(overhead, &path.child("overhead")));
        }
    }
    errors
}

fn node_mapping<'a>(
    mapping: &Value,
    mut capacities: impl Iterator<Item = &'a str>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let positive = |key: &str| {
        let multiplier = mapping.get(key).and_then(quantity)?;
        (multiplier.sign() <= 0)
            .then(|| Error::invalid(&path.child(key), multiplier.to_string(), NOT_POSITIVE))
    };
    let multiplied = field(mapping, "capacityMultiplier").is_some();
    if let Some(key) = opt_string(mapping, "capacityKey") {
        let key_path = path.child("capacityKey");
        if key.is_empty() {
            let detail = "capacityKey must not be an empty string";
            errors.push(Error::invalid(&key_path, "", detail));
        } else {
            let wrong = attribute_name(key, &key_path);
            if !wrong.is_empty() {
                errors.append(wrong);
            } else if !capacities.any(|name| name == key) {
                errors.push(Error::not_found(&key_path, key));
            }
        }
        if !multiplied {
            let detail = "capacityMultiplier is required when capacityKey is set";
            errors.push(Error::required(&path.child("capacityMultiplier"), detail));
        }
        errors.0.extend(positive("capacityMultiplier"));
    } else if multiplied {
        let detail = "capacityKey is required when capacityMultiplier is set";
        errors.push(Error::required(&path.child("capacityKey"), detail));
    }
    errors.0.extend(positive("deviceMultiplier"));
    errors
}

fn node_overhead(overhead: &Value, path: &Path) -> ErrorList {
    let parts = ["perPod", "perContainer"];
    if parts.iter().all(|key| field(overhead, key).is_none()) {
        let detail = "at least one of perPod or perContainer must be set";
        return Error::invalid(path, "", detail).into();
    }
    let mut errors = ErrorList::new();
    for key in parts {
        if let Some(amount) = overhead.get(key).and_then(quantity)
            && amount.sign() < 0
        {
            let detail = "must be non-negative";
            errors.push(Error::invalid(&path.child(key), amount.to_string(), detail));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn problems(device: &Value) -> Vec<String> {
        validate(device, &Path::new("d"))
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn an_attribute_has_one_value_or_one_list_of_them() {
        let with = |attribute: Value| problems(&json!({"attributes": {"a": attribute}})).len();
        assert_eq!(with(json!({"int": 0})), 0);
        assert_eq!(with(json!({"strings": ["a", "b"]})), 0);
        assert_eq!(with(json!({"versions": ["1.0.0", "1.0"]})), 1);
        assert_eq!(with(json!({"ints": []})), 1);
        assert_eq!(with(json!({"int": 0, "bool": true})), 1);
        assert_eq!(with(json!({"string": "a".repeat(65)})), 1);
        let ints: Vec<i64> = (0..49).collect();
        assert_eq!(with(json!({"ints": ints})), 1);
    }

    #[test]
    fn a_version_has_three_numbers_that_fit_an_integer() {
        for valid in ["0.0.0", "1.2.3-alpha.1+build.01", "1.0.0-0a", "1.0.0--"] {
            assert!(is_version(valid), "{valid}");
        }
        for wrong in [
            "1.2",
            "01.2.3",
            "1.2.3-01",
            "1.2.3-",
            "1.2.3+",
            "v1.2.3",
            "1234567890123456789.0.0",
        ] {
            assert!(!is_version(wrong), "{wrong}");
        }
    }

    fn policy(policy: &Value) -> usize {
        problems(&json!({
            "allowMultipleAllocations": true,
            "capacity": {"memory": {"value": "10", "requestPolicy": policy}},
        }))
        .len()
    }

    #[test]
    fn a_policy_takes_a_device_that_can_be_allocated_more_than_once() {
        let device = json!({"capacity": {"memory": {"value": "1", "requestPolicy": {}}}});
        assert_eq!(
            problems(&device),
            ["d.capacity[memory].requestPolicy: Forbidden: allowMultipleAllocations must be true"]
        );
    }

    #[test]
    fn valid_values_are_sorted_and_hold_the_default() {
        assert_eq!(
            policy(&json!({"default": "1", "validValues": ["1", "2"]})),
            0
        );
        assert_eq!(policy(&json!({"validValues": ["1", "2"]})), 1);
        assert_eq!(
            policy(&json!({"default": "3", "validValues": ["1", "2"]})),
            1
        );
        assert_eq!(
            policy(&json!({"default": "1", "validValues": ["2", "1"]})),
            1
        );
        assert_eq!(
            policy(&json!({"default": "1", "validValues": ["1", "1000m"]})),
            1
        );
        assert_eq!(
            policy(&json!({"default": "1", "validValues": ["1", "11"]})),
            1
        );
    }

    #[test]
    fn a_range_may_step_in_fractions() {
        let range =
            |default: &str, range: Value| policy(&json!({"default": default, "validRange": range}));
        assert_eq!(range("2", json!({"min": "1", "max": "9", "step": "1"})), 0);
        assert_eq!(range("250m", json!({"min": "50m", "step": "100m"})), 0);
        assert_eq!(range("300m", json!({"min": "50m", "step": "100m"})), 1);
        assert_eq!(range("1500m", json!({"min": "1", "step": "1"})), 1);
        assert_eq!(range("1", json!({"min": "1", "step": "1u"})), 1);
        assert_eq!(range("1", json!({"max": "2"})), 1);
        assert_eq!(range("1", json!({"min": "2"})), 1);
        assert_eq!(range("1", json!({"min": "1", "step": "0"})), 1);
    }

    #[test]
    fn a_device_takes_from_two_counter_sets_at_most_and_from_each_once() {
        let take = |set: &str| json!({"counterSet": set, "counters": {"memory": {"value": "1"}}});
        let with = |takes: Value| problems(&json!({"consumesCounters": takes})).len();
        assert_eq!(with(json!([take("a"), take("b")])), 0);
        assert_eq!(with(json!([take("a"), take("a")])), 1);
        assert_eq!(with(json!([take("a"), take("b"), take("c")])), 1);
        assert_eq!(
            with(json!([{"counterSet": "a", "counters": {"memory": {}}}])),
            1
        );
    }

    #[test]
    fn what_a_device_takes_of_its_node_is_mapped_from_its_capacity() {
        let with = |resource: &str, taken: Value| {
            problems(&json!({
                "capacity": {"cores": {"value": "4"}},
                "nodeAllocatableResources": {resource: taken},
            }))
            .len()
        };
        let mapped = json!({"mapping": {"capacityKey": "cores", "capacityMultiplier": "1"}});
        assert_eq!(with("cpu", mapped.clone()), 0);
        assert_eq!(with("example.com/cpu", mapped), 1);
        assert_eq!(with("cpu", json!({"mapping": {"capacityKey": "cores"}})), 1);
        let unknown = json!({"mapping": {"capacityKey": "other", "capacityMultiplier": "1"}});
        assert_eq!(with("cpu", unknown), 1);
        assert_eq!(with("cpu", json!({"overhead": {"perPod": "-1"}})), 1);
        assert_eq!(with("cpu", json!({})), 1);
    }
}
