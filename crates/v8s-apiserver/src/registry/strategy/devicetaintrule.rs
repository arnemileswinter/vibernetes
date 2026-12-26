use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, boolean, existing_mut, field, list, opt_string, remove, set, string};
use super::apimachinery::{dns1123_label, qualified_name};
use super::csinode::driver_name;
use super::deviceclaim::{EFFECTS, label_value, pool_name};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy, conditions, time_since};

const MAX_CONDITIONS: usize = 8;

pub struct DeviceTaintRule;

fn taint_mut(object: &mut Value) -> Option<&mut Value> {
    existing_mut(existing_mut(object, "spec")?, "taint")
}

fn time_added(object: &Value) -> Option<&Value> {
    at(object, "spec/taint/timeAdded")
}

fn effect(object: &Value) -> &str {
    at(object, "spec/taint").map_or("", |taint| string(taint, "effect"))
}

fn validate_selector(selector: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(driver) = opt_string(selector, "driver") {
        errors.append(driver_name(driver, &path.child("driver")));
    }
    if let Some(pool) = opt_string(selector, "pool") {
        errors.append(pool_name(pool, &path.child("pool")));
    }
    if let Some(device) = opt_string(selector, "device") {
        errors.append(dns1123_label(device, &path.child("device")));
    }
    let all = boolean(selector, "all");
    if all == Some(false) {
        let detail = "must not be equal to false";
        errors.push(Error::invalid(&path.child("all"), false, detail));
    }
    if all.is_some() {
        for key in ["driver", "pool", "device"] {
            if field(selector, key).is_some() {
                let detail = "may not be set when all is set";
                errors.push(Error::forbidden(&path.child(key), detail));
            }
        }
    }
    errors
}

/// `old_effect` is the stored effect, which stays acceptable as long as it is kept.
pub(super) fn validate_taint(taint: &Value, old_effect: Option<&str>, path: &Path) -> ErrorList {
    let mut errors = qualified_name(string(taint, "key"), &path.child("key"));
    let value = string(taint, "value");
    if !value.is_empty() {
        errors.append(label_value(value, &path.child("value")));
    }
    let effect = string(taint, "effect");
    let effect_path = path.child("effect");
    if old_effect != Some(effect) {
        if effect.is_empty() {
            errors.push(Error::required(&effect_path, ""));
        } else if !EFFECTS.contains(&effect) {
            errors.push(Error::not_supported(&effect_path, effect, &EFFECTS));
        }
    }
    errors
}

fn validate_spec(object: &Value, old_effect: Option<&str>) -> ErrorList {
    let spec = field(object, "spec").unwrap_or(&Value::Null);
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    if let Some(selector) = field(spec, "deviceSelector") {
        errors.append(validate_selector(selector, &path.child("deviceSelector")));
    }
    let taint = field(spec, "taint").unwrap_or(&Value::Null);
    errors.append(validate_taint(taint, old_effect, &path.child("taint")));
    errors
}

fn validate_status(object: &Value) -> ErrorList {
    let status = field(object, "status").unwrap_or(&Value::Null);
    let path = Path::new("status").child("conditions");
    let items = list(status, "conditions");
    let mut errors = conditions::validate(items, &path);
    if items.len() > MAX_CONDITIONS {
        errors.push(Error::too_many(&path, items.len(), MAX_CONDITIONS));
    }
    errors
}

fn warnings(object: &Value) -> Vec<String> {
    let Some(selector) = at(object, "spec/deviceSelector") else {
        return Vec::new();
    };
    let mut keys = ["driver", "pool", "device", "all"].iter();
    if keys.any(|key| field(selector, key).is_some()) {
        return Vec::new();
    }
    vec![
        "spec.deviceSelector: an empty selector matches every device from every driver in the \
         cluster; set `all: true` to make this explicit and silence this warning"
            .to_owned(),
    ]
}

impl Strategy for DeviceTaintRule {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 6] = [
            NAME_COLUMN,
            Column::new(
                "Key",
                "string",
                "key is the taint key to be applied to a device. Must be a label name.",
            ),
            Column::new(
                "Value",
                "string",
                "value is the taint value corresponding to the taint key. Must be a label value.",
            ),
            Column::new(
                "Effect",
                "string",
                "effect is the effect of the taint on claims that do not tolerate the taint and \
                 through such claims on the pods using them.",
            ),
            Column::new(
                "TimeAdded",
                "string",
                "timeAdded represents the time at which the taint was added or (only in a \
                 DeviceTaintRule) the effect was modified. Added automatically during create or \
                 update if not set.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let taint = at(object, "spec/taint").unwrap_or(&Value::Null);
        let added = field(taint, "timeAdded");
        vec![
            string(taint, "key").into(),
            string(taint, "value").into(),
            string(taint, "effect").into(),
            added
                .map_or_else(String::new, |_| time_since(added, crate::registry::now()))
                .into(),
        ]
    }

    fn prepare_for_create(&self, ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        if time_added(object).is_none()
            && let Some(taint) = taint_mut(object)
        {
            set(taint, "timeAdded", ctx.now.to_string());
        }
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        let restamp = time_added(object).is_none()
            || (effect(object) != effect(old) && time_added(object) == time_added(old));
        if restamp && let Some(taint) = taint_mut(object) {
            set(taint, "timeAdded", ctx.now.to_string());
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(object, None)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            validate_status(object)
        } else {
            validate_spec(object, Some(effect(old)))
        }
    }

    fn warnings(&self, ctx: &Context<'_>, object: &Value, _old: Option<&Value>) -> Vec<String> {
        if ctx.subresource == Some("status") {
            return Vec::new();
        }
        warnings(object)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_selector_that_says_nothing_is_warned_of() {
        assert!(warnings(&json!({"spec": {}})).is_empty());
        for selector in [json!({"all": true}), json!({"driver": "gpu.example.com"})] {
            assert!(warnings(&json!({"spec": {"deviceSelector": selector}})).is_empty());
        }
        let warned = warnings(&json!({"spec": {"deviceSelector": {}}}));
        assert_eq!(
            warned,
            [
                "spec.deviceSelector: an empty selector matches every device from every driver \
                 in the cluster; set `all: true` to make this explicit and silence this warning"
            ]
        );
    }

    #[test]
    fn a_taint_needs_a_key_and_a_known_effect() {
        let valid = json!({"spec": {"taint": {"key": "testing", "effect": "None"}}});
        assert!(validate_spec(&valid, None).is_empty());
        let unknown = json!({"spec": {"taint": {"key": "testing", "effect": "Sometimes"}}});
        assert_eq!(validate_spec(&unknown, None).len(), 1);
        let missing = json!({"spec": {"taint": {"key": "testing"}}});
        assert_eq!(validate_spec(&missing, None).len(), 1);
    }

    #[test]
    fn every_device_is_selected_alone_and_on_purpose() {
        let errors = |selector: Value| validate_selector(&selector, &Path::new("s")).len();
        assert_eq!(errors(json!({"all": true})), 0);
        assert_eq!(errors(json!({"all": false})), 1);
        assert_eq!(errors(json!({"all": true, "pool": "a"})), 1);
    }

    #[test]
    fn a_stored_effect_stays_acceptable() {
        let rule = json!({"spec": {"taint": {"key": "testing", "effect": "Sometimes"}}});
        assert!(validate_spec(&rule, Some("Sometimes")).is_empty());
    }

    #[test]
    fn the_status_holds_at_most_eight_conditions() {
        let condition = |i: usize| {
            json!({
                "type": format!("Testing{i}"),
                "status": "True",
                "lastTransitionTime": "2026-01-01T00:00:00Z",
                "reason": "Testing",
                "message": "",
            })
        };
        let conditions: Vec<Value> = (0..9).map(condition).collect();
        let rule = json!({"status": {"conditions": conditions}});
        assert_eq!(validate_status(&rule).len(), 1);
    }
}
