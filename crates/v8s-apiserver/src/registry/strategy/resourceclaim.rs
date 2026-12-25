use std::collections::BTreeSet;

use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, existing_mut, field, list, remove, string};
use super::apimachinery::{IMMUTABLE, immutable};
use super::deviceclaim::{default_spec, validate_spec};
use super::{Context, Generation, Strategy};

const MAX_RESERVED_FOR: usize = 256;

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
    if let (Some(allocation), Some(old_allocation)) = (allocation, old_allocation)
        && pruned(allocation) != pruned(old_allocation)
    {
        let shown = BadValue::from(allocation);
        errors.push(Error::invalid(&path.child("allocation"), shown, IMMUTABLE));
    }
    errors
}

impl Strategy for ResourceClaim {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        if let Some(spec) = existing_mut(object, "spec") {
            default_spec(spec);
        }
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        if let Some(spec) = existing_mut(object, "spec") {
            default_spec(spec);
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let spec = field(object, "spec").unwrap_or(&Value::Null);
        validate_spec(spec, &Path::new("spec"))
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            validate_status(object, old)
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
}
