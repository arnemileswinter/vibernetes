//! Consumable capacity: what a request takes from a device that allows several
//! allocations, after the device's request policy has rounded it.

use std::collections::BTreeMap;

use v8s_api::quantity::Quantity;

use super::api::{CapacityRequirements, RequestPolicy, RequestPolicyRange};
use super::slice::{Capacity, Device, QualifiedName};

pub type ConsumedCapacity = BTreeMap<QualifiedName, Quantity>;

pub(super) const NEGATIVE: &str = "capacity value is negative";
const NOT_REPRESENTABLE: &str =
    "capacity request cannot be represented in the device's range arithmetic";

fn safe_milli(quantity: &Quantity) -> Option<i64> {
    let milli = quantity.milli_value();
    (*quantity == Quantity::new_milli(milli, quantity.format())).then_some(milli)
}

// Whether the range is stepped in fractions that milli-units hold exactly.
fn use_milli(range: &RequestPolicyRange) -> bool {
    [&range.min, &range.max, &range.step]
        .into_iter()
        .flatten()
        .all(|q| safe_milli(q).is_some())
        && range
            .step
            .as_ref()
            .and_then(safe_milli)
            .is_none_or(|step| step >= 1)
}

fn round_up_range(requested: &Quantity, range: &RequestPolicyRange) -> Result<Quantity, String> {
    let Some(min) = &range.min else {
        return Ok(requested.clone());
    };
    if requested < min {
        return Ok(min.clone());
    }
    let Some(step) = &range.step else {
        return Ok(requested.clone());
    };
    let format = step.format();
    let stepped = |requested: i64, min: i64, step: i64, guard: bool| -> Option<i64> {
        if step == 0 {
            return Some(requested);
        }
        let added = requested.checked_sub(min)?;
        let mut n = added / step;
        if added % step != 0 {
            n += 1;
        }
        if guard && n > (i64::MAX - min) / step {
            return None;
        }
        Some(min.wrapping_add(step.wrapping_mul(n)))
    };
    if use_milli(range) {
        let requested_milli = safe_milli(requested).ok_or_else(|| {
            format!("{NOT_REPRESENTABLE}: request {requested} is not a representable milli value")
        })?;
        let value = stepped(requested_milli, min.milli_value(), step.milli_value(), true)
            .ok_or_else(|| {
                format!(
                    "{NOT_REPRESENTABLE}: rounding request {requested} up to the next step \
                     passes the milli-value range"
                )
            })?;
        return Ok(if value % 1000 == 0 {
            Quantity::new(value / 1000, format)
        } else {
            Quantity::new_milli(value, format)
        });
    }
    if requested.cmp_i64(i64::MAX).is_gt() {
        return Err(format!(
            "{NOT_REPRESENTABLE}: request {requested} exceeds MaxInt64"
        ));
    }
    let min = min.value();
    stepped(requested.value(), min, step.value(), min >= 0)
        .map(|value| Quantity::new(value, format))
        .ok_or_else(|| {
            format!(
                "{NOT_REPRESENTABLE}: rounding request {requested} up to the next step passes \
                 MaxInt64"
            )
        })
}

/// What a request for `requested` of a capacity consumes: the policy's default or all
/// of it without a request, otherwise the request rounded up as the policy says.
pub(super) fn consumed(
    requested: Option<&Quantity>,
    capacity: &Capacity,
) -> Result<Quantity, String> {
    let policy = capacity.policy.as_deref();
    let Some(requested) = requested else {
        return Ok(policy
            .and_then(|p| p.default.clone())
            .unwrap_or_else(|| capacity.value.clone()));
    };
    if requested.sign() < 0 {
        return Err(format!("{NEGATIVE}: request {requested}"));
    }
    match policy {
        Some(RequestPolicy {
            valid_range: Some(range),
            ..
        }) if range.min.is_some() => round_up_range(requested, range),
        Some(policy) if !policy.valid_values.is_empty() => Ok(policy
            .valid_values
            .iter()
            .find(|valid| requested <= *valid)
            .unwrap_or(requested)
            .clone()),
        _ => Ok(requested.clone()),
    }
}

fn violates(value: &Quantity, policy: Option<&RequestPolicy>) -> bool {
    let Some(policy) = policy else {
        return false;
    };
    if policy.default.as_ref() == Some(value) {
        return false;
    }
    if let Some(range) = &policy.valid_range {
        if range.max.as_ref().is_some_and(|max| value > max) {
            return true;
        }
        let Some(step) = &range.step else {
            return false;
        };
        let min = range.min.clone().unwrap_or_default();
        let (requested, step, min) = if use_milli(range) {
            match safe_milli(value) {
                Some(requested) => (requested, step.milli_value(), min.milli_value()),
                None => return true,
            }
        } else {
            (value.value(), step.value(), min.value())
        };
        return step != 0 && requested.wrapping_sub(min) % step != 0;
    }
    !policy.valid_values.is_empty() && !policy.valid_values.contains(value)
}

/// A claim's capacity requests against one device, by the names the device uses.
/// `Ok(None)`: the device lacks a requested capacity.
pub(super) fn resolve(
    requests: Option<&CapacityRequirements>,
    device: &Device,
    driver: &str,
) -> Result<Option<ConsumedCapacity>, String> {
    let mut resolved = ConsumedCapacity::new();
    let Some(requests) = requests.and_then(|r| r.requests.as_ref()) else {
        return Ok(Some(resolved));
    };
    let mut missing = false;
    for (name, value) in requests {
        let key = QualifiedName::parse(name, driver);
        if device.capacity(&key).is_none() {
            missing = true;
            continue;
        }
        if resolved.contains_key(&key) {
            let full = key.to_string();
            let other = if *name == full { &*key.id } else { &*full };
            return Err(format!(
                "capacity {:?} requested both as {name:?} and as {other:?}",
                &*key.id
            ));
        }
        resolved.insert(key, value.clone());
    }
    Ok((!missing).then_some(resolved))
}

/// Whether the device can take the request on top of what is consumed (`current`) and
/// what this allocation attempt has put aside (`allocating`). With admin access only
/// the device's total counts. On success the resolved requests.
///
/// # Errors
/// A request no device could ever satisfy; allocation stops.
pub(super) fn fits(
    current: Option<&ConsumedCapacity>,
    allocating: Option<&ConsumedCapacity>,
    requests: Option<&CapacityRequirements>,
    device: &Device,
    driver: &str,
    admin_access: bool,
) -> Result<Option<ConsumedCapacity>, String> {
    let Some(resolved) = resolve(requests, device, driver)? else {
        return Ok(None);
    };
    if admin_access {
        for (name, requested) in &resolved {
            if requested.sign() < 0 {
                return Err(format!("capacity \"{name}\": {NEGATIVE}"));
            }
            if device
                .capacity(name)
                .is_none_or(|capacity| *requested > capacity.value)
            {
                return Ok(None);
            }
        }
        return Ok(Some(resolved));
    }
    let mut takes = Vec::with_capacity(device.capacity.len());
    for (name, capacity) in &device.capacity {
        let take = consumed(resolved.get(name), capacity)
            .map_err(|error| format!("capacity \"{name}\": {error}"))?;
        if take.sign() < 0 {
            return Err(format!("capacity \"{name}\": {NEGATIVE}"));
        }
        takes.push(take);
    }
    for ((name, capacity), take) in device.capacity.iter().zip(takes) {
        if violates(&take, capacity.policy.as_deref()) {
            return Ok(None);
        }
        let mut total = take;
        for used in [current, allocating].into_iter().flatten() {
            if let Some(used) = used.get(name) {
                total.add(used);
            }
        }
        if total > capacity.value {
            return Ok(None);
        }
    }
    Ok(Some(resolved))
}

/// What the resolved requests consume of each of the device's capacities.
pub(super) fn consumption(
    resolved: &ConsumedCapacity,
    device: &Device,
) -> Result<ConsumedCapacity, String> {
    device
        .capacity
        .iter()
        .map(|(name, capacity)| {
            consumed(resolved.get(name), capacity)
                .map(|take| (name.clone(), take))
                .map_err(|error| format!("capacity \"{name}\": {error}"))
        })
        .collect()
}

/// The name a consumed capacity has in a claim's status: as the slice spelled it.
pub(super) fn status_name(name: &QualifiedName, driver: &str, capacity: &Capacity) -> String {
    if &*name.domain != driver || capacity.driver_qualified {
        name.to_string()
    } else {
        name.id.to_string()
    }
}
