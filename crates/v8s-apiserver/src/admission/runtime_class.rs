use v8s_api::ident::GroupVersionResource;
use v8s_api::quantity::Quantity;
use v8s_api::status::Status;
use v8s_api::value::{Map, Value};

use super::tolerations::MAX_MERGED;
use super::{Operation, Outcome, Plugin, Request};

static RUNTIME_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("node.k8s.io", "v1", "runtimeclasses");

/// Applies a pod's RuntimeClass: its overhead becomes the pod's, its node selector and
/// tolerations are merged into the pod's.
pub struct RuntimeClass;

fn applies(request: &Request<'_>) -> bool {
    request.operation == Operation::Create
        && request.is_resource("", "pods")
        && request.subresource.is_empty()
}

fn class_of(request: &Request<'_>, pod: &Value) -> Result<Option<Value>, Status> {
    let name = pod
        .pointer("/spec/runtimeClassName")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if name.is_empty() {
        return Ok(None);
    }
    match request.get(&RUNTIME_CLASSES, None, name)? {
        Some(class) => Ok(Some(class)),
        None => Err(request.forbidden(
            pod,
            format_args!("pod rejected: RuntimeClass {name:?} not found"),
        )),
    }
}

fn non_empty(value: Option<&Value>) -> Option<&Map<String, Value>> {
    value
        .and_then(Value::as_object)
        .filter(|map| !map.is_empty())
}

/// Resource lists are equal when they name the same resources with equal quantities,
/// however those are written.
fn same_resources(a: Option<&Map<String, Value>>, b: Option<&Map<String, Value>>) -> bool {
    let quantity = |value: &Value| {
        value
            .as_str()
            .and_then(|text| text.parse::<Quantity>().ok())
    };
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.len() == b.len()
                && a.iter().all(|(name, value)| {
                    b.get(name)
                        .is_some_and(|other| quantity(value) == quantity(other))
                })
        }
        _ => false,
    }
}

fn mismatch(request: &Request<'_>, pod: &Value) -> Status {
    request.forbidden(
        pod,
        "pod rejected: Pod's Overhead doesn't match RuntimeClass's defined Overhead",
    )
}

fn text<'a>(toleration: &'a Value, field: &str) -> &'a str {
    toleration.get(field).and_then(Value::as_str).unwrap_or("")
}

/// Whether everything `t` tolerates, `superset` tolerates too.
fn is_superset(superset: &Value, t: &Value) -> bool {
    if superset == t {
        return true;
    }
    let exists = text(superset, "operator") == "Exists";
    if text(t, "key") != text(superset, "key") && !(text(superset, "key").is_empty() && exists) {
        return false;
    }
    let effect = text(superset, "effect");
    if text(t, "effect") != effect && !effect.is_empty() {
        return false;
    }
    let seconds = |toleration: &Value| toleration.get("tolerationSeconds").and_then(Value::as_i64);
    if effect == "NoExecute"
        && let Some(limit) = seconds(superset)
        && seconds(t).is_none_or(|own| own > limit)
    {
        return false;
    }
    match text(superset, "operator") {
        "Equal" | "" => {
            text(t, "operator") == "Equal" && text(t, "value") == text(superset, "value")
        }
        "Exists" => true,
        _ => false,
    }
}

fn merge_tolerations(first: &[Value], second: &[Value]) -> Vec<Value> {
    let all: Vec<&Value> = first.iter().chain(second).collect();
    let mut merged: Vec<Value> = Vec::new();
    for (index, toleration) in all.iter().enumerate() {
        let redundant = merged.iter().any(|kept| is_superset(kept, toleration))
            || all[index + 1..]
                .iter()
                .any(|later| later != toleration && is_superset(later, toleration));
        if !redundant {
            merged.push((*toleration).clone());
        }
    }
    merged
}

impl Plugin for RuntimeClass {
    fn name(&self) -> &'static str {
        "RuntimeClass"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        pod: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !applies(request) {
            return Ok(());
        }
        let Some(class) = class_of(request, pod)? else {
            return Ok(());
        };
        if let Some(overhead) = class.get("overhead").filter(|o| !o.is_null()) {
            let fixed = non_empty(overhead.get("podFixed"));
            let own = non_empty(pod.pointer("/spec/overhead"));
            if own.is_some() && !same_resources(fixed, own) {
                return Err(mismatch(request, pod));
            }
            if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
                match fixed {
                    Some(fixed) => spec.insert("overhead".to_owned(), fixed.clone().into()),
                    None => spec.remove("overhead"),
                };
            }
        }
        let Some(scheduling) = class.get("scheduling").filter(|s| !s.is_null()) else {
            return Ok(());
        };
        let class_selector = scheduling.get("nodeSelector").and_then(Value::as_object);
        let mut selector = pod
            .pointer("/spec/nodeSelector")
            .and_then(Value::as_object)
            .cloned();
        match (&mut selector, class_selector) {
            (None, Some(class_selector)) => selector = Some(class_selector.clone()),
            (Some(selector), Some(class_selector)) => {
                for (key, value) in class_selector {
                    if let Some(own) = selector.get(key)
                        && own != value
                    {
                        return Err(request.forbidden(
                            pod,
                            format_args!(
                                "conflict: runtimeClass.scheduling.nodeSelector[{key}] = {}; \
                                 pod.spec.nodeSelector[{key}] = {}",
                                value.as_str().unwrap_or_default(),
                                own.as_str().unwrap_or_default()
                            ),
                        ));
                    }
                    selector.insert(key.clone(), value.clone());
                }
            }
            _ => {}
        }
        let list =
            |value: Option<&Value>| value.and_then(Value::as_array).cloned().unwrap_or_default();
        let (own, added) = (
            list(pod.pointer("/spec/tolerations")),
            list(scheduling.get("tolerations")),
        );
        if own.len() + added.len() > MAX_MERGED {
            return Err(request.forbidden(
                pod,
                format_args!("more than {MAX_MERGED} tolerations cannot be merged"),
            ));
        }
        let tolerations = merge_tolerations(&own, &added);
        if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
            if let Some(selector) = selector.filter(|s| !s.is_empty()) {
                spec.insert("nodeSelector".to_owned(), selector.into());
            }
            if !tolerations.is_empty() {
                spec.insert("tolerations".to_owned(), tolerations.into());
            }
        }
        Ok(())
    }

    fn validate(
        &self,
        request: &Request<'_>,
        pod: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !applies(request) {
            return Ok(());
        }
        let class = class_of(request, pod)?;
        let fixed = class
            .as_ref()
            .and_then(|class| non_empty(class.pointer("/overhead/podFixed")));
        let own = non_empty(pod.pointer("/spec/overhead"));
        match (fixed, own) {
            (Some(_), _) if !same_resources(fixed, own) => Err(mismatch(request, pod)),
            (None, Some(_)) => Err(request.forbidden(
                pod,
                "pod rejected: Pod Overhead set without corresponding RuntimeClass defined \
                 Overhead",
            )),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn tolerations_merge_without_redundancy() {
        let a = json!({"key": "a", "operator": "Equal", "value": "1", "effect": "NoSchedule"});
        let any_a = json!({"key": "a", "operator": "Exists"});
        let b = json!({"key": "b", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 30});
        let b_longer = json!({"key": "b", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 60});
        let everything = json!({"operator": "Exists"});

        let merged = |x: &[&Value], y: &[&Value]| {
            let own = |v: &[&Value]| v.iter().map(|v| (*v).clone()).collect::<Vec<_>>();
            merge_tolerations(&own(x), &own(y))
        };
        assert_eq!(merged(&[&a], &[&b]), [a.clone(), b.clone()]);
        assert_eq!(merged(&[&a], &[&a]), std::slice::from_ref(&a));
        assert_eq!(merged(&[&a], &[&any_a]), std::slice::from_ref(&any_a));
        assert_eq!(merged(&[&any_a], &[&a]), std::slice::from_ref(&any_a));
        assert_eq!(merged(&[&b], &[&b_longer]), std::slice::from_ref(&b_longer));
        assert_eq!(merged(&[&b_longer], &[&b]), std::slice::from_ref(&b_longer));
        assert_eq!(
            merged(&[&a, &b], &[&everything]),
            std::slice::from_ref(&everything)
        );
        assert_eq!(merged(&[], &[]), Vec::<Value>::new());
    }
}
