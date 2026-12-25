use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

static PRIORITY_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("scheduling.k8s.io", "v1", "priorityclasses");

/// Resolves a pod's priority class into its priority and preemption policy, and keeps
/// the cluster at one default class.
pub struct Priority;

struct Resolved {
    class: String,
    value: i64,
    preemption_policy: Option<String>,
}

fn value_of(class: &Value) -> i64 {
    class.get("value").and_then(Value::as_i64).unwrap_or(0)
}

fn name_of(object: &Value) -> &str {
    object
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The default class; of several, the one with the lowest value.
fn default_class(request: &Request<'_>) -> Result<Option<Value>, Status> {
    let mut found: Option<Value> = None;
    for class in request.list(&PRIORITY_CLASSES, None)? {
        if class.get("globalDefault").and_then(Value::as_bool) == Some(true)
            && found
                .as_ref()
                .is_none_or(|f| value_of(f) > value_of(&class))
        {
            found = Some(class);
        }
    }
    Ok(found)
}

fn resolved(class: &Value, name: &str) -> Resolved {
    Resolved {
        class: name.to_owned(),
        value: value_of(class),
        preemption_policy: class
            .get("preemptionPolicy")
            .and_then(Value::as_str)
            .map(str::to_owned),
    }
}

fn establish(request: &Request<'_>, object: &Value, class: &str) -> Result<Resolved, Status> {
    if class.is_empty() {
        return Ok(match default_class(request)? {
            Some(class) => resolved(&class, name_of(&class)),
            None => Resolved {
                class: String::new(),
                value: 0,
                preemption_policy: Some("PreemptLowerPriority".to_owned()),
            },
        });
    }
    match request.get(&PRIORITY_CLASSES, None, class)? {
        Some(found) => Ok(resolved(&found, class)),
        None => Err(request.forbidden(
            object,
            format_args!("no PriorityClass with name {class} was found"),
        )),
    }
}

impl Plugin for Priority {
    fn name(&self) -> &'static str {
        "Priority"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.is_resource("", "pods") || !matches!(request.subresource, "" | "dynamic") {
            return Ok(());
        }
        match request.operation {
            Operation::Update => {
                let (Some(spec), Some(old)) = (
                    object.get_mut("spec").and_then(Value::as_object_mut),
                    request.old_object.and_then(|old| old.get("spec")),
                ) else {
                    return Ok(());
                };
                for field in ["priority", "preemptionPolicy"] {
                    if let (false, Some(kept)) = (spec.contains_key(field), old.get(field)) {
                        spec.insert(field.to_owned(), kept.clone());
                    }
                }
                Ok(())
            }
            Operation::Create => {
                let spec = |object: &Value, field: &str| {
                    object.get("spec").and_then(|spec| spec.get(field)).cloned()
                };
                let class = spec(object, "priorityClassName");
                let class = class.as_ref().and_then(Value::as_str).unwrap_or_default();
                let resolved = establish(request, object, class)?;
                if let Some(given) = spec(object, "priority").and_then(|p| p.as_i64())
                    && given != resolved.value
                {
                    return Err(request.forbidden(
                        object,
                        format_args!(
                            "the integer value of priority ({given}) must not be provided in \
                             pod spec; priority admission controller computed {} from the \
                             given PriorityClass name",
                            resolved.value
                        ),
                    ));
                }
                if let (Some(given), Some(computed)) = (
                    spec(object, "preemptionPolicy"),
                    &resolved.preemption_policy,
                ) && given.as_str() != Some(computed)
                {
                    return Err(request.forbidden(
                        object,
                        format_args!(
                            "the string value of PreemptionPolicy ({}) must not be provided \
                             in pod spec; priority admission controller computed {computed} \
                             from the given PriorityClass name",
                            given.as_str().unwrap_or_default()
                        ),
                    ));
                }
                let Some(spec) = object.get_mut("spec").and_then(Value::as_object_mut) else {
                    return Ok(());
                };
                if resolved.class.is_empty() {
                    spec.remove("priorityClassName");
                } else {
                    spec.insert("priorityClassName".to_owned(), resolved.class.into());
                }
                spec.insert("priority".to_owned(), resolved.value.into());
                if let Some(policy) = resolved.preemption_policy {
                    spec.insert("preemptionPolicy".to_owned(), policy.into());
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.is_resource("scheduling.k8s.io", "priorityclasses")
            || !request.subresource.is_empty()
            || !matches!(request.operation, Operation::Create | Operation::Update)
            || object.get("globalDefault").and_then(Value::as_bool) != Some(true)
        {
            return Ok(());
        }
        if let Some(default) = default_class(request)?
            && (request.operation == Operation::Create || name_of(&default) != name_of(object))
        {
            return Err(request.forbidden(
                object,
                format_args!(
                    "PriorityClass {} is already marked as default. Only one default can exist",
                    name_of(&default)
                ),
            ));
        }
        Ok(())
    }
}
