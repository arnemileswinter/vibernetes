use std::cmp::Ordering;
use std::collections::BTreeMap;

use v8s_api::ident::GroupVersionResource;
use v8s_api::quantity::Quantity;
use v8s_api::status::Status;
use v8s_api::status::field::{NOT_LISTED, Reported};
use v8s_api::value::{Map, Value};

use super::{Operation, Outcome, Plugin, Request, by_name, check_readable};

static LIMIT_RANGES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "limitranges");

const ANNOTATION: &str = "kubernetes.io/limit-ranger";
const AUDIT_ANNOTATION: &str = "limitranger.admission.k8s.io/limit-ranger";

/// Applies the namespace's LimitRanges: default requests and limits for containers, and
/// minimum, maximum and limit-to-request ratio for containers, pods and volume claims.
pub struct LimitRanger;

type Resources = BTreeMap<String, Quantity>;

/// What one LimitRange forbids, without the repetitions of containers that are alike and
/// as far as [`Reported`] has room.
#[derive(Default)]
struct Errors {
    texts: Vec<String>,
    reported: Reported,
}

impl Errors {
    fn add(&mut self, error: Option<String>) {
        if let Some(error) = error
            && self.texts.last() != Some(&error)
            && self.reported.take(error.len())
        {
            self.texts.push(error);
        }
    }

    fn is_full(&self) -> bool {
        self.reported.is_full()
    }
}

fn resources(value: Option<&Value>) -> Resources {
    value
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, quantity)| {
            let text = match quantity {
                Value::String(text) => text.clone(),
                Value::Number(number) => number.to_string(),
                _ => return None,
            };
            Some((name.clone(), text.parse().ok()?))
        })
        .collect()
}

fn list<'a>(value: &'a Value, pointer: &str) -> &'a [Value] {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn requests(container: &Value) -> Resources {
    resources(container.pointer("/resources/requests"))
}

fn limits(container: &Value) -> Resources {
    resources(container.pointer("/resources/limits"))
}

/// The exact value as `mantissa · 10^scale`.
fn decimal(quantity: &Quantity) -> (i128, i32) {
    for scale in [-9, -6, -3, 0, 3, 6, 9, 12, 15] {
        let mut rounded = quantity.clone();
        let value = quantity.scaled_value(scale);
        if rounded.round_up(scale) && value != i64::MAX && value != i64::MIN {
            return (i128::from(value), scale);
        }
    }
    (i128::from(quantity.scaled_value(18)), 18)
}

/// Whether `limit` is more than `request · ratio`, without rounding.
fn exceeds_allowed(limit: &Quantity, request: &Quantity, ratio: &Quantity) -> bool {
    let (request, request_scale) = decimal(request);
    let (ratio, ratio_scale) = decimal(ratio);
    let (limit, limit_scale) = decimal(limit);
    let allowed = request.saturating_mul(ratio);
    let allowed_scale = request_scale + ratio_scale;
    let shift = |value: i128, by: i32| {
        10i128
            .checked_pow(by.unsigned_abs())
            .and_then(|factor| value.checked_mul(factor))
    };
    let ordering = if limit_scale >= allowed_scale {
        match shift(limit, limit_scale - allowed_scale) {
            Some(limit) => limit.cmp(&allowed),
            None => limit.cmp(&0),
        }
    } else {
        match shift(allowed, allowed_scale - limit_scale) {
            Some(allowed) => limit.cmp(&allowed),
            None => 0.cmp(&allowed),
        }
    };
    ordering == Ordering::Greater
}

fn min_constraint(
    kind: &str,
    resource: &str,
    enforced: &Quantity,
    requests: &Resources,
    limits: &Resources,
) -> Option<String> {
    let Some(request) = requests.get(resource) else {
        return Some(format!(
            "minimum {resource} usage per {kind} is {enforced}.  No request is specified"
        ));
    };
    if enforced > request {
        return Some(format!(
            "minimum {resource} usage per {kind} is {enforced}, but request is {request}"
        ));
    }
    match limits.get(resource) {
        Some(limit) if enforced > limit => Some(format!(
            "minimum {resource} usage per {kind} is {enforced}, but limit is {limit}"
        )),
        _ => None,
    }
}

fn max_request_constraint(
    kind: &str,
    resource: &str,
    enforced: &Quantity,
    requests: &Resources,
) -> Option<String> {
    let Some(request) = requests.get(resource) else {
        return Some(format!(
            "maximum {resource} usage per {kind} is {enforced}.  No request is specified"
        ));
    };
    (request > enforced).then(|| {
        format!("maximum {resource} usage per {kind} is {enforced}, but request is {request}")
    })
}

fn max_constraint(
    kind: &str,
    resource: &str,
    enforced: &Quantity,
    requests: &Resources,
    limits: &Resources,
) -> Option<String> {
    let Some(limit) = limits.get(resource) else {
        return Some(format!(
            "maximum {resource} usage per {kind} is {enforced}.  No limit is specified"
        ));
    };
    if limit > enforced {
        return Some(format!(
            "maximum {resource} usage per {kind} is {enforced}, but limit is {limit}"
        ));
    }
    match requests.get(resource) {
        Some(request) if request > enforced => Some(format!(
            "maximum {resource} usage per {kind} is {enforced}, but request is {request}"
        )),
        _ => None,
    }
}

fn ratio_constraint(
    kind: &str,
    resource: &str,
    enforced: &Quantity,
    requests: &Resources,
    limits: &Resources,
) -> Option<String> {
    let Some(request) = requests.get(resource).filter(|r| !r.is_zero()) else {
        return Some(format!(
            "{resource} max limit to request ratio per {kind} is {enforced}, but no request is \
             specified or request is 0"
        ));
    };
    let Some(limit) = limits.get(resource).filter(|l| !l.is_zero()) else {
        return Some(format!(
            "{resource} max limit to request ratio per {kind} is {enforced}, but no limit is \
             specified or limit is 0"
        ));
    };
    exceeds_allowed(limit, request, enforced).then(|| {
        format!(
            "{resource} max limit to request ratio per {kind} is {enforced}, but provided ratio \
             is {:.6}",
            limit.as_approximate_f64() / request.as_approximate_f64()
        )
    })
}

fn same_quantity(resource: &str, a: &Resources, b: &Resources) -> bool {
    match (a.get(resource), b.get(resource)) {
        (Some(a), Some(b)) => a == b,
        (None, None) => true,
        _ => false,
    }
}

struct Usage {
    requests: Resources,
    limits: Resources,
}

impl Usage {
    fn of_container(container: &Value) -> Self {
        Self {
            requests: requests(container),
            limits: limits(container),
        }
    }

    fn unchanged(&self, old: Option<&Self>, resource: &str) -> bool {
        old.is_some_and(|old| {
            same_quantity(resource, &self.requests, &old.requests)
                && same_quantity(resource, &self.limits, &old.limits)
        })
    }

    /// The errors of one LimitRange item for this usage.
    fn check(&self, item: &Value, kind: &str, old: Option<&Self>, errors: &mut Errors) {
        for (resource, enforced) in resources(item.get("min")) {
            if !self.unchanged(old, &resource) {
                errors.add(min_constraint(
                    kind,
                    &resource,
                    &enforced,
                    &self.requests,
                    &self.limits,
                ));
            }
        }
        for (resource, enforced) in resources(item.get("max")) {
            if !self.unchanged(old, &resource) {
                errors.add(max_constraint(
                    kind,
                    &resource,
                    &enforced,
                    &self.requests,
                    &self.limits,
                ));
            }
        }
        for (resource, enforced) in resources(item.get("maxLimitRequestRatio")) {
            if !self.unchanged(old, &resource) {
                errors.add(ratio_constraint(
                    kind,
                    &resource,
                    &enforced,
                    &self.requests,
                    &self.limits,
                ));
            }
        }
    }
}

fn add(total: &mut Resources, more: &Resources) {
    for (name, quantity) in more {
        match total.get_mut(name) {
            Some(sum) => sum.add(quantity),
            None => {
                total.insert(name.clone(), quantity.clone());
            }
        }
    }
}

fn raise(total: &mut Resources, other: &Resources) {
    for (name, quantity) in other {
        if total.get(name).is_none_or(|current| quantity > current) {
            total.insert(name.clone(), quantity.clone());
        }
    }
}

/// What a pod asks for as a whole: the sum over its containers and sidecars, or what
/// its init containers need while they run if that is more; pod-level values win.
fn pod_total(pod: &Value, field: &str) -> Resources {
    let of = |container: &Value| resources(container.pointer(&format!("/resources/{field}")));
    let mut total = Resources::new();
    for container in list(pod, "/spec/containers") {
        add(&mut total, &of(container));
    }
    let mut sidecars = Resources::new();
    let mut init = Resources::new();
    for container in list(pod, "/spec/initContainers") {
        let own = of(container);
        if text(container, "/restartPolicy") == "Always" {
            add(&mut total, &own);
            add(&mut sidecars, &own);
            raise(&mut init, &sidecars);
        } else {
            let mut during = own;
            add(&mut during, &sidecars);
            raise(&mut init, &during);
        }
    }
    raise(&mut total, &init);
    for (name, quantity) in resources(pod.pointer(&format!("/spec/resources/{field}"))) {
        if matches!(name.as_str(), "cpu" | "memory") || name.starts_with("hugepages-") {
            total.insert(name, quantity);
        }
    }
    total
}

fn pod_usage(pod: &Value) -> Usage {
    Usage {
        requests: pod_total(pod, "requests"),
        limits: pod_total(pod, "limits"),
    }
}

fn validate_pod(range: &Value, pod: &Value, old: Option<&Value>, errors: &mut Errors) {
    for item in list(range, "/spec/limits") {
        if errors.is_full() {
            return;
        }
        match text(item, "/type") {
            "Container" => {
                for kind in ["containers", "initContainers"] {
                    let pointer = format!("/spec/{kind}");
                    let before = old.map(|old| by_name(list(old, &pointer)));
                    for container in list(pod, &pointer) {
                        if errors.is_full() {
                            return;
                        }
                        let before = before
                            .as_ref()
                            .and_then(|before| before.get(text(container, "/name")).copied())
                            .map(Usage::of_container);
                        Usage::of_container(container).check(
                            item,
                            "Container",
                            before.as_ref(),
                            errors,
                        );
                    }
                }
            }
            "Pod" => {
                let before = old.map(pod_usage);
                pod_usage(pod).check(item, "Pod", before.as_ref(), errors);
            }
            _ => {}
        }
    }
}

fn validate_claim(range: &Value, claim: &Value, old: Option<&Value>, errors: &mut Errors) {
    const KIND: &str = "PersistentVolumeClaim";
    let requests = resources(claim.pointer("/spec/resources/requests"));
    let before = old
        .map(|old| resources(old.pointer("/spec/resources/requests")))
        .unwrap_or_default();
    let unchanged = |resource: &str| match (requests.get(resource), before.get(resource)) {
        (Some(now), Some(before)) => now == before,
        _ => false,
    };
    for item in list(range, "/spec/limits") {
        if errors.is_full() || text(item, "/type") != KIND {
            continue;
        }
        for (resource, enforced) in resources(item.get("min")) {
            if !unchanged(&resource) {
                errors.add(min_constraint(
                    KIND,
                    &resource,
                    &enforced,
                    &requests,
                    &Resources::new(),
                ));
            }
        }
        for (resource, enforced) in resources(item.get("max")) {
            if !unchanged(&resource) {
                errors.add(max_request_constraint(
                    KIND, &resource, &enforced, &requests,
                ));
            }
        }
    }
}

/// Fills the container's missing requests and limits and says what it set.
fn merge_defaults(
    container: &mut Value,
    default_requests: &Map<String, Value>,
    default_limits: &Map<String, Value>,
    label: &str,
    notes: &mut Vec<String>,
) {
    let name = text(container, "/name").to_owned();
    let Some(container) = container.as_object_mut() else {
        return;
    };
    if default_requests.is_empty() && default_limits.is_empty() {
        return;
    }
    let resources = container
        .entry("resources")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(resources) = resources.as_object_mut() else {
        return;
    };
    let mut merge = |field: &str, defaults: &Map<String, Value>| -> Vec<String> {
        let mut set = Vec::new();
        if defaults.is_empty() {
            return set;
        }
        let target = resources
            .entry(field)
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(target) = target.as_object_mut() {
            for (resource, quantity) in defaults {
                if !target.contains_key(resource) {
                    target.insert(resource.clone(), quantity.clone());
                    set.push(resource.clone());
                }
            }
        }
        set
    };
    let set_limits = merge("limits", default_limits);
    let set_requests = merge("requests", default_requests);
    if !set_requests.is_empty() {
        notes.push(format!(
            "{} request for {label} {name}",
            set_requests.join(", ")
        ));
    }
    if !set_limits.is_empty() {
        notes.push(format!(
            "{} limit for {label} {name}",
            set_limits.join(", ")
        ));
    }
}

fn mutate_pod(range: &Value, pod: &mut Value) {
    let mut default_requests = Map::new();
    let mut default_limits = Map::new();
    for item in list(range, "/spec/limits") {
        if text(item, "/type") != "Container" {
            continue;
        }
        let collect = |field: &str, into: &mut Map<String, Value>| {
            for (name, quantity) in item
                .get(field)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                into.insert(name.clone(), quantity.clone());
            }
        };
        collect("defaultRequest", &mut default_requests);
        collect("default", &mut default_limits);
    }
    let mut notes = Vec::new();
    for (kind, label) in [
        ("containers", "container"),
        ("initContainers", "init container"),
    ] {
        for container in pod
            .pointer_mut(&format!("/spec/{kind}"))
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            merge_defaults(
                container,
                &default_requests,
                &default_limits,
                label,
                &mut notes,
            );
        }
    }
    if !notes.is_empty() {
        set_annotation(
            pod,
            Some(format!("LimitRanger plugin set: {}", notes.join("; "))),
        );
    }
}

fn annotation(pod: &Value) -> Option<&str> {
    pod.pointer("/metadata/annotations")?
        .get(ANNOTATION)?
        .as_str()
}

fn set_annotation(pod: &mut Value, value: Option<String>) {
    let Some(metadata) = pod.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    match value {
        Some(value) => {
            let annotations = metadata
                .entry("annotations")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(annotations) = annotations.as_object_mut() {
                annotations.insert(ANNOTATION.to_owned(), value.into());
            }
        }
        None => {
            if let Some(annotations) = metadata
                .get_mut("annotations")
                .and_then(Value::as_object_mut)
            {
                annotations.remove(ANNOTATION);
            }
        }
    }
}

fn supports(request: &Request<'_>) -> bool {
    if !request.kind.group.is_empty() {
        return false;
    }
    let pod = request.kind.kind == "Pod";
    if pod
        && request.operation == Operation::Update
        && matches!(request.subresource, "resize" | "dynamic")
    {
        return true;
    }
    if !request.subresource.is_empty() || (pod && request.operation == Operation::Update) {
        return false;
    }
    matches!(request.operation, Operation::Create | Operation::Update)
        && (pod || request.kind.kind == "PersistentVolumeClaim")
}

/// The LimitRanges that apply, or none when the request is not subject to them.
fn ranges(request: &Request<'_>) -> Result<Vec<Value>, Status> {
    if !supports(request)
        || request.old_object.is_some_and(|old| {
            old.pointer("/metadata/deletionTimestamp")
                .is_some_and(|t| !t.is_null())
        })
    {
        return Ok(Vec::new());
    }
    let ranges = request.list(&LIMIT_RANGES, Some(request.namespace))?;
    for range in &ranges {
        check_readable("LimitRange", range)?;
    }
    Ok(ranges)
}

impl Plugin for LimitRanger {
    fn name(&self) -> &'static str {
        "LimitRanger"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.kind.kind != "Pod" {
            return Ok(());
        }
        for range in ranges(request)? {
            mutate_pod(&range, object);
        }
        // The annotation tells what was defaulted at creation; a later update must not
        // rewrite that record, only the audit log learns about it.
        if supports(request)
            && let Some(old) = request.old_object
        {
            let new = annotation(object).unwrap_or_default().to_owned();
            let before = annotation(old);
            if new != before.unwrap_or_default() {
                if !new.is_empty() {
                    outcome
                        .audit_annotations
                        .push((AUDIT_ANNOTATION.to_owned(), new));
                }
                set_annotation(object, before.map(str::to_owned));
            }
        }
        Ok(())
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        for range in ranges(request)? {
            let mut errors = Errors::default();
            match request.kind.kind.as_str() {
                "Pod" => validate_pod(&range, object, request.old_object, &mut errors),
                _ => validate_claim(&range, object, request.old_object, &mut errors),
            }
            if errors.is_full() {
                errors.texts.push(NOT_LISTED.to_owned());
            }
            match errors.texts.as_slice() {
                [] => {}
                [one] => return Err(request.forbidden(object, one)),
                many => {
                    return Err(request.forbidden(object, format_args!("[{}]", many.join(", "))));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "limit_ranger_tests.rs"]
mod tests;
