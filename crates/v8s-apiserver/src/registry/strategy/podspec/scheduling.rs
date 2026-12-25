//! Where a pod may run: tolerations, node and pod affinity, topology spread constraints
//! and scheduling gates.

use std::collections::{BTreeMap, BTreeSet};

use v8s_api::meta::validation::{is_dns1123_label, is_label_value, name_is_dns_subdomain};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::super::access::{field, int, list, string, strings};
use super::super::apimachinery::{label_selector, parse_label_selector, positive, qualified_name};
use super::Options;

const TAINT_EFFECTS: [&str; 3] = ["NoSchedule", "PreferNoSchedule", "NoExecute"];
const LABEL_KEYS_IN_SELECTOR: &str = "exists in both matchLabelKeys and labelSelector";

/// A taint effect; `allow_empty` for tolerations, which match every effect without one.
pub(crate) fn validate_taint_effect(effect: &str, allow_empty: bool, path: &Path) -> ErrorList {
    if !allow_empty && effect.is_empty() {
        return Error::required(path, "").into();
    }
    if TAINT_EFFECTS.contains(&effect) {
        return ErrorList::new();
    }
    Error::not_supported(path, effect, &TAINT_EFFECTS).into()
}

fn decimal_integer_errors(value: &str) -> Vec<String> {
    if value.is_empty() {
        return vec!["must be non-empty".to_owned()];
    }
    let digits = value.strip_prefix('-').unwrap_or(value);
    let canonical = value == "0"
        || !digits.is_empty()
            && !digits.starts_with('0')
            && digits.bytes().all(|b| b.is_ascii_digit());
    if canonical {
        return Vec::new();
    }
    vec!["must be a valid decimal integer in canonical form".to_owned()]
}

/// The error Go's `strconv.ParseInt(value, 10, 64)` gives, if any.
fn parse_int_error(value: &str) -> Option<String> {
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    let reason = if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        "invalid syntax"
    } else if value.parse::<i64>().is_err() {
        "value out of range"
    } else {
        return None;
    };
    Some(format!("strconv.ParseInt: parsing {value:?}: {reason}"))
}

pub(crate) fn validate_tolerations(
    tolerations: &[Value],
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, toleration) in tolerations.iter().enumerate() {
        let at = path.index(i);
        let key = string(toleration, "key");
        let operator = string(toleration, "operator");
        let value = string(toleration, "value");
        let effect = string(toleration, "effect");
        if !key.is_empty() {
            errors.append(qualified_name(key, &at.child("key")));
        }
        if key.is_empty() && operator != "Exists" {
            errors.push(Error::invalid(
                &at.child("operator"),
                operator,
                "operator must be Exists when `key` is empty, which means \"match all values and \
                 all keys\"",
            ));
        }
        if int(toleration, "tolerationSeconds").is_some() && effect != "NoExecute" {
            errors.push(Error::invalid(
                &at.child("effect"),
                effect,
                "effect must be 'NoExecute' when `tolerationSeconds` is set",
            ));
        }
        match operator {
            "Equal" | "" => {
                let messages = is_label_value(value);
                if !messages.is_empty() {
                    errors.push(Error::invalid(
                        &at.child("operator"),
                        value,
                        messages.join(";"),
                    ));
                }
            }
            "Exists" => {
                if !value.is_empty() {
                    errors.push(Error::invalid(
                        &at.child("operator"),
                        value,
                        "value must be empty when `operator` is 'Exists'",
                    ));
                }
            }
            "Lt" | "Gt" if options.allow_taint_toleration_comparison_operators => {
                for message in decimal_integer_errors(value) {
                    errors.push(Error::invalid(&at.child("value"), value, message));
                }
                if let Some(message) = parse_int_error(value) {
                    errors.push(Error::invalid(&at.child("value"), value, message));
                }
            }
            "Lt" | "Gt" => errors.push(Error::not_supported(
                &at.child("operator"),
                operator,
                &["Equal", "Exists", "Lt", "Gt"],
            )),
            _ => errors.push(Error::not_supported(
                &at.child("operator"),
                operator,
                &["Equal", "Exists"],
            )),
        }
        if !effect.is_empty() {
            errors.append(validate_taint_effect(effect, true, &at.child("effect")));
        }
    }
    errors
}

/// A toleration without its `tolerationSeconds` and without fields left at their zero
/// value, so that two spellings of the same toleration compare equal.
fn toleration_identity(toleration: &Value) -> BTreeMap<&str, &Value> {
    toleration
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| {
            key.as_str() != "tolerationSeconds" && !value.is_null() && value.as_str() != Some("")
        })
        .map(|(key, value)| (key.as_str(), value))
        .collect()
}

/// An update of tolerations may add some and change `tolerationSeconds`, nothing else.
pub(crate) fn validate_only_added_tolerations(
    new: &[Value],
    old: &[Value],
    path: &Path,
    options: &Options,
) -> ErrorList {
    let kept: Vec<_> = new.iter().map(toleration_identity).collect();
    if old
        .iter()
        .any(|toleration| !kept.contains(&toleration_identity(toleration)))
    {
        return Error::forbidden(
            path,
            "existing toleration can not be modified except its tolerationSeconds",
        )
        .into();
    }
    validate_tolerations(new, path, options)
}

pub(super) fn validate_scheduling_gates(gates: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, gate) in gates.iter().enumerate() {
        let name = string(gate, "name");
        errors.append(qualified_name(name, &path.index(i)));
        if !seen.insert(name) {
            errors.push(Error::duplicate(&path.index(i), name));
        }
    }
    errors
}

/// An update of scheduling gates may only remove some.
pub(crate) fn validate_only_deleted_scheduling_gates(
    new: &[Value],
    old: &[Value],
    path: &Path,
) -> ErrorList {
    let mut added: BTreeMap<&str, usize> = new
        .iter()
        .enumerate()
        .map(|(i, gate)| (string(gate, "name"), i))
        .collect();
    for gate in old {
        added.remove(string(gate, "name"));
    }
    added
        .into_iter()
        .map(|(name, i)| {
            Error::forbidden(
                &path.index(i).child("name"),
                format!("only deletion is allowed, but found new scheduling gate '{name}'"),
            )
        })
        .collect()
}

fn validate_node_selector_requirement(
    requirement: &Value,
    allow_invalid_label_values: bool,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let values = list(requirement, "values");
    let operator = string(requirement, "operator");
    match operator {
        "In" | "NotIn" => {
            if values.is_empty() {
                errors.push(Error::required(
                    &path.child("values"),
                    "must be specified when `operator` is 'In' or 'NotIn'",
                ));
            }
        }
        "Exists" | "DoesNotExist" => {
            if !values.is_empty() {
                errors.push(Error::forbidden(
                    &path.child("values"),
                    "may not be specified when `operator` is 'Exists' or 'DoesNotExist'",
                ));
            }
        }
        "Gt" | "Lt" => {
            if values.len() != 1 {
                errors.push(Error::required(
                    &path.child("values"),
                    "must be specified single value when `operator` is 'Lt' or 'Gt'",
                ));
            }
        }
        _ => errors.push(Error::invalid(
            &path.child("operator"),
            operator,
            "not a valid selector operator",
        )),
    }
    errors.append(qualified_name(
        string(requirement, "key"),
        &path.child("key"),
    ));
    if !allow_invalid_label_values {
        for (i, value) in strings(requirement, "values").enumerate() {
            for message in is_label_value(value) {
                errors.push(Error::invalid(
                    &path.child("values").index(i),
                    value,
                    message,
                ));
            }
        }
    }
    errors
}

fn validate_node_field_selector_requirement(requirement: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let operator = string(requirement, "operator");
    match operator {
        "In" | "NotIn" => {
            if list(requirement, "values").len() != 1 {
                errors.push(Error::required(
                    &path.child("values"),
                    "must be only one value when `operator` is 'In' or 'NotIn' for node field \
                     selector",
                ));
            }
        }
        _ => errors.push(Error::invalid(
            &path.child("operator"),
            operator,
            "not a valid selector operator",
        )),
    }
    let key = string(requirement, "key");
    if key != "metadata.name" {
        errors.push(Error::invalid(
            &path.child("key"),
            key,
            "not a valid field selector key",
        ));
        return errors;
    }
    for (i, value) in strings(requirement, "values").enumerate() {
        for message in name_is_dns_subdomain(value, false) {
            errors.push(Error::invalid(
                &path.child("values").index(i),
                value,
                message,
            ));
        }
    }
    errors
}

pub(crate) fn validate_node_selector_term(
    term: &Value,
    allow_invalid_label_values: bool,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, requirement) in list(term, "matchExpressions").iter().enumerate() {
        errors.append(validate_node_selector_requirement(
            requirement,
            allow_invalid_label_values,
            &path.child("matchExpressions").index(i),
        ));
    }
    for (i, requirement) in list(term, "matchFields").iter().enumerate() {
        errors.append(validate_node_field_selector_requirement(
            requirement,
            &path.child("matchFields").index(i),
        ));
    }
    errors
}

pub(crate) fn validate_node_selector(
    selector: &Value,
    allow_invalid_label_values: bool,
    path: &Path,
) -> ErrorList {
    let terms = list(selector, "nodeSelectorTerms");
    let at = path.child("nodeSelectorTerms");
    if terms.is_empty() {
        return Error::required(&at, "must have at least one node selector term").into();
    }
    terms
        .iter()
        .enumerate()
        .flat_map(|(i, term)| {
            validate_node_selector_term(term, allow_invalid_label_values, &at.index(i)).0
        })
        .collect()
}

/// Validates a `TopologySelectorTerm` and returns the values each of its keys admits.
#[expect(dead_code, reason = "for StorageClass allowedTopologies")]
pub(crate) fn validate_topology_selector_term<'a>(
    term: &'a Value,
    path: &Path,
) -> (BTreeMap<&'a str, BTreeSet<&'a str>>, ErrorList) {
    let mut errors = ErrorList::new();
    let mut expressions = BTreeMap::new();
    for (i, requirement) in list(term, "matchLabelExpressions").iter().enumerate() {
        let at = path.child("matchLabelExpressions").index(i);
        let values_path = at.child("values");
        if list(requirement, "values").is_empty() {
            errors.push(Error::required(&values_path, ""));
        }
        let mut values = BTreeSet::new();
        for (j, value) in strings(requirement, "values").enumerate() {
            if !values.insert(value) {
                errors.push(Error::duplicate(&values_path.index(j), value));
            }
        }
        let key = string(requirement, "key");
        errors.append(qualified_name(key, &at.child("key")));
        if expressions.insert(key, values).is_some() {
            errors.push(Error::duplicate(&at.child("key"), key));
        }
    }
    (expressions, errors)
}

fn weight_errors(term: &Value, path: &Path) -> ErrorList {
    let weight = int(term, "weight").unwrap_or(0);
    if (1..=100).contains(&weight) {
        return ErrorList::new();
    }
    Error::invalid(&path.child("weight"), weight, "must be in the range 1-100").into()
}

fn validate_label_keys(path: &Path, keys: &[Value], selector: Option<&Value>) -> ErrorList {
    if keys.is_empty() {
        return ErrorList::new();
    }
    if selector.is_none() {
        return Error::forbidden(path, "must not be specified when labelSelector is not set")
            .into();
    }
    keys.iter()
        .enumerate()
        .flat_map(|(i, key)| qualified_name(key.as_str().unwrap_or_default(), &path.index(i)).0)
        .collect()
}

/// The keys a label selector names.
fn selector_keys(selector: Option<&Value>) -> BTreeSet<String> {
    let Some(selector) = parse_label_selector(selector) else {
        return BTreeSet::new();
    };
    let mut keys: BTreeSet<String> = selector.match_labels.into_keys().collect();
    keys.extend(selector.match_expressions.into_iter().map(|e| e.key));
    keys
}

pub(super) fn validate_match_label_keys_and_mismatch_label_keys(
    path: &Path,
    match_keys: &[Value],
    mismatch_keys: &[Value],
    selector: Option<&Value>,
) -> ErrorList {
    let mut errors = validate_label_keys(&path.child("matchLabelKeys"), match_keys, selector);
    errors.append(validate_label_keys(
        &path.child("mismatchLabelKeys"),
        mismatch_keys,
        selector,
    ));
    if let Some(parsed) = parse_label_selector(selector) {
        let index_of: BTreeMap<&str, usize> = match_keys
            .iter()
            .enumerate()
            .map(|(i, key)| (key.as_str().unwrap_or_default(), i))
            .collect();
        let mut seen: BTreeSet<&str> = parsed.match_labels.keys().map(String::as_str).collect();
        for expression in &parsed.match_expressions {
            let key = expression.key.as_str();
            if let Some(i) = index_of.get(key)
                && seen.contains(key)
            {
                errors.push(Error::invalid(&path.index(*i), key, LABEL_KEYS_IN_SELECTOR));
            }
            seen.insert(key);
        }
    }
    for (i, key) in match_keys.iter().enumerate() {
        if mismatch_keys.contains(key) {
            errors.push(Error::invalid(
                &path.child("matchLabelKeys").index(i),
                key.as_str().unwrap_or_default(),
                "exists in both matchLabelKeys and mismatchLabelKeys",
            ));
        }
    }
    errors
}

pub(super) fn validate_match_label_keys_in_topology_spread(
    path: &Path,
    match_keys: &[Value],
    selector: Option<&Value>,
) -> ErrorList {
    let mut errors = ErrorList::new();
    if match_keys.is_empty() {
        return errors;
    }
    if selector.is_none() {
        errors.push(Error::forbidden(
            path,
            "must not be specified when labelSelector is not set",
        ));
    }
    let keys = selector_keys(selector);
    for (i, key) in match_keys.iter().enumerate() {
        let key = key.as_str().unwrap_or_default();
        errors.append(qualified_name(key, &path.index(i)));
        if keys.contains(key) {
            errors.push(Error::invalid(&path.index(i), key, LABEL_KEYS_IN_SELECTOR));
        }
    }
    errors
}

pub(super) fn validate_pod_affinity_term_selector(
    term: &Value,
    allow_invalid_label_values: bool,
    path: &Path,
) -> ErrorList {
    let mut errors = label_selector(
        field(term, "labelSelector"),
        &path.child("labelSelector"),
        allow_invalid_label_values,
    );
    errors.append(label_selector(
        field(term, "namespaceSelector"),
        &path.child("namespaceSelector"),
        allow_invalid_label_values,
    ));
    errors
}

fn validate_pod_affinity_term(
    term: &Value,
    allow_invalid_label_values: bool,
    path: &Path,
) -> ErrorList {
    let mut errors = validate_pod_affinity_term_selector(term, allow_invalid_label_values, path);
    for namespace in strings(term, "namespaces") {
        for message in is_dns1123_label(namespace) {
            errors.push(Error::invalid(&path.child("namespace"), namespace, message));
        }
    }
    errors.append(validate_match_label_keys_and_mismatch_label_keys(
        path,
        list(term, "matchLabelKeys"),
        list(term, "mismatchLabelKeys"),
        field(term, "labelSelector"),
    ));
    let topology_key = string(term, "topologyKey");
    if topology_key.is_empty() {
        errors.push(Error::required(
            &path.child("topologyKey"),
            "can not be empty",
        ));
    }
    errors.append(qualified_name(topology_key, &path.child("topologyKey")));
    errors
}

fn validate_pod_affinity(
    affinity: &Value,
    allow_invalid_label_values: bool,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let required = path.child("requiredDuringSchedulingIgnoredDuringExecution");
    for (i, term) in list(affinity, "requiredDuringSchedulingIgnoredDuringExecution")
        .iter()
        .enumerate()
    {
        errors.append(validate_pod_affinity_term(
            term,
            allow_invalid_label_values,
            &required.index(i),
        ));
    }
    let preferred = path.child("preferredDuringSchedulingIgnoredDuringExecution");
    for (i, weighted) in list(affinity, "preferredDuringSchedulingIgnoredDuringExecution")
        .iter()
        .enumerate()
    {
        let at = preferred.index(i);
        errors.append(weight_errors(weighted, &at));
        errors.append(validate_pod_affinity_term(
            weighted.get("podAffinityTerm").unwrap_or(&Value::Null),
            allow_invalid_label_values,
            &at.child("podAffinityTerm"),
        ));
    }
    errors
}

fn validate_node_affinity(affinity: &Value, options: &Options, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(required) = field(affinity, "requiredDuringSchedulingIgnoredDuringExecution") {
        errors.append(validate_node_selector(
            required,
            options.allow_invalid_label_value_in_required_node_affinity,
            &path.child("requiredDuringSchedulingIgnoredDuringExecution"),
        ));
    }
    let preferred = path.child("preferredDuringSchedulingIgnoredDuringExecution");
    for (i, term) in list(affinity, "preferredDuringSchedulingIgnoredDuringExecution")
        .iter()
        .enumerate()
    {
        let at = preferred.index(i);
        errors.append(weight_errors(term, &at));
        errors.append(validate_node_selector_term(
            term.get("preference").unwrap_or(&Value::Null),
            true,
            &at.child("preference"),
        ));
    }
    errors
}

/// Validates the `affinity` of a pod spec, if it has one.
pub(crate) fn validate_affinity(
    affinity: Option<&Value>,
    options: &Options,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(affinity) = affinity else {
        return errors;
    };
    if let Some(node) = field(affinity, "nodeAffinity") {
        errors.append(validate_node_affinity(
            node,
            options,
            &path.child("nodeAffinity"),
        ));
    }
    for key in ["podAffinity", "podAntiAffinity"] {
        if let Some(pod) = field(affinity, key) {
            errors.append(validate_pod_affinity(
                pod,
                options.allow_invalid_label_value_in_selector,
                &path.child(key),
            ));
        }
    }
    errors
}

pub(super) fn validate_topology_spread_constraints(
    constraints: &[Value],
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, constraint) in constraints.iter().enumerate() {
        let at = path.index(i);
        errors.append(positive(
            int(constraint, "maxSkew").unwrap_or(0),
            &at.child("maxSkew"),
        ));
        let topology_key = string(constraint, "topologyKey");
        if topology_key.is_empty() {
            errors.push(Error::required(
                &at.child("topologyKey"),
                "can not be empty",
            ));
        }
        let action = string(constraint, "whenUnsatisfiable");
        if action != "DoNotSchedule" && action != "ScheduleAnyway" {
            errors.push(Error::not_supported(
                &at.child("whenUnsatisfiable"),
                action,
                &["DoNotSchedule", "ScheduleAnyway"],
            ));
        }
        let repeated = constraints[i + 1..].iter().any(|other| {
            string(other, "topologyKey") == topology_key
                && string(other, "whenUnsatisfiable") == action
        });
        if repeated {
            errors.push(Error::duplicate(
                &at.child("{topologyKey, whenUnsatisfiable}"),
                format!("{{{topology_key}, {action}}}"),
            ));
        }
        if let Some(min_domains) = int(constraint, "minDomains") {
            let min_path = at.child("minDomains");
            errors.append(positive(min_domains, &min_path));
            if action != "DoNotSchedule" {
                errors.push(Error::invalid(
                    &min_path,
                    min_domains,
                    format!(
                        "can only use minDomains if whenUnsatisfiable=DoNotSchedule, not {action}"
                    ),
                ));
            }
        }
        for key in ["nodeAffinityPolicy", "nodeTaintsPolicy"] {
            if let Some(policy) = constraint.get(key).and_then(Value::as_str)
                && policy != "Ignore"
                && policy != "Honor"
            {
                errors.push(Error::not_supported(
                    &at.child(key),
                    policy,
                    &["Honor", "Ignore"],
                ));
            }
        }
        let selector = field(constraint, "labelSelector");
        let match_keys = list(constraint, "matchLabelKeys");
        if options.old_pod_violates_match_label_keys_validation {
            errors.append(validate_match_label_keys_in_topology_spread(
                &at.child("matchLabelKeys"),
                match_keys,
                selector,
            ));
        } else {
            errors.append(validate_match_label_keys_and_mismatch_label_keys(
                &at,
                match_keys,
                &[],
                selector,
            ));
        }
        if !options.allow_invalid_topology_spread_constraint_label_selector {
            errors.append(label_selector(selector, &at.child("labelSelector"), false));
        }
    }
    errors
}
