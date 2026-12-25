//! The conditions and accepted names of a CustomResourceDefinition's status.

use std::collections::HashSet;

use serde_json::{Value, json};

use super::types::{Condition, Definition, Names};
use super::validation::{self, Approval};

#[must_use]
pub fn condition(kind: &str, status: &str, reason: &str, message: &str) -> Condition {
    Condition {
        kind: kind.to_owned(),
        status: status.to_owned(),
        last_transition_time: None,
        reason: reason.to_owned(),
        message: message.to_owned(),
    }
}

/// Whether [`set`] would change anything but the time of a condition.
pub fn differs<S>(crd: &Definition<S>, new: &Condition) -> bool {
    crd.condition(&new.kind).is_none_or(|existing| {
        existing.status != new.status
            || existing.reason != new.reason
            || existing.message != new.message
    })
}

/// Sets a condition in the status of a definition, keeping the transition time unless
/// the status changes, and what others wrote into it.
pub fn set(object: &mut Value, new: &Condition, now: &str) {
    let Some(top) = object.as_object_mut() else {
        return;
    };
    let status = top.entry("status").or_insert_with(|| json!({}));
    let Some(status) = status.as_object_mut() else {
        return;
    };
    let conditions = status
        .entry("conditions")
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(conditions) = conditions.as_array_mut() else {
        return;
    };
    let text = |c: &Value, key: &str| {
        c.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let index = conditions
        .iter()
        .position(|c| text(c, "type") == new.kind)
        .unwrap_or_else(|| {
            conditions.push(json!({"type": new.kind}));
            conditions.len() - 1
        });
    let condition = &mut conditions[index];
    if text(condition, "status") != new.status || text(condition, "lastTransitionTime").is_empty() {
        condition["lastTransitionTime"] = now.into();
    }
    condition["status"] = new.status.as_str().into();
    condition["reason"] = new.reason.as_str().into();
    condition["message"] = new.message.as_str().into();
}

/// The names in use by the definitions of one group, by what they must be unique among.
#[derive(Default)]
pub struct NamesInUse {
    pub resources: HashSet<String>,
    pub kinds: HashSet<String>,
}

impl NamesInUse {
    pub fn add(&mut self, names: &Names) {
        self.resources.insert(names.plural.clone());
        self.resources.insert(names.singular.clone());
        self.resources.extend(names.short_names.iter().cloned());
        self.kinds.insert(names.kind.clone());
        self.kinds.insert(names.list_kind.clone());
    }
}

fn conflict(requested: &str, accepted: &str, used: &HashSet<String>) -> Option<String> {
    (requested != accepted && used.contains(requested))
        .then(|| format!("\"{requested}\" is already in use"))
}

/// The names a definition gets, given the names accepted in its group (its own
/// included), with the `NamesAccepted` and `Established` conditions that follow.
#[must_use]
pub fn accept_names<S>(crd: &Definition<S>, used: &NamesInUse) -> (Names, Condition, Condition) {
    let requested = &crd.spec.names;
    let accepted = &crd.status.accepted_names;
    let mut names = accepted.clone();
    let mut failure: Option<(&str, String)> = None;

    match conflict(&requested.plural, &accepted.plural, &used.resources) {
        Some(message) => failure = Some(("PluralConflict", message)),
        None => names.plural.clone_from(&requested.plural),
    }
    match conflict(&requested.singular, &accepted.singular, &used.resources) {
        Some(message) => failure = Some(("SingularConflict", message)),
        None => names.singular.clone_from(&requested.singular),
    }
    if requested.short_names != accepted.short_names {
        let conflicts: Vec<String> = requested
            .short_names
            .iter()
            .filter(|name| !accepted.short_names.contains(name))
            .filter_map(|name| conflict(name, "", &used.resources))
            .collect();
        match conflicts.as_slice() {
            [] => names.short_names.clone_from(&requested.short_names),
            [one] => failure = Some(("ShortNamesConflict", one.clone())),
            many => failure = Some(("ShortNamesConflict", format!("[{}]", many.join(", ")))),
        }
    }
    match conflict(&requested.kind, &accepted.kind, &used.kinds) {
        Some(message) => failure = Some(("KindConflict", message)),
        None => names.kind.clone_from(&requested.kind),
    }
    match conflict(&requested.list_kind, &accepted.list_kind, &used.kinds) {
        Some(message) => failure = Some(("ListKindConflict", message)),
        None => names.list_kind.clone_from(&requested.list_kind),
    }
    names.categories.clone_from(&requested.categories);

    let names_accepted = match &failure {
        Some((reason, message)) => condition("NamesAccepted", "False", reason, message),
        None => condition("NamesAccepted", "True", "NoConflicts", "no conflicts found"),
    };
    let established = match crd.condition("Established") {
        Some(old) if old.status == "True" || failure.is_some() => old.clone(),
        None if failure.is_some() => condition(
            "Established",
            "False",
            "NotAccepted",
            "not all names are accepted",
        ),
        _ => condition(
            "Established",
            "False",
            "Installing",
            "the initial names have been accepted",
        ),
    };
    (names, names_accepted, established)
}

/// The `Established` condition of a definition whose names are accepted.
#[must_use]
pub fn establish<S>(crd: &Definition<S>) -> Condition {
    if validation::has_invalid_ca_bundle(crd) {
        condition(
            "Established",
            "False",
            "InvalidCABundle",
            "The conversion webhook CABundle is invalid",
        )
    } else {
        condition(
            "Established",
            "True",
            "InitialNamesAccepted",
            "the initial names have been accepted",
        )
    }
}

/// The `KubernetesAPIApprovalPolicyConformant` condition, for groups under the
/// project's own domains.
#[must_use]
pub fn api_approval<S>(crd: &Definition<S>) -> Option<Condition> {
    if !validation::is_protected_group(&crd.spec.group) {
        return None;
    }
    const KIND: &str = "KubernetesAPIApprovalPolicyConformant";
    let (state, message) = validation::api_approval(crd);
    Some(match state {
        Approval::Invalid => condition(KIND, "False", "InvalidAnnotation", &message),
        Approval::Missing => condition(KIND, "False", "MissingAnnotation", &message),
        Approval::Approved => condition(KIND, "True", "ApprovedAnnotation", &message),
        Approval::Bypassed => condition(KIND, "False", "UnapprovedAnnotation", &message),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_keeps_its_time_and_what_others_wrote() {
        let mut crd = json!({"status": {"conditions": [{
            "type": "Established", "status": "False", "lastTransitionTime": "then",
            "reason": "Installing", "message": "", "observedGeneration": 2}]}});
        let kept = |crd: &Value| {
            let condition = &crd["status"]["conditions"][0];
            assert_eq!(condition["observedGeneration"], 2);
            (
                condition["reason"].clone(),
                condition["lastTransitionTime"].clone(),
            )
        };
        set(
            &mut crd,
            &condition("Established", "False", "Other", ""),
            "now",
        );
        assert_eq!(kept(&crd), (json!("Other"), json!("then")));
        set(
            &mut crd,
            &condition("Established", "True", "Done", ""),
            "now",
        );
        assert_eq!(kept(&crd), (json!("Done"), json!("now")));
        set(
            &mut crd,
            &condition("NamesAccepted", "True", "", ""),
            "later",
        );
        assert_eq!(
            crd["status"]["conditions"][1],
            json!({"type": "NamesAccepted", "status": "True", "lastTransitionTime": "later",
                "reason": "", "message": ""})
        );
    }
}
