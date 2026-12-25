//! Whether a node takes a pod, as the scheduler decides it: the pod's node selector and
//! required node affinity against the node's labels and name, and the node's taints against
//! the pod's tolerations.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{
    NodeSelector, NodeSelectorRequirement, NodeSelectorTerm, Taint, Toleration,
};
use v8s_api::meta::StringMap;
use v8s_api::selector::Operator;
use v8s_api::selector::labels::Requirement;

use crate::tainteviction::tolerates;

const NAME_FIELD: &str = "metadata.name";

#[derive(Debug)]
struct FieldRequirement {
    key: String,
    value: String,
    equal: bool,
}

impl FieldRequirement {
    fn matches(&self, node_name: &str) -> bool {
        // The name is the only field a node offers; any other reads as empty.
        let have = if self.key == NAME_FIELD {
            node_name
        } else {
            ""
        };
        (have == self.value) == self.equal
    }
}

#[derive(Debug)]
struct Term {
    labels: Vec<Requirement>,
    fields: Vec<FieldRequirement>,
}

fn label_requirements(expressions: &[NodeSelectorRequirement]) -> Option<Vec<Requirement>> {
    expressions
        .iter()
        .map(|expression| {
            let operator = match expression.operator.as_str() {
                "In" => Operator::In,
                "NotIn" => Operator::NotIn,
                "Exists" => Operator::Exists,
                "DoesNotExist" => Operator::DoesNotExist,
                "Gt" => Operator::GreaterThan,
                "Lt" => Operator::LessThan,
                _ => return None,
            };
            let values = expression.values.clone().unwrap_or_default();
            Requirement::new(&expression.key, operator, values).ok()
        })
        .collect()
}

fn field_requirements(expressions: &[NodeSelectorRequirement]) -> Option<Vec<FieldRequirement>> {
    expressions
        .iter()
        .map(|expression| {
            let equal = match expression.operator.as_str() {
                "In" => true,
                "NotIn" => false,
                _ => return None,
            };
            let [value] = expression.values.as_deref().unwrap_or_default() else {
                return None;
            };
            Some(FieldRequirement {
                key: expression.key.clone(),
                value: value.clone(),
                equal,
            })
        })
        .collect()
}

impl Term {
    /// `None` when the term is malformed; such a term matches no node.
    fn parse(term: &NodeSelectorTerm) -> Option<Self> {
        Some(Self {
            labels: label_requirements(term.match_expressions.as_deref().unwrap_or_default())?,
            fields: field_requirements(term.match_fields.as_deref().unwrap_or_default())?,
        })
    }

    fn matches(&self, node_name: &str, labels: &StringMap) -> bool {
        self.labels
            .iter()
            .all(|requirement| requirement.matches(labels))
            && (node_name.is_empty()
                || self
                    .fields
                    .iter()
                    .all(|requirement| requirement.matches(node_name)))
    }
}

fn is_empty(term: &NodeSelectorTerm) -> bool {
    term.match_expressions.as_ref().is_none_or(Vec::is_empty)
        && term.match_fields.as_ref().is_none_or(Vec::is_empty)
}

/// What a pod requires of a node: every pair of its node selector, and one of the terms of
/// its required node affinity if it states any.
#[derive(Debug, Default)]
pub(super) struct RequiredNodeAffinity {
    node_selector: BTreeMap<String, String>,
    terms: Option<Vec<Option<Term>>>,
}

impl RequiredNodeAffinity {
    pub(super) fn new(
        node_selector: Option<&BTreeMap<String, String>>,
        required: Option<&NodeSelector>,
    ) -> Self {
        Self {
            node_selector: node_selector.cloned().unwrap_or_default(),
            terms: required.map(|selector| {
                selector
                    .node_selector_terms
                    .iter()
                    // An empty term selects nothing.
                    .filter(|term| !is_empty(term))
                    .map(Term::parse)
                    .collect()
            }),
        }
    }

    pub(super) fn matches(&self, node_name: &str, labels: &StringMap) -> bool {
        self.node_selector
            .iter()
            .all(|(key, value)| labels.get(key) == Some(value.as_str()))
            && self.terms.as_ref().is_none_or(|terms| {
                terms
                    .iter()
                    .flatten()
                    .any(|term| term.matches(node_name, labels))
            })
    }
}

/// The first of the taints `include` picks that no toleration tolerates.
pub(super) fn find_untolerated_taint<'a>(
    taints: &'a [Taint],
    tolerations: &[Toleration],
    include: impl Fn(&Taint) -> bool,
) -> Option<&'a Taint> {
    taints.iter().filter(|taint| include(taint)).find(|taint| {
        !tolerations
            .iter()
            .any(|toleration| tolerates(toleration, taint))
    })
}

#[cfg(test)]
mod tests;
