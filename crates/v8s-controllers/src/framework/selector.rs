use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use v8s_api::selector::labels::{self, Selector};

use super::Error;

/// The selector a typed object's `LabelSelector` stands for. An empty one selects
/// everything; a missing one (`None`) selects nothing.
///
/// # Errors
/// When the selector is malformed.
pub fn selector(selector: Option<&LabelSelector>) -> Result<Selector, Error> {
    let Some(selector) = selector else {
        return Ok(Selector::nothing());
    };
    let requirement =
        |r: &k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelectorRequirement| {
            labels::LabelSelectorRequirement {
                key: r.key.clone(),
                operator: r.operator.clone(),
                values: r.values.clone().unwrap_or_default(),
            }
        };
    labels::LabelSelector {
        match_labels: selector.match_labels.clone().unwrap_or_default(),
        match_expressions: selector
            .match_expressions
            .iter()
            .flatten()
            .map(requirement)
            .collect(),
    }
    .as_selector()
    .map_err(|error| Error::Invalid(format!("invalid label selector: {error}")))
}
