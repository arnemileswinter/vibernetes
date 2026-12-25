use std::fmt;

use serde::Deserialize;
use v8s_api::ident::GroupResource;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use crate::admission::plugin_configuration::decode;

const KINDS: [(&str, &str); 3] = [
    ("apiserver.config.k8s.io/v1", "ResourceQuotaConfiguration"),
    ("resourcequota.admission.k8s.io/v1beta1", "Configuration"),
    ("resourcequota.admission.k8s.io/v1alpha1", "Configuration"),
];
const OPERATORS: [&str; 4] = ["DoesNotExist", "Exists", "In", "NotIn"];

/// One requirement of a scope selector.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LimitedScope {
    pub scope_name: String,
    pub operator: String,
    #[serde(default)]
    pub values: Vec<String>,
}

impl fmt::Display for LimitedScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let values = self.values.join(" ");
        write!(f, "{{{} {} [{values}]}}", self.scope_name, self.operator)
    }
}

/// What may be consumed of a resource only under a quota that covers it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct LimitedResource {
    #[serde(default)]
    api_group: String,
    #[serde(default)]
    resource: String,
    /// Parts of the names the consumption is measured in.
    #[serde(default)]
    pub match_contains: Vec<String>,
    #[serde(default)]
    pub match_scopes: Vec<LimitedScope>,
}

impl LimitedResource {
    pub(super) fn is(&self, resource: &GroupResource) -> bool {
        resource.group == self.api_group.as_str() && resource.resource == self.resource.as_str()
    }
}

/// What namespaces without a quota are not free to use.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceQuotaConfiguration {
    #[serde(default)]
    pub(super) limited_resources: Vec<LimitedResource>,
}

impl ResourceQuotaConfiguration {
    /// # Errors
    /// When the value is of another kind or a limit in it is impossible.
    pub(in crate::admission) fn from_value(value: Value) -> Result<Self, String> {
        let configuration: Self = decode(value, &KINDS)?;
        let mut errors = ErrorList::new();
        let path = Path::new("limitedResources");
        for (i, limited) in configuration.limited_resources.iter().enumerate() {
            let at = path.index(i);
            if limited.resource.is_empty() {
                errors.push(Error::required(&at.child("resource"), ""));
            }
            for (i, scope) in limited.match_scopes.iter().enumerate() {
                let at = at.child("matchScopes").index(i);
                let operator = scope.operator.as_str();
                if !OPERATORS.contains(&operator) {
                    let at = at.child("operator");
                    errors.push(Error::not_supported(&at, operator, &OPERATORS));
                } else if matches!(operator, "In" | "NotIn") == scope.values.is_empty() {
                    errors.push(Error::invalid(
                        &at.child("values"),
                        scope.values.join(","),
                        "must be given with the operators In and NotIn, and only with them",
                    ));
                }
            }
        }
        match errors.aggregate() {
            Some(errors) => Err(errors),
            None => Ok(configuration),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_configuration_limits_resources() {
        for (api_version, kind) in KINDS {
            let file = json!({
                "apiVersion": api_version,
                "kind": kind,
                "limitedResources": [{
                    "resource": "pods",
                    "matchScopes": [
                        {"scopeName": "PriorityClass", "operator": "In", "values": ["a", "b"]},
                    ],
                }],
            });
            let read = ResourceQuotaConfiguration::from_value(file).unwrap();
            let [limited] = &read.limited_resources[..] else {
                panic!("{read:?}");
            };
            assert!(limited.is(&GroupResource::new("", "pods")));
            assert!(!limited.is(&GroupResource::new("apps", "pods")));
            assert_eq!(
                limited.match_scopes[0].to_string(),
                "{PriorityClass In [a b]}"
            );
        }
    }

    #[test]
    fn impossible_limits_are_refused() {
        let scope = |operator: &str, values: &[&str]| {
            let scope = json!({"scopeName": "s", "operator": operator, "values": values});
            json!([{"resource": "pods", "matchScopes": [scope]}])
        };
        for (limited, expected) in [
            (
                json!([{"matchContains": ["cpu"]}]),
                "limitedResources[0].resource: Required value",
            ),
            (
                scope("Is", &["a"]),
                "limitedResources[0].matchScopes[0].operator: Unsupported value: \"Is\"",
            ),
            (
                scope("In", &[]),
                "limitedResources[0].matchScopes[0].values: Invalid value",
            ),
            (
                scope("Exists", &["a"]),
                "limitedResources[0].matchScopes[0].values: Invalid value",
            ),
        ] {
            let refused = ResourceQuotaConfiguration::from_value(json!({
                "apiVersion": KINDS[0].0,
                "kind": KINDS[0].1,
                "limitedResources": limited,
            }))
            .unwrap_err();
            assert!(refused.starts_with(expected), "{refused}");
        }
    }
}
