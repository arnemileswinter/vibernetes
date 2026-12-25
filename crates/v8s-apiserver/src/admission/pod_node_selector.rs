use std::collections::BTreeMap;

use serde::Deserialize;
use v8s_api::meta::validation::{is_label_value, is_qualified_name};
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

const ANNOTATION: &str = "scheduler.alpha.kubernetes.io/node-selector";
const CLUSTER_DEFAULT: &str = "clusterDefaultNodeSelector";

type Labels = BTreeMap<String, String>;

/// The node labels of namespaces that do not say which nodes are theirs, and by namespace
/// the labels its pods may select by; any, if there are none.
#[derive(Debug, Default)]
pub struct PodNodeSelectorConfiguration {
    default: Labels,
    allowed: BTreeMap<String, Labels>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(rename = "podNodeSelectorPluginConfig", default)]
    selectors: BTreeMap<String, String>,
}

impl PodNodeSelectorConfiguration {
    /// # Errors
    /// When the value has another shape or holds something that is no selector.
    pub(super) fn from_value(value: Value) -> Result<Self, String> {
        let mut file: File = serde_json::from_value(value).map_err(|e| e.to_string())?;
        let default = file.selectors.remove(CLUSTER_DEFAULT).unwrap_or_default();
        let parsed = |name: &str, selector: &str| {
            labels(selector).map_err(|reason| format!("{name}: {reason}"))
        };
        let mut allowed = BTreeMap::new();
        for (namespace, selector) in file.selectors {
            allowed.insert(namespace.clone(), parsed(&namespace, &selector)?);
        }
        Ok(Self {
            default: parsed(CLUSTER_DEFAULT, &default)?,
            allowed,
        })
    }
}

/// The labels of a selector `<key>=<value>[,<key>=<value>...]`.
fn labels(selector: &str) -> Result<Labels, String> {
    let mut labels = Labels::new();
    if selector.is_empty() {
        return Ok(labels);
    }
    for label in selector.split(',') {
        let parts: Vec<&str> = label.split('=').collect();
        let [key, value] = parts[..] else {
            return Err(format!("invalid selector: [{}]", parts.join(" ")));
        };
        let (key, value) = (key.trim(), value.trim());
        for (part, problems) in [
            (key, is_qualified_name(key)),
            (value, is_label_value(value)),
        ] {
            if !problems.is_empty() {
                return Err(format!("Invalid value: {part:?}: {}", problems.join("; ")));
            }
        }
        labels.insert(key.to_owned(), value.to_owned());
    }
    Ok(labels)
}

/// Binds the pods of a namespace to the nodes that are the namespace's.
pub struct PodNodeSelector(PodNodeSelectorConfiguration);

impl PodNodeSelector {
    #[must_use]
    pub fn new(configuration: PodNodeSelectorConfiguration) -> Self {
        Self(configuration)
    }

    fn of_namespace(&self, request: &Request<'_>) -> Result<Labels, Status> {
        let namespace = request.own_namespace()?;
        let own = namespace
            .pointer("/metadata/annotations")
            .and_then(|annotations| annotations.get(ANNOTATION))
            .and_then(Value::as_str);
        match own {
            Some(selector) => labels(selector).map_err(Status::unclassified),
            None => Ok(self.0.default.clone()),
        }
    }

    /// The pod's node selector together with its namespace's.
    fn merged(&self, request: &Request<'_>, pod: &Value) -> Result<Labels, Status> {
        let mut merged = self.of_namespace(request)?;
        let own = pod.pointer("/spec/nodeSelector").and_then(Value::as_object);
        for (key, value) in own.into_iter().flatten() {
            let value = value.as_str().unwrap_or_default();
            if merged.get(key).is_some_and(|required| required != value) {
                return Err(request.forbidden(
                    pod,
                    "pod node label selector conflicts with its namespace node label selector",
                ));
            }
            merged.insert(key.clone(), value.to_owned());
        }
        Ok(merged)
    }

    fn check(&self, request: &Request<'_>, pod: &Value, selector: &Labels) -> Result<(), Status> {
        let allowed = self.0.allowed.get(request.namespace);
        let conflicts = allowed.is_some_and(|allowed| {
            !allowed.is_empty()
                && selector
                    .iter()
                    .any(|(key, value)| allowed.get(key) != Some(value))
        });
        if conflicts {
            return Err(request.forbidden(
                pod,
                "pod node label selector labels conflict with its namespace whitelist",
            ));
        }
        Ok(())
    }
}

fn applies(request: &Request<'_>) -> bool {
    request.operation == Operation::Create
        && request.is_resource("", "pods")
        && request.subresource.is_empty()
}

impl Plugin for PodNodeSelector {
    fn name(&self) -> &'static str {
        "PodNodeSelector"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !applies(request) {
            return Ok(());
        }
        let selector = self.merged(request, object)?;
        self.check(request, object, &selector)?;
        if let Some(spec) = object.get_mut("spec").and_then(Value::as_object_mut)
            && !selector.is_empty()
        {
            let selector = selector.into_iter().map(|(key, value)| (key, value.into()));
            spec.insert("nodeSelector".to_owned(), Value::Object(selector.collect()));
        }
        Ok(())
    }

    /// Of the labels, only those the pod has count here: what of the namespace's is gone
    /// again was taken away by a webhook or policy.
    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !applies(request) {
            return Ok(());
        }
        let mut selector = self.merged(request, object)?;
        let own = object.pointer("/spec/nodeSelector");
        selector.retain(|key, _| own.is_some_and(|own| own.get(key).is_some()));
        self.check(request, object, &selector)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::Step;
    use super::super::tests::{Fixture, NAMESPACES, PODS, pod};
    use super::*;

    struct Case {
        name: &'static str,
        default: &'static str,
        namespace: Option<&'static str>,
        allowed: &'static str,
        pod: &'static [(&'static str, &'static str)],
        merged: Option<Value>,
    }

    const EMPTY: Case = Case {
        name: "",
        default: "",
        namespace: None,
        allowed: "",
        pod: &[],
        merged: None,
    };

    fn plugin(default: &str, allowed: &str) -> PodNodeSelector {
        let selectors = json!({CLUSTER_DEFAULT: default, "team": allowed});
        let file = json!({"podNodeSelectorPluginConfig": selectors});
        PodNodeSelector::new(PodNodeSelectorConfiguration::from_value(file).unwrap())
    }

    #[tokio::test]
    async fn pods_are_bound_to_the_nodes_of_their_namespace() {
        let cases = [
            Case {
                name: "no node selectors",
                merged: Some(json!(null)),
                ..EMPTY
            },
            Case {
                name: "default node selector and no conflicts",
                default: "infra = false",
                merged: Some(json!({"infra": "false"})),
                ..EMPTY
            },
            Case {
                name: "namespace node selector with whitespace",
                namespace: Some(" infra = false "),
                merged: Some(json!({"infra": "false"})),
                ..EMPTY
            },
            Case {
                name: "default and namespace node selector",
                default: "infra = false",
                namespace: Some("infra=true"),
                merged: Some(json!({"infra": "true"})),
                ..EMPTY
            },
            Case {
                name: "empty namespace node selector",
                default: "infra = false",
                namespace: Some(""),
                merged: Some(json!(null)),
                ..EMPTY
            },
            Case {
                name: "namespace and pod node selector",
                default: "infra = false",
                namespace: Some("infra=true"),
                pod: &[("env", "test")],
                merged: Some(json!({"infra": "true", "env": "test"})),
                ..EMPTY
            },
            Case {
                name: "conflicting pod and namespace node selector, one label",
                default: "env = test",
                namespace: Some("infra=true"),
                pod: &[("infra", "false")],
                ..EMPTY
            },
            Case {
                name: "conflicting pod and namespace node selector, several labels",
                default: "env=dev",
                namespace: Some("infra=false, env = test"),
                pod: &[("env", "dev"), ("color", "blue")],
                ..EMPTY
            },
            Case {
                name: "merged node selectors are allowed",
                default: "env=dev",
                namespace: Some("infra=false, env = dev"),
                allowed: "env=dev, infra=false, color=blue",
                pod: &[("env", "dev"), ("color", "blue")],
                merged: Some(json!({"infra": "false", "env": "dev", "color": "blue"})),
            },
            Case {
                name: "merged node selectors are not allowed",
                default: "env=dev",
                namespace: Some("infra=false, env = dev"),
                allowed: "env=dev, infra=true, color=blue",
                pod: &[("env", "dev"), ("color", "blue")],
                ..EMPTY
            },
            Case {
                name: "the default node selector is not allowed",
                default: "env=dev",
                allowed: "env=prd",
                ..EMPTY
            },
        ];
        for case in cases {
            let f = Fixture::new(vec![Step::sync(plugin(case.default, case.allowed))]).await;
            let mut namespace = json!({"metadata": {"name": "team"}});
            if let Some(selector) = case.namespace {
                namespace["metadata"]["annotations"] = json!({ANNOTATION: selector});
            }
            f.create(&NAMESPACES, None, namespace).await.unwrap();
            let mut body = pod("p");
            for (key, value) in case.pod {
                body["spec"]["nodeSelector"][*key] = (*value).into();
            }
            let created = f.create(&PODS, Some("team"), body).await;
            match (created, case.merged) {
                (Ok(pod), Some(merged)) => {
                    assert_eq!(pod["spec"]["nodeSelector"], merged, "{}", case.name);
                }
                (Err(status), None) => assert_eq!(status.code, 403, "{}", case.name),
                (created, _) => panic!("{}: {created:?}", case.name),
            }
        }
    }

    #[test]
    fn a_configuration_holds_selectors() {
        for (selector, expected) in [
            ("infra", "team: invalid selector: [infra]"),
            ("a=b=c", "team: invalid selector: [a b c]"),
            ("a=b,", "team: invalid selector: []"),
            ("-a=b", "team: Invalid value: \"-a\""),
            ("a=-b", "team: Invalid value: \"-b\""),
        ] {
            let file = json!({"podNodeSelectorPluginConfig": {"team": selector}});
            let refused = PodNodeSelectorConfiguration::from_value(file).unwrap_err();
            assert!(refused.starts_with(expected), "{selector}: {refused}");
        }
        let unknown = json!({"podNodeSelectorPluginConfig": {}, "more": 1});
        assert!(PodNodeSelectorConfiguration::from_value(unknown).is_err());
    }
}
