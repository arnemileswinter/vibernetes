use serde::{Deserialize, Serialize};
use serde_json::json;
use v8s_api::status::Status;
use v8s_api::status::field::Path;
use v8s_api::value::Value;

use super::plugin_configuration::decode;
use super::tolerations::MAX_MERGED;
use super::{Operation, Outcome, Plugin, Request, tolerations};
use crate::registry::strategy::{PodOptions, pod_qos, validate_tolerations};

const DEFAULTS: &str = "scheduler.alpha.kubernetes.io/defaultTolerations";
const ALLOWED: &str = "scheduler.alpha.kubernetes.io/tolerationsWhitelist";

/// The tolerations of namespaces that do not say their own: those every pod is given,
/// and those a pod may have; any, if there are none.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodTolerationRestrictionConfiguration {
    #[serde(default)]
    default: Vec<Value>,
    #[serde(default, rename = "whitelist")]
    allowed: Vec<Value>,
}

/// A toleration as an annotation spells it.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Toleration {
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operator: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effect: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    toleration_seconds: Option<i64>,
}

fn typed(toleration: Value) -> Result<Value, serde_json::Error> {
    serde_json::to_value(serde_json::from_value::<Toleration>(toleration)?)
}

impl PodTolerationRestrictionConfiguration {
    /// # Errors
    /// When the value is of another kind or holds something that is no toleration.
    pub(super) fn from_value(value: Value) -> Result<Self, String> {
        let kind = (
            "podtolerationrestriction.admission.k8s.io/v1alpha1",
            "Configuration",
        );
        let configuration: Self = decode(value, kind)?;
        let path = Path::new("podtolerationrestriction");
        let lists = [
            ("default", &configuration.default),
            ("whitelist", &configuration.allowed),
        ];
        for (name, list) in lists {
            let path = path.child(name);
            for (i, toleration) in list.iter().enumerate() {
                let read = typed(toleration.clone());
                let read = read.map_err(|e| format!("{}: {e}", path.index(i)))?;
                if read != *toleration {
                    return Err(format!("{}: unknown field", path.index(i)));
                }
            }
            let errors = validate_tolerations(list, &path, &PodOptions::default());
            if let Some(errors) = errors.aggregate() {
                return Err(format!("invalid config: {errors}"));
            }
        }
        Ok(configuration)
    }
}

/// The tolerations in an annotation of the namespace, `None` if it has no such
/// annotation.
fn annotated(namespace: &Value, annotation: &str) -> Result<Option<Vec<Value>>, Status> {
    let text = namespace
        .pointer("/metadata/annotations")
        .and_then(|annotations| annotations.get(annotation))
        .and_then(Value::as_str);
    let list = match text {
        None => return Ok(None),
        Some("") => Vec::new(),
        Some(text) => serde_json::from_str::<Option<Vec<Value>>>(text)
            .map_err(|e| Status::unclassified(e.to_string()))?
            .unwrap_or_default(),
    };
    list.into_iter()
        .map(typed)
        .collect::<Result<_, _>>()
        .map(Some)
        .map_err(|e| Status::unclassified(e.to_string()))
}

fn tolerations_of(pod: &Value) -> &[Value] {
    pod.pointer("/spec/tolerations")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Gives pods the tolerations of their namespace and refuses those it does not allow.
pub struct PodTolerationRestriction(PodTolerationRestrictionConfiguration);

impl PodTolerationRestriction {
    #[must_use]
    pub fn new(configuration: PodTolerationRestrictionConfiguration) -> Self {
        Self(configuration)
    }

    fn check(&self, namespace: &Value, pod: &Value) -> Result<(), Status> {
        let tolerations = tolerations_of(pod);
        if tolerations.is_empty() {
            return Ok(());
        }
        let own = annotated(namespace, ALLOWED)?;
        let (allowed, scope) = match &own {
            Some(own) => (own, "namespace"),
            None => (&self.0.allowed, "cluster"),
        };
        if tolerations::are_allowed(tolerations, allowed) {
            Ok(())
        } else {
            Err(Status::unclassified(format!(
                "pod tolerations (possibly merged with namespace default tolerations) conflict \
                 with its {scope} whitelist"
            )))
        }
    }
}

impl Plugin for PodTolerationRestriction {
    fn name(&self) -> &'static str {
        "PodTolerationRestriction"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.sets_pod_spec() {
            return Ok(());
        }
        let namespace = request.own_namespace()?;
        let mut added = Vec::new();
        if request.operation == Operation::Create {
            added = annotated(&namespace, DEFAULTS)?.unwrap_or_else(|| self.0.default.clone());
        }
        if pod_qos(object) != "BestEffort" {
            added.push(json!({
                "key": "node.kubernetes.io/memory-pressure",
                "operator": "Exists",
                "effect": "NoSchedule",
            }));
        }
        if !added.is_empty() {
            let own = tolerations_of(object);
            if own.len() + added.len() > MAX_MERGED {
                return Err(request.forbidden(
                    object,
                    format_args!("more than {MAX_MERGED} tolerations cannot be merged"),
                ));
            }
            let merged = tolerations::merge(own, &added);
            if let Some(spec) = object.get_mut("spec").and_then(Value::as_object_mut) {
                spec.insert("tolerations".to_owned(), Value::Array(merged));
            }
        }
        self.check(&namespace, object)
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.sets_pod_spec() {
            return Ok(());
        }
        self.check(&request.own_namespace()?, object)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Step;
    use super::super::tests::{Fixture, NAMESPACES, PODS, pod};
    use super::*;

    const KIND: (&str, &str) = (
        "podtolerationrestriction.admission.k8s.io/v1alpha1",
        "Configuration",
    );

    fn configuration(
        default: &Value,
        whitelist: &Value,
    ) -> Result<PodTolerationRestrictionConfiguration, String> {
        PodTolerationRestrictionConfiguration::from_value(json!({
            "apiVersion": KIND.0,
            "kind": KIND.1,
            "default": default,
            "whitelist": whitelist,
        }))
    }

    /// Tolerations of the key `testKey` with the given values.
    fn valued(values: &[&str]) -> Value {
        values
            .iter()
            .map(|value| {
                json!({
                    "key": "testKey",
                    "operator": "Equal",
                    "value": value,
                    "effect": "NoSchedule",
                })
            })
            .collect()
    }

    struct Case {
        name: &'static str,
        cpu: Option<(&'static str, &'static str)>,
        cluster_default: &'static [&'static str],
        cluster_allowed: &'static [&'static str],
        default: Option<&'static [&'static str]>,
        allowed: Option<&'static [&'static str]>,
        pod: &'static [&'static str],
        merged: Option<&'static [&'static str]>,
    }

    const BEST_EFFORT: Case = Case {
        name: "",
        cpu: None,
        cluster_default: &[],
        cluster_allowed: &[],
        default: None,
        allowed: None,
        pod: &[],
        merged: None,
    };

    const CASES: [Case; 13] = [
        Case {
            name: "cluster default for a namespace that says nothing",
            cluster_default: &["a"],
            merged: Some(&["a"]),
            ..BEST_EFFORT
        },
        Case {
            name: "cluster default and the pod's own",
            cluster_default: &["a"],
            default: Some(&[]),
            pod: &["a"],
            merged: Some(&["a"]),
            ..BEST_EFFORT
        },
        Case {
            name: "namespace default and the pod's own",
            default: Some(&["a"]),
            pod: &["a"],
            merged: Some(&["a"]),
            ..BEST_EFFORT
        },
        Case {
            name: "namespace default",
            default: Some(&["a"]),
            merged: Some(&["a"]),
            ..BEST_EFFORT
        },
        Case {
            name: "one key with two values",
            default: Some(&["a"]),
            pod: &["b"],
            merged: Some(&["b", "a"]),
            ..BEST_EFFORT
        },
        Case {
            name: "an empty namespace default overrides the cluster's, with pod tolerations",
            cluster_default: &["c"],
            default: Some(&[]),
            pod: &["b"],
            merged: Some(&["b"]),
            ..BEST_EFFORT
        },
        Case {
            name: "merged tolerations are allowed",
            default: Some(&["a"]),
            allowed: Some(&["a"]),
            merged: Some(&["a"]),
            ..BEST_EFFORT
        },
        Case {
            name: "an empty namespace default overrides the cluster's",
            cluster_default: &["a"],
            default: Some(&[]),
            merged: Some(&[]),
            ..BEST_EFFORT
        },
        Case {
            name: "an empty namespace whitelist overrides the cluster's",
            cluster_allowed: &["b"],
            allowed: Some(&[]),
            pod: &["a"],
            merged: Some(&["a"]),
            ..BEST_EFFORT
        },
        Case {
            name: "merged tolerations are not allowed",
            default: Some(&["a"]),
            allowed: Some(&["b"]),
            ..BEST_EFFORT
        },
        Case {
            name: "burstable pods tolerate memory pressure",
            cpu: Some(("500m", "1")),
            default: Some(&["a"]),
            allowed: Some(&[]),
            merged: Some(&["a"]),
            ..BEST_EFFORT
        },
        Case {
            name: "one key twice in the pod",
            default: Some(&[]),
            allowed: Some(&[]),
            pod: &["a", "b"],
            merged: Some(&["a", "b"]),
            ..BEST_EFFORT
        },
        Case {
            name: "guaranteed pods tolerate memory pressure",
            cpu: Some(("1", "1")),
            default: Some(&["a"]),
            allowed: Some(&[]),
            merged: Some(&["a"]),
            ..BEST_EFFORT
        },
    ];

    #[tokio::test]
    async fn pods_have_the_tolerations_of_their_namespace() {
        for case in CASES {
            let cluster =
                configuration(&valued(case.cluster_default), &valued(case.cluster_allowed));
            let plugin = PodTolerationRestriction::new(cluster.unwrap());
            let f = Fixture::new(vec![Step::sync(plugin)]).await;
            let mut namespace = json!({"metadata": {"name": "team", "annotations": {}}});
            for (annotation, values) in [(DEFAULTS, case.default), (ALLOWED, case.allowed)] {
                if let Some(values) = values {
                    namespace["metadata"]["annotations"][annotation] =
                        valued(values).to_string().into();
                }
            }
            f.create(&NAMESPACES, None, namespace).await.unwrap();
            let mut body = pod("p");
            body["spec"]["tolerations"] = valued(case.pod);
            if let Some((request, limit)) = case.cpu {
                body["spec"]["containers"][0]["resources"] =
                    json!({"requests": {"cpu": request}, "limits": {"cpu": limit}});
            }
            let created = f.create(&PODS, Some("team"), body).await;
            let Some(merged) = case.merged else {
                assert_eq!(created.unwrap_err().code, 500, "{}", case.name);
                continue;
            };
            let mut expected = valued(merged).as_array().unwrap().clone();
            if case.cpu.is_some() {
                expected.push(json!({
                    "key": "node.kubernetes.io/memory-pressure",
                    "operator": "Exists",
                    "effect": "NoSchedule",
                }));
            }
            assert_eq!(tolerations_of(&created.unwrap()), expected, "{}", case.name);
        }
    }

    #[test]
    fn a_configuration_holds_tolerations() {
        let none = json!([]);
        assert!(configuration(&none, &none).is_ok());
        for (toleration, expected) in [
            (
                json!({"operator": "Equal"}),
                "podtolerationrestriction.default[0].operator",
            ),
            (
                json!({"key": "a", "operator": "Exists", "effekt": "NoSchedule"}),
                "podtolerationrestriction.default[0]: unknown field",
            ),
            (json!({"key": 1}), "podtolerationrestriction.default[0]"),
        ] {
            let refused = configuration(&json!([toleration]), &none).unwrap_err();
            assert!(refused.contains(expected), "{refused}");
        }
    }
}
