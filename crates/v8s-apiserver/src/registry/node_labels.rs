//! Warnings about selectors for node labels that nodes no longer carry: such a selector is
//! valid, and leaves the pod waiting for a node that never comes.

use v8s_api::ident::GroupResource;
use v8s_api::status::field::Path;
use v8s_api::value::Value;

/// Labels no node agent sets, and what it sets instead.
const REPLACED: [(&str, &str); 6] = [
    ("beta.kubernetes.io/arch", "kubernetes.io/arch"),
    ("beta.kubernetes.io/os", "kubernetes.io/os"),
    (
        "beta.kubernetes.io/instance-type",
        "node.kubernetes.io/instance-type",
    ),
    (
        "failure-domain.beta.kubernetes.io/region",
        "topology.kubernetes.io/region",
    ),
    (
        "failure-domain.beta.kubernetes.io/zone",
        "topology.kubernetes.io/zone",
    ),
    (
        "node-role.kubernetes.io/master",
        "node-role.kubernetes.io/control-plane",
    ),
];

/// Where a resource holds the spec of a pod.
const POD_SPECS: [(&str, &str, &str); 9] = [
    ("", "pods", "spec"),
    ("", "podtemplates", "template.spec"),
    ("", "replicationcontrollers", "spec.template.spec"),
    ("apps", "daemonsets", "spec.template.spec"),
    ("apps", "deployments", "spec.template.spec"),
    ("apps", "replicasets", "spec.template.spec"),
    ("apps", "statefulsets", "spec.template.spec"),
    ("batch", "jobs", "spec.template.spec"),
    ("batch", "cronjobs", "spec.jobTemplate.spec.template.spec"),
];

const REQUIRED: &str = "requiredDuringSchedulingIgnoredDuringExecution";
const PREFERRED: &str = "preferredDuringSchedulingIgnoredDuringExecution";

/// What to tell the writer of a valid object of `resource`. `old` is `None` for a create;
/// what an update leaves as it is was told before.
pub(super) fn warnings(
    resource: &GroupResource,
    object: &Value,
    old: Option<&Value>,
) -> Vec<String> {
    let place = POD_SPECS.iter().find(|(group, name, _)| {
        *group == resource.group.as_str() && *name == resource.resource.as_str()
    });
    let Some((_, _, path)) = place else {
        return Vec::new();
    };
    let Some(spec) = at(object, path) else {
        return Vec::new();
    };
    if old.and_then(|old| at(old, path)) == Some(spec) {
        return Vec::new();
    }
    let mut found = Vec::new();
    in_pod_spec(spec, &Path::new(path), &mut found);
    found
}

fn at<'a>(object: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .try_fold(object, |value, field| value.get(field))
}

fn in_pod_spec(spec: &Value, path: &Path, found: &mut Vec<String>) {
    if let Some(selector) = spec["nodeSelector"].as_object() {
        for label in selector.keys() {
            note(label, &path.child("nodeSelector").key(label), found);
        }
    }
    topology_keys(
        &spec["topologySpreadConstraints"],
        &path.child("topologySpreadConstraints"),
        found,
    );

    let affinity = &spec["affinity"];
    let path = path.child("affinity");
    let (nodes, at) = (&affinity["nodeAffinity"], path.child("nodeAffinity"));
    let terms = &nodes[REQUIRED]["nodeSelectorTerms"];
    let terms_at = at.child(REQUIRED).child("nodeSelectorTerms");
    for (i, term) in items(terms) {
        expressions(term, &terms_at.index(i), found);
    }
    for (i, term) in items(&nodes[PREFERRED]) {
        let at = at.child(PREFERRED).index(i).child("preference");
        expressions(&term["preference"], &at, found);
    }
    for kind in ["podAffinity", "podAntiAffinity"] {
        let (pods, at) = (&affinity[kind], path.child(kind));
        topology_keys(&pods[REQUIRED], &at.child(REQUIRED), found);
        for (i, term) in items(&pods[PREFERRED]) {
            let at = at.child(PREFERRED).index(i).child("podAffinityTerm");
            topology_key(&term["podAffinityTerm"], &at, found);
        }
    }
}

fn items(list: &Value) -> impl Iterator<Item = (usize, &Value)> {
    list.as_array().into_iter().flatten().enumerate()
}

fn expressions(term: &Value, path: &Path, found: &mut Vec<String>) {
    for (i, expression) in items(&term["matchExpressions"]) {
        if let Some(label) = expression["key"].as_str() {
            let at = path.child("matchExpressions").index(i).child("key");
            note(label, &at, found);
        }
    }
}

fn topology_keys(list: &Value, path: &Path, found: &mut Vec<String>) {
    for (i, item) in items(list) {
        topology_key(item, &path.index(i), found);
    }
}

fn topology_key(item: &Value, path: &Path, found: &mut Vec<String>) {
    if let Some(label) = item["topologyKey"].as_str() {
        note(label, &path.child("topologyKey"), found);
    }
}

fn note(label: &str, path: &Path, found: &mut Vec<String>) {
    if let Some((_, instead)) = REPLACED.iter().find(|(old, _)| *old == label) {
        found.push(format!("{path}: nodes do not carry {label}; use {instead}"));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn told(group: &str, resource: &str, object: &Value, old: Option<&Value>) -> Vec<String> {
        warnings(&GroupResource::new(group, resource), object, old)
    }

    #[test]
    fn every_place_of_a_pod_that_names_a_node_label_is_read() {
        let zone = "failure-domain.beta.kubernetes.io/zone";
        let term = json!({"matchExpressions": [{"key": zone, "operator": "Exists"}]});
        let pod = json!({"spec": {
            "nodeSelector": {"beta.kubernetes.io/os": "linux", "kubernetes.io/arch": "arm64"},
            "topologySpreadConstraints": [{"topologyKey": zone}],
            "affinity": {
                "nodeAffinity": {
                    REQUIRED: {"nodeSelectorTerms": [term]},
                    PREFERRED: [{"weight": 1, "preference": term}],
                },
                "podAffinity": {REQUIRED: [{"topologyKey": zone}]},
                "podAntiAffinity": {PREFERRED: [{"podAffinityTerm": {"topologyKey": zone}}]},
            },
        }});
        let use_zone = format!("nodes do not carry {zone}; use topology.kubernetes.io/zone");
        assert_eq!(
            told("", "pods", &pod, None),
            [
                "spec.nodeSelector[beta.kubernetes.io/os]: nodes do not carry \
                 beta.kubernetes.io/os; use kubernetes.io/os"
                    .to_owned(),
                format!("spec.topologySpreadConstraints[0].topologyKey: {use_zone}"),
                format!(
                    "spec.affinity.nodeAffinity.{REQUIRED}.nodeSelectorTerms[0]\
                     .matchExpressions[0].key: {use_zone}"
                ),
                format!(
                    "spec.affinity.nodeAffinity.{PREFERRED}[0].preference\
                     .matchExpressions[0].key: {use_zone}"
                ),
                format!("spec.affinity.podAffinity.{REQUIRED}[0].topologyKey: {use_zone}"),
                format!(
                    "spec.affinity.podAntiAffinity.{PREFERRED}[0].podAffinityTerm\
                     .topologyKey: {use_zone}"
                ),
            ]
        );
    }

    #[test]
    fn a_template_is_told_about_when_it_changes() {
        let job = |arch: &str| {
            json!({"spec": {"jobTemplate": {"spec": {"template": {"spec": {
                "nodeSelector": {"beta.kubernetes.io/arch": arch},
            }}}}}})
        };
        let created = told("batch", "cronjobs", &job("arm64"), None);
        assert_eq!(created.len(), 1);
        assert!(
            created[0].starts_with("spec.jobTemplate.spec.template.spec.nodeSelector["),
            "{created:?}"
        );
        let old = job("arm64");
        assert!(told("batch", "cronjobs", &job("arm64"), Some(&old)).is_empty());
        assert_eq!(
            told("batch", "cronjobs", &job("amd64"), Some(&old)).len(),
            1
        );
        assert!(told("example.com", "cronjobs", &job("arm64"), None).is_empty());
    }
}
