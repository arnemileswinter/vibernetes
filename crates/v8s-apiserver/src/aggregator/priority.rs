//! The order of groups and versions in discovery.

use std::cmp::Ordering;

use super::apiservice::ApiService;

/// `groupPriorityMinimum` and `versionPriority` of a custom resource group-version.
pub const CUSTOM: (i64, i64) = (1000, 100);

/// `groupPriorityMinimum` and `versionPriority` of a built-in group-version, as upstream
/// registers them.
#[must_use]
pub fn builtin(group: &str, version: &str) -> Option<(i64, i64)> {
    Some(match (group, version) {
        ("", "v1") => (18000, 1),
        ("admissionregistration.k8s.io", "v1") => (16700, 15),
        ("admissionregistration.k8s.io", "v1alpha1") => (16700, 9),
        ("admissionregistration.k8s.io", "v1beta1") => (16700, 12),
        ("apiextensions.k8s.io", "v1") => (16700, 15),
        ("apps", "v1") => (17800, 15),
        ("authentication.k8s.io", "v1") => (17700, 15),
        ("authentication.k8s.io", "v1alpha1") => (17700, 1),
        ("authentication.k8s.io", "v1beta1") => (17700, 9),
        ("authorization.k8s.io", "v1") => (17600, 15),
        ("autoscaling", "v1") => (17500, 15),
        ("autoscaling", "v2") => (17500, 30),
        ("autoscaling", "v2beta1") => (17500, 9),
        ("autoscaling", "v2beta2") => (17500, 1),
        ("batch", "v1") => (17400, 15),
        ("batch", "v1beta1") => (17400, 9),
        ("batch", "v2alpha1") => (17400, 9),
        ("certificates.k8s.io", "v1") => (17300, 15),
        ("certificates.k8s.io", "v1alpha1") => (17300, 1),
        ("certificates.k8s.io", "v1beta1") => (17300, 9),
        ("coordination.k8s.io", "v1") => (16500, 15),
        ("coordination.k8s.io", "v1alpha2") => (16500, 12),
        ("coordination.k8s.io", "v1beta1") => (16500, 13),
        ("discovery.k8s.io", "v1") => (16200, 15),
        ("discovery.k8s.io", "v1beta1") => (16200, 12),
        ("events.k8s.io", "v1") => (17750, 15),
        ("events.k8s.io", "v1beta1") => (17750, 5),
        ("flowcontrol.apiserver.k8s.io", "v1") => (16100, 21),
        ("flowcontrol.apiserver.k8s.io", "v1alpha1") => (16100, 9),
        ("flowcontrol.apiserver.k8s.io", "v1beta1") => (16100, 12),
        ("flowcontrol.apiserver.k8s.io", "v1beta2") => (16100, 15),
        ("flowcontrol.apiserver.k8s.io", "v1beta3") => (16100, 18),
        ("internal.apiserver.k8s.io", "v1alpha1") => (16000, 9),
        ("lifecycle.k8s.io", "v1alpha1") => (15700, 1),
        ("networking.k8s.io", "v1") => (17200, 15),
        ("networking.k8s.io", "v1beta1") => (17200, 9),
        ("node.k8s.io", "v1") => (16300, 15),
        ("node.k8s.io", "v1alpha1") => (16300, 1),
        ("node.k8s.io", "v1beta1") => (16300, 9),
        ("policy", "v1") => (17100, 15),
        ("policy", "v1beta1") => (17100, 9),
        ("rbac.authorization.k8s.io", "v1") => (17000, 15),
        ("resource.k8s.io", "v1") => (16200, 21),
        ("resource.k8s.io", "v1alpha3") => (16200, 1),
        ("resource.k8s.io", "v1beta1") => (16200, 9),
        ("resource.k8s.io", "v1beta2") => (16200, 15),
        ("scheduling.k8s.io", "v1") => (16600, 15),
        ("scheduling.k8s.io", "v1alpha3") => (16600, 3),
        ("scheduling.k8s.io", "v1beta1") => (16600, 9),
        ("storage.k8s.io", "v1") => (16800, 15),
        ("storage.k8s.io", "v1alpha1") => (16800, 1),
        ("storage.k8s.io", "v1beta1") => (16800, 9),
        ("storagemigration.k8s.io", "v1") => (15800, 15),
        ("storagemigration.k8s.io", "v1beta1") => (15800, 9),
        _ => return None,
    })
}

fn parse(version: &str) -> Option<(u64, u8, u64)> {
    let rest = version.strip_prefix('v')?;
    let digits = |s: &str| (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then_some(());
    let (major, stage, minor) = if let Some((major, minor)) = rest.split_once("alpha") {
        (major, 0, minor)
    } else if let Some((major, minor)) = rest.split_once("beta") {
        (major, 1, minor)
    } else {
        (rest, 2, "0")
    };
    digits(major)?;
    digits(minor)?;
    Some((major.parse().ok()?, stage, minor.parse().ok()?))
}

/// Orders versions as Kubernetes does: `Greater` is the more mature, then the higher one.
/// Names that are not Kubernetes versions come last, in reverse lexical order.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (parse(a), parse(b)) {
        (None, None) => b.cmp(a),
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some((a_major, a_stage, a_minor)), Some((b_major, b_stage, b_minor))) => a_stage
            .cmp(&b_stage)
            .then(a_major.cmp(&b_major))
            .then(a_minor.cmp(&b_minor)),
    }
}

/// APIServices by group and, within a group, by version: groups in the order of their
/// highest-priority APIService (ties by name), versions by priority and then maturity.
#[must_use]
pub fn sorted_by_group_and_version(mut services: Vec<&ApiService>) -> Vec<Vec<&ApiService>> {
    services.sort_by(|a, b| {
        b.spec
            .group_priority_minimum
            .cmp(&a.spec.group_priority_minimum)
            .then_with(|| a.metadata.name.cmp(&b.metadata.name))
    });
    let mut groups: Vec<Vec<&ApiService>> = Vec::new();
    for service in services {
        match groups
            .iter_mut()
            .find(|group| group[0].spec.group == service.spec.group)
        {
            Some(group) => group.push(service),
            None => groups.push(vec![service]),
        }
    }
    for group in &mut groups {
        group.sort_by(|a, b| {
            b.spec
                .version_priority
                .cmp(&a.spec.version_priority)
                .then_with(|| compare_versions(&b.spec.version, &a.spec.version))
        });
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregator::apiservice::{Metadata, Spec};

    #[test]
    fn versions_order_by_maturity_then_number() {
        let mut versions = vec![
            "v1",
            "v10",
            "v2",
            "v2beta1",
            "v1beta2",
            "v1alpha1",
            "v11alpha2",
            "foo1",
            "foo10",
        ];
        versions.sort_by(|a, b| compare_versions(b, a));
        assert_eq!(
            versions,
            [
                "v10",
                "v2",
                "v1",
                "v2beta1",
                "v1beta2",
                "v11alpha2",
                "v1alpha1",
                "foo1",
                "foo10"
            ]
        );
    }

    #[test]
    fn groups_follow_their_highest_priority_and_versions_their_own() {
        let service = |group: &str, version: &str, group_priority, version_priority| ApiService {
            metadata: Metadata {
                name: format!("{version}.{group}"),
                ..Metadata::default()
            },
            spec: Spec {
                group: group.to_owned(),
                version: version.to_owned(),
                group_priority_minimum: group_priority,
                version_priority,
                ..Spec::default()
            },
            ..ApiService::default()
        };
        let services = [
            service("bar", "v1", 1000, 100),
            service("foo", "v1beta1", 1000, 100),
            service("foo", "v1", 1000, 100),
            service("apps", "v1", 17800, 15),
            service("autoscaling", "v1", 17500, 15),
            service("autoscaling", "v2", 17500, 30),
        ];
        let sorted = sorted_by_group_and_version(services.iter().collect());
        let names: Vec<Vec<&str>> = sorted
            .iter()
            .map(|g| g.iter().map(|s| s.metadata.name.as_str()).collect())
            .collect();
        assert_eq!(
            names,
            [
                vec!["v1.apps"],
                vec!["v2.autoscaling", "v1.autoscaling"],
                vec!["v1.bar"],
                vec!["v1.foo", "v1beta1.foo"],
            ]
        );
    }

    #[test]
    fn builtin_priorities_are_upstream_values() {
        assert_eq!(builtin("", "v1"), Some((18000, 1)));
        assert_eq!(builtin("apps", "v1"), Some((17800, 15)));
        assert_eq!(builtin("autoscaling", "v2"), Some((17500, 30)));
        assert_eq!(builtin("stable.example.com", "v1"), None);
    }
}
