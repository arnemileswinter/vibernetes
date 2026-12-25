//! Whether a node declares every feature the pod's spec depends on.

use super::{Plugin, Rejection};
use crate::model::{NodeInfo, Pod};
use crate::view::{Container, PodSpec, SecurityContext, Volume};

pub const REASON: &str = "node(s) didn't match Pod's required features";

type Needs = fn(&PodSpec) -> bool;

const FEATURES: [(&str, Needs); 9] = [
    ("CgroupNamespacesSupport", |spec| {
        running(spec).any(|c| c.host_cgroup_namespace.is_some())
    }),
    ("CgroupOptions", |spec| {
        contexts(spec).any(|c| {
            let options = c.cgroup_options.as_ref();
            options.is_some_and(|options| options.mount_mode.is_some())
        })
    }),
    ("NetworkIsolatedPods", |spec| {
        spec.pod_network.as_deref() == Some("Isolated")
    }),
    ("PerPodPIDLimit", |spec| {
        let resources = spec.resources.as_ref();
        resources.is_some_and(|resources| resources.limits.contains_key("pids"))
    }),
    ("PodCertificateMLDSA", |spec| {
        spec.volumes
            .iter()
            .flat_map(certificate_keys)
            .any(|key| matches!(key, "MLDSA44" | "MLDSA65" | "MLDSA87"))
    }),
    ("RestartAllContainersOnContainerExits", |spec| {
        running(spec)
            .flat_map(|c| &c.restart_policy_rules)
            .any(|rule| rule.action == "RestartAllContainers")
    }),
    ("SecurityProfileOCI", |spec| {
        spec.security_context
            .iter()
            .chain(contexts(spec))
            .filter_map(|context| context.seccomp_profile.as_ref())
            .any(|profile| profile.kind == "OCI")
    }),
    ("UserNamespacesHostNetworkSupport", |spec| {
        spec.host_network && spec.host_users == Some(false)
    }),
    ("VolumeBindMountOptions", |spec| {
        all(spec)
            .flat_map(|c| &c.volume_mounts)
            .any(|mount| !mount.bind_mount_options.is_empty())
    }),
];

fn running(spec: &PodSpec) -> impl Iterator<Item = &Container> {
    spec.containers.iter().chain(&spec.init_containers)
}

fn all(spec: &PodSpec) -> impl Iterator<Item = &Container> {
    running(spec).chain(&spec.ephemeral_containers)
}

fn contexts(spec: &PodSpec) -> impl Iterator<Item = &SecurityContext> {
    all(spec).filter_map(|c| c.security_context.as_ref())
}

fn certificate_keys(volume: &Volume) -> impl Iterator<Item = &str> {
    volume
        .projected
        .iter()
        .flat_map(|projected| &projected.sources)
        .filter_map(|source| source.pod_certificate.as_ref())
        .map(|certificate| certificate.key_type.as_str())
}

/// The features a node must have to run the pod.
pub(crate) fn required(spec: &PodSpec) -> Vec<&'static str> {
    FEATURES
        .iter()
        .filter(|(_, needs)| needs(spec))
        .map(|(name, _)| *name)
        .collect()
}

pub fn filter(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    let declares = |feature: &&str| node.declared_features.iter().any(|f| **f == **feature);
    if pod.required_features.iter().all(declares) {
        Ok(())
    } else {
        Err(Rejection::unresolvable(
            Plugin::NodeDeclaredFeatures,
            REASON,
        ))
    }
}
