//! Whether this node can hold a pod to the AppArmor profiles it asks for.

use std::path::Path;

use k8s_openapi::api::core::v1::{AppArmorProfile, Pod};

use super::security::selected_apparmor_profile;

/// Whether the kernel enforces AppArmor profiles. `root` is `/` outside tests.
pub(crate) fn is_enabled(root: &Path) -> bool {
    root.join("sys/kernel/security/apparmor").exists()
        && std::fs::read(root.join("sys/module/apparmor/parameters/enabled"))
            .is_ok_and(|enabled| enabled.first() == Some(&b'Y'))
}

/// The profiles of the pod's containers, and that of the pod itself.
fn profiles(pod: &Pod) -> Vec<&AppArmorProfile> {
    let Some(spec) = pod.spec.as_ref() else {
        return Vec::new();
    };
    let own = spec.security_context.iter();
    let ephemeral = spec.ephemeral_containers.iter().flatten();
    spec.init_containers
        .iter()
        .flatten()
        .chain(&spec.containers)
        .filter_map(|container| selected_apparmor_profile(pod, container))
        .chain(own.filter_map(|context| context.app_armor_profile.as_ref()))
        .chain(ephemeral.filter_map(|container| {
            let context = container.security_context.as_ref()?;
            context.app_armor_profile.as_ref()
        }))
        .collect()
}

/// Turns away a pod whose profiles would not be enforced. A pod that already runs is
/// left alone.
pub(crate) fn admit(pod: &Pod, enabled: bool) -> Result<(), String> {
    let phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
    if phase.is_some_and(|phase| !matches!(phase, "" | "Pending")) {
        return Ok(());
    }
    let profiles = profiles(pod);
    if profiles.iter().all(|p| p.type_ == "Unconfined") {
        return Ok(());
    }
    if !enabled {
        return Err("Cannot enforce AppArmor: AppArmor is not enabled on the host".to_owned());
    }
    let nameless = |profile: &&AppArmorProfile| {
        let name = profile.localhost_profile.as_deref().unwrap_or_default();
        profile.type_ == "Localhost" && name.trim().is_empty()
    };
    if profiles.iter().any(nameless) {
        return Err("Cannot enforce AppArmor: invalid empty AppArmor profile name".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn pod(spec: &Value, phase: Option<&str>) -> Pod {
        serde_json::from_value(json!({"spec": spec, "status": {"phase": phase}})).unwrap()
    }

    #[test]
    fn a_host_without_apparmor_takes_no_pod_with_a_profile() {
        let plain = json!({"containers": [{"name": "a"}]});
        assert_eq!(admit(&pod(&plain, None), false), Ok(()));
        let refused =
            Err("Cannot enforce AppArmor: AppArmor is not enabled on the host".to_owned());

        let context = |type_: &str| json!({"appArmorProfile": {"type": type_}});
        for (type_, expected) in [("Unconfined", Ok(())), ("RuntimeDefault", refused)] {
            let context = context(type_);
            for spec in [
                json!({"containers": [{"name": "a"}], "securityContext": context}),
                json!({"containers": [{"name": "a", "securityContext": context}]}),
                json!({"containers": [], "initContainers": [
                    {"name": "a", "securityContext": context}]}),
                json!({"containers": [], "ephemeralContainers": [
                    {"name": "a", "securityContext": context}]}),
            ] {
                assert_eq!(admit(&pod(&spec, None), false), expected, "{spec}");
                assert_eq!(admit(&pod(&spec, Some("Pending")), false), expected);
                assert_eq!(admit(&pod(&spec, Some("Running")), false), Ok(()));
                assert_eq!(admit(&pod(&spec, None), true), Ok(()));
            }
        }
    }

    #[test]
    fn a_host_with_apparmor_takes_profiles_that_have_a_name() {
        let localhost = |name: Option<&str>| {
            let profile = json!({"type": "Localhost", "localhostProfile": name});
            pod(
                &json!({"containers": [
                    {"name": "a", "securityContext": {"appArmorProfile": profile}}]}),
                None,
            )
        };
        for name in ["docker-default", "foo-container", "/usr/sbin/ntpd"] {
            assert_eq!(admit(&localhost(Some(name)), true), Ok(()), "{name}");
        }
        for name in [None, Some(""), Some(" ")] {
            assert!(admit(&localhost(name), true).is_err(), "{name:?}");
        }
    }

    #[test]
    fn apparmor_is_on_when_the_kernel_says_so() {
        let root = std::env::temp_dir().join(format!("v8s-apparmor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let parameters = root.join("sys/module/apparmor/parameters");
        std::fs::create_dir_all(&parameters).unwrap();
        std::fs::write(parameters.join("enabled"), "Y\n").unwrap();
        assert!(!is_enabled(&root));
        std::fs::create_dir_all(root.join("sys/kernel/security/apparmor")).unwrap();
        assert!(is_enabled(&root));
        std::fs::write(parameters.join("enabled"), "N\n").unwrap();
        assert!(!is_enabled(&root));
        std::fs::remove_dir_all(root).unwrap();
    }
}
