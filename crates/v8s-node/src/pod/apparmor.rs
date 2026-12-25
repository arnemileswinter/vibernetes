//! Whether this node can hold a pod to the AppArmor profiles it asks for.

use std::path::Path;

use k8s_openapi::api::core::v1::{AppArmorProfile, Pod};

use super::security::{APPARMOR_ANNOTATION_PREFIX, APPARMOR_UNCONFINED, selected_apparmor_profile};

/// Whether the kernel enforces AppArmor profiles. `root` is `/` outside tests.
pub(crate) fn is_enabled(root: &Path) -> bool {
    root.join("sys/kernel/security/apparmor").exists()
        && std::fs::read(root.join("sys/module/apparmor/parameters/enabled"))
            .is_ok_and(|enabled| enabled.first() == Some(&b'Y'))
}

/// The profiles of the pod's containers, and that of the pod itself.
fn profiles(pod: &Pod) -> Vec<AppArmorProfile> {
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
        .chain(own.filter_map(|context| context.app_armor_profile.clone()))
        .chain(ephemeral.filter_map(|container| {
            let context = container.security_context.as_ref()?;
            context.app_armor_profile.clone()
        }))
        .collect()
}

fn names_a_profile(pod: &Pod) -> bool {
    let mut annotations = pod.metadata.annotations.iter().flatten();
    annotations.any(|(key, value)| {
        key.starts_with(APPARMOR_ANNOTATION_PREFIX) && value != APPARMOR_UNCONFINED
    })
}

/// Turns away a pod whose profiles would not be enforced. A pod that already runs is
/// left alone.
pub(crate) fn admit(pod: &Pod, enabled: bool) -> Result<(), String> {
    let phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
    if phase.is_some_and(|phase| !matches!(phase, "" | "Pending")) {
        return Ok(());
    }
    let profiles = profiles(pod);
    if !names_a_profile(pod) && profiles.iter().all(|p| p.type_ == "Unconfined") {
        return Ok(());
    }
    if !enabled {
        return Err("Cannot enforce AppArmor: AppArmor is not enabled on the host".to_owned());
    }
    let nameless = |profile: &AppArmorProfile| {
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

    fn annotated(profile: &str) -> Pod {
        let key = format!("{APPARMOR_ANNOTATION_PREFIX}test");
        let annotations = if profile.is_empty() {
            json!({"foo": "bar"})
        } else {
            json!({key: profile})
        };
        serde_json::from_value(json!({
            "metadata": {"annotations": annotations},
            "spec": {"containers": [{"name": "test"}]},
        }))
        .unwrap()
    }

    fn pod(spec: &Value, phase: Option<&str>) -> Pod {
        serde_json::from_value(json!({"spec": spec, "status": {"phase": phase}})).unwrap()
    }

    #[test]
    fn a_host_without_apparmor_takes_no_pod_with_a_profile() {
        assert_eq!(admit(&annotated(""), false), Ok(()));
        assert_eq!(admit(&annotated("unconfined"), false), Ok(()));
        let refused =
            Err("Cannot enforce AppArmor: AppArmor is not enabled on the host".to_owned());
        assert_eq!(admit(&annotated("runtime/default"), false), refused);
        assert_eq!(
            admit(&annotated("localhost/docker-default"), false),
            refused
        );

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
        for profile in [
            "",
            "runtime/default",
            "localhost/docker-default",
            "localhost/foo-container",
            "localhost//usr/sbin/ntpd",
        ] {
            assert_eq!(admit(&annotated(profile), true), Ok(()), "{profile}");
        }
        for profile in ["localhost/", "localhost/ "] {
            assert!(admit(&annotated(profile), true).is_err(), "{profile}");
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
