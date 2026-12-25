//! `PodSecurityConfiguration`: the levels of namespaces without labels, and exemptions.

use std::collections::BTreeSet;

use serde::Deserialize;
use v8s_api::meta::validation::{is_dns1123_label, is_dns1123_subdomain};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::PodSecurityConfiguration;
use super::api::{AUDIT, ENFORCE, Level, LevelVersion, Policy, Version, WARN};
use crate::admission::plugin_configuration::decode;

const KIND: &str = "PodSecurityConfiguration";
const KINDS: [(&str, &str); 3] = [
    ("pod-security.admission.config.k8s.io/v1", KIND),
    ("pod-security.admission.config.k8s.io/v1beta1", KIND),
    ("pod-security.admission.config.k8s.io/v1alpha1", KIND),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    defaults: Defaults,
    #[serde(default)]
    exemptions: Exemptions,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
struct Defaults {
    enforce: String,
    enforce_version: String,
    audit: String,
    audit_version: String,
    warn: String,
    warn_version: String,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Exemptions {
    usernames: Vec<String>,
    namespaces: Vec<String>,
    runtime_classes: Vec<String>,
}

fn level_version(mode: &str, level: &str, version: &str, errors: &mut ErrorList) -> LevelVersion {
    let defaults = Path::new("defaults");
    let mut selected = LevelVersion::default();
    if !level.is_empty() {
        match Level::parse(level) {
            Ok(level) => selected.level = level,
            Err(detail) => errors.push(Error::invalid(&defaults.child(mode), level, detail)),
        }
    }
    if !version.is_empty() {
        match Version::parse(version) {
            Ok(version) => selected.version = version,
            Err(detail) => {
                let field = defaults.child(&format!("{mode}-version"));
                errors.push(Error::invalid(&field, version, detail));
            }
        }
    }
    selected
}

/// Reports each of `names` that is not valid by `check` or repeats an earlier one.
fn check_names(
    field: &str,
    names: &[String],
    check: impl Fn(&str) -> Vec<String>,
    errors: &mut ErrorList,
) {
    let field = Path::new("exemptions").child(field);
    let mut seen = BTreeSet::new();
    for (index, name) in names.iter().enumerate() {
        let problems = check(name);
        if !problems.is_empty() {
            errors.push(Error::invalid(
                &field.index(index),
                name.as_str(),
                problems.join(", "),
            ));
        } else if !seen.insert(name) {
            errors.push(Error::duplicate(&field.index(index), name.as_str()));
        }
    }
}

impl PodSecurityConfiguration {
    /// # Errors
    /// When the document is no `PodSecurityConfiguration` or names what does not exist.
    pub(in crate::admission) fn from_value(value: Value) -> Result<Self, String> {
        let File {
            defaults,
            exemptions,
        } = decode(value, &KINDS)?;
        let mut errors = ErrorList::new();
        let mut mode =
            |mode, level: &str, version: &str| level_version(mode, level, version, &mut errors);
        let policy = Policy {
            enforce: mode(ENFORCE, &defaults.enforce, &defaults.enforce_version),
            warn: mode(WARN, &defaults.warn, &defaults.warn_version),
            audit: mode(AUDIT, &defaults.audit, &defaults.audit_version),
        };
        check_names(
            "namespaces",
            &exemptions.namespaces,
            is_dns1123_label,
            &mut errors,
        );
        check_names(
            "runtimeClasses",
            &exemptions.runtime_classes,
            is_dns1123_subdomain,
            &mut errors,
        );
        let username = |name: &str| match name {
            "" => vec!["username must not be empty".to_owned()],
            _ => Vec::new(),
        };
        check_names("usernames", &exemptions.usernames, username, &mut errors);
        match errors.aggregate() {
            Some(errors) => Err(errors),
            None => Ok(Self {
                defaults: policy,
                exempt_usernames: exemptions.usernames,
                exempt_runtime_classes: exemptions.runtime_classes,
                exempt_namespaces: exemptions.namespaces,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(mut body: Value) -> Result<PodSecurityConfiguration, String> {
        body["apiVersion"] = "pod-security.admission.config.k8s.io/v1".into();
        body["kind"] = KIND.into();
        PodSecurityConfiguration::from_value(body)
    }

    #[test]
    fn what_is_not_given_is_privileged_latest_and_exempts_nobody() {
        for (version, kind) in KINDS {
            let bare = json!({"apiVersion": version, "kind": kind});
            assert_eq!(
                PodSecurityConfiguration::from_value(bare),
                Ok(PodSecurityConfiguration::default())
            );
        }
        let read = read(json!({"defaults": {"enforce": "baseline", "warn-version": "v1.30"}}));
        let defaults = read.unwrap().defaults;
        assert_eq!(defaults.enforce.to_string(), "baseline:latest");
        assert_eq!(defaults.audit.to_string(), "privileged:latest");
        assert_eq!(defaults.warn.to_string(), "privileged:v1.30");
    }

    #[test]
    fn a_full_configuration() {
        let read = read(json!({
            "defaults": {
                "enforce": "restricted", "enforce-version": "latest",
                "audit": "restricted", "audit-version": "v1.38",
                "warn": "baseline", "warn-version": "latest",
            },
            "exemptions": {
                "usernames": ["system:serviceaccount:a:b"],
                "namespaces": ["kube-system"],
                "runtimeClasses": ["kata.example"],
            },
        }))
        .unwrap();
        assert_eq!(read.defaults.enforce.to_string(), "restricted:latest");
        assert_eq!(read.defaults.audit.to_string(), "restricted:v1.38");
        assert_eq!(read.defaults.warn.to_string(), "baseline:latest");
        assert_eq!(read.exempt_usernames, ["system:serviceaccount:a:b"]);
        assert_eq!(read.exempt_namespaces, ["kube-system"]);
        assert_eq!(read.exempt_runtime_classes, ["kata.example"]);
    }

    #[test]
    fn mistakes_are_named() {
        for (body, expected) in [
            (
                json!({"defaults": {"enforce": "baslein"}}),
                "defaults.enforce: Invalid value: \"baslein\": must be one of privileged, \
                 baseline, restricted",
            ),
            (
                json!({"defaults": {"audit-version": "1.25"}}),
                "defaults.audit-version: Invalid value: \"1.25\": must be \"latest\" or \"v1.x\"",
            ),
            (
                json!({"exemptions": {"namespaces": ["a", "b", "a"]}}),
                "exemptions.namespaces[2]: Duplicate value: \"a\"",
            ),
            (
                json!({"exemptions": {"namespaces": ["kube.system"]}}),
                "exemptions.namespaces[0]: Invalid value: \"kube.system\": must not contain dots",
            ),
            (
                json!({"exemptions": {"runtimeClasses": ["", "a"]}}),
                "exemptions.runtimeClasses[0]: Invalid value: \"\"",
            ),
            (
                json!({"exemptions": {"usernames": [""]}}),
                "exemptions.usernames[0]: Invalid value: \"\": username must not be empty",
            ),
            (json!({"exemption": {}}), "unknown field `exemption`"),
            (
                json!({"defaults": {"enforceVersion": "latest"}}),
                "unknown field `enforceVersion`",
            ),
        ] {
            let refused = read(body.clone()).unwrap_err();
            assert!(refused.contains(expected), "{body}: {refused}");
        }
    }
}
