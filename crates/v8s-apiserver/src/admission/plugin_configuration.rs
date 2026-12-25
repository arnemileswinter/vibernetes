//! The `AdmissionConfiguration` file: what the operator sets for single plugins.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use v8s_api::patch::yaml;
use v8s_api::value::Value;

const VERSIONS: [&str; 2] = ["apiserver.config.k8s.io/v1", "apiserver.k8s.io/v1alpha1"];
const KIND: &str = "AdmissionConfiguration";
/// Plugins whose configuration has no kind, with the key it is found under. A file that
/// has such a key and no kind is that configuration itself.
const UNVERSIONED: [(&str, &str); 2] = [
    ("ImagePolicyWebhook", "imagePolicy"),
    ("PodNodeSelector", "podNodeSelectorPluginConfig"),
];

#[derive(Debug, Error)]
pub enum ConfigurationError {
    #[error("unable to read admission control configuration from {path:?}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("admission control configuration {path:?}: {reason}")]
    Invalid { path: PathBuf, reason: String },
    #[error("admission plugin {plugin:?}: {reason}")]
    Plugin { plugin: String, reason: String },
    #[error("admission plugin {0} needs a configuration in --admission-control-config-file")]
    Missing(&'static str),
    #[error("{flag}-admission-plugins plugin {plugin:?} is unknown")]
    UnknownPlugin { flag: &'static str, plugin: String },
    #[error("[{0}] in enable-admission-plugins and disable-admission-plugins overlapped")]
    Overlap(String),
}

#[derive(Debug)]
enum Source {
    Inline(Value),
    File(PathBuf),
}

/// What one `AdmissionConfiguration` holds, by plugin. The default is that of a server
/// without such a file.
#[derive(Debug, Default)]
pub struct AdmissionConfiguration {
    plugins: Vec<(String, Source)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    plugins: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    path: String,
    configuration: Option<Value>,
}

fn read(path: &Path) -> Result<Value, ConfigurationError> {
    let text = std::fs::read(path).map_err(|source| ConfigurationError::Read {
        path: path.into(),
        source,
    })?;
    parse(&text).map_err(|reason| ConfigurationError::Invalid {
        path: path.into(),
        reason,
    })
}

fn parse(text: &[u8]) -> Result<Value, String> {
    let mut value = yaml::to_value(text).map_err(|e| e.to_string())?;
    let duplicates = yaml::duplicate_keys(text);
    if !duplicates.is_empty() {
        return Err(duplicates.join(", "));
    }
    drop_nulls(&mut value);
    Ok(value)
}

/// A field set to null is a field that is not set.
fn drop_nulls(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.retain(|_, field| !field.is_null());
            fields.values_mut().for_each(drop_nulls);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_nulls),
        _ => {}
    }
}

/// Reads `value` as a `T`, which is what each of `kinds`, an apiVersion and a kind, holds.
/// `T` declares neither of the two fields and is expected to refuse unknown ones.
///
/// # Errors
/// With what is wrong with the document.
pub(super) fn decode<T: DeserializeOwned>(
    value: Value,
    kinds: &[(&str, &str)],
) -> Result<T, String> {
    let Value::Object(mut fields) = value else {
        return Err("not an object".to_owned());
    };
    let mut type_meta = |field: &str| match fields.remove(field) {
        Some(Value::String(text)) => Ok(text),
        Some(_) => Err(format!("{field} is not a string")),
        None => Err(format!("{field} is missing")),
    };
    let (api_version, kind) = (type_meta("apiVersion")?, type_meta("kind")?);
    if !kinds.contains(&(api_version.as_str(), kind.as_str())) {
        return Err(format!(
            "no kind {kind:?} is registered for version {api_version:?}"
        ));
    }
    serde_json::from_value(Value::Object(fields)).map_err(|e| e.to_string())
}

impl AdmissionConfiguration {
    /// Reads the file at `path`. Files it names are looked for from its directory and are
    /// read when their plugin is made.
    ///
    /// # Errors
    /// When the file cannot be read or is no `AdmissionConfiguration`.
    pub fn load(path: &Path) -> Result<Self, ConfigurationError> {
        Self::from_value(read(path)?, path)
    }

    fn from_value(value: Value, path: &Path) -> Result<Self, ConfigurationError> {
        let has = |field: &str| value.get(field).is_some();
        if !(has("kind") && has("apiVersion")) && UNVERSIONED.iter().any(|(_, key)| has(key)) {
            let plugins = UNVERSIONED
                .iter()
                .filter(|(_, key)| has(key))
                .map(|(plugin, _)| ((*plugin).to_owned(), Source::Inline(value.clone())))
                .collect();
            return Ok(Self { plugins });
        }
        let kinds = VERSIONS.map(|version| (version, KIND));
        let file: File = decode(value, &kinds).map_err(|reason| ConfigurationError::Invalid {
            path: path.into(),
            reason,
        })?;
        let directory = path.parent().unwrap_or(Path::new("."));
        let plugins = file
            .plugins
            .into_iter()
            .filter_map(|entry| {
                let source = match entry.configuration {
                    Some(configuration) => Source::Inline(configuration),
                    None if entry.path.is_empty() => return None,
                    None => Source::File(directory.join(entry.path)),
                };
                Some((entry.name, source))
            })
            .collect();
        Ok(Self { plugins })
    }

    /// The configuration of `plugin`, the first if there are several, read by `decode`.
    /// It is taken: what remains at the end was meant for nobody.
    ///
    /// # Errors
    /// When the file the configuration is in cannot be read, or `decode` refuses it.
    pub(super) fn take<T>(
        &mut self,
        plugin: &str,
        decode: impl FnOnce(Value) -> Result<T, String>,
    ) -> Result<Option<T>, ConfigurationError> {
        let Some(position) = self.plugins.iter().position(|(name, _)| name == plugin) else {
            return Ok(None);
        };
        let value = match self.plugins.remove(position).1 {
            Source::Inline(value) => value,
            Source::File(path) => read(&path)?,
        };
        decode(value)
            .map(Some)
            .map_err(|reason| ConfigurationError::Plugin {
                plugin: plugin.to_owned(),
                reason,
            })
    }

    /// The plugins with a configuration nobody has taken.
    pub(super) fn remaining(&self) -> impl Iterator<Item = &str> {
        self.plugins.iter().map(|(name, _)| name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn configuration(text: &str) -> Result<AdmissionConfiguration, String> {
        let path = Path::new("/etc/v8s/admission.yaml");
        AdmissionConfiguration::from_value(parse(text.as_bytes())?, path).map_err(|e| e.to_string())
    }

    #[test]
    fn a_plugin_is_configured_in_place_or_in_a_file_of_its_own() {
        let mut read = configuration(
            r"
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: PodSecurity
  configuration: {a: 1, b: null}
  path: ignored.yaml
- name: PodSecurity
  configuration: {a: 2}
- name: EventRateLimit
  path: limits.yaml
- name: ResourceQuota
  path: /abs/quota.yaml
- name: Priority
",
        )
        .unwrap();
        let taken = read.take("PodSecurity", Ok).unwrap();
        assert_eq!(taken, Some(json!({"a": 1})));
        let missing = read.take("EventRateLimit", Ok).unwrap_err().to_string();
        assert!(missing.contains("/etc/v8s/limits.yaml"), "{missing}");
        let missing = read.take("ResourceQuota", Ok).unwrap_err().to_string();
        assert!(missing.contains("\"/abs/quota.yaml\""), "{missing}");
        assert_eq!(read.take("Priority", Ok).unwrap(), None);
        assert_eq!(read.remaining().collect::<Vec<_>>(), ["PodSecurity"]);
        let refused = read
            .take("PodSecurity", |_| Err::<Value, _>("bad".to_owned()))
            .unwrap_err();
        assert_eq!(refused.to_string(), "admission plugin \"PodSecurity\": bad");
    }

    #[test]
    fn versions_and_kinds() {
        for version in VERSIONS {
            let text = format!("{{apiVersion: {version}, kind: AdmissionConfiguration}}");
            assert!(configuration(&text).is_ok(), "{version}");
        }
        for (text, expected) in [
            ("kind: AdmissionConfiguration", "apiVersion is missing"),
            ("apiVersion: apiserver.config.k8s.io/v1", "kind is missing"),
            (
                "{apiVersion: apiserver.config.k8s.io/v1, kind: Pod}",
                "no kind \"Pod\" is registered",
            ),
            (
                "{apiVersion: apiserver.config.k8s.io/v2, kind: AdmissionConfiguration}",
                "for version \"apiserver.config.k8s.io/v2\"",
            ),
            (
                "{apiVersion: apiserver.config.k8s.io/v1, kind: AdmissionConfiguration, plugin: []}",
                "unknown field `plugin`",
            ),
            (
                "{apiVersion: apiserver.config.k8s.io/v1, kind: AdmissionConfiguration, plugins: [{nam: x}]}",
                "unknown field `nam`",
            ),
            ("kind: a\nkind: b", "already set in map"),
            ("[]", "not an object"),
        ] {
            let refused = configuration(text).unwrap_err();
            assert!(refused.contains(expected), "{text}: {refused}");
        }
    }

    #[test]
    fn a_file_without_a_kind_is_the_configuration_of_the_plugin_it_names() {
        let mut read = configuration("podNodeSelectorPluginConfig: {team: a=b}").unwrap();
        assert_eq!(read.take("ImagePolicyWebhook", Ok).unwrap(), None);
        assert_eq!(
            read.take("PodNodeSelector", Ok).unwrap(),
            Some(json!({"podNodeSelectorPluginConfig": {"team": "a=b"}}))
        );
    }
}
