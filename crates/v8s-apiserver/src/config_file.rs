//! Configuration files in the format of an `apiserver.config.k8s.io` kind: decoded
//! strictly, and watched for new content.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::Value;
use thiserror::Error;
use v8s_api::patch::yaml;
use v8s_api::status::field::ErrorList;

const API_VERSION: &str = "apiserver.config.k8s.io/v1";

/// How often a file is read to see whether it changed.
const POLL_INTERVAL: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 10_000 });

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read {}: {source}", .path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("the configuration file is empty")]
    Empty,
    #[error("{0}")]
    Decode(String),
    #[error("{0}")]
    Invalid(String),
    /// All that is wrong is that files it names are not there.
    #[error("{0}")]
    Absent(String),
    #[error("{what}: {reason}")]
    Setup { what: String, reason: String },
}

impl ConfigError {
    /// What validation found, if it found anything.
    pub(crate) fn check(errors: &ErrorList) -> Result<(), Self> {
        errors
            .aggregate()
            .map_or(Ok(()), |message| Err(Self::Invalid(message)))
    }
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, ConfigError> {
    std::fs::read(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })
}

/// Decodes a document of `kind`. Keys the kind does not have and keys given twice are
/// errors.
pub(crate) fn decode<T: DeserializeOwned>(text: &[u8], kind: &str) -> Result<T, ConfigError> {
    let decode = ConfigError::Decode;
    let mut document = yaml::to_value(text).map_err(|e| decode(e.to_string()))?;
    if document.is_null() {
        return Err(ConfigError::Empty);
    }
    let duplicates = yaml::duplicate_keys(text);
    if !duplicates.is_empty() {
        return Err(decode(format!(
            "strict decoding error: {}",
            duplicates.join(", ")
        )));
    }
    let fields = document
        .as_object_mut()
        .ok_or_else(|| decode("the configuration is not an object".to_owned()))?;
    let mut header = |name: &str| match fields.remove(name) {
        Some(Value::String(value)) => Ok(value),
        _ => Err(decode(format!("Object '{name}' is missing"))),
    };
    let (api_version, found) = (header("apiVersion")?, header("kind")?);
    if api_version != API_VERSION || found != kind {
        return Err(decode(format!(
            "no kind {found:?} is registered for version {api_version:?}: expected {kind} of \
             {API_VERSION}"
        )));
    }
    T::deserialize(document).map_err(|e| decode(format!("strict decoding error: {e}")))
}

/// A file and the content it was last seen with.
pub(crate) struct Watched {
    path: PathBuf,
    content: Vec<u8>,
}

impl Watched {
    pub fn open(path: &Path) -> Result<Self, ConfigError> {
        Ok(Self {
            path: path.to_owned(),
            content: read(path)?,
        })
    }

    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// Reads the file again after a while. Whether its content differs from the last.
    pub async fn poll(&mut self) -> bool {
        tokio::time::sleep(POLL_INTERVAL).await;
        match read(&self.path) {
            Ok(content) if content != self.content => {
                self.content = content;
                true
            }
            Ok(_) => false,
            Err(error) => {
                tracing::error!(%error, "a configuration file cannot be read");
                false
            }
        }
    }

    /// Waits for content that differs from the last. Each content is returned once.
    pub async fn changed(&mut self) -> &[u8] {
        while !self.poll().await {}
        &self.content
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        name: String,
    }

    fn sample(text: &str) -> Result<Sample, String> {
        decode(text.as_bytes(), "Sample").map_err(|e| e.to_string())
    }

    #[test]
    fn yaml_and_json_are_read() {
        let expected = Ok(Sample {
            name: "a".to_owned(),
        });
        assert_eq!(
            sample("apiVersion: apiserver.config.k8s.io/v1\nkind: Sample\nname: a\n"),
            expected
        );
        assert_eq!(
            sample(r#"{"apiVersion":"apiserver.config.k8s.io/v1","kind":"Sample","name":"a"}"#),
            expected
        );
    }

    #[test]
    fn anything_unexpected_is_refused() {
        let head = "apiVersion: apiserver.config.k8s.io/v1\nkind: Sample\n";
        for (text, message) in [
            (String::new(), "is empty"),
            ("[]".to_owned(), "not an object"),
            ("name: a".to_owned(), "'apiVersion' is missing"),
            (format!("{head}name: a\nname: b\n"), "already set"),
            (format!("{head}name: a\nother: b\n"), "unknown field"),
            (format!("{head}name: 1\n"), "invalid type"),
            (
                "apiVersion: v1\nkind: Sample\nname: a\n".to_owned(),
                "no kind",
            ),
            (
                "apiVersion: apiserver.config.k8s.io/v1beta1\nkind: Sample\nname: a\n".to_owned(),
                "expected Sample of apiserver.config.k8s.io/v1",
            ),
            (
                "apiVersion: apiserver.config.k8s.io/v1\nkind: Other\nname: a\n".to_owned(),
                "no kind",
            ),
        ] {
            let error = sample(&text).unwrap_err();
            assert!(error.contains(message), "{text:?}: {error}");
        }
    }
}
