//! The `extenders` of a `KubeSchedulerConfiguration`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use v8s_api::meta::validation::is_qualified_name;
use v8s_api::status::field::{Error, ErrorList, Path};

use super::ConfigError;
use crate::extender::{Endpoint, Extender};
use crate::resources::is_extended_resource_name;
use crate::view::nullable;

/// How long a call may take where the file does not say.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// How an extender is reached.
pub struct Connection {
    /// The verbs are paths below it.
    pub url: String,
    pub tls: Tls,
    /// The time one call may take.
    pub timeout: Duration,
}

/// How both sides prove who they are. The `*_data` are PEM documents in base64 and go
/// before the files.
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Tls {
    /// The extender's certificate is not to be checked.
    pub insecure: bool,
    /// The name to expect in the certificate instead of the URL's host.
    pub server_name: Option<String>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
    pub cert_data: Option<String>,
    pub key_data: Option<String>,
    pub ca_data: Option<String>,
}

/// Makes the endpoint of an extender, or says why it cannot be used.
pub type Connect<'a> = &'a dyn Fn(Connection) -> Result<Arc<dyn Endpoint>, String>;

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct ManagedResource {
    name: String,
    ignored_by_scheduler: bool,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ExtenderFile {
    url_prefix: String,
    #[serde(deserialize_with = "nullable")]
    filter_verb: String,
    #[serde(deserialize_with = "nullable")]
    preempt_verb: String,
    #[serde(deserialize_with = "nullable")]
    prioritize_verb: String,
    #[serde(deserialize_with = "nullable")]
    bind_verb: String,
    weight: i64,
    /// Every connection is one.
    #[serde(rename = "enableHTTPS")]
    _enable_https: bool,
    #[serde(deserialize_with = "nullable")]
    tls_config: Tls,
    http_timeout: Option<v8s_api::time::Duration>,
    node_cache_capable: bool,
    #[serde(deserialize_with = "nullable")]
    managed_resources: Vec<ManagedResource>,
    ignorable: bool,
}

impl ExtenderFile {
    /// Whether it has a say in which of the nodes that fit is taken.
    pub(super) fn chooses(&self) -> bool {
        !self.filter_verb.is_empty() || !self.prioritize_verb.is_empty()
    }
}

pub(super) fn validate(extenders: &[ExtenderFile], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut binders = 0;
    let mut managed = BTreeSet::new();
    for (index, extender) in extenders.iter().enumerate() {
        let path = path.index(index);
        if !extender.prioritize_verb.is_empty() && extender.weight <= 0 {
            errors.push(Error::invalid(
                &path.child("weight"),
                extender.weight,
                "must have a positive weight applied to it",
            ));
        }
        if let Some(timeout) = extender.http_timeout.filter(|t| t.to_std().is_none()) {
            errors.push(Error::invalid(
                &path.child("httpTimeout"),
                timeout.to_string(),
                "must not be negative",
            ));
        }
        binders += usize::from(!extender.bind_verb.is_empty());
        for (index, resource) in extender.managed_resources.iter().enumerate() {
            let path = path.child("managedResources").index(index).child("name");
            let name = resource.name.as_str();
            let problems = is_qualified_name(name);
            if problems.is_empty() && !is_extended_resource_name(name) {
                let detail = "is an invalid extended resource name";
                errors.push(Error::invalid(&path, name, detail));
            }
            for problem in problems {
                errors.push(Error::invalid(&path, name, problem));
            }
            if !managed.insert(name) {
                let detail = "duplicate extender managed resource name";
                errors.push(Error::invalid(&path, name, detail));
            }
        }
    }
    if binders > 1 {
        errors.push(Error::invalid(
            path,
            format!("found {binders} extenders implementing bind"),
            "only one extender can implement bind",
        ));
    }
    errors
}

/// The managed resources that nodes need not have for the scheduler.
pub(super) fn ignored(extenders: &[ExtenderFile]) -> BTreeSet<Box<str>> {
    let managed = extenders.iter().flat_map(|e| &e.managed_resources);
    let ignored = managed.filter(|resource| resource.ignored_by_scheduler);
    ignored
        .map(|resource| resource.name.as_str().into())
        .collect()
}

/// Those that may be ignored go last.
pub(super) fn connect(
    extenders: Vec<ExtenderFile>,
    connect: Connect<'_>,
) -> Result<Vec<Arc<Extender>>, ConfigError> {
    let mut connected = Vec::with_capacity(extenders.len());
    for (index, extender) in extenders.into_iter().enumerate() {
        let timeout = extender
            .http_timeout
            .and_then(v8s_api::time::Duration::to_std)
            .filter(|timeout| !timeout.is_zero())
            .unwrap_or(DEFAULT_TIMEOUT);
        let endpoint = connect(Connection {
            url: extender.url_prefix.clone(),
            tls: extender.tls_config,
            timeout,
        })
        .map_err(|reason| ConfigError::Extender { index, reason })?;
        let managed = extender.managed_resources.into_iter();
        connected.push(Arc::new(Extender {
            url: extender.url_prefix,
            endpoint,
            timeout,
            filter_verb: extender.filter_verb,
            prioritize_verb: extender.prioritize_verb,
            preempt_verb: extender.preempt_verb,
            bind_verb: extender.bind_verb,
            weight: extender.weight,
            node_cache_capable: extender.node_cache_capable,
            managed: managed.map(|resource| resource.name).collect(),
            ignorable: extender.ignorable,
        }));
    }
    connected.sort_by_key(|extender| extender.ignorable);
    Ok(connected)
}
