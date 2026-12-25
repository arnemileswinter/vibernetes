//! What a `KubeSchedulerConfiguration` sets: the scheduler's profiles, with which rules
//! each of them places pods, and how long a pod that did not fit waits.

mod args;
mod extenders;
mod profile;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use v8s_api::patch::yaml::{self, YamlError};
use v8s_api::status::field::{Error, ErrorList, Path};

pub use self::args::Args;
use self::extenders::ExtenderFile;
pub use self::extenders::{Connect, Connection, Tls};
use self::profile::Plugins;
pub use self::profile::Profile;
use crate::extender::Extender;
use crate::model::DEFAULT_SCHEDULER_NAME;
use crate::queue::{INITIAL_BACKOFF, MAX_BACKOFF};
use crate::view::nullable;

const API_VERSION: &str = "kubescheduler.config.k8s.io/v1";
const KIND: &str = "KubeSchedulerConfiguration";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(transparent)]
    Yaml(#[from] YamlError),
    #[error("{}", .0.join(", "))]
    Duplicate(Vec<String>),
    #[error("strict decoding error: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("the file holds a {kind:?} of {api_version:?}, not a {KIND} of {API_VERSION}")]
    Kind { api_version: String, kind: String },
    #[error("args for plugin {plugin}: {reason}")]
    Args { plugin: String, reason: String },
    #[error("creating profile for scheduler name {name}: {reason}")]
    Profile { name: String, reason: String },
    #[error("extenders[{index}]: {reason}")]
    Extender { index: usize, reason: String },
    #[error("{0}")]
    Invalid(String),
}

/// The sections that say how a scheduler process of its own finds its server and its peers.
/// This one runs in the server that leads, so they are read for their form only.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(dead_code, reason = "read for its form only")]
struct LeaderElection {
    leader_elect: Option<bool>,
    lease_duration: Option<v8s_api::time::Duration>,
    renew_deadline: Option<v8s_api::time::Duration>,
    retry_period: Option<v8s_api::time::Duration>,
    resource_lock: Option<String>,
    resource_name: Option<String>,
    resource_namespace: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(dead_code, reason = "read for its form only")]
struct ClientConnection {
    kubeconfig: Option<String>,
    accept_content_types: Option<String>,
    content_type: Option<String>,
    qps: Option<f32>,
    burst: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct File {
    #[serde(rename = "apiVersion")]
    _api_version: String,
    #[serde(rename = "kind")]
    _kind: String,
    parallelism: Option<i32>,
    #[serde(rename = "leaderElection")]
    _leader_election: Option<LeaderElection>,
    #[serde(rename = "clientConnection")]
    _client_connection: Option<ClientConnection>,
    #[serde(rename = "enableProfiling")]
    _enable_profiling: Option<bool>,
    #[serde(rename = "enableContentionProfiling")]
    _enable_contention_profiling: Option<bool>,
    #[serde(rename = "delayCacheUntilActive")]
    _delay_cache_until_active: Option<bool>,
    percentage_of_nodes_to_score: Option<i32>,
    percentage_of_placements_to_score: Option<i32>,
    pod_initial_backoff_seconds: Option<i64>,
    pod_max_backoff_seconds: Option<i64>,
    #[serde(default, deserialize_with = "nullable")]
    profiles: Vec<ProfileFile>,
    #[serde(default, deserialize_with = "nullable")]
    extenders: Vec<ExtenderFile>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct ProfileFile {
    scheduler_name: Option<String>,
    percentage_of_nodes_to_score: Option<i32>,
    percentage_of_placements_to_score: Option<i32>,
    #[serde(deserialize_with = "nullable")]
    plugins: Plugins,
    #[serde(deserialize_with = "nullable")]
    plugin_config: Vec<PluginConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginConfig {
    name: String,
    args: Option<Value>,
}

/// How the scheduler works. The default is one profile, `default-scheduler`, that looks at
/// every node of the cluster.
#[derive(Debug, Clone)]
pub struct Configuration {
    pub(crate) profiles: Vec<Arc<Profile>>,
    pub(crate) extenders: Vec<Arc<Extender>>,
    pub(crate) initial_backoff: Duration,
    pub(crate) max_backoff: Duration,
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            profiles: vec![Arc::default()],
            extenders: Vec::new(),
            initial_backoff: INITIAL_BACKOFF,
            max_backoff: MAX_BACKOFF,
        }
    }
}

impl Configuration {
    /// Reads a `KubeSchedulerConfiguration`, in YAML or JSON. `connect` makes the
    /// endpoints of its extenders.
    ///
    /// # Errors
    /// When the text is something else, sets what does not exist, or sets it to what it
    /// cannot be, and when `connect` refuses an extender.
    pub fn parse(text: &[u8], connect: Connect<'_>) -> Result<Self, ConfigError> {
        let value = yaml::to_value(text)?;
        let duplicates = yaml::duplicate_keys(text);
        if !duplicates.is_empty() {
            return Err(ConfigError::Duplicate(duplicates));
        }
        let of = |key: &str| value[key].as_str().unwrap_or_default().to_owned();
        let (api_version, kind) = (of("apiVersion"), of("kind"));
        if api_version != API_VERSION || kind != KIND {
            return Err(ConfigError::Kind { api_version, kind });
        }
        let mut file: File = serde_json::from_value(value)?;
        if file.profiles.is_empty() {
            file.profiles.push(ProfileFile::default());
        }
        if let [only] = &mut file.profiles[..] {
            only.scheduler_name
                .get_or_insert_with(|| DEFAULT_SCHEDULER_NAME.to_owned());
        }
        let mut errors = file.validate();
        let ignored = extenders::ignored(&file.extenders);
        let mut profiles = Vec::with_capacity(file.profiles.len());
        for (index, profile) in file.profiles.iter().enumerate() {
            let path = Path::new("profiles").index(index);
            let percentage = profile
                .percentage_of_nodes_to_score
                .or(file.percentage_of_nodes_to_score)
                .unwrap_or(0);
            let mut profile = profile.read(percentage, &path, &mut errors)?;
            if !ignored.is_empty() {
                profile.args.fit.ignored.clone_from(&ignored);
            }
            profiles.push(Arc::new(profile));
        }
        if let Some(message) = errors.aggregate() {
            return Err(ConfigError::Invalid(message));
        }
        Ok(Self {
            profiles,
            initial_backoff: seconds(file.initial_backoff()),
            max_backoff: seconds(file.max_backoff()),
            extenders: extenders::connect(file.extenders, connect)?,
        })
    }

    /// The profile that places the pods of the scheduler called `name`.
    #[must_use]
    pub fn profile(&self, name: &str) -> Option<&Arc<Profile>> {
        self.profiles.iter().find(|profile| *profile.name == *name)
    }
}

fn seconds(count: i64) -> Duration {
    Duration::from_secs(count.unsigned_abs())
}

fn check_percentages(path: &Path, nodes: Option<i32>, placements: Option<i32>) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(nodes) = nodes.filter(|percentage| !(0..=100).contains(percentage)) {
        let path = path.child("percentageOfNodesToScore");
        errors.push(Error::invalid(&path, nodes, "not in valid range [0-100]"));
    }
    if placements.is_some() {
        errors.push(Error::forbidden(
            &path.child("percentageOfPlacementsToScore"),
            "percentageOfPlacementsToScore requires TopologyAwareWorkloadScheduling feature gate \
             to be enabled",
        ));
    }
    errors
}

impl File {
    fn initial_backoff(&self) -> i64 {
        self.pod_initial_backoff_seconds.unwrap_or(1)
    }

    fn max_backoff(&self) -> i64 {
        self.pod_max_backoff_seconds.unwrap_or(10)
    }

    fn validate(&self) -> ErrorList {
        let mut errors = check_percentages(
            &Path::new(""),
            self.percentage_of_nodes_to_score,
            self.percentage_of_placements_to_score,
        );
        if let Some(parallelism) = self.parallelism.filter(|count| *count <= 0) {
            errors.push(Error::invalid(
                &Path::new("parallelism"),
                parallelism,
                "should be an integer value greater than zero",
            ));
        }
        let (initial, max) = (self.initial_backoff(), self.max_backoff());
        if initial <= 0 {
            errors.push(Error::invalid(
                &Path::new("podInitialBackoffSeconds"),
                initial,
                "must be greater than 0",
            ));
        }
        if max < initial {
            errors.push(Error::invalid(
                &Path::new("podMaxBackoffSeconds"),
                max,
                "must be greater than or equal to PodInitialBackoffSeconds",
            ));
        }
        let mut names = BTreeSet::new();
        for (index, profile) in self.profiles.iter().enumerate() {
            let path = Path::new("profiles").index(index);
            let name = profile.scheduler_name.as_deref().unwrap_or_default();
            if name.is_empty() {
                errors.push(Error::required(&path.child("schedulerName"), ""));
            } else if !names.insert(name) {
                errors.push(Error::duplicate(&path.child("schedulerName"), name));
            }
            errors.append(check_percentages(
                &path,
                profile.percentage_of_nodes_to_score,
                profile.percentage_of_placements_to_score,
            ));
        }
        errors.append(extenders::validate(
            &self.extenders,
            &Path::new("extenders"),
        ));
        errors
    }
}

impl ProfileFile {
    fn read(
        &self,
        percentage: i32,
        path: &Path,
        errors: &mut ErrorList,
    ) -> Result<Profile, ConfigError> {
        let name = self.scheduler_name.as_deref().unwrap_or_default();
        let mut profile =
            Profile::new(name, &self.plugins).map_err(|reason| ConfigError::Profile {
                name: name.to_owned(),
                reason,
            })?;
        profile.percentage_of_nodes_to_score = Some(percentage);
        profile.args = Args::of_a_file();
        let mut configured = BTreeSet::new();
        for (index, config) in self.plugin_config.iter().enumerate() {
            let path = path.child("pluginConfig").index(index);
            if !configured.insert(&config.name) {
                errors.push(Error::duplicate(&path, config.name.as_str()));
                continue;
            }
            let args = config.args.as_ref().unwrap_or(&Value::Null);
            let found = profile
                .args
                .read(&config.name, args, &path.child("args"))
                .map_err(|reason| ConfigError::Args {
                    plugin: config.name.clone(),
                    reason,
                })?;
            errors.append(found);
        }
        Ok(profile)
    }
}
