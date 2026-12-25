//! Plugin registration: drivers announce themselves with a socket in the registry
//! directory, the agent asks each socket who it is, records CSI drivers, hands plugins of
//! other types to their [`PluginHandler`] and tells the plugin the outcome. A socket that
//! disappears takes its driver with it.

use std::collections::HashMap;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};
use std::time::Duration;

use tokio::time::Instant;
use tonic::Request;
use v8s_api::client::{BoxFuture, Client};

use super::client::{DriverClient, channel};
use super::pluginregistration::registration_client::RegistrationClient;
use super::pluginregistration::{InfoRequest, RegistrationStatus};
use super::{CsiError, node_info};

/// How often the registry directory is read.
const POLL_PERIOD: Duration = Duration::from_secs(1);
/// Deadline of the calls to a plugin's registration socket.
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(120);
/// Directory levels below the registry that are searched for sockets.
const MAX_DEPTH: u32 = 3;
/// Drivers and sockets the agent keeps track of; more are ignored.
const MAX_PLUGINS: usize = 64;
const CSI_PLUGIN: &str = "CSIPlugin";

type Version = (u64, u64, u64);

/// Takes the plugins of one type other than CSI that register on this node.
pub(crate) trait PluginHandler: Send + Sync {
    /// The type the plugins announce.
    fn plugin_type(&self) -> &'static str;

    /// Takes up the plugin `name` that serves on `endpoint`, or says why not.
    fn register<'a>(
        &'a self,
        name: &'a str,
        endpoint: &'a Path,
        versions: &'a [String],
    ) -> BoxFuture<'a, Result<(), String>>;

    fn deregister(&self, name: &str, endpoint: &Path);
}

struct Registered {
    client: DriverClient,
    version: Version,
}

/// The CSI drivers registered on this node.
#[derive(Default)]
pub(crate) struct Drivers {
    by_name: RwLock<HashMap<String, Registered>>,
}

fn parse_version(text: &str) -> Option<Version> {
    let mut parts = text.trim_start_matches('v').splitn(3, '.').map(|part| {
        let digits = part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(part.len());
        part[..digits].parse::<u64>().ok()
    });
    let major = parts.next()??;
    let minor = parts.next().unwrap_or(Some(0))?;
    let patch = parts.next().unwrap_or(Some(0))?;
    Some((major, minor, patch))
}

/// The highest version of the list, which must be a 1.x.
fn highest_supported_version(versions: &[String]) -> Result<Version, String> {
    let highest = versions
        .iter()
        .filter_map(|v| parse_version(v))
        .max()
        .ok_or_else(|| {
            format!(
                "could not find a highest supported version from versions ({versions:?}) reported"
            )
        })?;
    if highest.0 != 1 {
        return Err(format!(
            "highest supported version reported is {}.{}.{}, must be v1.x.x",
            highest.0, highest.1, highest.2
        ));
    }
    Ok(highest)
}

impl Drivers {
    /// The client of a registered driver.
    pub(crate) fn client(&self, driver: &str) -> Result<DriverClient, CsiError> {
        self.by_name
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(driver)
            .map(|registered| registered.client.clone())
            .ok_or_else(|| CsiError::NotRegistered(driver.to_owned()))
    }

    fn validate(&self, driver: &str, versions: &[String]) -> Result<Version, String> {
        if driver.is_empty() {
            return Err("driver name is empty".to_owned());
        }
        if versions.is_empty() {
            return Err(format!(
                "CSI driver {driver:?} returned an empty list for supported versions"
            ));
        }
        let version = highest_supported_version(versions).map_err(|error| {
            format!("none of the versions specified {versions:?} are supported for CSI driver {driver:?}: {error}")
        })?;
        let drivers = self.by_name.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = drivers.get(driver)
            && existing.version >= version
        {
            return Err(format!(
                "another driver with the name {driver:?} is already registered with a higher supported version"
            ));
        }
        if !drivers.contains_key(driver) && drivers.len() >= MAX_PLUGINS {
            return Err(format!("this node already has {MAX_PLUGINS} CSI drivers"));
        }
        Ok(version)
    }

    fn insert(&self, driver: &str, client: DriverClient, version: Version) {
        self.by_name
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(driver.to_owned(), Registered { client, version });
    }

    fn remove(&self, driver: &str) {
        self.by_name
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(driver);
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    inode: u64,
    changed_nanos: i128,
}

enum State {
    /// A CSI driver of this name is registered from the socket.
    Registered(String),
    /// A handler took the plugin of this name and endpoint.
    Handled {
        handler: usize,
        name: String,
        endpoint: PathBuf,
    },
    /// A plugin of a type nobody handles; nothing to do until the socket is replaced.
    Foreign,
    Failed {
        retry_at: Instant,
        backoff: Duration,
    },
}

struct Socket {
    identity: Identity,
    state: State,
}

fn find_sockets(dir: &Path, depth: u32, found: &mut HashMap<PathBuf, Identity>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_dir() {
            if depth < MAX_DEPTH {
                find_sockets(&entry.path(), depth + 1, found);
            }
        } else if metadata.file_type().is_socket() && found.len() < MAX_PLUGINS {
            let identity = Identity {
                inode: metadata.ino(),
                changed_nanos: i128::from(metadata.ctime()) * 1_000_000_000
                    + i128::from(metadata.ctime_nsec()),
            };
            found.insert(entry.path(), identity);
        }
    }
}

async fn registration_call<M, R, F>(message: M, rpc: F) -> Result<R, String>
where
    F: AsyncFnOnce(Request<M>) -> Result<tonic::Response<R>, tonic::Status>,
{
    let mut request = Request::new(message);
    request.set_timeout(REGISTRATION_TIMEOUT);
    match tokio::time::timeout(REGISTRATION_TIMEOUT, rpc(request)).await {
        Ok(Ok(response)) => Ok(response.into_inner()),
        Ok(Err(status)) => Err(status.message().to_owned()),
        Err(_) => Err("the plugin did not answer in time".to_owned()),
    }
}

/// The sockets seen in the registry and what became of each. Kept outside the
/// [`Registrar`] so that one started anew deregisters what vanished meanwhile.
#[derive(Default)]
pub(super) struct Sockets(tokio::sync::Mutex<HashMap<PathBuf, Socket>>);

/// Watches the registry directory of one node.
pub(super) struct Registrar<'a> {
    pub client: &'a dyn Client,
    pub node_name: &'a str,
    pub registry: &'a Path,
    pub drivers: &'a Drivers,
    pub handlers: &'a [&'a dyn PluginHandler],
    pub sockets: &'a Sockets,
}

impl Registrar<'_> {
    /// Registers and deregisters as sockets come and go, until dropped.
    pub(super) async fn run(&self) {
        if let Err(error) = std::fs::create_dir_all(self.registry) {
            tracing::warn!(%error, dir = %self.registry.display(), "creating the plugin registry failed");
        }
        let mut retry = RETRY_MIN;
        while let Err(error) = node_info::ensure_csi_node(self.client, self.node_name).await {
            tracing::debug!(%error, "the node's CSINode object is not ready");
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(RETRY_MAX);
        }
        let mut known = self.sockets.0.lock().await;
        loop {
            self.scan(&mut known).await;
            tokio::time::sleep(POLL_PERIOD).await;
        }
    }

    async fn scan(&self, known: &mut HashMap<PathBuf, Socket>) {
        let mut present = HashMap::new();
        find_sockets(self.registry, 0, &mut present);
        let gone: Vec<PathBuf> = known
            .iter()
            .filter(|(path, socket)| present.get(*path) != Some(&socket.identity))
            .map(|(path, _)| path.clone())
            .collect();
        for path in gone {
            match known.remove(&path).map(|socket| socket.state) {
                Some(State::Registered(driver)) => self.deregister(&driver).await,
                Some(State::Handled {
                    handler,
                    name,
                    endpoint,
                }) => {
                    if let Some(handler) = self.handlers.get(handler) {
                        handler.deregister(&name, &endpoint);
                    }
                }
                _ => {}
            }
        }
        for (path, identity) in present {
            let backoff = match known.get(&path).map(|socket| &socket.state) {
                None => RETRY_MIN,
                Some(State::Failed { retry_at, backoff }) if *retry_at <= Instant::now() => {
                    (*backoff * 2).min(RETRY_MAX)
                }
                Some(_) => continue,
            };
            let state = match self.register(&path).await {
                Ok(State::Registered(driver)) => {
                    tracing::info!(%driver, socket = %path.display(), "registered CSI driver");
                    State::Registered(driver)
                }
                Ok(state) => state,
                Err(error) => {
                    tracing::warn!(%error, socket = %path.display(), "plugin registration failed");
                    State::Failed {
                        retry_at: Instant::now() + backoff,
                        backoff,
                    }
                }
            };
            known.insert(path, Socket { identity, state });
        }
    }

    async fn register(&self, socket: &Path) -> Result<State, String> {
        let mut plugin = RegistrationClient::new(channel(socket).map_err(|e| e.to_string())?);
        let info = registration_call(InfoRequest {}, async |r| plugin.get_info(r).await).await?;
        let endpoint = if info.endpoint.is_empty() {
            socket.to_path_buf()
        } else {
            PathBuf::from(&info.endpoint)
        };
        let handler = self
            .handlers
            .iter()
            .position(|handler| handler.plugin_type() == info.r#type);
        let result = if info.r#type == CSI_PLUGIN {
            self.register_driver(&info.name, &endpoint, &info.supported_versions)
                .await
                .map(|()| State::Registered(info.name.clone()))
        } else if let Some(handler) = handler {
            self.handlers[handler]
                .register(&info.name, &endpoint, &info.supported_versions)
                .await
                .map(|()| State::Handled {
                    handler,
                    name: info.name.clone(),
                    endpoint: endpoint.clone(),
                })
        } else {
            Ok(State::Foreign)
        };
        let status = match &result {
            Ok(State::Foreign) => RegistrationStatus {
                plugin_registered: false,
                error: format!(
                    "no handler registered for plugin type: {} at socket {}",
                    info.r#type,
                    socket.display()
                ),
            },
            Ok(_) => RegistrationStatus {
                plugin_registered: true,
                error: String::new(),
            },
            Err(error) => RegistrationStatus {
                plugin_registered: false,
                error: error.clone(),
            },
        };
        let notified =
            registration_call(status, async |r| plugin.notify_registration_status(r).await).await;
        if let Err(error) = notified {
            match &result {
                Ok(State::Registered(driver)) => self.deregister(driver).await,
                Ok(State::Handled { handler, name, .. }) => {
                    self.handlers[*handler].deregister(name, &endpoint);
                }
                _ => return result,
            }
            return Err(format!("notifying the plugin of its registration: {error}"));
        }
        result
    }

    async fn register_driver(
        &self,
        driver: &str,
        endpoint: &Path,
        versions: &[String],
    ) -> Result<(), String> {
        let version = self.drivers.validate(driver, versions)?;
        let client = DriverClient::connect(endpoint).map_err(|e| e.to_string())?;
        let info = client
            .node_info()
            .await
            .map_err(|error| format!("NodeGetInfo failed: {error}"))?;
        self.drivers.insert(driver, client, version);
        if let Err(error) = node_info::install(self.client, self.node_name, driver, &info).await {
            self.deregister(driver).await;
            return Err(error.to_string());
        }
        Ok(())
    }

    async fn deregister(&self, driver: &str) {
        self.drivers.remove(driver);
        if let Err(error) = node_info::uninstall(self.client, self.node_name, driver).await {
            tracing::warn!(%error, %driver, "removing the CSI driver from the node's objects failed");
        } else {
            tracing::info!(%driver, "deregistered CSI driver");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_highest_version_must_be_a_one() {
        let versions =
            |list: &[&str]| -> Vec<String> { list.iter().map(|v| (*v).to_owned()).collect() };
        let cases: [(&[&str], Option<Version>); 9] = [
            (&["1.0.0"], Some((1, 0, 0))),
            (&["v1.0.0"], Some((1, 0, 0))),
            (&["0.3.0", "1.0.1", "1.1.0"], Some((1, 1, 0))),
            (&["1.2"], Some((1, 2, 0))),
            (&["1.0.0-rc1", "garbage"], Some((1, 0, 0))),
            (&["0.3.0"], None),
            (&["2.0.0", "1.0.0"], None),
            (&["garbage"], None),
            (&[], None),
        ];
        for (list, expected) in cases {
            assert_eq!(
                highest_supported_version(&versions(list)).ok(),
                expected,
                "{list:?}"
            );
        }
    }
}
