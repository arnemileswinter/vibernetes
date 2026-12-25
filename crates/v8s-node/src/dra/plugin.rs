//! The DRA drivers registered on this node and the calls the agent makes to them, over
//! gRPC on their unix sockets. A driver may be registered from several sockets while it
//! is being replaced; the newest that answers is used.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock};
use std::time::Duration;

use http::uri::PathAndQuery;
use tokio::task::AbortHandle;
use tonic::client::Grpc;
use tonic::transport::Channel;
use tonic::{Request, Status, Streaming};
use tonic_prost::ProstCodec;
use v8s_api::meta::validation::name_is_dns_subdomain;

use super::DraError;
use super::proto::{health, v1};
use crate::volume::csi::channel;

/// The plugin type DRA drivers announce in the registration directory.
pub(crate) const PLUGIN_TYPE: &str = "DRAPlugin";
/// Deadline of the calls that prepare and unprepare claims.
const CALL_TIMEOUT: Duration = Duration::from_secs(45);
/// Sockets kept over all drivers; more are refused.
const MAX_PLUGINS: usize = 64;
/// One less than the bytes a unix socket address holds.
const MAX_ENDPOINT: usize = 107;
const MAX_DRIVER_NAME: usize = 63;

/// A service as plugins announce it, and its gRPC name.
struct Service {
    announced: &'static str,
    grpc: &'static str,
}

/// In the order of preference.
const PLUGIN_SERVICES: [Service; 2] = [
    Service {
        announced: "v1.DRAPlugin",
        grpc: "k8s.io.kubelet.pkg.apis.dra.v1.DRAPlugin",
    },
    Service {
        announced: "v1beta1.DRAPlugin",
        grpc: "k8s.io.kubelet.pkg.apis.dra.v1beta1.DRAPlugin",
    },
];

const HEALTH_SERVICES: [Service; 2] = [
    Service {
        announced: "v1.DRAResourceHealth",
        grpc: "v1.DRAResourceHealth",
    },
    Service {
        announced: "v1alpha1.DRAResourceHealth",
        grpc: "v1alpha1.DRAResourceHealth",
    },
];

/// One socket of a driver.
#[derive(Debug, Clone)]
pub(super) struct Plugin {
    pub driver: String,
    pub endpoint: PathBuf,
    channel: Channel,
    service: &'static str,
    health_service: Option<&'static str>,
}

fn method(service: &str, name: &str) -> Result<PathAndQuery, Status> {
    PathAndQuery::try_from(format!("/{service}/{name}"))
        .map_err(|error| Status::internal(error.to_string()))
}

impl Plugin {
    async fn unary<M, R>(&self, name: &str, message: M) -> Result<R, DraError>
    where
        M: prost::Message + 'static,
        R: prost::Message + Default + 'static,
    {
        let call = async {
            let mut grpc = Grpc::new(self.channel.clone());
            grpc.ready()
                .await
                .map_err(|error| Status::unavailable(error.to_string()))?;
            let mut request = Request::new(message);
            request.set_timeout(CALL_TIMEOUT);
            let codec = ProstCodec::<M, R>::default();
            grpc.unary(request, method(self.service, name)?, codec)
                .await
        };
        match tokio::time::timeout(CALL_TIMEOUT, call).await {
            Ok(Ok(response)) => Ok(response.into_inner()),
            Ok(Err(status)) => Err(DraError(format!("{name}: {}", status.message()))),
            Err(_) => Err(DraError(format!(
                "{name}: DRA driver {} did not answer within {CALL_TIMEOUT:?}",
                self.driver
            ))),
        }
    }

    pub(super) async fn prepare(
        &self,
        claims: Vec<v1::Claim>,
    ) -> Result<v1::NodePrepareResourcesResponse, DraError> {
        let request = v1::NodePrepareResourcesRequest { claims };
        self.unary("NodePrepareResources", request).await
    }

    pub(super) async fn unprepare(
        &self,
        claims: Vec<v1::Claim>,
    ) -> Result<v1::NodeUnprepareResourcesResponse, DraError> {
        let request = v1::NodeUnprepareResourcesRequest { claims };
        self.unary("NodeUnprepareResources", request).await
    }

    pub(super) fn reports_health(&self) -> bool {
        self.health_service.is_some()
    }

    /// The driver's reports of the health of its devices, until it ends the stream.
    pub(super) async fn watch_resources(
        &self,
    ) -> Result<Streaming<health::v1::NodeWatchResourcesResponse>, Status> {
        let service = self
            .health_service
            .ok_or_else(|| Status::unimplemented("the driver announced no health service"))?;
        let mut grpc = Grpc::new(self.channel.clone());
        grpc.ready()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let codec = ProstCodec::<
            health::v1::NodeWatchResourcesRequest,
            health::v1::NodeWatchResourcesResponse,
        >::default();
        let request = Request::new(health::v1::NodeWatchResourcesRequest {});
        let path = method(service, "NodeWatchResources")?;
        Ok(grpc
            .server_streaming(request, path, codec)
            .await?
            .into_inner())
    }

    async fn answers(&self) -> bool {
        tokio::net::UnixStream::connect(&self.endpoint)
            .await
            .is_ok()
    }
}

struct Entry {
    plugin: Plugin,
    connected: bool,
    health_stream: Option<AbortHandle>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Some(stream) = &self.health_stream {
            stream.abort();
        }
    }
}

#[derive(Default)]
pub(super) struct Plugins {
    /// Per driver in the order of registration.
    by_driver: RwLock<HashMap<String, Vec<Entry>>>,
}

fn validate_driver_name(driver: &str) -> Result<(), String> {
    let problems = if driver.is_empty() {
        vec!["Required value".to_owned()]
    } else if driver.len() > MAX_DRIVER_NAME {
        vec![format!("must be no more than {MAX_DRIVER_NAME} characters")]
    } else {
        name_is_dns_subdomain(&driver.to_ascii_lowercase(), false)
    };
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "invalid DRA driver name: driverName: Invalid value: {driver:?}: {}",
            problems.join("; ")
        ))
    }
}

fn validate_endpoint(endpoint: &Path) -> Result<(), String> {
    let shown = endpoint.display();
    let Some(text) = endpoint.to_str().filter(|text| !text.is_empty()) else {
        return Err("empty DRA plugin endpoint".to_owned());
    };
    if !endpoint.is_absolute() {
        return Err(format!(
            "DRA plugin endpoint \"{shown}\" must be an absolute path"
        ));
    }
    if text.len() > MAX_ENDPOINT {
        return Err(format!(
            "DRA plugin endpoint \"{shown}\" must not be longer than {} bytes",
            MAX_ENDPOINT + 1
        ));
    }
    if text.contains(['?', '#', '%']) {
        return Err(format!(
            "DRA plugin endpoint \"{shown}\" must be a plain path"
        ));
    }
    Ok(())
}

/// The services to use with a plugin: the first it lists that the agent speaks, and the
/// newest health service it offers.
fn choose_services(
    driver: &str,
    endpoint: &Path,
    announced: &[String],
) -> Result<(&'static str, Option<&'static str>), String> {
    let invalid = |reason: String| {
        format!(
            "invalid supported gRPC versions of DRA driver plugin {driver} at endpoint {}: {reason}",
            endpoint.display()
        )
    };
    if announced.is_empty() {
        return Err(invalid(
            "empty list of supported gRPC services (aka supported versions)".to_owned(),
        ));
    }
    let service = announced
        .iter()
        .find_map(|name| PLUGIN_SERVICES.iter().find(|s| s.announced == name))
        .ok_or_else(|| {
            let ours: Vec<&str> = PLUGIN_SERVICES.iter().map(|s| s.announced).collect();
            invalid(format!(
                "none of services supported by the plugin ({announced:?}) are supported by the kubelet ({ours:?})"
            ))
        })?;
    let health = HEALTH_SERVICES
        .iter()
        .find(|s| announced.iter().any(|name| name == s.announced));
    Ok((service.grpc, health.map(|s| s.grpc)))
}

impl Plugins {
    /// Checks what a plugin announces and takes it up. The plugin counts as answering
    /// only once [`Self::probe`] reached it.
    pub(super) fn add(
        &self,
        driver: &str,
        endpoint: &Path,
        announced: &[String],
    ) -> Result<Plugin, String> {
        validate_driver_name(driver)?;
        validate_endpoint(endpoint)?;
        let (service, health_service) = choose_services(driver, endpoint, announced)?;
        let channel = channel(endpoint).map_err(|error| {
            format!(
                "create gRPC connection to DRA driver {driver} plugin at endpoint {}: {error}",
                endpoint.display()
            )
        })?;
        let mut drivers = self
            .by_driver
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if drivers.values().map(Vec::len).sum::<usize>() >= MAX_PLUGINS {
            return Err(format!("this node already has {MAX_PLUGINS} DRA plugins"));
        }
        let entries = drivers.entry(driver.to_owned()).or_default();
        if entries
            .iter()
            .any(|entry| entry.plugin.endpoint == endpoint)
        {
            return Err(format!(
                "endpoint {} already registered for DRA driver plugin {driver}",
                endpoint.display()
            ));
        }
        let plugin = Plugin {
            driver: driver.to_owned(),
            endpoint: endpoint.to_path_buf(),
            channel,
            service,
            health_service,
        };
        entries.push(Entry {
            plugin: plugin.clone(),
            connected: false,
            health_stream: None,
        });
        Ok(plugin)
    }

    /// Ties the task that reads a plugin's health reports to the plugin's registration.
    pub(super) fn set_health_stream(&self, plugin: &Plugin, stream: AbortHandle) {
        let mut drivers = self
            .by_driver
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = drivers.get_mut(&plugin.driver).and_then(|entries| {
            entries
                .iter_mut()
                .find(|e| e.plugin.endpoint == plugin.endpoint)
        });
        match entry {
            Some(entry) => entry.health_stream = Some(stream),
            None => stream.abort(),
        }
    }

    pub(super) fn remove(&self, driver: &str, endpoint: &Path) {
        let mut drivers = self
            .by_driver
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entries) = drivers.get_mut(driver) {
            entries.retain(|entry| entry.plugin.endpoint != endpoint);
            if entries.is_empty() {
                drivers.remove(driver);
            }
        }
    }

    /// The plugin to call for a driver: the newest that answers, else the newest.
    pub(super) fn get(&self, driver: &str) -> Result<Plugin, DraError> {
        if driver.is_empty() {
            return Err(DraError("DRA driver name is empty".to_owned()));
        }
        let drivers = self
            .by_driver
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let entries = drivers.get(driver).map_or(&[][..], Vec::as_slice);
        entries
            .iter()
            .rev()
            .find(|entry| entry.connected)
            .or(entries.last())
            .map(|entry| entry.plugin.clone())
            .ok_or_else(|| DraError(format!("DRA driver {driver} is not registered")))
    }

    /// Whether any plugin of the driver answers.
    pub(super) fn usable(&self, driver: &str) -> bool {
        let drivers = self
            .by_driver
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        drivers
            .get(driver)
            .is_some_and(|entries| entries.iter().any(|entry| entry.connected))
    }

    /// Finds out which plugins answer on their sockets. Returns the drivers for which
    /// that changed.
    pub(super) async fn probe(&self) -> Vec<String> {
        let plugins: Vec<Plugin> = {
            let drivers = self
                .by_driver
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            let entries = drivers.values().flatten();
            entries.map(|entry| entry.plugin.clone()).collect()
        };
        let mut answers = Vec::with_capacity(plugins.len());
        for plugin in plugins {
            let connected = plugin.answers().await;
            answers.push((plugin, connected));
        }
        let mut changed = Vec::new();
        let mut drivers = self
            .by_driver
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        for (plugin, connected) in answers {
            let entry = drivers.get_mut(&plugin.driver).and_then(|entries| {
                entries
                    .iter_mut()
                    .find(|e| e.plugin.endpoint == plugin.endpoint)
            });
            if let Some(entry) = entry
                && entry.connected != connected
            {
                entry.connected = connected;
                changed.push(plugin.driver);
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn the_services_of_a_plugin_are_chosen() {
        let endpoint = Path::new("/var/lib/kubelet/plugins/dra.sock");
        let choose = |list: &[&str]| choose_services("dra.example.com", endpoint, &names(list));
        let v1 = "k8s.io.kubelet.pkg.apis.dra.v1.DRAPlugin";
        let v1beta1 = "k8s.io.kubelet.pkg.apis.dra.v1beta1.DRAPlugin";
        assert_eq!(choose(&["v1.DRAPlugin"]), Ok((v1, None)));
        assert_eq!(choose(&["v1beta1.DRAPlugin"]), Ok((v1beta1, None)));
        // The plugin's order decides between the versions of its own service.
        assert_eq!(
            choose(&["v1beta1.DRAPlugin", "v1.DRAPlugin"]),
            Ok((v1beta1, None))
        );
        assert_eq!(
            choose(&["v1.DRAPlugin", "v1alpha1.DRAResourceHealth"]),
            Ok((v1, Some("v1alpha1.DRAResourceHealth")))
        );
        // The agent's order decides between the health services.
        assert_eq!(
            choose(&[
                "v1alpha1.DRAResourceHealth",
                "v1.DRAResourceHealth",
                "v1.DRAPlugin"
            ]),
            Ok((v1, Some("v1.DRAResourceHealth")))
        );
        assert_eq!(choose(&["unknown", "v1.DRAPlugin"]), Ok((v1, None)));
        let empty = choose(&[]).unwrap_err();
        assert!(
            empty.contains("empty list of supported gRPC services"),
            "{empty}"
        );
        let foreign = choose(&["v1alpha4.DRAPlugin", "1.0.0"]).unwrap_err();
        assert!(
            foreign.contains("none of services supported by the plugin"),
            "{foreign}"
        );
    }

    #[test]
    fn driver_names_are_checked() {
        for valid in ["dra.example.com", "DRA.Example.COM", "a", &"a".repeat(63)] {
            assert_eq!(validate_driver_name(valid), Ok(()), "{valid}");
        }
        for invalid in [
            "",
            "dra/example",
            "-dra.example.com",
            "dra example",
            &"a".repeat(64),
        ] {
            let error = validate_driver_name(invalid).unwrap_err();
            assert!(error.starts_with("invalid DRA driver name"), "{error}");
        }
    }

    #[test]
    fn endpoints_are_plain_absolute_paths_that_fit_a_socket_address() {
        let longest = format!("/{}", "a".repeat(106));
        for valid in [
            "/var/lib/kubelet/plugins/dra.sock",
            "/a b/dra.sock",
            &longest,
        ] {
            assert_eq!(validate_endpoint(Path::new(valid)), Ok(()), "{valid}");
        }
        let too_long = format!("/{}", "a".repeat(107));
        let cases = [
            ("", "empty DRA plugin endpoint"),
            ("relative/dra.sock", "must be an absolute path"),
            (too_long.as_str(), "must not be longer than 108 bytes"),
            ("/plugins/dra.sock?x=y", "must be a plain path"),
            ("/plugins/dra.sock#frag", "must be a plain path"),
            ("/plugins/%2e%2e/dra.sock", "must be a plain path"),
        ];
        for (endpoint, expected) in cases {
            let error = validate_endpoint(Path::new(endpoint)).unwrap_err();
            assert!(error.contains(expected), "{endpoint}: {error}");
        }
    }

    #[tokio::test]
    async fn a_driver_keeps_several_plugins_and_the_newest_is_used() {
        let plugins = Plugins::default();
        let versions = names(&["v1.DRAPlugin"]);
        let (old, new) = (
            Path::new("/tmp/v8s-dra-old.sock"),
            Path::new("/tmp/v8s-dra-new.sock"),
        );
        assert!(plugins.get("dra.example.com").is_err());
        assert!(
            plugins
                .get("")
                .unwrap_err()
                .to_string()
                .contains("is empty")
        );
        plugins.add("dra.example.com", old, &versions).unwrap();
        plugins.add("dra.example.com", new, &versions).unwrap();
        let twice = plugins.add("dra.example.com", new, &versions).unwrap_err();
        assert!(
            twice.contains("already registered for DRA driver plugin"),
            "{twice}"
        );
        assert_eq!(plugins.get("dra.example.com").unwrap().endpoint, new);
        assert!(!plugins.usable("dra.example.com"));

        plugins.remove("dra.example.com", Path::new("/tmp/v8s-dra-unknown.sock"));
        plugins.remove("dra.example.com", new);
        assert_eq!(plugins.get("dra.example.com").unwrap().endpoint, old);
        plugins.remove("dra.example.com", old);
        let gone = plugins.get("dra.example.com").unwrap_err();
        assert_eq!(
            gone.to_string(),
            "DRA driver dra.example.com is not registered"
        );
    }

    #[tokio::test]
    async fn no_more_plugins_than_the_bound() {
        let plugins = Plugins::default();
        let versions = names(&["v1.DRAPlugin"]);
        for index in 0..MAX_PLUGINS {
            let endpoint = format!("/tmp/v8s-dra-{index}.sock");
            plugins
                .add("dra.example.com", Path::new(&endpoint), &versions)
                .unwrap();
        }
        let refused = plugins
            .add(
                "other.example.com",
                Path::new("/tmp/v8s-dra-more.sock"),
                &versions,
            )
            .unwrap_err();
        assert!(refused.contains("already has 64 DRA plugins"), "{refused}");
    }
}
