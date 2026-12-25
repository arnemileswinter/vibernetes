//! The `kubernetes` Service in the `default` namespace and the Endpoints and EndpointSlice
//! that point it at the API servers. Every server keeps a Lease for its own address; the
//! Service points at the servers whose lease is renewed.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::{Client, DeleteOptions, ListOptions, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_api::time::MicroTime;

use crate::cidr::Cidr;
use crate::endpoints::ENDPOINTS;
use crate::endpointslice::{ENDPOINT_SLICES, LABEL_SERVICE_NAME};
use crate::endpointslice_mirroring::LABEL_SKIP_MIRROR;
use crate::framework::Shutdown;

const LEASES: GroupVersionResource =
    GroupVersionResource::from_static("coordination.k8s.io", "v1", "leases");
const LEASE_NAMESPACE: &str = "kube-system";
const LABEL_IDENTITY: &str = "apiserver.kubernetes.io/identity";
const IDENTITY: &str = "kube-apiserver";
const SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");
const NAMESPACE: &str = "default";
const NAME: &str = "kubernetes";
const PORT_NAME: &str = "https";
const CONFIG_MAPS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "configmaps");
/// Where every server names its consensus port and its addresses, under the address it
/// holds its lease with: nodes close those ports to their pods.
const CONTROL_PORTS: &str = "vibernetes-control-ports";

/// How often the objects are put right again.
const INTERVAL: Duration = Duration::from_secs(10);
/// A server whose lease was not renewed for this long is taken out by the others.
const LEASE_DURATION: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubernetesServiceConfig {
    /// The address clients inside the cluster reach the API server at.
    pub advertise_address: IpAddr,
    /// The port the API server listens on at that address.
    pub secure_port: u16,
    /// The range Service IPs come from; the Service gets its first address.
    pub service_cidr: Cidr,
    /// The port of the Service.
    pub service_port: u16,
    /// What this server names in the control ports of the cluster, if it takes part.
    pub control: Option<ControlPorts>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPorts {
    /// The port this server speaks to the other servers at.
    pub port: u16,
    /// Every address of this server.
    pub addresses: Vec<IpAddr>,
}

fn service(config: &KubernetesServiceConfig) -> Option<Value> {
    Some(json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": NAME,
            "namespace": NAMESPACE,
            "labels": {"provider": "kubernetes", "component": "apiserver"},
        },
        "spec": {
            "ports": [{
                "name": PORT_NAME,
                "protocol": "TCP",
                "port": config.service_port,
                "targetPort": config.secure_port,
            }],
            "clusterIP": config.service_cidr.nth(1)?.to_string(),
            "ipFamilyPolicy": "SingleStack",
            "sessionAffinity": "None",
            "type": "ClusterIP",
        },
    }))
}

fn lease_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => format!("apiserver-{address}"),
        // The text of an IPv6 address is no object name.
        IpAddr::V6(address) => format!("apiserver-{:032x}", u128::from(address)),
    }
}

fn lease_spec(address: IpAddr) -> Value {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let renewed = MicroTime::from_unix(
        i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX),
        since_epoch.subsec_nanos(),
    );
    json!({
        "holderIdentity": address.to_string(),
        "leaseDurationSeconds": LEASE_DURATION.as_secs(),
        "renewTime": renewed.to_string(),
    })
}

fn subsets(config: &KubernetesServiceConfig, servers: &[IpAddr]) -> Value {
    let addresses: Vec<Value> = servers
        .iter()
        .map(|server| json!({"ip": server.to_string()}))
        .collect();
    json!([{
        "addresses": addresses,
        "ports": [{"name": PORT_NAME, "port": config.secure_port, "protocol": "TCP"}],
    }])
}

/// The Endpoints object as it has to be, or `None` when `current` already is.
fn endpoints(
    config: &KubernetesServiceConfig,
    servers: &[IpAddr],
    current: Option<&Value>,
) -> Option<Value> {
    let subsets = subsets(config, servers);
    let Some(current) = current else {
        return Some(json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": {
                "name": NAME,
                "namespace": NAMESPACE,
                "labels": {LABEL_SKIP_MIRROR: "true"},
            },
            "subsets": subsets,
        }));
    };
    let skips_mirror = current["metadata"]["labels"][LABEL_SKIP_MIRROR] == "true";
    if skips_mirror && current["subsets"] == subsets {
        return None;
    }
    let mut new = current.clone();
    new["metadata"]["labels"][LABEL_SKIP_MIRROR] = json!("true");
    new["subsets"] = subsets;
    Some(new)
}

fn slice(config: &KubernetesServiceConfig, servers: &[IpAddr]) -> Value {
    let endpoints: Vec<Value> = servers
        .iter()
        .map(|server| json!({"addresses": [server.to_string()], "conditions": {"ready": true}}))
        .collect();
    let address_type = if config.advertise_address.is_ipv6() {
        "IPv6"
    } else {
        "IPv4"
    };
    json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": NAME,
            "namespace": NAMESPACE,
            "labels": {LABEL_SERVICE_NAME: NAME},
        },
        "addressType": address_type,
        "endpoints": endpoints,
        "ports": [{"name": PORT_NAME, "port": config.secure_port, "protocol": "TCP"}],
    })
}

fn slice_is_current(current: &Value, wanted: &Value) -> bool {
    ["endpoints", "ports"]
        .iter()
        .all(|field| current[field] == wanted[field])
        && current["metadata"]["labels"] == wanted["metadata"]["labels"]
}

fn body(value: &Value) -> Bytes {
    Bytes::from(value.to_string())
}

pub struct KubernetesService {
    client: Arc<dyn Client>,
    config: KubernetesServiceConfig,
    /// Set once this server is on its way out: its address is not put back.
    leaving: Arc<AtomicBool>,
    ready: Box<dyn Fn() -> bool + Send + Sync>,
    /// Per lease of another server: the renewal last seen and when it was first seen. A
    /// lease runs out by this server's own clock, whatever the other's clock says.
    seen: Mutex<HashMap<String, (String, tokio::time::Instant)>>,
}

impl KubernetesService {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, config: KubernetesServiceConfig) -> Self {
        Self {
            client,
            config,
            leaving: Arc::default(),
            ready: Box::new(|| true),
            seen: Mutex::default(),
        }
    }

    /// Registers this server only while `ready` says it is; a server that stays unready
    /// lets its lease run out.
    #[must_use]
    pub fn ready_when(mut self, ready: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.ready = Box::new(ready);
        self
    }

    /// Shares the signal that this server is leaving with whoever else holds `leaving`.
    #[must_use]
    pub fn leaving_with(mut self, leaving: Arc<AtomicBool>) -> Self {
        self.leaving = leaving;
        self
    }

    /// Takes this server out of the Endpoints and the EndpointSlice for good, before it
    /// stops accepting connections, so that clients are sent elsewhere first.
    pub async fn leave(&self) {
        self.leaving.store(true, Ordering::Relaxed);
        self.withdraw().await;
    }

    /// Gives up the lease and the addresses. A store that cannot be reached must not hold
    /// up the shutdown for long; the other servers then take this one out when its lease
    /// has run out.
    async fn withdraw(&self) {
        match tokio::time::timeout(INTERVAL, self.remove_endpoints()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(%error, "unable to remove endpoints from kubernetes service");
            }
            Err(_) => tracing::warn!("removing endpoints from kubernetes service timed out"),
        }
    }

    /// While this server is ready, reconciles every [`INTERVAL`] until shutdown, then takes
    /// this server out of the Endpoints and the EndpointSlice.
    pub async fn run(&self, mut shutdown: Shutdown) {
        let mut ticks = tokio::time::interval(INTERVAL);
        loop {
            tokio::select! {
                _ = ticks.tick() => {}
                _ = shutdown.wait_for(|stop| *stop) => break,
            }
            if self.leaving.load(Ordering::Relaxed) || !(self.ready)() {
                continue;
            }
            if let Err(error) = self.reconcile().await {
                tracing::warn!(%error, "unable to sync kubernetes service");
            }
        }
        self.withdraw().await;
    }

    /// Renews this server's lease, creating it when it is missing.
    async fn renew(&self) -> Result<(), Status> {
        let options = WriteOptions::default();
        let address = self.config.advertise_address;
        let name = lease_name(address);
        let scope = ResourceScope::namespaced(LEASES, LEASE_NAMESPACE);
        let target = scope.object(name.as_str());
        match self.client.get(&target).await {
            Ok(object) => {
                let mut lease: Value = object.decode().map_err(Status::internal_error)?;
                lease["spec"] = lease_spec(address);
                self.client.update(&target, body(&lease), &options).await?;
            }
            Err(status) if status.is_not_found() => {
                let lease = json!({
                    "apiVersion": "coordination.k8s.io/v1",
                    "kind": "Lease",
                    "metadata": {
                        "name": name,
                        "namespace": LEASE_NAMESPACE,
                        "labels": {LABEL_IDENTITY: IDENTITY},
                    },
                    "spec": lease_spec(address),
                });
                self.client.create(&scope, body(&lease), &options).await?;
            }
            Err(status) => return Err(status),
        }
        Ok(())
    }

    /// The servers holding a lease, this one included, in a stable order. Leases that
    /// were not renewed for [`LEASE_DURATION`] are deleted on the way.
    async fn servers(&self) -> Result<Vec<IpAddr>, Status> {
        let own = self.config.advertise_address;
        let own_lease = lease_name(own);
        let scope = ResourceScope::namespaced(LEASES, LEASE_NAMESPACE);
        let options = ListOptions {
            label_selector: Some(format!("{LABEL_IDENTITY}={IDENTITY}")),
            ..ListOptions::default()
        };
        let leases = self.client.list(&scope, &options).await?;
        let now = tokio::time::Instant::now();
        let mut servers = vec![own];
        let mut expired = Vec::new();
        let mut listed = Vec::new();
        for object in &leases.items {
            let lease: Value = object.decode().map_err(Status::internal_error)?;
            let Some(name) = lease["metadata"]["name"].as_str() else {
                continue;
            };
            if name == own_lease {
                continue;
            }
            listed.push(name.to_owned());
            let renewed = lease["spec"]["renewTime"].as_str().unwrap_or_default();
            let first_seen = {
                let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
                let known = seen
                    .get(name)
                    .filter(|entry| entry.0 == renewed)
                    .map(|entry| entry.1);
                known.unwrap_or_else(|| {
                    seen.insert(name.to_owned(), (renewed.to_owned(), now));
                    now
                })
            };
            if now.duration_since(first_seen) >= LEASE_DURATION {
                expired.push(name.to_owned());
                continue;
            }
            let holder = lease["spec"]["holderIdentity"].as_str();
            if let Some(server) = holder.and_then(|holder| holder.parse::<IpAddr>().ok()) {
                // A slice holds one address family.
                if server.is_ipv6() == own.is_ipv6() {
                    servers.push(server);
                }
            }
        }
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|name, _| listed.contains(name) && !expired.contains(name));
        for name in expired {
            tracing::info!(lease = %name, "an API server no longer renews its lease; removing it");
            match self
                .client
                .delete(&scope.object(name.as_str()), &DeleteOptions::default())
                .await
            {
                Ok(_) => {}
                Err(status) if status.is_not_found() => {}
                Err(status) => return Err(status),
            }
        }
        servers.sort_unstable();
        servers.dedup();
        Ok(servers)
    }

    /// Gives up this server's lease and leaves the Endpoints and the EndpointSlice without
    /// its address.
    async fn remove_endpoints(&self) -> Result<(), Status> {
        let options = WriteOptions::default();
        let address = self.config.advertise_address.to_string();
        let lease = ResourceScope::namespaced(LEASES, LEASE_NAMESPACE)
            .object(lease_name(self.config.advertise_address).as_str());
        match self.client.delete(&lease, &DeleteOptions::default()).await {
            Ok(_) => {}
            Err(status) if status.is_not_found() => {}
            Err(status) => return Err(status),
        }
        if let Some(mut endpoints) = self.get(ENDPOINTS).await? {
            for subset in endpoints["subsets"].as_array_mut().into_iter().flatten() {
                if let Some(addresses) = subset["addresses"].as_array_mut() {
                    addresses.retain(|a| a["ip"] != *address);
                }
            }
            if let Some(subsets) = endpoints["subsets"].as_array_mut() {
                subsets.retain(|s| s["addresses"].as_array().is_some_and(|a| !a.is_empty()));
            }
            let target = ResourceScope::namespaced(ENDPOINTS, NAMESPACE).object(NAME);
            self.client
                .update(&target, body(&endpoints), &options)
                .await?;
        }
        if let Some(mut slice) = self.get(ENDPOINT_SLICES).await? {
            if let Some(endpoints) = slice["endpoints"].as_array_mut() {
                endpoints.retain(|e| {
                    !e["addresses"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|a| a == &*address))
                });
            }
            let target = ResourceScope::namespaced(ENDPOINT_SLICES, NAMESPACE).object(NAME);
            self.client.update(&target, body(&slice), &options).await?;
        }
        Ok(())
    }

    async fn get(&self, gvr: GroupVersionResource) -> Result<Option<Value>, Status> {
        let target = ResourceScope::namespaced(gvr, NAMESPACE).object(NAME);
        match self.client.get(&target).await {
            Ok(object) => object.decode().map(Some).map_err(Status::internal_error),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(status),
        }
    }

    /// Creates the Service if it is missing, renews this server's lease and makes the
    /// Endpoints and the EndpointSlice name exactly the API servers that hold one.
    ///
    /// # Errors
    /// When the service range has no usable address or a request fails.
    pub async fn reconcile(&self) -> Result<(), Status> {
        let options = WriteOptions::default();
        let services = ResourceScope::namespaced(SERVICES, NAMESPACE);
        if self.get(SERVICES).await?.is_none() {
            let service = service(&self.config).ok_or_else(|| {
                Status::internal_error(format_args!(
                    "service range {} has no address for the kubernetes service",
                    self.config.service_cidr
                ))
            })?;
            match self
                .client
                .create(&services, body(&service), &options)
                .await
            {
                Ok(_) => {}
                Err(status) if status.is_already_exists() => {}
                Err(status) => return Err(status),
            }
        }

        self.renew().await?;
        let servers = self.servers().await?;

        let scope = ResourceScope::namespaced(ENDPOINTS, NAMESPACE);
        let current = self.get(ENDPOINTS).await?;
        if let Some(new) = endpoints(&self.config, &servers, current.as_ref()) {
            if current.is_some() {
                self.client
                    .update(&scope.object(NAME), body(&new), &options)
                    .await?;
            } else {
                self.client.create(&scope, body(&new), &options).await?;
            }
        }

        let scope = ResourceScope::namespaced(ENDPOINT_SLICES, NAMESPACE);
        let wanted = slice(&self.config, &servers);
        match self.get(ENDPOINT_SLICES).await? {
            None => match self.client.create(&scope, body(&wanted), &options).await {
                Ok(_) => {}
                Err(status) if status.is_already_exists() => {}
                Err(status) => return Err(status),
            },
            // The address type of a slice cannot change.
            Some(current) if current["addressType"] != wanted["addressType"] => {
                self.client
                    .delete(&scope.object(NAME), &DeleteOptions::default())
                    .await?;
                self.client.create(&scope, body(&wanted), &options).await?;
            }
            Some(current) if slice_is_current(&current, &wanted) => {}
            Some(_) => {
                self.client
                    .update(&scope.object(NAME), body(&wanted), &options)
                    .await?;
            }
        }
        if let Some(control) = &self.config.control {
            self.publish_control_ports(control, &servers).await?;
        }
        Ok(())
    }

    /// Keeps this server's entry in the control ports and drops the entries of servers
    /// that hold no lease any more.
    async fn publish_control_ports(
        &self,
        control: &ControlPorts,
        servers: &[IpAddr],
    ) -> Result<(), Status> {
        let options = WriteOptions::default();
        let scope = ResourceScope::namespaced(CONFIG_MAPS, LEASE_NAMESPACE);
        let own = self.config.advertise_address.to_string();
        let entry = json!({"port": control.port, "addresses": control.addresses}).to_string();
        let current = match self.client.get(&scope.object(CONTROL_PORTS)).await {
            Ok(object) => Some(object.decode::<Value>().map_err(Status::internal_error)?),
            Err(status) if status.is_not_found() => None,
            Err(status) => return Err(status),
        };
        let Some(mut current) = current else {
            let new = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": CONTROL_PORTS, "namespace": LEASE_NAMESPACE},
                "data": {own: entry},
            });
            return match self.client.create(&scope, body(&new), &options).await {
                Ok(_) => Ok(()),
                // Another server was first; the next round adds this one.
                Err(status) if status.is_already_exists() => Ok(()),
                Err(status) => Err(status),
            };
        };
        let mut data = current["data"].as_object().cloned().unwrap_or_default();
        data.retain(|address, _| servers.iter().any(|server| server.to_string() == *address));
        data.insert(own, Value::String(entry));
        if current["data"].as_object() == Some(&data) {
            return Ok(());
        }
        // The update carries the version read, so two servers never undo each other.
        current["data"] = Value::Object(data);
        self.client
            .update(&scope.object(CONTROL_PORTS), body(&current), &options)
            .await
            .map(drop)
    }
}

#[cfg(test)]
mod tests;
