//! The `kubernetes` Service in the `default` namespace and the Endpoints and EndpointSlice
//! that point it at the API server.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

use crate::cidr::Cidr;
use crate::endpoints::ENDPOINTS;
use crate::endpointslice::{ENDPOINT_SLICES, LABEL_SERVICE_NAME};
use crate::endpointslice_mirroring::LABEL_SKIP_MIRROR;
use crate::framework::Shutdown;

const SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");
const NAMESPACE: &str = "default";
const NAME: &str = "kubernetes";
const PORT_NAME: &str = "https";

/// How often the objects are put right again.
const INTERVAL: Duration = Duration::from_secs(10);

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

fn subsets(config: &KubernetesServiceConfig) -> Value {
    json!([{
        "addresses": [{"ip": config.advertise_address.to_string()}],
        "ports": [{"name": PORT_NAME, "port": config.secure_port, "protocol": "TCP"}],
    }])
}

/// The Endpoints object as it has to be, or `None` when `current` already is.
fn endpoints(config: &KubernetesServiceConfig, current: Option<&Value>) -> Option<Value> {
    let subsets = subsets(config);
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

fn slice(config: &KubernetesServiceConfig) -> Value {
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
        "endpoints": [{
            "addresses": [config.advertise_address.to_string()],
            "conditions": {"ready": true},
        }],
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
}

impl KubernetesService {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, config: KubernetesServiceConfig) -> Self {
        Self {
            client,
            config,
            leaving: Arc::default(),
        }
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
        match tokio::time::timeout(INTERVAL, self.remove_endpoints()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(%error, "unable to remove endpoints from kubernetes service");
            }
            Err(_) => tracing::warn!("removing endpoints from kubernetes service timed out"),
        }
    }

    /// Reconciles every [`INTERVAL`] until shutdown, then takes this server out of the
    /// Endpoints and the EndpointSlice.
    pub async fn run(&self, mut shutdown: Shutdown) {
        let mut ticks = tokio::time::interval(INTERVAL);
        loop {
            tokio::select! {
                _ = ticks.tick() => {}
                _ = shutdown.wait_for(|stop| *stop) => break,
            }
            if self.leaving.load(Ordering::Relaxed) {
                continue;
            }
            if let Err(error) = self.reconcile().await {
                tracing::warn!(%error, "unable to sync kubernetes service");
            }
        }
        // A store that cannot be reached must not hold up the shutdown for long.
        match tokio::time::timeout(2 * INTERVAL, self.remove_endpoints()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::warn!(%error, "unable to remove endpoints from kubernetes service");
            }
            Err(_) => tracing::warn!("removing endpoints from kubernetes service timed out"),
        }
    }

    /// Leaves the Endpoints and the EndpointSlice without this server's address.
    async fn remove_endpoints(&self) -> Result<(), Status> {
        let options = WriteOptions::default();
        let address = self.config.advertise_address.to_string();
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

    /// Creates the Service if it is missing and makes the Endpoints and the EndpointSlice
    /// name exactly this API server.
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

        let scope = ResourceScope::namespaced(ENDPOINTS, NAMESPACE);
        let current = self.get(ENDPOINTS).await?;
        if let Some(new) = endpoints(&self.config, current.as_ref()) {
            if current.is_some() {
                self.client
                    .update(&scope.object(NAME), body(&new), &options)
                    .await?;
            } else {
                self.client.create(&scope, body(&new), &options).await?;
            }
        }

        let scope = ResourceScope::namespaced(ENDPOINT_SLICES, NAMESPACE);
        let wanted = slice(&self.config);
        match self.get(ENDPOINT_SLICES).await? {
            None => match self.client.create(&scope, body(&wanted), &options).await {
                Ok(_) => {}
                Err(status) if status.is_already_exists() => {}
                Err(status) => return Err(status),
            },
            // The address type of a slice cannot change.
            Some(current) if current["addressType"] != wanted["addressType"] => {
                self.client
                    .delete(
                        &scope.object(NAME),
                        &v8s_api::client::DeleteOptions::default(),
                    )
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
        Ok(())
    }
}

#[cfg(test)]
mod tests;
