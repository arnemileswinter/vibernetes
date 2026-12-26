//! The parts of the pod network that the node leaves to a program the operator installs.
//! What an earlier agent built for such a part is taken away: nothing may look as if it
//! were in force when it is not.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::Pod;
use v8s_api::client::{Client, Patch, WriteOptions};
use v8s_api::ident::ResourceRef;
use v8s_proxy::TableId;

use super::nft::{MESH_INTERFACE, delete_table};
use super::peers::{ENDPOINT_ANNOTATION, NodeInfo, PUBLIC_KEY_ANNOTATION};
use super::teardown::{absent, service_tables};
use super::{HostPort, NetworkError, PodNetwork, RETRY_AFTER, conflist, policy};
use crate::api::NODES;
use crate::cri::{Runtime, v1};

/// Who links the pods of a node to the network and judges what they send. Policies of the
/// node over links of others are not among them: the node cannot tell whether what those
/// links carry passes the kernel's packet filter, where its policies are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Provider {
    /// The node: links, mesh, host ports and network policies.
    #[default]
    Node,
    /// The node, but for the network policies.
    NodeWithoutPolicies,
    /// A CNI plugin of the operator, and whatever enforces network policies with it.
    Foreign,
}

impl Provider {
    pub(crate) const fn has_links(self) -> bool {
        !matches!(self, Self::Foreign)
    }

    pub(crate) const fn has_policies(self) -> bool {
        matches!(self, Self::Node)
    }
}

impl PodNetwork {
    /// What the node waits for while its runtime has no network.
    pub(crate) fn awaits(&self) -> Option<&'static str> {
        (!self.config.provider.has_links()).then_some(
            "the pod network is turned off on this node, so a CNI plugin has to be installed",
        )
    }

    /// Tries until nothing is left of the parts that are not the node's. Until then the node
    /// is not ready and takes no pods into the pod network.
    pub(super) async fn leave_parts<R: Runtime>(&self, runtime: &R) {
        let leaves_parts = !self.config.provider.has_policies() || !self.config.services;
        if let Some(mut mismatch) = self.config.mismatch.clone().filter(|_| leaves_parts) {
            // What the cluster still counts on stays in force.
            let _ = mismatch.wait_for(Option::is_none).await;
        }
        while let Err(error) = self.remove_left_parts(runtime).await {
            tracing::error!(%error, "the pod network is not what this node was told to have");
            self.status().not_ready = Some(error.to_string());
            tokio::time::sleep(RETRY_AFTER).await;
        }
    }

    pub(super) async fn remove_left_parts<R: Runtime>(
        &self,
        runtime: &R,
    ) -> Result<(), NetworkError> {
        let provider = self.config.provider;
        let conflist = self.config.cni_conf_dir.join(conflist::FILE_NAME);
        // Where the node's own configuration is, no other plugin has linked a pod.
        if !(provider.has_links() && conflist.exists()) {
            self.check_links(runtime).await?;
        }
        let mut tables = Vec::new();
        if !provider.has_policies() {
            tables.push(policy::TABLE.to_owned());
        }
        if !self.config.services {
            tables.extend(service_tables());
        }
        for table in tables {
            if self.nft.table(&table) == TableId::Absent {
                continue;
            }
            tracing::warn!(table, "removing the rules of a part that is turned off");
            let removed = self.nft.apply(&delete_table(&table)).await;
            removed.map_err(|error| NetworkError::Leftover(table, error))?;
        }
        if provider.has_links() {
            return Ok(());
        }
        let removed = self.kernel().remove_link(MESH_INTERFACE);
        removed.map_err(|error| NetworkError::Leftover(MESH_INTERFACE.to_owned(), error))?;
        absent(std::fs::remove_file(&conflist))
            .map_err(|error| NetworkError::Leftover(conflist.display().to_string(), error))
    }

    /// Fails while a pod runs over a link of the kind this node is told not to have: its
    /// policies and its way to other nodes are those of the network that made the link.
    async fn check_links<R: Runtime>(&self, runtime: &R) -> Result<(), NetworkError> {
        let has_links = self.config.provider.has_links();
        for (id, sandbox) in Self::sandboxes_to_adopt(runtime).await? {
            let is_leased = |ip| conflist::is_leased_to(&self.config.ipam_dir, ip, &id);
            if sandbox.ips.iter().any(is_leased) != has_links {
                let (namespace, name) = sandbox.pod;
                let network = if has_links {
                    "another CNI plugin"
                } else {
                    "the node, which is turned off"
                };
                return Err(NetworkError::OtherLinks(format!(
                    "pod {namespace}/{name} still runs in the pod network of {network}"
                )));
            }
        }
        Ok(())
    }

    /// One pass on a node whose pods have links of others: what is closed to pods stays
    /// closed.
    pub(super) async fn reconcile_foreign<R: Runtime>(
        &self,
        client: &dyn Client,
        runtime: &R,
        own: &NodeInfo,
        nodes: &BTreeMap<String, NodeInfo>,
    ) -> Result<(), NetworkError> {
        self.leave_mesh(client, own).await?;
        let pod_cidrs = self.own_pod_cidrs(own)?;
        for cidr in &pod_cidrs {
            // Services are forwarded, whoever links the pods.
            let forwarding = self.kernel().enable_forwarding(cidr.family());
            forwarding.map_err(NetworkError::Kernel)?;
        }
        self.load_pass(client, runtime, nodes, &pod_cidrs).await?;
        self.status().pod_cidrs = pod_cidrs;
        Ok(())
    }

    /// Has the other nodes keep no tunnel to this one.
    async fn leave_mesh(&self, client: &dyn Client, own: &NodeInfo) -> Result<(), NetworkError> {
        if own.public_key.is_none() && own.endpoint.is_none() {
            return Ok(());
        }
        let patch = serde_json::json!({
            "metadata": { "annotations": {
                PUBLIC_KEY_ANNOTATION: null,
                ENDPOINT_ANNOTATION: null,
            }}
        });
        client
            .patch(
                &ResourceRef::cluster(NODES, self.config.node_name.clone()),
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map(drop)
            .map_err(|status| NetworkError::Publish(status.to_string()))
    }

    /// Keeps the host ports of a pod from the CNI plugin that would forward them, all of
    /// them when one belongs to the node itself.
    ///
    /// # Errors
    /// When there was one that does.
    pub(crate) fn withhold_host_ports(
        &self,
        pod: &Pod,
        mappings: &mut [v1::PortMapping],
    ) -> Result<(), NetworkError> {
        if self.config.provider.has_links() {
            return Ok(());
        }
        let ports = pod.spec.as_ref().map(HostPort::of_pod).unwrap_or_default();
        let Some(port) = self.reserved_host_port(&ports) else {
            return Ok(());
        };
        for mapping in mappings {
            mapping.host_port = 0;
        }
        Err(NetworkError::ReservedHostPort(port))
    }
}
