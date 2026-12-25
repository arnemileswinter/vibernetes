use std::sync::Arc;

use v8s_api::client::Client;

use crate::cri::Runtime;
use crate::events::EventRecorder;
use crate::network::PodNetwork;
use crate::node::{Allocatable, Machine, NodeLifecycle, RuntimeHealth};
use crate::pod::action::TlsConnector;
use crate::pod::host::PodView;
use crate::pod::manager::PodManager;
use crate::pod::probe::ProbeManager;
use crate::pod::probe_tls::ProbeTls;
use crate::pod::security::validate_sysctl_patterns;
use crate::pod::sync::Syncer;
use crate::pod::worker::Shared;
use crate::volume::csi::{PluginHandler, Sha256};
use crate::{Clock, Config};

/// The node agent: everything that makes this machine a node of the cluster.
pub struct Agent<R> {
    client: Arc<dyn Client>,
    runtime: Arc<R>,
    config: Arc<Config>,
    machine: Machine,
    clock: Clock,
    sha256: Option<Sha256>,
    pod_network: Option<Arc<PodNetwork>>,
    pod_view: Arc<PodView>,
}

impl<R: Runtime> Agent<R> {
    #[must_use]
    pub fn new(
        client: Arc<dyn Client>,
        runtime: Arc<R>,
        config: Config,
        machine: Machine,
        clock: Clock,
    ) -> Self {
        Self {
            client,
            runtime,
            pod_view: Arc::new(PodView::new(config.pod_logs_dir.clone())),
            config: Arc::new(config),
            machine,
            clock,
            sha256: None,
            pod_network: None,
        }
    }

    /// The pods of this node, for the kubelet API.
    #[must_use]
    pub fn pod_view(&self) -> Arc<PodView> {
        self.pod_view.clone()
    }

    /// Runs the pod network with the agent: the node is ready only while pods can be
    /// networked, and host ports follow the sandboxes.
    #[must_use]
    pub fn with_pod_network(mut self, pod_network: Arc<PodNetwork>) -> Self {
        self.pod_network = Some(pod_network);
        self
    }

    /// Enables CSI volumes, whose attachment names and staging directories are SHA-256
    /// digests.
    #[must_use]
    pub fn with_sha256(mut self, sha256: Sha256) -> Self {
        self.sha256 = Some(sha256);
        self
    }

    /// Runs the agent until the returned future is dropped. Containers keep running when it
    /// stops and are adopted again by the next start.
    pub async fn run(self) {
        if let Err(error) = validate_sysctl_patterns(&self.config.allowed_unsafe_sysctls) {
            tracing::error!(%error, "invalid entry in the allowed unsafe sysctls");
        }
        let health = Arc::new(RuntimeHealth::with_pod_network(self.pod_network.clone()));
        let (events, write_events) =
            EventRecorder::new(self.client.clone(), self.clock, &self.config.node_name);
        let tls: Option<Arc<dyn TlsConnector>> = match ProbeTls::new() {
            Ok(tls) => Some(Arc::new(tls)),
            Err(error) => {
                tracing::error!(%error, "HTTPS probes and lifecycle hooks are unavailable");
                None
            }
        };
        let runtime_name = match self.runtime.version().await {
            Ok(version) => version.runtime_name,
            Err(error) => {
                tracing::warn!(%error, "runtime version unknown");
                String::new()
            }
        };
        let mut syncer = Syncer::new(
            self.runtime.clone(),
            self.client.clone(),
            events.clone(),
            self.config.clone(),
            self.clock,
            Allocatable::of(&self.config, &self.machine),
            self.machine.memory_bytes,
            health.clone(),
            tls.clone(),
            self.sha256,
        );
        syncer.pod_network.clone_from(&self.pod_network);
        let syncer = Arc::new(syncer);
        let network = {
            let (client, runtime) = (self.client.clone(), self.runtime.clone());
            let pod_network = self.pod_network;
            async move {
                if let Some(network) = &pod_network {
                    network.run(client, runtime).await;
                }
            }
        };
        let csi = syncer.volumes.csi();
        let dra = syncer.dra.clone();
        let plugin_handlers: [&dyn PluginHandler; 1] = [&dra];
        let volumes_in_use = syncer.volumes.in_use();
        let probes = Arc::new(ProbeManager::new(
            self.runtime.clone(),
            events.clone(),
            self.clock,
            tls,
        ));
        let pods = PodManager::new(
            Arc::new(Shared {
                syncer,
                probes,
                runtime_name,
                view: self.pod_view,
            }),
            self.machine.kernel_version.clone(),
        );
        let node = NodeLifecycle::new(
            self.client,
            self.runtime,
            self.clock,
            self.config,
            self.machine,
            health,
            events,
        )
        .with_volumes_in_use(volumes_in_use);
        tokio::join!(
            write_events,
            node.run(),
            pods.run(),
            csi.run(&plugin_handlers),
            dra.run(),
            network
        );
    }
}
