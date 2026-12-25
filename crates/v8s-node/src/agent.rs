use std::sync::Arc;

use v8s_api::client::Client;

use crate::cri::Runtime;
use crate::events::EventRecorder;
use crate::node::{Allocatable, Machine, NodeLifecycle, RuntimeHealth};
use crate::pod::action::TlsConnector;
use crate::pod::manager::PodManager;
use crate::pod::probe::ProbeManager;
use crate::pod::security::validate_sysctl_patterns;
use crate::pod::sync::Syncer;
use crate::pod::worker::Shared;
use crate::{Clock, Config};

/// The node agent: everything that makes this machine a node of the cluster.
pub struct Agent<R> {
    client: Arc<dyn Client>,
    runtime: Arc<R>,
    config: Arc<Config>,
    machine: Machine,
    clock: Clock,
    tls: Option<Arc<dyn TlsConnector>>,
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
            config: Arc::new(config),
            machine,
            clock,
            tls: None,
        }
    }

    /// Enables HTTPS probes and lifecycle hooks.
    #[must_use]
    pub fn with_tls_connector(mut self, connector: Arc<dyn TlsConnector>) -> Self {
        self.tls = Some(connector);
        self
    }

    /// Runs the agent until the returned future is dropped. Containers keep running when it
    /// stops and are adopted again by the next start.
    pub async fn run(self) {
        if let Err(error) = validate_sysctl_patterns(&self.config.allowed_unsafe_sysctls) {
            tracing::error!(%error, "invalid entry in the allowed unsafe sysctls");
        }
        let health = Arc::new(RuntimeHealth::default());
        let (events, write_events) =
            EventRecorder::new(self.client.clone(), self.clock, &self.config.node_name);
        let runtime_name = match self.runtime.version().await {
            Ok(version) => version.runtime_name,
            Err(error) => {
                tracing::warn!(%error, "runtime version unknown");
                String::new()
            }
        };
        let syncer = Arc::new(Syncer::new(
            self.runtime.clone(),
            self.client.clone(),
            events.clone(),
            self.config.clone(),
            self.clock,
            Allocatable::of(&self.config, &self.machine),
            self.machine.memory_bytes,
            health.clone(),
            self.tls.clone(),
        ));
        let probes = Arc::new(ProbeManager::new(
            self.runtime.clone(),
            events.clone(),
            self.clock,
            self.tls,
        ));
        let pods = PodManager::new(
            Arc::new(Shared {
                syncer,
                probes,
                runtime_name,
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
        );
        tokio::join!(write_events, node.run(), pods.run());
    }
}
