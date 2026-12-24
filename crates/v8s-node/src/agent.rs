use std::sync::Arc;

use v8s_api::client::Client;

use crate::cri::Runtime;
use crate::events::EventRecorder;
use crate::node::{Machine, NodeLifecycle, RuntimeHealth};
use crate::{Clock, Config};

/// The node agent: everything that makes this machine a node of the cluster.
pub struct Agent<R> {
    client: Arc<dyn Client>,
    runtime: Arc<R>,
    config: Arc<Config>,
    machine: Machine,
    clock: Clock,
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
        }
    }

    /// Runs the agent until the returned future is dropped. Containers keep running when it
    /// stops and are adopted again by the next start.
    pub async fn run(self) {
        let health = Arc::new(RuntimeHealth::default());
        let (events, write_events) =
            EventRecorder::new(self.client.clone(), self.clock, &self.config.node_name);
        let node = NodeLifecycle::new(
            self.client,
            self.runtime,
            self.clock,
            self.config,
            self.machine,
            health,
            events,
        );
        tokio::join!(write_events, node.run());
    }
}
