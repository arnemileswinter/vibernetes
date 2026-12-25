//! What this node itself answers on although a pod or a Service may ask for the same port.
//! The pod network and the service proxy share one [`Listeners`], so that the rules of
//! neither lead away what belongs to the node.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use tokio::sync::watch;

#[derive(Debug, Default)]
pub struct Listeners {
    own: BTreeSet<u16>,
    runtime_streams: watch::Sender<Option<SocketAddr>>,
    health_checks: watch::Sender<BTreeSet<u16>>,
}

impl Listeners {
    /// `own`: the ports of the node's own services, on whatever address and protocol.
    #[must_use]
    pub fn new(own: BTreeSet<u16>) -> Self {
        Self {
            own,
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn own(&self) -> &BTreeSet<u16> {
        &self.own
    }

    /// Notes where the container runtime serves exec, attach and port forwarding.
    pub fn set_runtime_streams(&self, address: SocketAddr) {
        self.runtime_streams.send_if_modified(|known| {
            let modified = *known != Some(address);
            *known = Some(address);
            modified
        });
    }

    /// The address, and word of every change of it.
    #[must_use]
    pub fn runtime_streams(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.runtime_streams.subscribe()
    }

    /// Notes the TCP ports the health checks of Services are answered on, all of them.
    pub fn set_health_checks(&self, ports: BTreeSet<u16>) {
        self.health_checks.send_if_modified(|known| {
            let modified = *known != ports;
            *known = ports;
            modified
        });
    }

    /// The ports, and word of every change of them.
    #[must_use]
    pub fn health_checks(&self) -> watch::Receiver<BTreeSet<u16>> {
        self.health_checks.subscribe()
    }
}
