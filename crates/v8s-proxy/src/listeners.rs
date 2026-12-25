//! Ports that more than one of the node itself, its pods and its Services may ask for. The
//! pod network and the service proxy share one [`Listeners`], so that each knows what the
//! other leaves to it.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use tokio::sync::watch;

#[derive(Debug, Default)]
pub struct Listeners {
    own: BTreeSet<u16>,
    runtime_streams: watch::Sender<Option<SocketAddr>>,
    host_ports: watch::Sender<BTreeSet<u16>>,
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

    /// Notes the TCP ports that lead to pods as host ports, all of them.
    pub fn set_host_ports(&self, ports: BTreeSet<u16>) {
        self.host_ports.send_if_modified(|known| {
            let modified = *known != ports;
            *known = ports;
            modified
        });
    }

    /// The ports, and word of every change of them.
    #[must_use]
    pub fn host_ports(&self) -> watch::Receiver<BTreeSet<u16>> {
        self.host_ports.subscribe()
    }
}
