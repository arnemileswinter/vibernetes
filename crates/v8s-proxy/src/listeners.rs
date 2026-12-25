//! What this node itself answers on although a pod or a Service may ask for the same port.
//! The pod network and the service proxy share one [`Listeners`], so that the rules of
//! neither lead away what belongs to the node.

use std::net::SocketAddr;

use tokio::sync::watch;

#[derive(Debug, Default)]
pub struct Listeners {
    runtime_streams: watch::Sender<Option<SocketAddr>>,
}

impl Listeners {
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
}
