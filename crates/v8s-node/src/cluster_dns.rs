use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};

/// How pods resolve the names of the cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterDns {
    /// Without any, pods resolve as the node does.
    pub servers: Vec<IpAddr>,
    pub domain: String,
}

impl Default for ClusterDns {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            domain: "cluster.local".to_owned(),
        }
    }
}

/// The settings a running node uses. All clones are the same settings: what is set
/// through one of them holds for every pod sandbox made after that.
#[derive(Debug, Clone)]
pub struct SharedClusterDns(Arc<RwLock<Option<ClusterDns>>>);

impl SharedClusterDns {
    /// The settings, or the default ones while they are not known.
    #[must_use]
    pub fn get(&self) -> ClusterDns {
        self.known().unwrap_or_default()
    }

    /// The settings, `None` until the cluster has told them.
    #[must_use]
    pub fn known(&self) -> Option<ClusterDns> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set(&self, settings: ClusterDns) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some(settings);
    }

    /// Until settings are set, no pod is made that would keep wrong ones: only pods in
    /// the host's network that do not resolve through the cluster are.
    pub fn await_settings(&self) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

impl Default for SharedClusterDns {
    fn default() -> Self {
        ClusterDns::default().into()
    }
}

impl From<ClusterDns> for SharedClusterDns {
    fn from(settings: ClusterDns) -> Self {
        Self(Arc::new(RwLock::new(Some(settings))))
    }
}

impl PartialEq for SharedClusterDns {
    fn eq(&self, other: &Self) -> bool {
        self.known() == other.known()
    }
}

impl Eq for SharedClusterDns {}
