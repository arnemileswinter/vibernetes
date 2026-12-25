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
#[derive(Debug, Clone, Default)]
pub struct SharedClusterDns(Arc<RwLock<ClusterDns>>);

impl SharedClusterDns {
    #[must_use]
    pub fn get(&self) -> ClusterDns {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set(&self, settings: ClusterDns) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = settings;
    }
}

impl From<ClusterDns> for SharedClusterDns {
    fn from(settings: ClusterDns) -> Self {
        Self(Arc::new(RwLock::new(settings)))
    }
}

impl PartialEq for SharedClusterDns {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl Eq for SharedClusterDns {}
