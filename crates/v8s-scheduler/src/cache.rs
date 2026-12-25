//! The scheduler's picture of the cluster: per node what is on it, kept current from pod
//! and node changes, plus the placements decided here that the API has yet to echo.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::config::Profile;
use crate::model::{NodeInfo, PodInfo, Snapshot};

struct Assigned {
    node: Box<str>,
    /// Placed by this scheduler; the pod's own update with the node name is still to come.
    assumed: bool,
}

/// As large as the cluster: one entry per node, one compact entry per assigned pod.
#[derive(Default)]
pub struct Cache {
    nodes: BTreeMap<Box<str>, Arc<NodeInfo>>,
    /// Pods on nodes that have no Node object, by node name.
    homeless: BTreeMap<Box<str>, Vec<Arc<PodInfo>>>,
    assigned: HashMap<Box<str>, Assigned>,
    nominated: BTreeMap<Box<str>, Vec<Arc<PodInfo>>>,
    /// By the UID of an object that cannot be read, the node that it takes something of.
    withheld: BTreeMap<Box<str>, Box<str>>,
    /// Assigned pods whose affinity terms select namespaces by label.
    namespace_selecting_pods: usize,
}

fn selects_namespaces(pod: &PodInfo) -> bool {
    pod.affinity
        .as_ref()
        .is_some_and(|a| a.terms().any(|t| t.has_namespace_selector))
}

impl Cache {
    pub fn set_node(&mut self, mut node: NodeInfo) {
        let name: Box<str> = node.name().into();
        node.holds_unread = self.is_withheld(&name);
        if let Some(previous) = self.nodes.get(&name) {
            node.adopt_pods(previous);
        } else {
            for pod in self.homeless.remove(&name).unwrap_or_default() {
                node.add_pod(pod);
            }
        }
        self.nodes.insert(name, Arc::new(node));
    }

    pub fn remove_node(&mut self, name: &str) {
        if let Some(node) = self.nodes.remove(name)
            && !node.pods.is_empty()
        {
            self.homeless.insert(name.into(), node.pods.clone());
        }
    }

    #[must_use]
    pub fn node(&self, name: &str) -> Option<&Arc<NodeInfo>> {
        self.nodes.get(name)
    }

    fn is_withheld(&self, node: &str) -> bool {
        self.withheld.values().any(|withheld| **withheld == *node)
    }

    fn mark(&mut self, node: &str) {
        let holds_unread = self.is_withheld(node);
        if let Some(info) = self.nodes.get_mut(node)
            && info.holds_unread != holds_unread
        {
            Arc::make_mut(info).holds_unread = holds_unread;
        }
    }

    /// The node takes no pods for as long as it holds the object with this UID, which
    /// cannot be read. Returns whether another node was kept from it for the object before.
    pub fn withhold(&mut self, uid: &str, node: &str) -> bool {
        let before = self.withheld.insert(uid.into(), node.into());
        self.mark(node);
        let Some(before) = before.filter(|before| **before != *node) else {
            return false;
        };
        self.mark(&before);
        true
    }

    /// Returns whether the object kept a node from taking pods.
    pub fn release(&mut self, uid: &str) -> bool {
        let Some(node) = self.withheld.remove(uid) else {
            return false;
        };
        self.mark(&node);
        true
    }

    /// The node that the pod is counted on.
    #[must_use]
    pub fn node_of(&self, uid: &str) -> Option<&str> {
        self.assigned.get(uid).map(|assigned| &*assigned.node)
    }

    #[must_use]
    pub fn is_assumed(&self, uid: &str) -> bool {
        self.assigned.get(uid).is_some_and(|a| a.assumed)
    }

    fn attach(&mut self, node: &str, pod: Arc<PodInfo>) {
        if selects_namespaces(&pod) {
            self.namespace_selecting_pods += 1;
        }
        match self.nodes.get_mut(node) {
            Some(info) => Arc::make_mut(info).add_pod(pod),
            None => self.homeless.entry(node.into()).or_default().push(pod),
        }
    }

    fn detach(&mut self, node: &str, uid: &str) -> Option<Arc<PodInfo>> {
        let pod = match self.nodes.get_mut(node) {
            Some(info) => Arc::make_mut(info).remove_pod(uid),
            None => {
                let pods = self.homeless.get_mut(node)?;
                let index = pods.iter().position(|p| &*p.meta.uid == uid)?;
                let pod = pods.swap_remove(index);
                if pods.is_empty() {
                    self.homeless.remove(node);
                }
                Some(pod)
            }
        }?;
        if selects_namespaces(&pod) {
            self.namespace_selecting_pods -= 1;
        }
        Some(pod)
    }

    /// The pod is on `node` according to the API. Replaces what was known of it.
    pub fn set_pod(&mut self, node: &str, pod: Arc<PodInfo>) {
        self.remove_pod(&pod.meta.uid);
        self.assigned.insert(
            pod.meta.uid.clone(),
            Assigned {
                node: node.into(),
                assumed: false,
            },
        );
        self.attach(node, pod);
    }

    /// The pod is counted on `node` from now on, ahead of the API saying so.
    pub fn assume(&mut self, node: &str, pod: Arc<PodInfo>) {
        let uid = pod.meta.uid.clone();
        // It would count twice against others.
        self.clear_nomination(&uid);
        self.set_pod(node, pod);
        if let Some(assigned) = self.assigned.get_mut(&uid) {
            assigned.assumed = true;
        }
    }

    pub fn remove_pod(&mut self, uid: &str) -> Option<Arc<PodInfo>> {
        let assigned = self.assigned.remove(uid)?;
        self.detach(&assigned.node, uid)
    }

    pub fn nominate(&mut self, node: &str, pod: Arc<PodInfo>) {
        self.clear_nomination(&pod.meta.uid);
        self.nominated.entry(node.into()).or_default().push(pod);
    }

    /// Returns whether the pod was nominated.
    pub fn clear_nomination(&mut self, uid: &str) -> bool {
        let mut found = false;
        self.nominated.retain(|_, pods| {
            let before = pods.len();
            pods.retain(|p| &*p.meta.uid != uid);
            found |= pods.len() != before;
            !pods.is_empty()
        });
        found
    }

    #[must_use]
    pub fn nominated_on(&self, node: &str) -> &[Arc<PodInfo>] {
        self.nominated.get(node).map_or(&[], Vec::as_slice)
    }

    /// Whether a snapshot needs namespace labels for the pods already placed.
    #[must_use]
    pub fn needs_namespace_labels(&self) -> bool {
        self.namespace_selecting_pods > 0
    }

    #[must_use]
    pub fn snapshot(&self, profile: Arc<Profile>) -> Snapshot {
        Snapshot {
            nodes: self.nodes.values().cloned().collect(),
            namespace_labels: BTreeMap::new(),
            nominated: self.nominated.clone(),
            volumes: crate::volumes::Volumes::default(),
            devices: crate::dra::Resources::default(),
            profile,
            start: 0,
        }
    }
}
