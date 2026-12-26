//! The pods the node runs, as the parts of the agent see them that act on all pods at
//! once, and their way to have one of them terminated.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use tokio::sync::Notify;

use crate::slices::spelled;

/// The reason of the `DisruptionTarget` condition of pods the agent terminates.
pub(crate) const TERMINATION_BY_KUBELET: &str = "TerminationByKubelet";

/// An order to fail a pod and stop its containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Termination {
    /// Reason and message of the pod's status.
    pub reason: String,
    pub message: String,
    /// How long the containers get to stop, whatever the pod asks for.
    pub grace_seconds: i64,
    /// Message of the `DisruptionTarget` condition the pod gets, if it gets one.
    pub disruption: Option<String>,
}

/// How long stopping a pod with this grace may take: the runtime needs time of its own.
pub(crate) fn time_to_kill(grace_seconds: i64) -> Duration {
    let grace = u64::try_from(grace_seconds).unwrap_or(0);
    Duration::from_secs(grace.saturating_add(grace / 2).max(10))
}

struct Entry {
    pod: Arc<Pod>,
    poke: Arc<Notify>,
    ordered: Option<Termination>,
    /// Told when `ordered` is set.
    given: Arc<Notify>,
    /// The shortest grace an order has given the pod.
    grace: Option<i64>,
    /// Its containers have stopped for good and its volumes are gone.
    settled: bool,
    /// The API knows how it ended.
    reported: bool,
    /// Its network and its slice are gone, too.
    cleared: bool,
}

#[derive(Default)]
pub(crate) struct PodDirectory {
    entries: Mutex<HashMap<String, Entry>>,
    synced: AtomicBool,
    changed: Notify,
}

fn is_terminal(pod: &Pod) -> bool {
    matches!(
        pod.status.as_ref().and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    )
}

impl PodDirectory {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the pod as it is now; `poke` wakes its worker.
    pub(crate) fn put(&self, uid: &str, pod: Arc<Pod>, poke: &Arc<Notify>) {
        let mut entries = self.lock();
        match entries.get_mut(uid) {
            Some(entry) => {
                let same =
                    entry.pod.spec == pod.spec && is_terminal(&entry.pod) == is_terminal(&pod);
                entry.pod = pod;
                if same {
                    return;
                }
            }
            None => {
                entries.insert(
                    uid.to_owned(),
                    Entry {
                        pod,
                        poke: poke.clone(),
                        ordered: None,
                        given: Arc::default(),
                        grace: None,
                        settled: false,
                        reported: false,
                        cleared: false,
                    },
                );
            }
        }
        self.changed.notify_one();
    }

    pub(crate) fn remove(&self, uid: &str) {
        if self.lock().remove(uid).is_some() {
            self.changed.notify_one();
        }
    }

    /// Waits until [`Self::active`] lists other pods, or one with another spec, than when
    /// this was last waited for. For one waiter alone.
    pub(crate) async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Whether the pod has finished; `None` when the node does not know the pod.
    pub(crate) fn is_finished(&self, uid: &str) -> Option<bool> {
        self.lock().get(uid).map(|e| is_terminal(&e.pod))
    }

    /// The worker has stopped the pod for good, and it uses no volume any more.
    pub(crate) fn settle(&self, uid: &str) {
        if let Some(entry) = self.lock().get_mut(uid) {
            entry.settled = true;
        }
    }

    /// The grace of a pod that was ordered to terminate, until it has settled.
    pub(crate) fn stopping(&self, uid: &str) -> Option<i64> {
        let entries = self.lock();
        entries.get(uid).filter(|e| !e.settled)?.grace
    }

    /// The API was told how the pod ended, or does not have it any more.
    pub(crate) fn report(&self, uid: &str) {
        if let Some(entry) = self.lock().get_mut(uid) {
            entry.reported = true;
        }
    }

    /// The worker has taken down the network of the settled pod, and its slice.
    pub(crate) fn clear(&self, uid: &str) {
        if let Some(entry) = self.lock().get_mut(uid) {
            entry.cleared = true;
        }
    }

    pub(crate) fn is_cleared(&self, uid: &str) -> bool {
        self.lock().get(uid).is_none_or(|e| e.cleared)
    }

    /// Whether the pod has settled and there is nothing left to tell the API of it.
    pub(crate) fn is_over(&self, uid: &str) -> bool {
        self.lock().get(uid).is_none_or(|e| e.settled && e.reported)
    }

    /// Whether the node knows the pod whose uid is spelled like this in slice names.
    pub(crate) fn has_slice(&self, spelled_uid: &str) -> bool {
        self.lock().keys().any(|uid| spelled(uid) == spelled_uid)
    }

    /// The pods of this node have been listed: a pod that is not here does not exist.
    pub(crate) fn mark_synced(&self) {
        self.synced.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_synced(&self) -> bool {
        self.synced.load(Ordering::Relaxed)
    }

    /// The pods that run or are about to: not finished, not ordered to terminate.
    pub(crate) fn active(&self) -> Vec<Arc<Pod>> {
        self.lock()
            .values()
            .filter(|e| e.grace.is_none() && !is_terminal(&e.pod))
            .map(|e| e.pod.clone())
            .collect()
    }

    /// The pods that have not finished, those ordered to terminate among them.
    pub(crate) fn unfinished(&self) -> Vec<Arc<Pod>> {
        self.lock()
            .values()
            .filter(|e| !e.settled && !is_terminal(&e.pod))
            .map(|e| e.pod.clone())
            .collect()
    }

    /// Orders the pod's worker to terminate it. `false` when the pod is not known or an
    /// earlier order gives it no more time than this one.
    pub(crate) fn terminate(&self, uid: &str, termination: Termination) -> bool {
        let mut entries = self.lock();
        let grace = termination.grace_seconds;
        let Some(entry) = entries
            .get_mut(uid)
            .filter(|e| e.grace.is_none_or(|given| grace < given))
        else {
            return false;
        };
        entry.ordered = Some(termination);
        entry.grace = Some(grace);
        entry.given.notify_one();
        entry.poke.notify_one();
        self.changed.notify_one();
        true
    }

    /// Waits until there is an order for the pod that its worker has not taken.
    pub(crate) async fn ordered(&self, uid: &str) {
        loop {
            let given = match self.lock().get(uid) {
                Some(entry) if entry.ordered.is_some() => return,
                Some(entry) => Some(entry.given.clone()),
                None => None,
            };
            match given {
                Some(given) => given.notified().await,
                None => std::future::pending().await,
            }
        }
    }

    /// The order the pod's worker has not carried out yet.
    pub(crate) fn take_order(&self, uid: &str) -> Option<Termination> {
        self.lock().get_mut(uid)?.ordered.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_reach_the_worker_once() {
        let directory = PodDirectory::default();
        let poke = Arc::new(Notify::new());
        directory.put("u1", Arc::new(Pod::default()), &poke);
        assert_eq!(directory.active().len(), 1);
        let order = Termination {
            reason: "Evicted".to_owned(),
            message: "low".to_owned(),
            grace_seconds: 5,
            disruption: None,
        };
        assert!(!directory.terminate("u2", order.clone()));
        assert!(directory.terminate("u1", order.clone()));
        assert!(!directory.terminate("u1", order.clone()));
        assert!(directory.active().is_empty());
        assert_eq!(directory.unfinished().len(), 1);
        assert_eq!(directory.take_order("u1"), Some(order.clone()));
        assert_eq!(directory.take_order("u1"), None);
        let shorter = Termination {
            grace_seconds: 4,
            ..order.clone()
        };
        assert!(directory.terminate("u1", shorter.clone()));
        assert!(!directory.terminate("u1", order));
        assert_eq!(directory.take_order("u1"), Some(shorter));
        assert_eq!(directory.is_finished("u1"), Some(false));
        assert_eq!(directory.stopping("u1"), Some(4));
        directory.settle("u1");
        assert_eq!(directory.stopping("u1"), None);
        assert!(directory.unfinished().is_empty());
        assert!(!directory.is_over("u1"));
        directory.report("u1");
        assert!(directory.is_over("u1"));
        assert!(!directory.is_cleared("u1"));
        directory.clear("u1");
        assert!(directory.is_cleared("u1"));
        directory.remove("u1");
        assert!(directory.is_over("u1"));
        assert_eq!(directory.is_finished("u1"), None);
    }

    #[tokio::test]
    async fn a_change_is_told_when_it_concerns_the_active_pods() {
        let directory = PodDirectory::default();
        let poke = Arc::new(Notify::new());
        let told = async || {
            tokio::select! {
                biased;
                () = directory.changed() => true,
                () = std::future::ready(()) => false,
            }
        };
        let pod = |node: &str, phase: &str| -> Arc<Pod> {
            let pod = serde_json::json!({"metadata": {"name": "a"}, "status": {"phase": phase},
                "spec": {"nodeName": node, "containers": []}});
            Arc::new(serde_json::from_value(pod).unwrap())
        };
        assert!(!told().await);
        directory.put("u1", pod("n1", "Pending"), &poke);
        directory.put("u2", pod("n1", "Pending"), &poke);
        assert!(told().await);
        assert!(!told().await, "two changes are told as one");
        directory.put("u1", pod("n1", "Running"), &poke);
        assert!(!told().await);
        directory.put("u1", pod("n2", "Running"), &poke);
        assert!(told().await);
        directory.put("u1", pod("n2", "Succeeded"), &poke);
        assert!(told().await);
        let order = Termination {
            reason: "Evicted".to_owned(),
            message: "low".to_owned(),
            grace_seconds: 1,
            disruption: None,
        };
        assert!(directory.terminate("u2", order));
        assert!(told().await);
        directory.remove("u2");
        assert!(told().await);
        directory.remove("u2");
        assert!(!told().await);
    }
}
