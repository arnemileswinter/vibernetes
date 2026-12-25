//! The pods of the node with their status as the agent last generated it, which is
//! ahead of the API's while no server answers, and the news about them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use k8s_openapi::api::core::v1::{Pod, PodStatus};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use super::DROPPED_EVENTS;
use crate::pod::runtime_pod::uid;

/// How far a watcher may fall behind before it is let go.
const WATCHER_BACKLOG: usize = 100;

/// A pod and its status, `None` while the agent has generated none.
#[derive(Debug, Clone)]
pub(crate) struct Shown {
    pub pod: Arc<Pod>,
    pub status: Option<Arc<PodStatus>>,
}

#[derive(Debug, Clone)]
pub(crate) enum News {
    Added(Shown),
    Modified(Shown),
    /// The pod has terminated. Only its name, namespace and uid are left.
    Deleted(Arc<Pod>),
}

struct Entry {
    shown: Shown,
    /// Watchers have been told that the pod has terminated.
    ended: bool,
}

#[derive(Default)]
struct State {
    pods: BTreeMap<String, Entry>,
    watchers: Vec<mpsc::Sender<News>>,
}

impl State {
    fn tell(&mut self, news: &News) {
        self.watchers
            .retain(|watcher| match watcher.try_send(news.clone()) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    tracing::info!("a watcher of the pods API is too slow and let go");
                    DROPPED_EVENTS.get().inc();
                    false
                }
                Err(TrySendError::Closed(_)) => false,
            });
    }
}

fn deleted(pod: &Pod) -> News {
    News::Deleted(Arc::new(Pod {
        metadata: ObjectMeta {
            name: pod.metadata.name.clone(),
            namespace: pod.metadata.namespace.clone(),
            uid: pod.metadata.uid.clone(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    }))
}

#[derive(Default)]
pub(crate) struct PodFeed(Mutex<State>);

impl PodFeed {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The node has the pod, in this version.
    pub(crate) fn know(&self, pod: &Arc<Pod>) {
        let mut state = self.lock();
        match state.pods.get_mut(uid(pod)) {
            Some(entry) => entry.shown.pod = pod.clone(),
            None => {
                let shown = Shown {
                    pod: pod.clone(),
                    status: None,
                };
                let entry = Entry {
                    shown,
                    ended: false,
                };
                state.pods.insert(uid(pod).to_owned(), entry);
            }
        }
    }

    /// `status` was generated for the pod, which has `ended` once nothing of it runs or
    /// will run. Returns the copy that is kept.
    pub(crate) fn generated(
        &self,
        pod: &Arc<Pod>,
        status: &PodStatus,
        ended: bool,
    ) -> Arc<PodStatus> {
        self.know(pod);
        let mut state = self.lock();
        let Some(entry) = state.pods.get_mut(uid(pod)) else {
            return Arc::new(status.clone());
        };
        let before = entry.shown.status.take();
        let is_new = before.is_none();
        let (kept, changed) = match before {
            Some(before) if *before == *status => (before, false),
            _ => (Arc::new(status.clone()), true),
        };
        entry.shown.status = Some(kept.clone());
        let news = if entry.ended {
            None
        } else if ended {
            entry.ended = true;
            Some(deleted(pod))
        } else if !changed {
            None
        } else if is_new && pod.metadata.deletion_timestamp.is_none() {
            Some(News::Added(entry.shown.clone()))
        } else {
            Some(News::Modified(entry.shown.clone()))
        };
        if let Some(news) = news {
            state.tell(&news);
        }
        kept
    }

    /// The node no longer has the pod.
    pub(crate) fn forget(&self, pod_uid: &str) {
        let mut state = self.lock();
        if let Some(entry) = state.pods.remove(pod_uid)
            && !entry.ended
        {
            state.tell(&deleted(&entry.shown.pod));
        }
    }

    /// All pods, by uid.
    pub(super) fn list(&self) -> Vec<Shown> {
        let state = self.lock();
        state
            .pods
            .values()
            .map(|entry| entry.shown.clone())
            .collect()
    }

    pub(super) fn get(&self, pod_uid: &str) -> Option<Shown> {
        self.lock()
            .pods
            .get(pod_uid)
            .map(|entry| entry.shown.clone())
    }

    /// All pods, and everything that happens to them from then on. The news end when the
    /// watcher does not keep up.
    pub(super) fn watch(&self) -> (Vec<Shown>, mpsc::Receiver<News>) {
        let (sender, receiver) = mpsc::channel(WATCHER_BACKLOG);
        let mut state = self.lock();
        state.watchers.push(sender);
        let pods = state.pods.values().map(|entry| entry.shown.clone());
        (pods.collect(), receiver)
    }
}
