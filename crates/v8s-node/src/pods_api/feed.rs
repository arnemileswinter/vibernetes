//! The pods of the node with their status as the agent last generated it, which is
//! ahead of the API's while no server answers, and the news about them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use k8s_openapi::api::core::v1::{Pod, PodStatus};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::{Map, Value};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use super::DROPPED_EVENTS;
use crate::pod::runtime_pod::uid;
use crate::pod::{publish, static_pods};

/// How far a watcher may fall behind before it is let go.
const WATCHER_BACKLOG: usize = 100;

/// A pod and its status, `None` while the agent has generated none.
#[derive(Debug, Clone)]
pub(crate) struct Shown {
    pub pod: Arc<Pod>,
    /// The JSON the pod was read from. It is what is passed on: `pod` has only the fields
    /// its type knows.
    object: Bytes,
    pub status: Option<Arc<PodStatus>>,
}

impl Shown {
    /// The pod with the status the agent gives it, as the API has it once that status is
    /// published.
    pub(super) fn current(&self) -> serde_json::Result<Value> {
        let mut object: Map<String, Value> = serde_json::from_slice(&self.object)?;
        if let Some(status) = &self.status {
            publish::set_status(&mut object, status, false)?;
        }
        Ok(Value::Object(object))
    }

    /// The pod as the API has it. A static pod's status is the agent's: its manifest has
    /// none.
    pub(crate) fn as_read(&self) -> serde_json::Result<Bytes> {
        if static_pods::is_static(&self.pod) {
            serde_json::to_vec(&self.current()?).map(Bytes::from)
        } else {
            Ok(self.object.clone())
        }
    }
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

    /// The node has the pod, in this version, read from `object`.
    pub(crate) fn know(&self, pod: &Arc<Pod>, object: &[u8]) {
        // Of its own, since `object` may be a piece of a much larger list.
        let object = Bytes::copy_from_slice(object);
        let mut state = self.lock();
        match state.pods.get_mut(uid(pod)) {
            Some(entry) => {
                entry.shown.pod = pod.clone();
                entry.shown.object = object;
            }
            None => {
                let shown = Shown {
                    pod: pod.clone(),
                    object,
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
    pub(crate) fn generated(&self, pod: &Pod, status: &PodStatus, ended: bool) -> Arc<PodStatus> {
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
    pub(crate) fn list(&self) -> Vec<Shown> {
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
