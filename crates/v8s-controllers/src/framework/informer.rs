//! One cache per resource, shared by every controller that reads it.
//!
//! An [`Informer`] mirrors a whole collection as served bytes plus metadata and tells its
//! handlers about each change after the cache reflects it. Handlers run on the informer's task
//! and must not block: they turn a change into work queue keys.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use v8s_api::client::cache::{Change, ObjectKey, Store};
use v8s_api::client::{Client, ListWatch, ListWatchEvent, ListWatchOptions, Object};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::selector::labels::Selector;

use super::Shutdown;

pub type Handler = Box<dyn Fn(&Change<ObjectKey>) + Send + Sync>;

const RETRY_MIN: Duration = Duration::from_millis(800);
const RETRY_MAX: Duration = Duration::from_secs(30);

pub struct Informer {
    gvr: GroupVersionResource,
    store: Store<ObjectKey>,
    /// Keys of the objects controlled by an owner UID. One entry per controlled object.
    owned: RwLock<HashMap<Box<str>, BTreeSet<ObjectKey>>>,
    handlers: RwLock<Vec<Handler>>,
    synced: watch::Sender<bool>,
}

fn controller_uid(object: &Object) -> Option<&str> {
    object.meta.controller().map(|owner| &*owner.uid)
}

impl Informer {
    fn new(gvr: GroupVersionResource) -> Self {
        Self {
            gvr,
            store: Store::default(),
            owned: RwLock::default(),
            handlers: RwLock::default(),
            synced: watch::Sender::new(false),
        }
    }

    #[must_use]
    pub fn resource(&self) -> &GroupVersionResource {
        &self.gvr
    }

    #[must_use]
    pub fn get(&self, namespace: &str, name: &str) -> Option<Object> {
        self.store.get(&ObjectKey::new(namespace, name))
    }

    #[must_use]
    pub fn get_key(&self, key: &ObjectKey) -> Option<Object> {
        self.store.get(key)
    }

    #[must_use]
    pub fn list(&self) -> Vec<Object> {
        self.store.list()
    }

    #[must_use]
    pub fn in_namespace(&self, namespace: &str) -> Vec<Object> {
        let end = format!("{namespace}\0");
        self.store
            .range(ObjectKey::new(namespace, "")..ObjectKey::new(&end, ""))
    }

    /// The objects of a namespace whose labels the selector matches.
    #[must_use]
    pub fn select(&self, namespace: &str, selector: &Selector) -> Vec<Object> {
        let mut objects = self.in_namespace(namespace);
        objects.retain(|object| selector.matches(&object.meta.labels));
        objects
    }

    /// The objects whose controller reference names `uid`.
    #[must_use]
    pub fn controlled_by(&self, uid: &str) -> Vec<Object> {
        let keys: Vec<ObjectKey> = self
            .owned
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(uid)
            .map(|keys| keys.iter().cloned().collect())
            .unwrap_or_default();
        keys.iter()
            .filter_map(|key| self.store.get(key))
            .filter(|object| controller_uid(object) == Some(uid))
            .collect()
    }

    /// Calls `handler` for every change from now on, after telling it of each object already
    /// cached as an addition.
    pub fn on_change(&self, handler: impl Fn(&Change<ObjectKey>) + Send + Sync + 'static) {
        let mut handlers = self
            .handlers
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        for object in self.store.list() {
            handler(&Change::Added {
                key: ObjectKey::of(&object),
                new: object,
            });
        }
        handlers.push(Box::new(handler));
    }

    /// Waits until the cache has held the whole collection and the handlers have seen it.
    pub async fn wait_synced(&self) {
        let mut synced = self.synced.subscribe();
        // The sender lives in self.
        let _ = synced.wait_for(|synced| *synced).await;
    }

    fn index(&self, change: &Change<ObjectKey>) {
        let (key, old, new) = match change {
            Change::Added { key, new } => (key, None, controller_uid(new)),
            Change::Updated { key, old, new } => (key, controller_uid(old), controller_uid(new)),
            Change::Deleted { key, old } => (key, controller_uid(old), None),
        };
        if old == new {
            return;
        }
        let mut owned = self.owned.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(uid) = old
            && let Some(keys) = owned.get_mut(uid)
        {
            keys.remove(key);
            if keys.is_empty() {
                owned.remove(uid);
            }
        }
        if let Some(uid) = new {
            owned.entry(uid.into()).or_default().insert(key.clone());
        }
    }

    fn dispatch(&self, change: &Change<ObjectKey>) {
        self.index(change);
        for handler in &*self.handlers.read().unwrap_or_else(PoisonError::into_inner) {
            // A handler that an object breaks misses that one change; the other handlers
            // and the later changes are not to miss anything for it.
            if catch_unwind(AssertUnwindSafe(|| handler(change))).is_err() {
                let (resource, key) = (&self.gvr, change.key());
                tracing::error!(%resource, %key, "a handler panicked at a change and missed it");
            }
        }
    }

    /// Applies one event as the reflector would. The seam for tests that drive a cache by hand.
    pub(crate) fn apply(&self, event: ListWatchEvent) {
        let changes = match event {
            ListWatchEvent::Replace(objects) => self.store.replace(objects),
            ListWatchEvent::Apply(object) => vec![self.store.apply(object)],
            ListWatchEvent::Delete(object) => self.store.delete(&object).into_iter().collect(),
        };
        for change in &changes {
            self.dispatch(change);
        }
        self.synced.send_replace(true);
    }

    async fn run(&self, client: Arc<dyn Client>) {
        let mut source = ListWatch::new(
            client,
            ResourceScope::all(self.gvr.clone()),
            ListWatchOptions::default(),
        );
        let mut retry = RETRY_MIN;
        loop {
            match source.next().await {
                Ok(event) => {
                    retry = RETRY_MIN;
                    self.apply(event);
                }
                Err(status) => {
                    tracing::warn!(resource = %self.gvr, error = %status, "list-watch failed");
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(RETRY_MAX);
                }
            }
        }
    }
}

/// The informers of one process: one per resource however many controllers ask for it.
pub struct Informers {
    client: Arc<dyn Client>,
    informers: Mutex<BTreeMap<GroupVersionResource, Arc<Informer>>>,
    // Holds at most one entry per resource.
    start: mpsc::UnboundedSender<Arc<Informer>>,
    pending: Mutex<Option<mpsc::UnboundedReceiver<Arc<Informer>>>>,
    /// The control loops that read enough to work.
    begun: Mutex<BTreeSet<&'static str>>,
}

impl Informers {
    #[must_use]
    pub fn new(client: Arc<dyn Client>) -> Self {
        let (start, pending) = mpsc::unbounded_channel();
        Self {
            client,
            informers: Mutex::default(),
            start,
            pending: Mutex::new(Some(pending)),
            begun: Mutex::default(),
        }
    }

    /// The informer of a resource across all namespaces. It starts filling when [`Self::run`]
    /// runs, or at once if that is already the case.
    #[must_use]
    pub fn informer(&self, gvr: &GroupVersionResource) -> Arc<Informer> {
        let mut informers = self
            .informers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(informer) = informers.get(gvr) {
            return informer.clone();
        }
        let informer = Arc::new(Informer::new(gvr.clone()));
        informers.insert(gvr.clone(), informer.clone());
        // Fails only when `run` has returned, and then nothing is to be started.
        let _ = self.start.send(informer.clone());
        informer
    }

    /// Waits for every informer asked for so far.
    pub async fn wait_synced(&self) {
        let informers: Vec<Arc<Informer>> = self
            .informers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for informer in informers {
            informer.wait_synced().await;
        }
    }

    /// The resources whose informer has not held the whole collection yet, sorted.
    #[must_use]
    pub fn unsynced(&self) -> Vec<String> {
        let informers = self
            .informers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut unsynced: Vec<String> = informers
            .iter()
            .filter(|(_, informer)| !*informer.synced.borrow())
            .map(|(gvr, _)| gvr.group_resource().to_string())
            .collect();
        unsynced.sort_unstable();
        unsynced
    }

    /// Notes that the control loop `name` has read what it needs and works from now on.
    pub fn begin(&self, name: &'static str) {
        self.begun
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name);
    }

    #[must_use]
    pub fn has_begun(&self, name: &str) -> bool {
        self.begun
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(name)
    }

    /// Keeps the informers current until shutdown. Runs once; a second call returns at once.
    pub async fn run(&self, mut shutdown: Shutdown) {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut pending) = pending else {
            return;
        };
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(informer) = pending.recv() => {
                    tasks.spawn(keep_running(informer, self.client.clone()));
                }
                _ = shutdown.wait_for(|stop| *stop) => break,
            }
        }
        tasks.shutdown().await;
    }
}

/// Ends the task with whoever waits for it.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs an informer and starts it again when it ends, which it does only by a panic: a cache
/// that silently stops following the API would leave its controllers deciding on old state.
async fn keep_running(informer: Arc<Informer>, client: Arc<dyn Client>) {
    let mut wait = RETRY_MIN;
    loop {
        let run = tokio::spawn({
            let (informer, client) = (informer.clone(), client.clone());
            async move { informer.run(client).await }
        });
        let abort = AbortOnDrop(run.abort_handle());
        let ended = run.await;
        drop(abort);
        let resource = informer.gvr.to_string();
        match ended {
            Ok(()) => tracing::error!(resource, "an informer ended; starting it again"),
            Err(error) => {
                tracing::error!(resource, %error, "an informer panicked; starting it again");
            }
        }
        super::metrics::worker_restarted(&resource);
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RETRY_MAX);
    }
}
