//! Garbage collector: deletes objects whose owners are gone, and carries out foreground and
//! orphaning deletion.
//!
//! It follows every deletable resource the API serves, keeping only a compact graph of who
//! owns whom. The graph points at candidates; nothing is deleted before the API has
//! confirmed, in a fresh read, that the owners are absent.
//!
//! What the graph lacks cannot be confirmed that way: an owner whose dependents it does not
//! know would go without them being orphaned, and they would be deleted for want of an
//! owner. So work begins with the complete list of every resource, or some time later where
//! one cannot be listed. Orphaning always waits for all that this server stores, and for a
//! limited time for what extension API servers hold: one of those may be away for good.

mod graph;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, timeout, timeout_at};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{
    Client, DeleteOptions, ListOptions, ListWatch, ListWatchEvent, ListWatchOptions, Object, Patch,
    Preconditions, PropagationPolicy, WriteOptions,
};
use v8s_api::contain::{Panicked, contained};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope, parse_api_version};
use v8s_api::meta::{ObjectMeta, OwnerReference};
use v8s_api::status::Status;

use self::graph::{Effect, Graph, Identity, Kind, Snapshot, Uid};
use crate::discovery::{ApiResource, Discovery, Undiscovered, Verbs};
use crate::framework::{
    Context, EventRecorder, EventType, Informers, Owner, Shutdown, restarted_on_panic,
};

const COMPONENT: &str = "garbage-collector-controller";
const FINALIZER_ORPHAN: &str = "orphan";
const FINALIZER_FOREGROUND: &str = "foregroundDeletion";

/// How often the set of followed resources is compared with what the API serves.
const RESYNC_PERIOD: Duration = Duration::from_secs(30);
/// How long the first work waits for the lists of all resources.
const INITIAL_SYNC_TIMEOUT: Duration = Duration::from_secs(30);
/// How long orphaning the dependents of one owner waits for extension API servers.
const REMOTE_PATIENCE: Duration = Duration::from_secs(30);
/// The pause after a failed list or watch of one resource.
const MONITOR_RETRY: Duration = Duration::from_secs(1);
/// How many owners verified absent are remembered, to spare their dependents the same read.
const ABSENT_OWNERS: usize = 500;
const DELETE_WORKERS: usize = 4;
/// Many, for each is busy until all dependents of its owner have been written.
const ORPHAN_WORKERS: usize = 20;
/// Page size of the lists that look for dependents.
const ORPHAN_PAGE: u32 = 500;

/// The owners most recently verified absent; the oldest make room.
#[derive(Default)]
struct AbsentOwners {
    known: HashSet<Identity>,
    order: VecDeque<Identity>,
}

impl AbsentOwners {
    fn add(&mut self, owner: Identity) {
        if !self.known.insert(owner.clone()) {
            return;
        }
        self.order.push_back(owner);
        if self.order.len() > ABSENT_OWNERS
            && let Some(oldest) = self.order.pop_front()
        {
            self.known.remove(&oldest);
        }
    }
}

#[derive(Default)]
struct State {
    graph: Graph,
    absent: AbsentOwners,
    /// The owners whose dependents are to be orphaned, by the time that was first tried.
    orphaning: HashMap<Uid, Instant>,
    /// The name of an object whose observation panics.
    #[cfg(test)]
    breaking: Option<Box<str>>,
}

#[derive(Debug, thiserror::Error)]
enum AttemptError {
    #[error(transparent)]
    Api(#[from] Status),
    #[error("malformed object: {0}")]
    Decode(#[from] serde_json::Error),
    #[error(transparent)]
    Panicked(#[from] Panicked),
    #[error("no resource is known for kind {kind} of {api_version}")]
    UnknownKind {
        api_version: Box<str>,
        kind: Box<str>,
    },
    /// Not to be retried: no state of the cluster makes such a reference valid.
    #[error("cluster-scoped object refers to an owner of namespaced kind {0}")]
    NamespacedOwnerOfClusterScoped(Box<str>),
    #[error("waiting for the complete list of {0}")]
    Unlisted(String),
    #[error("there were dependents whose events had not arrived")]
    Unseen,
}

enum Attempt {
    Done,
    /// The object exists but has not been seen by its monitor: looked at again until it is.
    Unobserved,
}

struct Located {
    resource: GroupVersionResource,
    namespaced: bool,
}

/// The resource of every served kind, by group and kind: one entry per kind the API serves.
type Resources = HashMap<(Box<str>, Box<str>), Located>;

fn group_of(api_version: &str) -> &str {
    parse_api_version(api_version).map_or("", |(group, _)| group)
}

/// What the graph may lack objects of, by who holds them.
#[derive(Default)]
struct Missing {
    stored: Vec<String>,
    remote: Vec<String>,
}

impl Missing {
    fn all(self) -> String {
        [self.stored, self.remote].concat().join(", ")
    }
}

/// Those of `resources` whose objects can own others and be collected.
fn followed(resources: &[ApiResource]) -> impl Iterator<Item = &ApiResource> {
    let collectable = Verbs::DELETE.union(Verbs::LIST).union(Verbs::WATCH);
    resources
        .iter()
        .filter(move |r| r.verbs.contains(collectable) && r.gvr.resource.as_str() != "events")
}

fn refers_to(meta: &ObjectMeta, owner: &str) -> bool {
    meta.owner_references.iter().any(|r| *r.uid == *owner)
}

fn has_finalizer(meta: &ObjectMeta, finalizer: &str) -> bool {
    meta.finalizers.iter().any(|f| &**f == finalizer)
}

fn metadata_patch(object: &Object, changes: Value) -> Patch {
    let mut metadata = json!({
        "uid": &*object.meta.uid,
        "resourceVersion": &*object.meta.resource_version,
    });
    if let (Some(metadata), Value::Object(changes)) = (metadata.as_object_mut(), changes) {
        metadata.extend(changes);
    }
    Patch::merge(json!({ "metadata": metadata }).to_string())
}

/// Ends what is known of a resource when its monitor stops to follow it, by a panic too.
struct Followed<'a>(&'a GarbageCollector, &'a GroupVersionResource);

impl Drop for Followed<'_> {
    fn drop(&mut self) {
        self.0.set_listed(self.1, false);
    }
}

pub struct GarbageCollector {
    client: Arc<dyn Client>,
    /// Lists and watches what this controller follows itself.
    follower: Arc<dyn Client>,
    informers: Arc<Informers>,
    discovery: Arc<dyn Discovery>,
    recorder: EventRecorder,
    state: Mutex<State>,
    resources: RwLock<Resources>,
    /// The followed resources, and whether the graph has all objects of each.
    listed: watch::Sender<BTreeMap<GroupVersionResource, bool>>,
    // Both queues hold each node of the graph at most once.
    attempt_to_delete: WorkQueue<Uid>,
    attempt_to_orphan: WorkQueue<Uid>,
}

impl GarbageCollector {
    #[must_use]
    pub fn new(ctx: &Context, discovery: Arc<dyn Discovery>) -> Arc<Self> {
        Arc::new(Self {
            client: ctx.client_for("generic-garbage-collector"),
            follower: ctx.follower_for("generic-garbage-collector"),
            informers: ctx.informers.clone(),
            discovery,
            recorder: ctx.recorder(COMPONENT),
            state: Mutex::default(),
            resources: RwLock::default(),
            listed: watch::Sender::default(),
            attempt_to_delete: WorkQueue::default(),
            attempt_to_orphan: WorkQueue::default(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Follows every deletable resource and collects garbage until shutdown.
    pub async fn run(self: Arc<Self>, mut shutdown: Shutdown) {
        let mut tasks = JoinSet::new();
        let mut working = false;
        let mut listed = self.listed.subscribe();
        let all_listed = async {
            let all = |resources: &BTreeMap<GroupVersionResource, bool>| {
                !resources.is_empty() && resources.values().all(|complete| *complete)
            };
            listed.wait_for(all).await.map(drop)
        };
        let mut first_lists = std::pin::pin!(timeout(INITIAL_SYNC_TIMEOUT, all_listed));

        let mut monitors: BTreeMap<GroupVersionResource, (Arc<Kind>, AbortHandle)> =
            BTreeMap::new();
        loop {
            self.sync_monitors(&mut monitors, &mut tasks);
            tokio::select! {
                lists = &mut first_lists, if !working => {
                    working = true;
                    if lists.is_err() {
                        let missing = self.unlisted().all();
                        tracing::warn!(%missing, "collecting garbage without some resources");
                    }
                    self.start_workers(&mut tasks);
                    self.informers.begin(COMPONENT);
                }
                () = tokio::time::sleep(RESYNC_PERIOD) => {}
                _ = shutdown.wait_for(|stop| *stop) => break,
            }
        }
        self.attempt_to_delete.shut_down();
        self.attempt_to_orphan.shut_down();
        tasks.shutdown().await;
    }

    fn start_workers(self: &Arc<Self>, tasks: &mut JoinSet<()>) {
        for _ in 0..DELETE_WORKERS {
            let collector = self.clone();
            tasks.spawn(async move { collector.delete_worker().await });
        }
        for _ in 0..ORPHAN_WORKERS {
            let collector = self.clone();
            tasks.spawn(async move { collector.orphan_worker().await });
        }
    }

    /// What the graph may lack objects of: followed resources without a complete list, those
    /// served since they were last looked for, and groups that cannot be asked what they
    /// serve, unless they had nothing to follow when they last could.
    fn unlisted(&self) -> Missing {
        let discovered = self.discovery.preferred_resources();
        let listed = self.listed.borrow();
        let incomplete = listed.iter().filter(|(_, complete)| !**complete);
        let unknown = followed(&discovered.resources)
            .map(|resource| &resource.gvr)
            .filter(|gvr| !listed.contains_key(*gvr));
        let mut missing = Missing::default();
        for gvr in incomplete.map(|(gvr, _)| gvr).chain(unknown) {
            let name = gvr.group_resource().to_string();
            if self.discovery.is_remote(gvr) {
                missing.remote.push(name);
            } else {
                missing.stored.push(name);
            }
        }
        for failure in &discovered.failures {
            let name = failure.group_version.clone();
            match &failure.cause {
                Undiscovered::Loading => missing.stored.push(name),
                Undiscovered::Remote(Some(last)) if followed(last).next().is_none() => {}
                Undiscovered::Remote(_) => missing.remote.push(name),
            }
        }
        missing
    }

    /// Fails while dependents of an owner first tried at `since` may be unknown and are
    /// still waited for. Returns what is not waited for any longer.
    fn require_lists(&self, since: Instant) -> Result<Vec<String>, AttemptError> {
        let missing = self.unlisted();
        let waits = !missing.remote.is_empty() && since.elapsed() < REMOTE_PATIENCE;
        if waits || !missing.stored.is_empty() {
            return Err(AttemptError::Unlisted(missing.all()));
        }
        Ok(missing.remote)
    }

    /// Notes whether the graph has all objects of a resource, if it is still followed.
    fn set_listed(&self, resource: &GroupVersionResource, complete: bool) {
        let changed = self.listed.send_if_modified(|listed| {
            listed
                .get_mut(resource)
                .is_some_and(|known| std::mem::replace(known, complete) != complete)
        });
        if changed && complete {
            for owner in self.state().orphaning.keys() {
                self.attempt_to_orphan.add(owner.clone());
            }
        }
    }

    /// Starts following resources that appeared and stops following those that went.
    fn sync_monitors(
        self: &Arc<Self>,
        monitors: &mut BTreeMap<GroupVersionResource, (Arc<Kind>, AbortHandle)>,
        tasks: &mut JoinSet<()>,
    ) {
        let discovered = self.discovery.preferred_resources();
        {
            let mut resources = self
                .resources
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if discovered.failures.is_empty() {
                resources.clear();
            }
            for resource in &discovered.resources {
                resources.insert(
                    (
                        resource.gvr.group.as_str().into(),
                        resource.kind.as_str().into(),
                    ),
                    Located {
                        resource: resource.gvr.clone(),
                        namespaced: resource.namespaced,
                    },
                );
            }
        }
        let wanted: BTreeMap<&GroupVersionResource, &ApiResource> = followed(&discovered.resources)
            .map(|r| (&r.gvr, r))
            .collect();
        // What a group that could not be discovered serves is unknown, not gone.
        let undiscovered = |gvr: &GroupVersionResource| {
            let group_version = gvr.api_version();
            discovered
                .failures
                .iter()
                .any(|f| f.group_version == group_version)
        };
        let gone: Vec<GroupVersionResource> = monitors
            .keys()
            .filter(|gvr| !wanted.contains_key(gvr) && !undiscovered(gvr))
            .cloned()
            .collect();
        // The nodes stay: a resource missing from discovery says nothing certain about its
        // objects, and a monitor that comes back sets the graph right.
        for gvr in gone {
            if let Some((_, monitor)) = monitors.remove(&gvr) {
                monitor.abort();
                self.listed.send_modify(|listed| {
                    listed.remove(&gvr);
                });
            }
        }
        for (gvr, resource) in wanted {
            if monitors.contains_key(gvr) {
                continue;
            }
            let kind = self
                .state()
                .graph
                .kind(&gvr.api_version(), resource.kind.as_str());
            self.listed.send_modify(|listed| {
                listed.insert(gvr.clone(), false);
            });
            let collector = self.clone();
            let monitored = (gvr.clone(), kind.clone());
            let monitor = tasks.spawn(async move {
                let (resource, kind) = &monitored;
                restarted_on_panic(COMPONENT, || collector.monitor(resource, kind)).await;
            });
            monitors.insert(gvr.clone(), (kind, monitor));
        }
    }

    async fn monitor(&self, resource: &GroupVersionResource, kind: &Arc<Kind>) {
        let mut broken = HashSet::new();
        loop {
            if let Err(status) = self.follow(resource, kind, &mut broken).await {
                tracing::warn!(%resource, %status, "garbage collector monitor failed");
                tokio::time::sleep(MONITOR_RETRY).await;
            }
        }
    }

    /// Keeps the objects of one resource in the graph, from a complete list on, until that
    /// fails or one of the `broken` ones is due to be tried again, which takes a new list.
    async fn follow(
        &self,
        resource: &GroupVersionResource,
        kind: &Arc<Kind>,
        broken: &mut HashSet<Uid>,
    ) -> Result<(), Status> {
        let _followed = Followed(self, resource);
        let mut retry_at = None;
        let mut source = ListWatch::new(
            self.follower.clone(),
            ResourceScope::all(resource.clone()),
            ListWatchOptions::default(),
        );
        loop {
            let event = match retry_at.filter(|_| !broken.is_empty()) {
                None => source.next().await?,
                Some(retry_at) => match timeout_at(retry_at, source.next()).await {
                    Ok(event) => event?,
                    Err(_) => return Ok(()),
                },
            };
            match event {
                ListWatchEvent::Replace(objects) => {
                    self.replace(kind, &objects, broken).await;
                    retry_at = Some(Instant::now() + RESYNC_PERIOD);
                }
                ListWatchEvent::Apply(object) => self.take_in(kind, &object.meta, broken).await,
                ListWatchEvent::Delete(object) => {
                    broken.remove(&Uid::new(&object.meta.uid));
                    let mut state = self.state();
                    let deleted = state.graph.identity_of(kind, &object.meta);
                    self.removed(state, &deleted, false);
                }
            }
            self.set_listed(resource, broken.is_empty());
        }
    }

    /// Observes an object, and counts it as `broken` for as long as that panics.
    async fn take_in(&self, kind: &Arc<Kind>, object: &ObjectMeta, broken: &mut HashSet<Uid>) {
        let uid = Uid::new(&object.uid);
        let again = broken.remove(&uid);
        if let Err(error) = contained(async { self.observe(kind, object, again) }).await {
            tracing::error!(
                kind = &*kind.kind,
                namespace = &*object.namespace,
                name = &*object.name,
                %error,
                "the garbage collector cannot take in an object"
            );
            broken.insert(uid);
        }
    }

    /// Carries out what a change to the graph asks for.
    fn apply(&self, mut state: MutexGuard<'_, State>, effects: Vec<Effect>) {
        let mut invalid = Vec::new();
        for effect in effects {
            match effect {
                Effect::AttemptToDelete(uid) => self.attempt_to_delete.add(uid),
                Effect::AttemptToOrphan(uid) => self.attempt_to_orphan.add(uid),
                Effect::Absent(owner) => state.absent.add(owner),
                Effect::InvalidNamespace { dependent, owner } => {
                    let place = state.graph.snapshot(&owner).map(|o| o.identity);
                    invalid.extend(place.map(|owner| (dependent, owner)));
                }
            }
        }
        drop(state);
        for (dependent, owner) in invalid {
            self.report_invalid_namespace(&dependent, &owner);
        }
    }

    fn observe(&self, kind: &Arc<Kind>, object: &ObjectMeta, again: bool) {
        let mut effects = Vec::new();
        let mut state = self.state();
        if again {
            // What the panic left half done is done anew, and what it kept from being asked
            // for is looked at.
            state.graph.detach(&Uid::new(&object.uid), &mut effects);
        }
        #[cfg(test)]
        assert_ne!(state.breaking.as_deref(), Some(&*object.name), "it breaks");
        state.graph.observe(kind, object, &mut effects);
        self.apply(state, effects);
    }

    fn removed(&self, mut state: MutexGuard<'_, State>, deleted: &Identity, verified_absent: bool) {
        let mut effects = Vec::new();
        state.graph.remove(deleted, verified_absent, &mut effects);
        self.apply(state, effects);
    }

    /// Takes in the complete list of the objects of one kind.
    async fn replace(&self, kind: &Arc<Kind>, objects: &[Object], broken: &mut HashSet<Uid>) {
        let listed: HashSet<Uid> = objects.iter().map(|o| Uid::new(&o.meta.uid)).collect();
        for object in objects {
            self.take_in(kind, &object.meta, broken).await;
        }
        broken.retain(|uid| listed.contains(uid));
        let vanished: Vec<Uid> = self
            .state()
            .graph
            .observed_of(kind)
            .into_iter()
            .filter(|uid| !listed.contains(uid))
            .collect();
        for uid in vanished {
            let mut state = self.state();
            if let Some(node) = state.graph.snapshot(&uid) {
                let mut effects = Vec::new();
                state.graph.remove(&node.identity, false, &mut effects);
                // Missing in a list is less than seen deleted: its dependents ask for it.
                effects.retain(|effect| !matches!(effect, Effect::Absent(_)));
                self.apply(state, effects);
            }
        }
    }

    fn locate(&self, kind: &Kind) -> Result<(GroupVersionResource, bool), AttemptError> {
        let resources = self
            .resources
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (group_of(&kind.api_version).into(), kind.kind.clone());
        resources
            .get(&key)
            .map(|located| (located.resource.clone(), located.namespaced))
            .ok_or_else(|| AttemptError::UnknownKind {
                api_version: kind.api_version.clone(),
                kind: kind.kind.clone(),
            })
    }

    fn target(&self, place: &Identity) -> Result<ResourceRef, AttemptError> {
        let (resource, namespaced) = self.locate(&place.kind)?;
        if namespaced && place.namespace.is_empty() {
            return Err(AttemptError::NamespacedOwnerOfClusterScoped(
                place.kind.kind.clone(),
            ));
        }
        Ok(if namespaced {
            ResourceRef::namespaced(resource, &*place.namespace, &*place.name)
        } else {
            ResourceRef::cluster(resource, &*place.name)
        })
    }

    /// The object at `place` if it is the one with that UID.
    async fn get(&self, place: &Identity) -> Result<Option<Object>, AttemptError> {
        match self.client.get(&self.target(place)?).await {
            Ok(object) if Uid::new(&object.meta.uid) == place.uid => Ok(Some(object)),
            Ok(_) => Ok(None),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(status.into()),
        }
    }

    fn warn_about(&self, object: &Identity, reason: &str, message: String) {
        let Ok((resource, _)) = self.locate(&object.kind) else {
            return;
        };
        let meta = ObjectMeta {
            namespace: (&*object.namespace).into(),
            name: object.name.clone(),
            uid: object.uid.to_string().into(),
            ..ObjectMeta::default()
        };
        let regarding = Owner {
            resource: &resource,
            api_version: &object.kind.api_version,
            kind: &object.kind.kind,
            meta: &meta,
        };
        self.recorder
            .event(&regarding, EventType::Warning, reason, message);
    }

    fn report_invalid_namespace(&self, dependent: &Identity, owner: &Identity) {
        let message = format!(
            "ownerRef [{}/{}, namespace: {}, name: {}, uid: {}] does not exist in namespace {:?}",
            owner.kind.api_version,
            owner.kind.kind,
            dependent.namespace,
            owner.name,
            owner.uid,
            &*dependent.namespace
        );
        self.warn_about(dependent, "OwnerRefInvalidNamespace", message);
    }

    /// Puts off orphaning the dependents of an owner until more resources are listed.
    fn hold(&self, owner: &Uid, error: &AttemptError) {
        tracing::warn!(%owner, %error, "dependents are not orphaned yet");
        let place = self.state().graph.snapshot(owner);
        if let Some(place) = place {
            self.warn_about(&place.identity, "OrphaningDelayed", error.to_string());
        }
        // A resource may also be missing because nobody follows it yet, or no longer.
        self.attempt_to_orphan
            .add_after(owner.clone(), RESYNC_PERIOD);
    }

    async fn delete_worker(&self) {
        while let Some(uid) = self.attempt_to_delete.get().await {
            let attempt = contained(self.attempt_to_delete(&uid)).await;
            match attempt.unwrap_or_else(|panicked| Err(panicked.into())) {
                Ok(Attempt::Done) => self.attempt_to_delete.forget(&uid),
                Ok(Attempt::Unobserved) => self.attempt_to_delete.add_rate_limited(uid.clone()),
                Err(error @ AttemptError::NamespacedOwnerOfClusterScoped(_)) => {
                    tracing::warn!(%uid, %error, "owner reference is invalid");
                    self.attempt_to_delete.forget(&uid);
                }
                Err(error) => {
                    tracing::debug!(%uid, %error, "garbage collection attempt failed");
                    self.attempt_to_delete.add_rate_limited(uid.clone());
                }
            }
            self.attempt_to_delete.done(&uid);
        }
    }

    async fn orphan_worker(&self) {
        while let Some(uid) = self.attempt_to_orphan.get().await {
            let attempt = contained(self.attempt_to_orphan(&uid)).await;
            match attempt.unwrap_or_else(|panicked| Err(panicked.into())) {
                Ok(()) => {
                    self.state().orphaning.remove(&uid);
                    self.attempt_to_orphan.forget(&uid);
                }
                Err(error @ AttemptError::Unlisted(_)) => self.hold(&uid, &error),
                Err(error) => {
                    tracing::debug!(%uid, %error, "orphaning dependents failed");
                    self.attempt_to_orphan.add_rate_limited(uid.clone());
                }
            }
            self.attempt_to_orphan.done(&uid);
        }
    }

    async fn attempt_to_delete(&self, uid: &Uid) -> Result<Attempt, AttemptError> {
        let Some(item) = self.state().graph.snapshot(uid) else {
            return Ok(Attempt::Done);
        };
        // An object on its way out is of interest only while it waits for its dependents.
        if item.being_deleted && !item.deleting_dependents {
            return Ok(Attempt::Done);
        }
        let Some(latest) = self.get(&item.identity).await? else {
            // Not there: the graph learns it now instead of waiting for an event that, for
            // an owner never seen, would not come.
            self.removed(self.state(), &item.identity, true);
            return Ok(Attempt::Done);
        };
        let outcome = if item.is_virtual {
            Attempt::Unobserved
        } else {
            Attempt::Done
        };
        if item.deleting_dependents {
            self.process_deleting_dependents(&item, &latest).await?;
            return Ok(outcome);
        }
        if latest.meta.owner_references.is_empty() {
            return Ok(outcome);
        }

        let mut solid = false;
        let mut dangling: Vec<&OwnerReference> = Vec::new();
        let mut waiting: Vec<&OwnerReference> = Vec::new();
        for reference in &latest.meta.owner_references {
            match self.owner(reference, &item.identity).await? {
                None => dangling.push(reference),
                Some(owner)
                    if owner.meta.is_deleting()
                        && has_finalizer(&owner.meta, FINALIZER_FOREGROUND) =>
                {
                    waiting.push(reference);
                }
                Some(_) => solid = true,
            }
        }

        let target = self.target(&item.identity)?;
        if solid {
            // A live owner keeps the object; references to the others go.
            let stale: Vec<&str> = dangling.iter().chain(&waiting).map(|r| &*r.uid).collect();
            if !stale.is_empty() {
                self.remove_owner_references(&target, &latest, &stale)
                    .await?;
            }
            return Ok(outcome);
        }
        let policy = if !waiting.is_empty() {
            // Owners wait for this object, which may in turn wait for its own dependents.
            // If one of those waits as well, the references form a cycle that only
            // unblocking breaks.
            let dependents = self.state().graph.dependents(uid);
            if dependents.iter().any(|d| d.deleting_dependents) {
                self.unblock_owner_references(&target, &latest).await?;
            }
            PropagationPolicy::Foreground
        } else if has_finalizer(&latest.meta, FINALIZER_ORPHAN) {
            PropagationPolicy::Orphan
        } else if has_finalizer(&latest.meta, FINALIZER_FOREGROUND) {
            PropagationPolicy::Foreground
        } else {
            PropagationPolicy::Background
        };
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(latest.meta.uid.to_string()),
                resource_version: Some(latest.meta.resource_version.to_string()),
            },
            propagation_policy: Some(policy),
            ..DeleteOptions::default()
        };
        match self.client.delete(&target, &options).await {
            Ok(_) => Ok(outcome),
            Err(status) if status.is_not_found() => Ok(outcome),
            Err(status) => Err(status.into()),
        }
    }

    /// The owner a reference of `dependent` points at, read from the API, or `None` when it
    /// does not exist where the reference says.
    async fn owner(
        &self,
        reference: &OwnerReference,
        dependent: &Identity,
    ) -> Result<Option<Object>, AttemptError> {
        let kind = self
            .state()
            .graph
            .kind(&reference.api_version, &reference.kind);
        let mut place = Identity {
            kind,
            namespace: dependent.namespace.clone(),
            name: reference.name.clone(),
            uid: Uid::new(&reference.uid),
        };
        let cluster_scoped = Identity {
            namespace: "".into(),
            ..place.clone()
        };
        {
            let state = self.state();
            if state.absent.known.contains(&place) || state.absent.known.contains(&cluster_scoped) {
                return Ok(None);
            }
        }
        let (_, namespaced) = self.locate(&place.kind)?;
        if !namespaced {
            place = cluster_scoped;
        } else if dependent.namespace.is_empty() {
            return Err(AttemptError::NamespacedOwnerOfClusterScoped(
                place.kind.kind.clone(),
            ));
        }
        let owner = self.get(&place).await?;
        if owner.is_none() {
            self.state().absent.add(place);
        }
        Ok(owner)
    }

    async fn remove_owner_references(
        &self,
        target: &ResourceRef,
        object: &Object,
        owners: &[&str],
    ) -> Result<(), AttemptError> {
        let mut references: Vec<Value> =
            match object.decode::<Value>()?["metadata"]["ownerReferences"].take() {
                Value::Array(references) => references,
                _ => Vec::new(),
            };
        references.retain(|r| !r["uid"].as_str().is_some_and(|uid| owners.contains(&uid)));
        let references = if references.is_empty() {
            Value::Null
        } else {
            Value::Array(references)
        };
        let patch = metadata_patch(object, json!({ "ownerReferences": references }));
        self.client
            .patch(target, patch, &WriteOptions::default())
            .await?;
        Ok(())
    }

    async fn unblock_owner_references(
        &self,
        target: &ResourceRef,
        object: &Object,
    ) -> Result<(), AttemptError> {
        let mut references = object.decode::<Value>()?["metadata"]["ownerReferences"].take();
        for reference in references.as_array_mut().into_iter().flatten() {
            if reference.get("blockOwnerDeletion").is_some() {
                reference["blockOwnerDeletion"] = json!(false);
            }
        }
        let patch = metadata_patch(object, json!({ "ownerReferences": references }));
        self.client
            .patch(target, patch, &WriteOptions::default())
            .await?;
        Ok(())
    }

    async fn remove_finalizer(
        &self,
        target: &ResourceRef,
        object: &Object,
        finalizer: &str,
    ) -> Result<(), AttemptError> {
        if !has_finalizer(&object.meta, finalizer) {
            return Ok(());
        }
        let finalizers: Vec<&str> = object
            .meta
            .finalizers
            .iter()
            .map(|f| &**f)
            .filter(|f| *f != finalizer)
            .collect();
        let patch = metadata_patch(object, json!({ "finalizers": finalizers }));
        match self
            .client
            .patch(target, patch, &WriteOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(status) if status.is_not_found() => Ok(()),
            Err(status) => Err(status.into()),
        }
    }

    /// An owner deleted in the foreground goes once no dependent blocks it; until then its
    /// blocking dependents are sent on their way.
    async fn process_deleting_dependents(
        &self,
        item: &Snapshot,
        latest: &Object,
    ) -> Result<(), AttemptError> {
        let blocking = self.state().graph.blocking_dependents(&item.identity.uid);
        if blocking.is_empty() {
            let target = self.target(&item.identity)?;
            return self
                .remove_finalizer(&target, latest, FINALIZER_FOREGROUND)
                .await;
        }
        for dependent in blocking {
            if !dependent.deleting_dependents {
                self.attempt_to_delete.add(dependent.identity.uid);
            }
        }
        Ok(())
    }

    /// Takes the owner out of its dependents' references, then lets it go.
    async fn attempt_to_orphan(&self, uid: &Uid) -> Result<(), AttemptError> {
        let since = {
            let mut state = self.state();
            let first = state.orphaning.entry(uid.clone());
            *first.or_insert_with(Instant::now)
        };
        self.require_lists(since)?;
        let (owner, dependents) = {
            let state = self.state();
            let Some(owner) = state.graph.snapshot(uid) else {
                return Ok(());
            };
            (owner, state.graph.dependents(uid))
        };
        let owner_uid = uid.to_string();
        let mut refused = None;
        for dependent in dependents {
            if let Err(error) = self.orphan_known(&dependent.identity, &owner_uid).await {
                refused.get_or_insert(error);
            }
        }
        if let Some(error) = refused {
            return Err(error);
        }
        let Some(latest) = self.get(&owner.identity).await? else {
            return Ok(());
        };
        let mut still = self.require_lists(since)?;
        self.orphan_unseen(&owner.identity, since, &mut still)
            .await?;
        let target = self.target(&owner.identity)?;
        self.remove_finalizer(&target, &latest, FINALIZER_ORPHAN)
            .await?;
        if !still.is_empty() {
            let message = format!("dependents were not looked for in {}", still.join(", "));
            tracing::warn!(owner = %uid, "{message}");
            self.warn_about(&owner.identity, "OrphaningIncomplete", message);
        }
        Ok(())
    }

    /// Takes the owner out of the references of a dependent in the graph.
    async fn orphan_known(&self, dependent: &Identity, owner: &str) -> Result<(), AttemptError> {
        match self.get(dependent).await? {
            Some(latest) if refers_to(&latest.meta, owner) => {
                self.orphan(&self.target(dependent)?, &latest, owner).await
            }
            _ => Ok(()),
        }
    }

    /// Looks in the API for dependents whose events have not arrived, and fails if there
    /// were any, for there may be more by then. Adds to `unlisted` what does not answer and
    /// is not waited for any longer.
    async fn orphan_unseen(
        &self,
        owner: &Identity,
        since: Instant,
        unlisted: &mut Vec<String>,
    ) -> Result<(), AttemptError> {
        let discovered = self.discovery.preferred_resources();
        let owner_uid = owner.uid.to_string();
        let mut unfinished = None;
        for resource in followed(&discovered.resources) {
            let name = resource.gvr.group_resource().to_string();
            // Only objects in its namespace can depend on a namespaced owner.
            let scope = match &*owner.namespace {
                "" => ResourceScope::all(resource.gvr.clone()),
                _ if !resource.namespaced => continue,
                namespace => ResourceScope::namespaced(resource.gvr.clone(), namespace),
            };
            if unlisted.contains(&name) {
                continue;
            }
            let remote = self.discovery.is_remote(&resource.gvr);
            let mut options = ListOptions {
                limit: Some(ORPHAN_PAGE),
                ..ListOptions::default()
            };
            loop {
                let list = self.follower.list(&scope, &options);
                let page = if remote {
                    match timeout(REMOTE_PATIENCE, list).await {
                        Ok(Ok(page)) => page,
                        _ if since.elapsed() < REMOTE_PATIENCE => {
                            return Err(AttemptError::Unlisted(name));
                        }
                        _ => {
                            unlisted.push(name);
                            break;
                        }
                    }
                } else {
                    list.await?
                };
                for object in &page.items {
                    if !refers_to(&object.meta, &owner_uid) {
                        continue;
                    }
                    let gvr = resource.gvr.clone();
                    let target = match &*object.meta.namespace {
                        "" => ResourceRef::cluster(gvr, &*object.meta.name),
                        namespace => ResourceRef::namespaced(gvr, namespace, &*object.meta.name),
                    };
                    let orphaned = self.orphan(&target, object, &owner_uid).await;
                    let error = orphaned.err().unwrap_or(AttemptError::Unseen);
                    unfinished.get_or_insert(error);
                }
                match page.continue_token {
                    Some(token) if !token.is_empty() => options.continue_token = Some(token),
                    _ => break,
                }
            }
        }
        unfinished.map_or(Ok(()), Err)
    }

    async fn orphan(
        &self,
        target: &ResourceRef,
        dependent: &Object,
        owner: &str,
    ) -> Result<(), AttemptError> {
        match self
            .remove_owner_references(target, dependent, &[owner])
            .await
        {
            Err(AttemptError::Api(status)) if status.is_not_found() => Ok(()),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests;
