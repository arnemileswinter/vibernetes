//! NetworkPolicy enforcement on this node, in the nftables table `v8s-policy`.
//!
//! [`Policies::run`] follows the cluster's pods, namespaces and policies and keeps the
//! table in line with them. [`Policies::announce`] puts a pod of this node under its
//! policies before the pod sends its first packet, and [`Policies::withdraw`] forgets it.
//!
//! A pod is only restricted once a policy applies to it, then to what the policies allow
//! together: in what it sends by the node it runs on, in what it receives by the node the
//! packet is delivered on. A connection that has passed stays open; one that was opened
//! while the table was missing has not, and is judged once it is back. What the node itself
//! sends to its pods is never restricted, except for its answers to a pod.

mod cluster;
#[cfg(test)]
mod model;
mod ruleset;
mod script;
mod spec;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::{ObjectReference, Pod};
use tokio::sync::{Mutex, Notify, watch};
use v8s_api::client::{Client, ListWatch, ListWatchEvent, ListWatchOptions, Object};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::meta::StringMap;
use v8s_api::selector::Selector;
use v8s_proxy::{Owner, TableId};

pub(super) use self::cluster::Sandbox;
use self::cluster::{Cluster, Key, PodInfo};
use self::ruleset::{Change, Compiled, Ruleset};
pub(crate) use self::script::TABLE;
use self::spec::Policy;
use super::cidr::{Cidr, Family};
use super::nft::{Nft, is_in_doubt};
use crate::Clock;
use crate::api::PODS;
use crate::events::{EventRecorder, WARNING};
use crate::pod::static_pods::is_static;
use crate::supervision::{caught, contained};

pub(super) const NAMESPACES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "namespaces");
pub(super) const NETWORK_POLICIES: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "networkpolicies");

/// Changes that arrive within this time of each other reach the kernel together.
const BATCH: Duration = Duration::from_millis(200);
/// The table is loaded anew this often, whatever became of it in between.
const REPAIR_PERIOD: Duration = Duration::from_secs(60);
const RETRY_AFTER: Duration = Duration::from_secs(5);
/// How long a new pod waits for the policies to be known before it is refused.
const SYNC_WAIT: Duration = Duration::from_secs(30);
/// What the panics of this module are counted as.
const TASK: &str = "network policy";

#[derive(Debug, thiserror::Error)]
pub(crate) enum PolicyError {
    #[error("the network policies of the cluster are not known yet")]
    NotSynced,
    #[error("loading the network policy table: {0}")]
    Nft(io::Error),
    #[error("working out the network policies panicked")]
    Panicked,
}

type BlockRanges = fn(&Cidr, &[Cidr]) -> Vec<(IpAddr, IpAddr)>;
type ReadPod = fn(&StringMap, &[u8], &str) -> Option<PodInfo>;

/// The steps that look at what somebody wrote into a policy or a pod. A panic in one is
/// contained; tests put in steps that panic.
#[derive(Clone, Copy)]
pub(crate) struct Steps {
    read: fn(&[u8]) -> (Policy, Vec<String>),
    pod: ReadPod,
    /// The addresses of a block without its exceptions.
    ranges: BlockRanges,
    selects: fn(&Selector, &StringMap) -> bool,
}

impl Default for Steps {
    fn default() -> Self {
        Self {
            read: Policy::read,
            pod: PodInfo::of,
            ranges: ruleset::block_ranges,
            selects: Selector::matches,
        }
    }
}

#[derive(Default)]
struct State {
    cluster: Cluster,
    listed_pods: bool,
    listed_namespaces: bool,
    listed_policies: bool,
    /// Whether the sandboxes that outlived the last agent are known.
    adopted: bool,
    /// Sandboxes that were withdrawn before that.
    gone: BTreeSet<String>,
    /// What cannot be read of a policy, as last told in an event.
    unread: BTreeMap<Key, Vec<String>>,
    uids: BTreeMap<Key, Box<str>>,
    /// The policies that panicked when the ruleset was last worked out, and those of them
    /// an event was recorded for.
    panicked: BTreeSet<Key>,
    told: BTreeSet<Key>,
    /// What the kernel holds, when this agent put it there.
    loaded: Option<Ruleset>,
    /// Whether the last transaction was given up or timed out, which leaves open whether
    /// the kernel took it: `loaded` may not be what is there.
    in_doubt: bool,
    /// The table `loaded` went into.
    written: TableId,
}

impl State {
    /// Whether something else took away the table this agent loaded.
    fn is_lost(&self, nft: &dyn Nft) -> bool {
        self.loaded.is_some() && nft.table(TABLE).lost_since(self.written)
    }
}

/// What has [`Policies::keep_loaded`] turn to the table.
enum Wake {
    Changed,
    Repair,
    Look,
}

pub(crate) struct Policies {
    node_name: String,
    families: Vec<Family>,
    state: Mutex<State>,
    changed: Notify,
    synced: watch::Sender<bool>,
    owner: Owner,
    steps: Steps,
}

fn key(object: &Object) -> Key {
    (object.meta.namespace.clone(), object.meta.name.clone())
}

fn warn_owner((namespace, name): &Key, uid: &str, note: String, events: &EventRecorder) {
    let reference = ObjectReference {
        api_version: Some("networking.k8s.io/v1".to_owned()),
        kind: Some("NetworkPolicy".to_owned()),
        namespace: Some(namespace.to_string()),
        name: Some(name.to_string()),
        uid: Some(uid.to_owned()),
        ..ObjectReference::default()
    };
    events.record(&reference, WARNING, "UnreadableNetworkPolicy", note);
}

/// Tells the owners of the policies that panicked in the last ruleset, once each.
fn report_panicked(state: &mut State, events: &EventRecorder) {
    for policy in state.panicked.difference(&state.told) {
        let uid = state.uids.get(policy).map_or("", |uid| &**uid);
        let note = "this node cannot apply the policy and isolates every pod of its namespace here, in both directions";
        warn_owner(policy, uid, note.to_owned(), events);
    }
    state.told.clone_from(&state.panicked);
}

/// Tells the owner of a policy what of it this node cannot read, once per trouble.
fn report(
    object: &Object,
    trouble: &[String],
    unread: &mut BTreeMap<Key, Vec<String>>,
    events: &EventRecorder,
) {
    let policy = key(object);
    let Some(first) = trouble.first() else {
        unread.remove(&policy);
        return;
    };
    if unread.get(&policy).is_some_and(|told| told == trouble) {
        return;
    }
    let more = match trouble.len() - 1 {
        0 => String::new(),
        more => format!(" (and {more} more)"),
    };
    tracing::warn!(
        namespace = &*object.meta.namespace,
        name = &*object.meta.name,
        trouble = first,
        "part of a network policy cannot be read and allows nothing"
    );
    let note = format!(
        "this node cannot read a part of the policy, which allows nothing here: {first}{more}"
    );
    warn_owner(&policy, &object.meta.uid, note, events);
    unread.insert(policy, trouble.to_vec());
}

impl Policies {
    pub(crate) fn new(node_name: &str, mut families: Vec<Family>, owner: Owner) -> Self {
        families.sort_unstable();
        families.dedup();
        Self {
            node_name: node_name.to_owned(),
            families,
            state: Mutex::new(State::default()),
            changed: Notify::new(),
            synced: watch::Sender::new(false),
            owner,
            steps: Steps::default(),
        }
    }

    /// As [`Policies::write`]. After a panic the kernel keeps what it has.
    async fn load(
        &self,
        state: &mut State,
        nft: &dyn Nft,
        repair: bool,
    ) -> Result<(), PolicyError> {
        contained(TASK, "the table", self.write(state, nft, repair))
            .await
            .unwrap_or(Err(PolicyError::Panicked))
    }

    /// Brings the kernel to what the state says. Until pods, namespaces and policies have
    /// all been listed and the running sandboxes adopted the kernel keeps what it has: after
    /// a restart that is what the agent before this one enforced. A table that something else
    /// took away is written whole.
    async fn write(
        &self,
        state: &mut State,
        nft: &dyn Nft,
        repair: bool,
    ) -> Result<(), PolicyError> {
        let listed = state.listed_pods && state.listed_namespaces && state.listed_policies;
        if !(listed && state.adopted) {
            return Err(PolicyError::NotSynced);
        }
        let look = self.owner.look();
        let lost = state.is_lost(nft);
        let Compiled { ruleset, panicked } =
            ruleset::compile(&state.cluster, &self.families, self.steps);
        state.panicked = panicked;
        let applied = state.loaded.as_ref();
        let applied = applied.filter(|_| !repair && !lost && !state.in_doubt);
        let change = ruleset.change_from(applied);
        let script = match &change {
            Change::Nothing => None,
            Change::Structure => Some(ruleset.script()),
            Change::Elements(_) => ruleset.update_script(&change),
        };
        if let Some(script) = script {
            if lost {
                // No other table comes before this one, so the turn always comes.
                let _ = self.owner.turn().await;
            }
            let was_in_doubt = std::mem::replace(&mut state.in_doubt, true);
            let applied = nft.apply(&script).await;
            state.in_doubt = is_in_doubt(was_in_doubt, &applied);
            applied.map_err(PolicyError::Nft)?;
        }
        if matches!(change, Change::Structure) {
            state.written = nft.table(TABLE);
        }
        state.loaded = Some(ruleset);
        if lost {
            self.owner.recovered(TABLE);
        }
        self.owner.finish(look);
        self.synced.send_replace(true);
        Ok(())
    }

    /// The pod as policies see it. When looking at it panics it is looked at without its
    /// container ports, and there is an error only when that panics as well.
    fn info(
        &self,
        (namespace, name): &Key,
        labels: &StringMap,
        bytes: &[u8],
    ) -> Result<Option<PodInfo>, PolicyError> {
        let detail = format!("{namespace}/{name}");
        [self.steps.pod, PodInfo::without_ports]
            .into_iter()
            .find_map(|read| caught(TASK, &detail, || read(labels, bytes, &self.node_name)))
            .ok_or(PolicyError::Panicked)
    }

    /// `known` is what the pod was before. A pod of this node stays that when nothing can
    /// be told of it any more: without it, it would be under no policy.
    fn pod(&self, object: &Object, known: Option<&PodInfo>) -> Option<PodInfo> {
        self.info(&key(object), &object.meta.labels, &object.bytes)
            .map_or_else(
                |_| known.filter(|pod| pod.local).cloned(),
                |pod| pod.filter(|pod| pod.local || !pod.ips.is_empty()),
            )
    }

    /// The policy, and what of it cannot be read. One that panics allows nothing.
    fn policy(&self, object: &Object) -> (Policy, Vec<String>) {
        let detail = format!("{}/{}", object.meta.namespace, object.meta.name);
        caught(TASK, &detail, || (self.steps.read)(&object.bytes)).unwrap_or_else(|| {
            let subject = caught(TASK, &detail, || Policy::subject_of(&object.bytes));
            let trouble = "spec: reading it panicked".to_owned();
            (Policy::closed(subject.flatten()), vec![trouble])
        })
    }

    async fn on_pod(&self, event: ListWatchEvent) {
        let mut state = self.state.lock().await;
        let state = &mut *state;
        let pods = &mut state.cluster.pods;
        let changed = match event {
            ListWatchEvent::Replace(objects) => {
                *pods = objects
                    .iter()
                    .filter_map(|object| {
                        let key = key(object);
                        let pod = self.pod(object, pods.get(&key))?;
                        Some((key, pod))
                    })
                    .collect();
                state.listed_pods = true;
                true
            }
            ListWatchEvent::Apply(object) => {
                let key = key(&object);
                match self.pod(&object, pods.get(&key)) {
                    Some(pod) => pods.insert(key, pod.clone()) != Some(pod),
                    None => pods.remove(&key).is_some(),
                }
            }
            ListWatchEvent::Delete(object) => pods.remove(&key(&object)).is_some(),
        };
        if changed {
            self.changed.notify_one();
        }
    }

    async fn on_namespace(&self, event: ListWatchEvent) {
        let mut state = self.state.lock().await;
        let state = &mut *state;
        let namespaces = &mut state.cluster.namespaces;
        let changed = match event {
            ListWatchEvent::Replace(objects) => {
                *namespaces = objects
                    .iter()
                    .map(|object| (object.meta.name.clone(), object.meta.labels.clone()))
                    .collect();
                state.listed_namespaces = true;
                true
            }
            ListWatchEvent::Apply(object) => {
                let labels = object.meta.labels.clone();
                namespaces.insert(object.meta.name.clone(), labels.clone()) != Some(labels)
            }
            ListWatchEvent::Delete(object) => namespaces.remove(&object.meta.name).is_some(),
        };
        if changed {
            self.changed.notify_one();
        }
    }

    async fn on_policy(&self, event: ListWatchEvent, events: &EventRecorder) {
        let mut state = self.state.lock().await;
        let state = &mut *state;
        let unread = &mut state.unread;
        let mut read = |object: &Object| {
            let (policy, trouble) = self.policy(object);
            report(object, &trouble, unread, events);
            policy
        };
        let policies = &mut state.cluster.policies;
        let changed = match event {
            ListWatchEvent::Replace(objects) => {
                *policies = objects
                    .iter()
                    .map(|object| (key(object), read(object)))
                    .collect();
                unread.retain(|policy, _| policies.contains_key(policy));
                state.uids = objects
                    .iter()
                    .map(|object| (key(object), object.meta.uid.clone()))
                    .collect();
                state.listed_policies = true;
                true
            }
            ListWatchEvent::Apply(object) => {
                let policy = read(&object);
                state.uids.insert(key(&object), object.meta.uid.clone());
                policies.insert(key(&object), policy.clone()) != Some(policy)
            }
            ListWatchEvent::Delete(object) => {
                let key = key(&object);
                unread.remove(&key);
                state.uids.remove(&key);
                state.told.remove(&key);
                policies.remove(&key).is_some()
            }
        };
        if changed {
            self.changed.notify_one();
        }
    }

    async fn follow<F: Future<Output = ()>>(
        client: &Arc<dyn Client>,
        resource: GroupVersionResource,
        mut on_event: impl FnMut(ListWatchEvent) -> F,
    ) {
        let mut watch = ListWatch::new(
            client.clone(),
            ResourceScope::all(resource.clone()),
            ListWatchOptions::default(),
        );
        loop {
            match watch.next().await {
                Ok(event) => on_event(event).await,
                Err(error) => {
                    tracing::warn!(resource = %resource.resource, %error, "watch failed");
                    tokio::time::sleep(RETRY_AFTER).await;
                }
            }
        }
    }

    /// Loads the table after every batch of changes, regularly without one, and at once
    /// when something else took it away.
    async fn keep_loaded(&self, nft: &dyn Nft, events: &EventRecorder) {
        let mut repair = tokio::time::interval(REPAIR_PERIOD);
        repair.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        repair.tick().await;
        loop {
            // Before the first load the table is not this agent's.
            let synced = *self.synced.borrow();
            let wake = tokio::select! {
                () = self.changed.notified() => {
                    tokio::time::sleep(BATCH).await;
                    Wake::Changed
                }
                _ = repair.tick() => Wake::Repair,
                () = self.owner.due(), if synced => Wake::Look,
            };
            let mut state = self.state.lock().await;
            let look = self.owner.look();
            if matches!(wake, Wake::Look) && !state.is_lost(nft) {
                self.owner.finish(look);
                continue;
            }
            let loaded = self
                .load(&mut state, nft, matches!(wake, Wake::Repair))
                .await;
            report_panicked(&mut state, events);
            match loaded {
                Ok(()) | Err(PolicyError::NotSynced) => {}
                Err(error) => {
                    tracing::warn!(%error, "network policies not updated");
                    if state.is_lost(nft) {
                        self.owner.postpone();
                        continue;
                    }
                    drop(state);
                    tokio::time::sleep(RETRY_AFTER).await;
                    self.changed.notify_one();
                }
            }
        }
    }

    /// Enforces the cluster's policies on this node until the returned future is dropped.
    /// What is in the kernel then stays and keeps the pods under the policies as they were.
    pub(crate) async fn run(&self, client: Arc<dyn Client>, nft: &dyn Nft) {
        let (events, write_events) =
            EventRecorder::new(client.clone(), Clock::system(), &self.node_name);
        tokio::join!(
            write_events,
            Self::follow(&client, PODS, |event| self.on_pod(event)),
            Self::follow(&client, NAMESPACES, |event| self.on_namespace(event)),
            Self::follow(&client, NETWORK_POLICIES, |event| {
                self.on_policy(event, &events)
            }),
            self.keep_loaded(nft, &events),
        );
    }

    /// Puts a pod of this node under its policies, with the addresses its sandbox got.
    /// When this returns the kernel enforces them; start nothing in the pod before.
    ///
    /// # Errors
    /// When the policies are not known in time or the kernel refuses; the pod is not
    /// covered then and must not run.
    pub(crate) async fn announce(
        &self,
        nft: &dyn Nft,
        sandbox_id: &str,
        pod: &Pod,
        ips: &[IpAddr],
    ) -> Result<(), PolicyError> {
        let mut synced = self.synced.subscribe();
        tokio::time::timeout(SYNC_WAIT, synced.wait_for(|synced| *synced))
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(PolicyError::NotSynced)?;
        let metadata = &pod.metadata;
        let labels = metadata
            .labels
            .iter()
            .flatten()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        // Its status is that of an earlier sandbox.
        let bytes = serde_json::to_vec(&Pod {
            status: None,
            ..pod.clone()
        })
        .unwrap_or_default();
        let key: Key = (
            metadata.namespace.as_deref().unwrap_or_default().into(),
            metadata.name.as_deref().unwrap_or_default().into(),
        );
        let Some(info) = self.info(&key, &labels, &bytes)? else {
            return Ok(());
        };
        let uid = metadata.uid.as_deref().unwrap_or_default();
        let sandbox = Sandbox {
            pod: key,
            uid: (!is_static(pod)).then(|| uid.into()),
            labels: info.labels,
            ports: info.ports,
            ips: ips.to_vec(),
        };
        let mut state = self.state.lock().await;
        state.cluster.hold(sandbox_id, sandbox);
        let result = self.load(&mut state, nft, false).await;
        if result.is_err() {
            state.cluster.sandboxes.remove(sandbox_id);
        }
        if state.panicked != state.told {
            self.changed.notify_one();
        }
        result
    }

    /// Takes in the sandboxes that ran when this agent started, by id. No policy is
    /// enforced anew before.
    pub(crate) async fn adopt(&self, running: Vec<(String, Sandbox)>) {
        let mut state = self.state.lock().await;
        let gone = std::mem::take(&mut state.gone);
        for (id, sandbox) in running {
            if !gone.contains(&id) {
                state.cluster.hold(&id, sandbox);
            }
        }
        state.adopted = true;
        self.changed.notify_one();
    }

    /// Returns once the kernel holds the cluster's policies.
    #[cfg(test)]
    pub(crate) async fn loaded(&self) {
        let mut synced = self.synced.subscribe();
        let _ = synced.wait_for(|synced| *synced).await;
    }

    /// Whether the kernel has the address among those of isolated pods.
    #[cfg(test)]
    pub(crate) async fn is_isolated(&self, ip: IpAddr) -> bool {
        let state = self.state.lock().await;
        let isolated = |loaded: &Ruleset| {
            loaded.elements[ruleset::ISOLATED_INGRESS].contains(&ruleset::Element::Address(ip))
        };
        state.loaded.as_ref().is_some_and(isolated)
    }

    /// Forgets a sandbox that has stopped. While anything runs in it, it is to stay under
    /// its policies.
    pub(crate) async fn withdraw(&self, sandbox_id: &str) {
        let mut state = self.state.lock().await;
        if !state.adopted {
            state.gone.insert(sandbox_id.to_owned());
        }
        if state.cluster.sandboxes.remove(sandbox_id).is_some() {
            self.changed.notify_one();
        }
    }
}
