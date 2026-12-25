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

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::{ObjectReference, Pod};
use tokio::sync::{Mutex, Notify, watch};
use v8s_api::client::{Client, ListWatch, ListWatchEvent, ListWatchOptions, Object};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_proxy::{Owner, TableId};

use self::cluster::{Cluster, Key, PodInfo};
use self::ruleset::{Change, Ruleset};
pub(crate) use self::script::TABLE;
use self::spec::Policy;
use super::cidr::Family;
use super::nft::{Nft, is_in_doubt};
use crate::Clock;
use crate::api::PODS;
use crate::events::{EventRecorder, WARNING};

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

#[derive(Debug, thiserror::Error)]
pub(crate) enum PolicyError {
    #[error("the network policies of the cluster are not known yet")]
    NotSynced,
    #[error("loading the network policy table: {0}")]
    Nft(io::Error),
}

#[derive(Default)]
struct State {
    cluster: Cluster,
    listed_pods: bool,
    listed_namespaces: bool,
    listed_policies: bool,
    /// What cannot be read of a policy, as last told in an event.
    unread: BTreeMap<Key, Vec<String>>,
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
}

fn key(object: &Object) -> Key {
    (object.meta.namespace.clone(), object.meta.name.clone())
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
    let reference = ObjectReference {
        api_version: Some("networking.k8s.io/v1".to_owned()),
        kind: Some("NetworkPolicy".to_owned()),
        namespace: Some(object.meta.namespace.to_string()),
        name: Some(object.meta.name.to_string()),
        uid: Some(object.meta.uid.to_string()),
        ..ObjectReference::default()
    };
    events.record(
        &reference,
        WARNING,
        "UnreadableNetworkPolicy",
        format!(
            "this node cannot read a part of the policy, which allows nothing here: {first}{more}"
        ),
    );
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
        }
    }

    /// Brings the kernel to what the state says. Until pods, namespaces and policies have
    /// all been listed the kernel keeps what it has: after a restart that is what the
    /// agent before this one enforced. A table that something else took away is written
    /// whole.
    async fn load(
        &self,
        state: &mut State,
        nft: &dyn Nft,
        repair: bool,
    ) -> Result<(), PolicyError> {
        if !(state.listed_pods && state.listed_namespaces && state.listed_policies) {
            return Err(PolicyError::NotSynced);
        }
        let look = self.owner.look();
        let lost = state.is_lost(nft);
        let ruleset = ruleset::compile(&state.cluster, &self.families);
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

    fn pod(&self, object: &Object) -> Option<PodInfo> {
        PodInfo::of(&object.meta.labels, &object.bytes, &self.node_name, &[])
            .filter(|pod| !pod.ips.is_empty())
    }

    async fn on_pod(&self, event: ListWatchEvent) {
        let mut state = self.state.lock().await;
        let state = &mut *state;
        let pods = &mut state.cluster.pods;
        let changed = match event {
            ListWatchEvent::Replace(objects) => {
                *pods = objects
                    .iter()
                    .filter_map(|object| Some((key(object), self.pod(object)?)))
                    .collect();
                state.listed_pods = true;
                true
            }
            ListWatchEvent::Apply(object) => match self.pod(&object) {
                Some(pod) => pods.insert(key(&object), pod.clone()) != Some(pod),
                None => pods.remove(&key(&object)).is_some(),
            },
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
            let (policy, trouble) = Policy::read(&object.bytes);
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
                state.listed_policies = true;
                true
            }
            ListWatchEvent::Apply(object) => {
                let policy = read(&object);
                policies.insert(key(&object), policy.clone()) != Some(policy)
            }
            ListWatchEvent::Delete(object) => {
                unread.remove(&key(&object));
                policies.remove(&key(&object)).is_some()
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
    async fn keep_loaded(&self, nft: &dyn Nft) {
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
            match self
                .load(&mut state, nft, matches!(wake, Wake::Repair))
                .await
            {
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
            self.keep_loaded(nft),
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
        let bytes = serde_json::to_vec(pod).unwrap_or_default();
        let Some(info) = PodInfo::of(&labels, &bytes, &self.node_name, ips) else {
            return Ok(());
        };
        let key: Key = (
            metadata.namespace.as_deref().unwrap_or_default().into(),
            metadata.name.as_deref().unwrap_or_default().into(),
        );
        let info = PodInfo {
            local: true,
            ..info
        };
        let mut state = self.state.lock().await;
        state
            .cluster
            .sandboxes
            .insert(sandbox_id.to_owned(), (key, info));
        let result = self.load(&mut state, nft, false).await;
        if result.is_err() {
            state.cluster.sandboxes.remove(sandbox_id);
        }
        result
    }

    /// Returns once the kernel holds the cluster's policies.
    #[cfg(test)]
    pub(crate) async fn loaded(&self) {
        let mut synced = self.synced.subscribe();
        let _ = synced.wait_for(|synced| *synced).await;
    }

    /// Forgets a sandbox that is gone.
    pub(crate) async fn withdraw(&self, sandbox_id: &str) {
        if self
            .state
            .lock()
            .await
            .cluster
            .sandboxes
            .remove(sandbox_id)
            .is_some()
        {
            self.changed.notify_one();
        }
    }
}
