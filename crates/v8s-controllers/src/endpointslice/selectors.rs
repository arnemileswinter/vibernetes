//! Which Services select a pod, answered from the pod's labels without visiting every
//! Service of the namespace.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use serde::Deserialize;
use v8s_api::client::Object;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::meta::StringMap;

use super::SERVICES;
use super::pod::{EndpointPod, project};
use crate::framework::Context;

type Pair = (Box<str>, Box<str>);
/// Service names by label value by label key.
type ByPair = HashMap<Box<str>, HashMap<Box<str>, Vec<Box<str>>>>;

/// The selector of a Service that has endpoints of its own making.
fn selector_of(service: &Object) -> Option<BTreeMap<String, String>> {
    #[derive(Deserialize)]
    struct Wire {
        #[serde(default)]
        spec: Option<Spec>,
    }
    #[derive(Deserialize)]
    struct Spec {
        #[serde(default)]
        selector: Option<BTreeMap<String, String>>,
        #[serde(default, rename = "type")]
        type_: Option<String>,
    }
    let spec = service.decode::<Wire>().ok()?.spec?;
    if spec.type_.as_deref() == Some("ExternalName") {
        return None;
    }
    spec.selector
}

#[derive(Default)]
struct Namespace {
    /// The selector of each Service that has one.
    selectors: HashMap<Box<str>, Box<[Pair]>>,
    /// The Services whose selector contains a label pair.
    by_pair: ByPair,
}

impl Namespace {
    fn remove(&mut self, name: &str) {
        let Some(selector) = self.selectors.remove(name) else {
            return;
        };
        for (key, value) in &*selector {
            let Some(values) = self.by_pair.get_mut(key) else {
                continue;
            };
            if let Some(services) = values.get_mut(value) {
                services.retain(|service| **service != *name);
                if services.is_empty() {
                    values.remove(value);
                }
            }
            if values.is_empty() {
                self.by_pair.remove(key);
            }
        }
    }
}

/// One entry per Service with a selector and one per label pair of each selector.
#[derive(Default)]
pub struct ServiceSelectors {
    namespaces: RwLock<HashMap<Box<str>, Namespace>>,
}

impl ServiceSelectors {
    /// The index of the Services in the context's cache. Build it once, before the
    /// controllers that share it, so that it has seen a Service change when they hear of it.
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let index = Arc::new(Self::default());
        let weak = Arc::downgrade(&index);
        ctx.informers.informer(&SERVICES).on_change(move |change| {
            if let Some(index) = weak.upgrade() {
                index.on_service_change(change);
            }
        });
        index
    }

    pub(crate) fn on_service_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { key, new } | Change::Updated { key, new, .. } => {
                self.set(key, selector_of(new).as_ref());
            }
            Change::Deleted { key, .. } => self.set(key, None),
        }
    }

    /// The Services whose endpoints a pod change alters.
    pub(crate) fn affected_by(&self, change: &Change<ObjectKey>) -> Vec<ObjectKey> {
        let (old, new) = match change {
            Change::Added { new, .. } => (None, Some(new)),
            Change::Updated { old, new, .. } => (Some(old), Some(new)),
            Change::Deleted { old, .. } => (Some(old), None),
        };
        let decode = |pod: Option<&Object>| pod.and_then(|pod| EndpointPod::decode(pod).ok());
        project(decode(old).as_ref(), decode(new).as_ref())
            .map(|projection| self.affected(&projection))
            .unwrap_or_default()
    }

    /// Records the selector a Service has now; an empty one selects nothing.
    fn set(&self, service: &ObjectKey, selector: Option<&BTreeMap<String, String>>) {
        let mut namespaces = self
            .namespaces
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let selector: Box<[Pair]> = selector
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.as_str().into(), v.as_str().into()))
            .collect();
        if selector.is_empty() {
            if let Some(namespace) = namespaces.get_mut(&service.namespace) {
                namespace.remove(&service.name);
                if namespace.selectors.is_empty() {
                    namespaces.remove(&service.namespace);
                }
            }
            return;
        }
        let namespace = namespaces.entry(service.namespace.clone()).or_default();
        if namespace.selectors.get(&service.name) == Some(&selector) {
            return;
        }
        namespace.remove(&service.name);
        for (key, value) in &selector {
            namespace
                .by_pair
                .entry(key.clone())
                .or_default()
                .entry(value.clone())
                .or_default()
                .push(service.name.clone());
        }
        namespace.selectors.insert(service.name.clone(), selector);
    }

    /// The Services of `namespace` whose selector `labels` satisfies, in name order.
    fn matching(&self, namespace: &str, labels: &StringMap) -> Vec<ObjectKey> {
        let namespaces = self
            .namespaces
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(index) = namespaces.get(namespace) else {
            return Vec::new();
        };
        // A Service matches when every pair of its selector was found among the labels.
        let mut hits = HashMap::<&str, usize>::new();
        for (key, value) in labels.iter() {
            if let Some(services) = index.by_pair.get(key).and_then(|values| values.get(value)) {
                for service in services {
                    *hits.entry(service).or_default() += 1;
                }
            }
        }
        let mut matching: Vec<ObjectKey> = hits
            .into_iter()
            .filter(|(service, count)| {
                index
                    .selectors
                    .get(*service)
                    .is_some_and(|s| s.len() == *count)
            })
            .map(|(service, _)| ObjectKey::new(namespace, service))
            .collect();
        matching.sort();
        matching
    }

    /// The Services a pod change touches.
    fn affected(&self, change: &super::pod::PodProjection) -> Vec<ObjectKey> {
        let current = self.matching(&change.namespace, &change.labels);
        let Some(old_labels) = &change.old_labels else {
            return current;
        };
        let old = self.matching(&change.namespace, old_labels);
        let mut affected: Vec<ObjectKey> = if change.pod_changed {
            current.iter().chain(&old).cloned().collect()
        } else {
            // Only membership changed: Services selecting the pod before and after see nothing.
            current
                .iter()
                .filter(|s| !old.contains(s))
                .chain(old.iter().filter(|s| !current.contains(s)))
                .cloned()
                .collect()
        };
        affected.sort();
        affected.dedup();
        affected
    }
}
