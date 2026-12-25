//! ClusterRole aggregation: a ClusterRole with an aggregation rule gets the rules of every
//! ClusterRole its selectors match.

use std::sync::{Arc, Weak};

use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use serde::Deserialize;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};

use crate::framework::{Context, Error, Informer, Reconciler, selector};

pub static CLUSTER_ROLES: GroupVersionResource =
    GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "clusterroles");

/// The parts of a ClusterRole that aggregation reads. Rules stay as they were written, so
/// that fields unknown here are carried over.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClusterRole {
    #[serde(default)]
    aggregation_rule: Option<AggregationRule>,
    #[serde(default)]
    rules: Option<Vec<Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AggregationRule {
    #[serde(default)]
    cluster_role_selectors: Option<Vec<LabelSelector>>,
}

fn is_unset(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        _ => false,
    }
}

/// Whether two rules grant the same: a missing list and an empty one are the same.
fn same_rule(a: &Value, b: &Value) -> bool {
    let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else {
        return a == b;
    };
    let set =
        |rule: &serde_json::Map<String, Value>| rule.iter().filter(|(_, v)| !is_unset(v)).count();
    set(a) == set(b)
        && a.iter()
            .filter(|(_, value)| !is_unset(value))
            .all(|(key, value)| b.get(key) == Some(value))
}

fn same_rules(a: &[Value], b: &[Value]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_rule(a, b))
}

/// Adds the rules of `roles`, which one selector matched, to `rules`: by role name, each
/// rule once.
fn add_rules(rules: &mut Vec<Value>, own_name: &str, mut roles: Vec<(Box<str>, Vec<Value>)>) {
    roles.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, role_rules) in roles {
        if &*name == own_name {
            continue;
        }
        for rule in role_rules {
            if !rules.iter().any(|known| same_rule(known, &rule)) {
                rules.push(rule);
            }
        }
    }
}

pub struct ClusterRoleAggregationController {
    client: Arc<dyn Client>,
    roles: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl ClusterRoleAggregationController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("clusterrole-aggregation-controller"),
            roles: ctx.informers.informer(&CLUSTER_ROLES),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.roles.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_role_change(change);
            }
        });
        controller
    }

    /// Any role may be one that an aggregating role selects, selected until now or from
    /// now on: every aggregating role is looked at again.
    fn on_role_change(&self, change: &Change<ObjectKey>) {
        let aggregates = |role: &Object| {
            role.decode::<ClusterRole>()
                .is_ok_and(|role| role.aggregation_rule.is_some())
        };
        if let Change::Added { key, new } | Change::Updated { key, new, .. } = change
            && aggregates(new)
        {
            // The cache may not hold the role yet while its handlers run.
            self.queue.add(key.clone());
        }
        for role in self.roles.list() {
            if aggregates(&role) {
                self.queue.add(ObjectKey::of(&role));
            }
        }
    }

    async fn sync_role(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.roles.get_key(key) else {
            return Ok(());
        };
        let role: ClusterRole = object.decode()?;
        let Some(aggregation) = role.aggregation_rule else {
            return Ok(());
        };
        let mut rules = Vec::new();
        for label_selector in aggregation.cluster_role_selectors.iter().flatten() {
            let selector = selector(Some(label_selector))?;
            let mut selected = Vec::new();
            for other in self.roles.select("", &selector) {
                let rules = other.decode::<ClusterRole>()?.rules.unwrap_or_default();
                selected.push((other.meta.name.clone(), rules));
            }
            add_rules(&mut rules, &key.name, selected);
        }
        if same_rules(&rules, role.rules.as_deref().unwrap_or_default()) {
            return Ok(());
        }
        let target = ResourceRef::cluster(CLUSTER_ROLES.clone(), &*key.name);
        let patch = Patch::merge(json!({ "rules": rules }).to_string());
        match self
            .client
            .patch(&target, patch, &WriteOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(status) if status.is_not_found() => Ok(()),
            Err(status) => Err(status.into()),
        }
    }
}

impl Reconciler for ClusterRoleAggregationController {
    fn name(&self) -> &'static str {
        "clusterrole-aggregation"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.roles]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_role(key))
    }
}

#[cfg(test)]
mod tests;
