//! RBAC over the stored roles and bindings: the registry as the evaluator's rule source,
//! and the authorizer built on it.
//!
//! The parsed policy is a cache, never a source of truth: every lookup compares it with
//! the store and rebuilds it when a role or binding changed, so a decision always
//! reflects the committed state.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde::Deserialize;
use v8s_store::Range;

use super::Registry;
use crate::authn::LookupError;
use crate::authz::bootstrap_policy::Policy;
use crate::authz::configuration::Link;
use crate::authz::node::NodeAuthorizer;
use crate::authz::rbac::{Binding, PolicyRule, Rbac, RoleRef, RuleSource, Subject};
use crate::authz::{Attributes, Authorization, Authorizer, Decision, PrivilegedGroup};

const PREFIX: &str = "/rbac.authorization.k8s.io/";

#[derive(Default)]
struct Snapshot {
    /// The store revision the snapshot was last compared at.
    checked_at: u64,
    /// Number of stored objects and the newest of their revisions.
    fingerprint: (usize, u64),
    cluster_role_bindings: Arc<[Binding]>,
    role_bindings: HashMap<String, Arc<[Binding]>>,
    cluster_roles: HashMap<String, Arc<[PolicyRule]>>,
    roles: HashMap<(String, String), Arc<[PolicyRule]>>,
}

#[derive(Default)]
pub(super) struct Rules(Mutex<Arc<Snapshot>>);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    metadata: Metadata,
    #[serde(default)]
    rules: Option<Vec<PolicyRule>>,
    #[serde(default)]
    subjects: Option<Vec<Subject>>,
    role_ref: Option<RoleRef>,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    #[serde(default)]
    namespace: String,
}

impl Registry {
    fn rules(&self) -> Result<Arc<Snapshot>, LookupError> {
        let revision = self.revision();
        let current = self
            .inner
            .rules
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if current.checked_at == revision && revision != 0 {
            return Ok(current);
        }
        let page = self
            .store()
            .range(Range {
                prefix: PREFIX.as_bytes(),
                ..Range::default()
            })
            .map_err(|e| LookupError(e.to_string()))?;
        let newest = page.items.iter().map(|kv| kv.value.mod_revision).max();
        let fingerprint = (page.items.len(), newest.unwrap_or(0));
        let mut next = Snapshot {
            checked_at: page.revision,
            fingerprint,
            ..Snapshot::default()
        };
        if fingerprint == current.fingerprint {
            next.cluster_role_bindings = current.cluster_role_bindings.clone();
            next.role_bindings.clone_from(&current.role_bindings);
            next.cluster_roles.clone_from(&current.cluster_roles);
            next.roles.clone_from(&current.roles);
        } else {
            let mut cluster_role_bindings = Vec::new();
            let mut role_bindings: HashMap<String, Vec<Binding>> = HashMap::new();
            for kv in &page.items {
                let key = std::str::from_utf8(&kv.key).unwrap_or_default();
                let resource = key[PREFIX.len().min(key.len())..].split('/').next();
                let stored: Stored = serde_json::from_slice(&kv.value.bytes)
                    .map_err(|e| LookupError(format!("stored object {key}: {e}")))?;
                let Metadata { name, namespace } = stored.metadata;
                let rules =
                    || -> Arc<[PolicyRule]> { stored.rules.clone().unwrap_or_default().into() };
                let binding = |namespace: &str, name: &str| Binding {
                    namespace: namespace.to_owned(),
                    name: name.to_owned(),
                    subjects: stored.subjects.clone().unwrap_or_default(),
                    role_ref: stored.role_ref.clone().unwrap_or_default(),
                };
                match resource {
                    Some("clusterroles") => {
                        next.cluster_roles.insert(name, rules());
                    }
                    Some("roles") => {
                        next.roles.insert((namespace, name), rules());
                    }
                    Some("clusterrolebindings") => cluster_role_bindings.push(binding("", &name)),
                    Some("rolebindings") => {
                        let binding = binding(&namespace, &name);
                        role_bindings.entry(namespace).or_default().push(binding);
                    }
                    _ => {}
                }
            }
            next.cluster_role_bindings = cluster_role_bindings.into();
            next.role_bindings = role_bindings
                .into_iter()
                .map(|(namespace, bindings)| (namespace, bindings.into()))
                .collect();
        }
        let next = Arc::new(next);
        *self
            .inner
            .rules
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = next.clone();
        Ok(next)
    }

    /// Replaces the authorizers and their order, for every authorizer handed out.
    pub fn set_authorizers(&self, chain: Vec<Link>) {
        *self
            .inner
            .authorizers
            .write()
            .unwrap_or_else(PoisonError::into_inner) = chain.into();
    }

    pub(super) fn authorizers(&self) -> Arc<[Link]> {
        self.inner
            .authorizers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Authorizes by the privileged group, then by the configured authorizers: unless
    /// set otherwise what belongs to a node and the stored RBAC policy.
    #[must_use]
    pub fn authorizer(&self) -> RegistryAuthorizer {
        let node_rules = self.inner.node_rules.get_or_init(|| {
            Policy::load()
                .ok()
                .and_then(|policy| policy.node_rules())
                .unwrap_or_default()
        });
        RegistryAuthorizer {
            registry: self.clone(),
            node: NodeAuthorizer::new(self.clone(), node_rules.clone()),
            rbac: Rbac::new(self.clone()),
        }
    }
}

impl RuleSource for Registry {
    fn cluster_role_bindings(&self) -> Result<Arc<[Binding]>, LookupError> {
        Ok(self.rules()?.cluster_role_bindings.clone())
    }

    fn role_bindings(&self, namespace: &str) -> Result<Arc<[Binding]>, LookupError> {
        let rules = self.rules()?;
        Ok(rules
            .role_bindings
            .get(namespace)
            .cloned()
            .unwrap_or_default())
    }

    fn cluster_role(&self, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError> {
        Ok(self.rules()?.cluster_roles.get(name).cloned())
    }

    fn role(&self, namespace: &str, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError> {
        let key = (namespace.to_owned(), name.to_owned());
        Ok(self.rules()?.roles.get(&key).cloned())
    }
}

pub struct RegistryAuthorizer {
    registry: Registry,
    node: NodeAuthorizer<Registry>,
    rbac: Rbac<Registry>,
}

impl Authorizer for RegistryAuthorizer {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        let privileged = PrivilegedGroup.authorize(attributes);
        if privileged.decision != Decision::NoOpinion {
            return privileged;
        }
        let chain = self.registry.authorizers();
        let mut reasons = Vec::new();
        for link in chain.iter() {
            let authorization = match link {
                Link::Node => self.node.authorize(attributes),
                Link::Rbac => self.rbac.authorize(attributes),
                Link::Webhook(webhook) => webhook.0.authorize(attributes),
                Link::AlwaysDeny => Authorization::no_opinion("Everything is forbidden."),
            };
            if authorization.decision != Decision::NoOpinion {
                return authorization;
            }
            if !authorization.reason.is_empty() {
                reasons.push(authorization.reason);
            }
        }
        Authorization::no_opinion(reasons.join("\n"))
    }
}
