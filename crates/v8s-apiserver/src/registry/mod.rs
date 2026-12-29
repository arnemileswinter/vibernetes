//! Generic resource semantics over schema tables, strategies and the store.
//!
//! [`Registry`] is the one entry point for every read and write of an API object, for HTTP
//! requests and in-process callers alike. Nothing else writes to the store.

mod alias;
mod bootstrap;
mod connect;
mod convert;
mod decode;
mod delete;
mod flowcontrol;
mod list;
mod lookups;
mod node_graph;
pub mod node_identity;
mod node_labels;
mod objectmeta;
mod patch;
mod resource;
mod rules;
pub mod strategy;
#[cfg(test)]
mod tests;
mod watch;
mod write;

use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::meta::ObjectMeta;
use v8s_api::status::Status;
use v8s_api::time::Time;
use v8s_api::value::Value;
use v8s_store::{Config, Limit, Op, Store, TxnError, Volatile};

pub use self::bootstrap::BootstrapError;
pub use self::convert::{Conversion, ConvertFuture, Target};
pub(crate) use self::decode::{reshape, strict_error};
pub use self::delete::Deleted;
pub use self::list::{Cursor, List, ListOptions, inconsistent_continue};
pub(crate) use self::objectmeta::{generate_name, new_uid};
pub(crate) use self::patch::MAX_COPY_BYTES;
pub use self::resource::{Catalog, ResourceInfo, StorageClass, StrategyRef};
pub use self::rules::RegistryAuthorizer;
pub use self::strategy::{ClaimFinding, ClaimFindings, InvalidServiceNetwork, ServiceNetwork};
pub use self::watch::{Watch, WatchEvent};
pub(crate) use self::write::Staged;
pub use self::write::{WriteOptions, Written};
use crate::admission::Chain;

pub use crate::authn::UserInfo;
use crate::authn::{AUTHENTICATED_GROUP, TokenAuthenticator, TokenIssuer};
use crate::authz::PRIVILEGED_GROUP;
use crate::authz::configuration::{Link, default_chain};
use crate::authz::rbac::PolicyRule;
use crate::encryption::DATA_KEYS;

/// The Leases of nodes, one for each: a node may write no other.
const NODE_LEASES: &str = "/coordination.k8s.io/leases/kube-node-lease/";

/// The identity of one of the server's own components.
#[must_use]
pub fn system_user(name: &str) -> UserInfo {
    UserInfo {
        name: name.to_owned(),
        groups: vec![PRIVILEGED_GROUP.to_owned(), AUTHENTICATED_GROUP.to_owned()],
        ..UserInfo::default()
    }
}

/// What happens to fields of a request body that the schema does not know, or that
/// occur twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FieldValidation {
    Ignore,
    #[default]
    Warn,
    Strict,
}

#[derive(Clone)]
pub struct Registry {
    inner: Arc<Inner>,
}

struct Inner {
    store: Store,
    catalog: Catalog,
    rules: rules::Rules,
    authorizers: RwLock<Arc<[Link]>>,
    flows: flowcontrol::Flows,
    node_rules: OnceLock<Vec<PolicyRule>>,
    node_graph: node_graph::Index,
    tokens: OnceLock<Tokens>,
    admission: OnceLock<Arc<Chain>>,
    service_network: OnceLock<ServiceNetwork>,
}

/// How tokens are checked by TokenReview and issued to service accounts.
pub struct Tokens {
    /// Tried in order; the first that knows the token decides.
    pub authenticators: Vec<Box<dyn TokenAuthenticator>>,
    /// The audiences the server itself answers to.
    pub audiences: Vec<String>,
    pub issuer: TokenIssuer,
}

impl Registry {
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                catalog: Catalog::builtin(),
                rules: rules::Rules::default(),
                authorizers: RwLock::new(default_chain().into()),
                flows: flowcontrol::Flows::default(),
                node_rules: OnceLock::new(),
                node_graph: node_graph::Index::default(),
                tokens: OnceLock::new(),
                admission: OnceLock::new(),
                service_network: OnceLock::new(),
            }),
        }
    }

    /// Adds the durability classes of the built-in resources to a store configuration, and
    /// has its sealer decide about every object: see [`crate::encryption`]. The store must
    /// be opened with the result.
    #[must_use]
    pub fn store_config(mut config: Config) -> Config {
        let catalog = Catalog::builtin();
        config.volatile = [NODE_LEASES, DATA_KEYS]
            .map(|prefix| Volatile {
                prefix: prefix.into(),
                limit: Limit::None,
                on_disk: false,
            })
            .into();
        config.volatile.extend(catalog.volatile());
        config.sealed_prefixes = vec![Bytes::from_static(b"/")];
        // Those of clients are counted where they are asked for, see `limits::Watches`: the
        // server cannot do without any of its own.
        config.max_watchers = usize::MAX;
        config
    }

    /// Sets the admission chain every write passes; the first call wins. Without one,
    /// writes are not admitted at all, so a server must set it before it serves.
    pub fn set_admission(&self, chain: Arc<Chain>) {
        let _ = self.inner.admission.set(chain);
    }

    fn admission(&self) -> Option<&Chain> {
        self.inner.admission.get().map(AsRef::as_ref)
    }

    #[must_use]
    pub fn catalog(&self) -> &Catalog {
        &self.inner.catalog
    }

    /// The current store revision: the resource version of "now".
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.inner.store.revision()
    }

    /// # Errors
    /// 404 when the resource does not exist or is not served at that version.
    pub fn resource(&self, gvr: &GroupVersionResource) -> Result<Arc<ResourceInfo>, Status> {
        self.inner.catalog.get(gvr).ok_or_else(not_served)
    }

    /// The resource of a collection. A namespace of a resource that is in none is no
    /// detail to pass over: rights in it may be all that the caller was allowed by.
    fn resource_in(&self, scope: &ResourceScope) -> Result<Arc<ResourceInfo>, Status> {
        let info = self.resource(&scope.gvr)?;
        if scope.namespace.is_some() && !info.namespaced {
            return Err(not_served());
        }
        Ok(info)
    }

    /// The resource of an object, which has a namespace exactly if the resource is
    /// namespaced.
    fn resource_of(&self, target: &ResourceRef) -> Result<Arc<ResourceInfo>, Status> {
        let info = self.resource(&target.gvr)?;
        let fits = match target.namespace.as_deref() {
            Some(namespace) => info.namespaced && !namespace.is_empty(),
            None => !info.namespaced,
        };
        fits.then_some(info).ok_or_else(not_served)
    }

    /// Sets how tokens are checked and issued; the first call wins.
    pub fn set_tokens(&self, tokens: Tokens) {
        let _ = self.inner.tokens.set(tokens);
    }

    /// Sets where Services get cluster IPs and node ports from; the first call wins, and
    /// it has to come before [`Registry::bootstrap`].
    pub fn set_service_network(&self, network: ServiceNetwork) {
        let _ = self.inner.service_network.set(network);
    }

    fn service_network(&self) -> &ServiceNetwork {
        self.inner
            .service_network
            .get_or_init(ServiceNetwork::default)
    }

    fn tokens(&self) -> Option<&Tokens> {
        self.inner.tokens.get()
    }

    /// The stored bytes of one object.
    ///
    /// # Errors
    /// 404 when the resource or the object does not exist.
    pub fn get(&self, target: &ResourceRef) -> Result<Bytes, Status> {
        if let Some(alias) = self.aliased(&target.gvr) {
            return Ok(alias.outward(&self.get(&alias.target(target))?));
        }
        let info = self.resource_of(target)?;
        if let Some(subresource) = &target.subresource
            && !info.subresources.contains(&subresource.as_str())
        {
            return Err(not_served());
        }
        let key = info.key(target.namespace.as_deref(), &target.name);
        let Some(value) = self.inner.store.get(&key) else {
            return Err(Status::not_found(&info.group_resource(), &target.name));
        };
        match target.subresource.as_deref() {
            Some(subresource) if info.strategy.foreign_subresources().contains(&subresource) => {
                let view = info
                    .strategy
                    .subresource_view(
                        subresource,
                        &parse_stored(&convert::view(&*info.strategy, value.bytes))?,
                    )
                    .ok_or_else(not_served)?;
                Ok(v8s_api::value::to_canonical_bytes(&view))
            }
            _ => Ok(convert::view(&*info.strategy, value.bytes)),
        }
    }

    /// The object `target` names as the store has it, whatever version that is; nothing if
    /// there is none.
    pub(crate) fn stored_bytes(&self, target: &ResourceRef) -> Bytes {
        if let Some(alias) = self.aliased(&target.gvr) {
            return self.stored_bytes(&alias.target(target));
        }
        let stored = self.resource_of(target).ok().and_then(|info| {
            let key = info.key(target.namespace.as_deref(), &target.name);
            self.store().get(&key)
        });
        stored.map(|value| value.bytes).unwrap_or_default()
    }

    fn store(&self) -> &Store {
        &self.inner.store
    }

    /// Returns once what this server reads is current: a read without a
    /// resource version reflects every write acknowledged before it, also
    /// on a server that follows the store's leader.
    pub async fn linearize(&self) -> Result<(), Status> {
        self.inner
            .store
            .linearize()
            .await
            .map_err(|error| store_error(&error))
    }

    /// The one place a write reaches the store. A server that is not the store leader
    /// forwards from here.
    async fn commit(&self, ops: Vec<Op>) -> Result<u64, TxnError> {
        crate::metrics::commit(self.inner.store.commit(ops)).await
    }

    /// Objects of a resource in the store.
    #[must_use]
    pub fn object_count(&self, resource: &ResourceInfo) -> u64 {
        self.inner
            .store
            .count(resource.resource_prefix().as_bytes())
            .0
    }

    #[must_use]
    pub fn store_stats(&self) -> v8s_store::Stats {
        self.inner.store.stats()
    }
}

/// The answer for a path that names no served resource.
#[must_use]
pub fn not_served() -> Status {
    Status {
        code: 404,
        reason: v8s_api::status::Reason::NotFound,
        message: "the server could not find the requested resource".to_owned(),
        details: None,
    }
}

pub(crate) fn now() -> Time {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Time::from_unix(i64::try_from(secs).unwrap_or(i64::MAX))
}

/// What a client waits before it asks again a server that found no leader.
const FOLLOWING_RETRY_AFTER_SECONDS: i32 = 1;

fn store_error(error: &TxnError) -> Status {
    match error {
        TxnError::Overloaded => Status::too_many_requests("the server is busy, retry later", 1),
        TxnError::TooLarge { limit, .. } => Status::request_entity_too_large(&format!(
            "the object is larger than the store takes; limit is {limit}"
        )),
        TxnError::GroupFull => Status::too_many_requests(
            "the objects of this kind in the namespace are at their size limit",
            1,
        ),
        // Nothing of the request was applied, so a client may send it again, and a load
        // balancer may send it to another server.
        TxnError::Following => Status {
            code: 503,
            reason: v8s_api::status::Reason::ServiceUnavailable,
            message: "this server does not lead the store; retry".to_owned(),
            details: Some(Box::new(v8s_api::status::StatusDetails {
                retry_after_seconds: FOLLOWING_RETRY_AFTER_SECONDS,
                ..v8s_api::status::StatusDetails::default()
            })),
        },
        other => Status::internal_error(other),
    }
}

fn parse_stored(bytes: &[u8]) -> Result<Value, Status> {
    serde_json::from_slice(bytes).map_err(|e| Status::internal_error(format!("stored object: {e}")))
}

fn stored_meta(bytes: &[u8]) -> Result<ObjectMeta, Status> {
    ObjectMeta::from_json(bytes).map_err(|e| Status::internal_error(format!("stored object: {e}")))
}

/// Parses a resource version from a request.
fn parse_resource_version(text: &str) -> Result<u64, Status> {
    text.parse()
        .map_err(|_| Status::bad_request(format!("invalid resource version {text:?}")))
}
