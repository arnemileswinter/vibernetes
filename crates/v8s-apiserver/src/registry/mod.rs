//! Generic resource semantics over schema tables, strategies and the store.
//!
//! [`Registry`] is the one entry point for every read and write of an API object, for HTTP
//! requests and in-process callers alike. Nothing else writes to the store.

mod bootstrap;
mod decode;
mod delete;
mod list;
mod objectmeta;
mod patch;
mod resource;
pub mod strategy;
#[cfg(test)]
mod tests;
mod watch;
mod write;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::meta::ObjectMeta;
use v8s_api::status::Status;
use v8s_api::time::Time;
use v8s_api::value::Value;
use v8s_store::{Config, Op, Store, TxnError};

pub use self::bootstrap::BootstrapError;
pub use self::delete::Deleted;
pub use self::list::{List, ListOptions, inconsistent_continue};
pub use self::resource::{Catalog, ResourceInfo, StorageClass};
pub use self::watch::{Watch, WatchEvent};
pub use self::write::{Transform, WriteOptions, Written};

/// The identity a request acts as.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserInfo {
    pub name: String,
    pub uid: String,
    pub groups: Vec<String>,
    pub extra: BTreeMap<String, Vec<String>>,
}

pub const GROUP_MASTERS: &str = "system:masters";
pub const GROUP_AUTHENTICATED: &str = "system:authenticated";

impl UserInfo {
    /// The identity of the server's own components.
    #[must_use]
    pub fn system(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            groups: vec![GROUP_MASTERS.to_owned(), GROUP_AUTHENTICATED.to_owned()],
            ..Self::default()
        }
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
}

impl Registry {
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                catalog: Catalog::builtin(),
            }),
        }
    }

    /// Adds the durability classes and sealed prefixes of the built-in resources to a
    /// store configuration. The store must be opened with the result.
    #[must_use]
    pub fn store_config(mut config: Config) -> Config {
        let catalog = Catalog::builtin();
        config.volatile_prefixes = catalog.prefixes(StorageClass::Volatile);
        config.sealed_prefixes = catalog.prefixes(StorageClass::Sealed);
        config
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
    pub fn resource(&self, gvr: &GroupVersionResource) -> Result<&ResourceInfo, Status> {
        self.inner.catalog.get(gvr).ok_or_else(not_served)
    }

    /// The stored bytes of one object.
    ///
    /// # Errors
    /// 404 when the resource or the object does not exist.
    pub fn get(&self, target: &ResourceRef) -> Result<Bytes, Status> {
        let info = self.resource(&target.gvr)?;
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
                    .subresource_view(subresource, &parse_stored(&value.bytes)?)
                    .ok_or_else(not_served)?;
                Ok(v8s_api::value::to_canonical_bytes(&view))
            }
            _ => Ok(value.bytes),
        }
    }

    fn store(&self) -> &Store {
        &self.inner.store
    }

    /// The one place a write reaches the store. A server that is not the store leader
    /// forwards from here.
    async fn commit(&self, ops: Vec<Op>) -> Result<u64, TxnError> {
        self.inner.store.commit(ops).await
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

fn now() -> Time {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Time::from_unix(i64::try_from(secs).unwrap_or(i64::MAX))
}

fn store_error(error: &TxnError) -> Status {
    match error {
        TxnError::Overloaded => Status::too_many_requests("the server is busy, retry later", 1),
        TxnError::VolatileFull => {
            Status::too_many_requests("storage for volatile objects is full", 1)
        }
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
