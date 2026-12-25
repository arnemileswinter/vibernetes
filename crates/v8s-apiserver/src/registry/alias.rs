//! Resources that are another resource's objects in a different shape, as the Events of
//! `events.k8s.io` are those of the core group. Nothing is stored for such a resource:
//! its requests are answered from the other one, converted on the way in and out.

use bytes::Bytes;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::value::{Value, to_canonical_bytes};

use super::strategy::Alias;
use super::{Deleted, List, Registry, Written};

/// An alias with the resource its objects live in.
#[derive(Clone, Copy)]
pub(super) struct Aliased(&'static dyn Alias);

impl Registry {
    pub(super) fn aliased(&self, gvr: &GroupVersionResource) -> Option<Aliased> {
        self.catalog().get(gvr)?.strategy.alias().map(Aliased)
    }
}

impl Aliased {
    pub fn scope(self, scope: &ResourceScope) -> ResourceScope {
        ResourceScope {
            gvr: self.0.target(),
            namespace: scope.namespace.clone(),
        }
    }

    pub fn target(self, target: &ResourceRef) -> ResourceRef {
        ResourceRef {
            gvr: self.0.target(),
            ..target.clone()
        }
    }

    pub fn as_stored(self, object: Value) -> Value {
        self.0.as_target(object)
    }

    pub fn as_alias(self, object: Value) -> Value {
        self.0.as_alias(object)
    }

    /// A request body in the shape it is stored in. A body that is not JSON is left for
    /// the decoder to refuse.
    pub fn inward(self, body: &[u8]) -> Bytes {
        match serde_json::from_slice::<Value>(body) {
            Ok(object @ Value::Object(_)) => to_canonical_bytes(&self.0.as_target(object)),
            _ => Bytes::copy_from_slice(body),
        }
    }

    /// A stored object in the shape of the alias.
    pub fn outward(self, stored: &Bytes) -> Bytes {
        match serde_json::from_slice::<Value>(stored) {
            Ok(object) => to_canonical_bytes(&self.0.as_alias(object)),
            Err(_) => stored.clone(),
        }
    }

    pub fn written(self, mut written: Written) -> Written {
        written.object = self.outward(&written.object);
        written
    }

    pub fn deleted(self, mut deleted: Deleted) -> Deleted {
        deleted.object = self.outward(&deleted.object);
        deleted
    }

    pub fn list(self, mut list: List) -> List {
        for item in &mut list.items {
            *item = self.outward(item);
        }
        list
    }
}
