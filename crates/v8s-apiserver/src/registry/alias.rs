//! Resources that are another resource's objects in a different shape, as the Events of
//! `events.k8s.io` are those of the core group. Nothing is stored for such a resource:
//! its requests are answered from the other one, converted on the way in and out.

use bytes::Bytes;
use v8s_api::ident::{GroupVersionKind, GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::value::{Value, to_canonical_bytes};

use super::decode::{check_type, repeated_fields};
use super::strategy::Alias;
use super::{Deleted, FieldValidation, List, Registry, Written};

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

    /// An object of the alias, whose kind is `kind`, in the shape it is stored in.
    ///
    /// # Errors
    /// 400 when it says it is of another kind.
    pub fn as_stored(self, object: Value, kind: &GroupVersionKind) -> Result<Value, Status> {
        if let Some(fields) = object.as_object() {
            check_type(fields, kind)?;
        }
        Ok(self.0.as_target(object))
    }

    pub fn as_alias(self, object: Value) -> Value {
        self.0.as_alias(object)
    }

    /// A request body in the shape it is stored in, its numbers written as they were, and
    /// what to warn about that only the body as it came shows. A body that is not JSON is
    /// left for the decoder to refuse.
    ///
    /// # Errors
    /// 400 when it says it is of another kind than `kind`, that of the alias, or repeats a
    /// field and `validation` is strict.
    pub fn inward(
        self,
        body: &[u8],
        kind: &GroupVersionKind,
        validation: FieldValidation,
    ) -> Result<(Bytes, Vec<String>), Status> {
        match serde_json::from_slice::<Value>(body) {
            Ok(object @ Value::Object(_)) => {
                let repeated = repeated_fields(kind, body, validation)?;
                let stored = self.as_stored(object, kind)?;
                let stored = serde_json::to_vec(&stored).map_err(Status::internal_error)?;
                Ok((stored.into(), repeated))
            }
            _ => Ok((Bytes::copy_from_slice(body), Vec::new())),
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
