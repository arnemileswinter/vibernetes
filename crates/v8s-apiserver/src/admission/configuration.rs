//! Admission configuration read from the store for each request, so that a webhook or
//! policy applies to the first request after its creation. Parsing and compiling is
//! done once per stored state of an object.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_api::value::Value;

use crate::registry::{ListOptions, Registry};

/// Entries kept beyond the objects that currently exist, before the rest is dropped.
const SLACK: usize = 64;

/// What was compiled from the objects of one resource, keyed by their stored bytes.
pub(super) struct Compiled<T> {
    resource: GroupVersionResource,
    compile: fn(&Value) -> T,
    entries: Mutex<HashMap<Bytes, Arc<T>>>,
}

impl<T> Compiled<T> {
    pub(super) fn new(resource: GroupVersionResource, compile: fn(&Value) -> T) -> Self {
        Self {
            resource,
            compile,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// The compiled form of every object of the resource, in name order.
    pub(super) fn load(&self, registry: &Registry) -> Result<Vec<Arc<T>>, Status> {
        let scope = ResourceScope::all(self.resource.clone());
        let listed = registry
            .list(&scope, &ListOptions::default())
            .map_err(|status| Status::internal_error(status.message))?;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let mut current = Vec::with_capacity(listed.items.len());
        for bytes in &listed.items {
            let compiled = match entries.get(bytes) {
                Some(compiled) => Arc::clone(compiled),
                None => {
                    let object: Value =
                        serde_json::from_slice(bytes).map_err(Status::internal_error)?;
                    let compiled = Arc::new((self.compile)(&object));
                    entries.insert(bytes.clone(), Arc::clone(&compiled));
                    compiled
                }
            };
            current.push(compiled);
        }
        if entries.len() > listed.items.len() + SLACK {
            entries.retain(|bytes, _| listed.items.contains(bytes));
        }
        Ok(current)
    }
}
