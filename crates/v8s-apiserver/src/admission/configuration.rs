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

/// What was compiled from the objects of one resource, keyed by their stored bytes.
pub(super) struct Compiled<T> {
    resource: GroupVersionResource,
    compile: Box<dyn Fn(&Value) -> T + Send + Sync>,
    entries: Mutex<HashMap<Bytes, Arc<T>>>,
}

impl<T> Compiled<T> {
    pub(super) fn new(
        resource: GroupVersionResource,
        compile: impl Fn(&Value) -> T + Send + Sync + 'static,
    ) -> Self {
        Self {
            resource,
            compile: Box::new(compile),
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
        // What is kept is what exists: the state an object had before a change, or
        // an object that is gone, leaves with this request.
        let mut kept = HashMap::with_capacity(listed.items.len());
        for bytes in &listed.items {
            let compiled = match entries.get(bytes) {
                Some(compiled) => Arc::clone(compiled),
                None => {
                    let object: Value =
                        serde_json::from_slice(bytes).map_err(Status::internal_error)?;
                    Arc::new((self.compile)(&object))
                }
            };
            kept.insert(bytes.clone(), Arc::clone(&compiled));
            current.push(compiled);
        }
        *entries = kept;
        Ok(current)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;

    use super::*;
    use crate::admission::tests::{CONFIGMAPS, Fixture};

    static COMPILED: AtomicUsize = AtomicUsize::new(0);

    fn count(_: &Value) -> usize {
        COMPILED.fetch_add(1, Ordering::Relaxed)
    }

    #[tokio::test]
    async fn an_object_is_compiled_once_per_state_and_forgotten_when_it_changes_or_goes() {
        let f = Fixture::new(Vec::new()).await;
        let cache = Compiled::new(CONFIGMAPS.clone(), count);
        let held = |cache: &Compiled<usize>| cache.entries.lock().unwrap().len();
        let existing = cache.load(&f.registry).unwrap().len();
        let map = |value: &str| json!({"metadata": {"name": "a"}, "data": {"k": value}});

        f.create(&CONFIGMAPS, Some("default"), map("1"))
            .await
            .unwrap();
        let first = cache.load(&f.registry).unwrap();
        assert_eq!(first.len(), existing + 1);
        let compiled = COMPILED.load(Ordering::Relaxed);
        assert_eq!(cache.load(&f.registry).unwrap(), first);
        assert_eq!(COMPILED.load(Ordering::Relaxed), compiled);

        f.update(&CONFIGMAPS, Some("default"), map("2"))
            .await
            .unwrap();
        cache.load(&f.registry).unwrap();
        assert_eq!(COMPILED.load(Ordering::Relaxed), compiled + 1);
        assert_eq!(held(&cache), existing + 1);

        f.delete(&CONFIGMAPS, Some("default"), "a").await.unwrap();
        cache.load(&f.registry).unwrap();
        assert_eq!(held(&cache), existing);
    }
}
