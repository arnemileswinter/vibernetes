//! Delete and delete-collection.

use bytes::Bytes;
use serde_json::json;
use v8s_api::client::{DeleteOptions, PropagationPolicy};
use v8s_api::ident::{GroupKind, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;
use v8s_store::{Expect, Op, TxnError};

use super::list::ListOptions;
use super::objectmeta::{
    FINALIZER_FOREGROUND, FINALIZER_ORPHAN, finalizers, is_deleting, meta_str, metadata, set_meta,
};
use super::strategy::Context;
use super::write::encode;
use super::{
    Registry, ResourceInfo, UserInfo, convert, now, parse_resource_version, parse_stored,
    store_error, stored_meta,
};
use crate::admission::{Operation, Options, Outcome, Request};
use crate::limits;

const DELETE_ATTEMPTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deleted {
    /// The object's last state, or its current state if it still exists.
    pub object: Bytes,
    /// The object still exists, waiting for finalizers or its grace period.
    pub pending: bool,
    /// The resource answers a completed delete with the object, not a `Status`.
    pub returns_object: bool,
    /// One entry per `Warning` header the response should carry.
    pub warnings: Vec<String>,
    /// What admission wants recorded with the request's audit event.
    pub audit_annotations: Vec<(String, String)>,
}

/// Applies a propagation policy to the garbage collector's finalizers.
fn gc_finalizers(current: Vec<&str>, policy: Option<PropagationPolicy>) -> Vec<String> {
    let (add, remove): (Option<&str>, &[&str]) = match policy {
        None => (None, &[]),
        Some(PropagationPolicy::Orphan) => (Some(FINALIZER_ORPHAN), &[FINALIZER_FOREGROUND]),
        Some(PropagationPolicy::Foreground) => (Some(FINALIZER_FOREGROUND), &[FINALIZER_ORPHAN]),
        Some(PropagationPolicy::Background) => (None, &[FINALIZER_ORPHAN, FINALIZER_FOREGROUND]),
    };
    let mut result: Vec<String> = current
        .into_iter()
        .filter(|f| !remove.contains(f))
        .map(str::to_owned)
        .collect();
    if let Some(add) = add
        && !result.iter().any(|f| f == add)
    {
        result.push(add.to_owned());
    }
    result
}

impl Registry {
    /// Deletes the object, or marks it as deleting when something still holds it.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive.
    pub async fn delete(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        options: &DeleteOptions,
    ) -> Result<Deleted, Status> {
        if let Some(alias) = self.aliased(&target.gvr) {
            let addressed = self.resource(&target.gvr)?;
            let target = alias.target(target);
            let info = self.resource(&target.gvr)?;
            let deleted = self
                .delete_stored(&info, &addressed, user, &target, options)
                .await?;
            return Ok(alias.deleted(deleted));
        }
        let info = self.resource(&target.gvr)?;
        let mut deleted = self
            .delete_stored(&info, &info, user, target, options)
            .await?;
        if info.strategy.conversion().is_some() {
            deleted.object = convert::finish_one(&*info.strategy, deleted.object).await?;
        }
        Ok(deleted)
    }

    /// Deletes in the stored version: nothing a delete changes differs between versions.
    /// `addressed` is the resource the request names, `info` or an alias of it.
    async fn delete_stored(
        &self,
        info: &ResourceInfo,
        addressed: &ResourceInfo,
        user: &UserInfo,
        target: &ResourceRef,
        options: &DeleteOptions,
    ) -> Result<Deleted, Status> {
        let strategy = &*info.strategy;
        let resource = info.group_resource();
        let name = target.name.as_str();
        if !info.has_verb("delete") || target.subresource.is_some() {
            return Err(Status::method_not_supported(&resource, "delete"));
        }
        if options.grace_period_seconds.is_some_and(|g| g < 0) {
            let errors = ErrorList::from(Error::invalid(
                &Path::new("gracePeriodSeconds"),
                options.grace_period_seconds.unwrap_or_default(),
                "must be a non-negative integer",
            ));
            let kind = GroupKind::new("", "DeleteOptions");
            return Err(Status::invalid(&kind, "", &errors));
        }
        let key = info.key(target.namespace.as_deref(), name);
        let preconditions = &options.preconditions;
        let ctx = Context {
            registry: self,
            info,
            user,
            verb: "delete",
            alias: None,
            subresource: None,
            now: now(),
        };

        for _ in 0..DELETE_ATTEMPTS {
            let Some(current) = self.store().get(&key) else {
                return Err(Status::not_found(&resource, name));
            };
            let mut object = parse_stored(&current.bytes)?;
            if let Some(uid) = &preconditions.uid
                && uid != meta_str(&object, "uid")
            {
                return Err(Status::conflict(
                    &resource,
                    name,
                    format_args!(
                        "Precondition failed: UID in precondition: {uid}, UID in object meta: {}",
                        meta_str(&object, "uid")
                    ),
                ));
            }
            if let Some(version) = &preconditions.resource_version
                && parse_resource_version(version)? != current.mod_revision
            {
                return Err(Status::conflict(
                    &resource,
                    name,
                    format_args!(
                        "Precondition failed: ResourceVersion in precondition: {version}, \
                         ResourceVersion in object meta: {}",
                        current.mod_revision
                    ),
                ));
            }

            let mut outcome = Outcome::default();
            if let Some(chain) = self.admission() {
                let request = Request {
                    registry: self,
                    operation: Operation::Delete,
                    user,
                    resource: &info.gvr,
                    kind: &info.gvk,
                    requested: (&addressed.gvk, &addressed.gvr),
                    subresource: "",
                    namespace: target
                        .namespace
                        .as_deref()
                        .filter(|_| info.namespaced)
                        .unwrap_or_default(),
                    name,
                    old_object: Some(&object),
                    options: Options::Delete(options),
                    dry_run: options.dry_run,
                };
                chain
                    .admit(&request, &mut Value::Null, &mut outcome)
                    .await?;
                chain.validate(&request, &Value::Null, &mut outcome).await?;
            }

            let held = strategy.begin_delete(&mut object)?;
            let remaining = gc_finalizers(finalizers(&object), options.propagation_policy);
            let finalized = remaining.is_empty();
            let list = (!finalized).then(|| Value::from(remaining));
            set_meta(&mut object, "finalizers", list);
            let grace = strategy
                .grace_period(&object, options.grace_period_seconds)
                .filter(|seconds| *seconds > 0);
            let pending = held || !finalized || grace.is_some();

            if pending {
                let seconds = grace.unwrap_or(0);
                let earlier = metadata(&object)
                    .get("deletionGracePeriodSeconds")
                    .and_then(Value::as_i64);
                // A delete may shorten the grace period of an object on its way out but
                // never extend it.
                // Controllers act differently on an object that is going away, so marking
                // it counts as a change of its desired state.
                let generation = metadata(&object)
                    .get("generation")
                    .and_then(Value::as_i64)
                    .filter(|g| *g > 0 && !is_deleting(&object));
                if let Some(generation) = generation {
                    set_meta(
                        &mut object,
                        "generation",
                        Some(generation.saturating_add(1).into()),
                    );
                }
                if !is_deleting(&object) || earlier.is_some_and(|e| seconds < e) {
                    let at = Time::from_unix(now().unix().saturating_add(seconds));
                    set_meta(
                        &mut object,
                        "deletionTimestamp",
                        Some(at.to_string().into()),
                    );
                    if !held || grace.is_some() {
                        set_meta(
                            &mut object,
                            "deletionGracePeriodSeconds",
                            Some(seconds.into()),
                        );
                    }
                }
            }
            let encoding = encode(&object)?;
            let deleted = |revision| Deleted {
                object: encoding.with_revision(revision),
                pending,
                returns_object: strategy.returns_deleted_object(),
                warnings: outcome.warnings,
                audit_annotations: outcome.audit_annotations,
            };
            let unchanged =
                pending && encoding.with_revision(current.mod_revision) == current.bytes;
            if options.dry_run || unchanged {
                return Ok(deleted(current.mod_revision));
            }
            let expect = Expect::ModRevision(current.mod_revision);
            let mut ops = if pending {
                Vec::new()
            } else {
                strategy.side_effects(&ctx, None, Some(&object))?.ops
            };
            let op = if pending {
                Op::Put {
                    key: key.clone(),
                    value: encoding.bytes.clone(),
                    revision_at: Some(encoding.rv_offset),
                    expect,
                    ttl: strategy.ttl(),
                }
            } else {
                Op::Delete {
                    key: key.clone(),
                    last: Some(encoding.bytes.clone()),
                    revision_at: Some(encoding.rv_offset),
                    expect,
                }
            };
            ops.insert(0, op);
            limits::in_time()?;
            match self.commit(ops).await {
                Ok(revision) => return Ok(deleted(revision)),
                Err(TxnError::Conflict { op: 1.., .. }) => {}
                Err(TxnError::Conflict { .. }) if preconditions.resource_version.is_some() => {
                    return Err(Status::conflict(
                        &resource,
                        name,
                        "the object has been modified; please apply your changes to the latest \
                         version and try again",
                    ));
                }
                Err(TxnError::Conflict { .. }) => {}
                Err(error) => return Err(store_error(&error)),
            }
        }
        Err(Status::conflict(
            &resource,
            name,
            "the object is being modified too quickly to delete it",
        ))
    }

    /// Deletes an object whose stored bytes cannot be read, past everything a delete
    /// looks at in the object: admission, finalizers, preconditions and what else goes
    /// with it. The caller has checked that the client may.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive; 409 for an object that can be read.
    pub async fn delete_unreadable(
        &self,
        target: &ResourceRef,
        dry_run: bool,
    ) -> Result<Deleted, Status> {
        if let Some(alias) = self.aliased(&target.gvr) {
            let target = alias.target(target);
            let deleted = Box::pin(self.delete_unreadable(&target, dry_run)).await?;
            return Ok(alias.deleted(deleted));
        }
        let info = self.resource(&target.gvr)?;
        let resource = info.group_resource();
        let name = target.name.as_str();
        if !info.has_verb("delete") || target.subresource.is_some() {
            return Err(Status::method_not_supported(&resource, "delete"));
        }
        let namespace = target.namespace.as_deref().filter(|_| info.namespaced);
        let key = info.key(namespace, name);
        // What watchers and the response get in place of the object.
        let mut stand_in = json!({
            "kind": &*info.gvk.kind,
            "apiVersion": info.gvk.api_version(),
            "metadata": {"name": name},
        });
        if let Some(namespace) = namespace {
            set_meta(&mut stand_in, "namespace", Some(namespace.into()));
        }
        let stand_in = encode(&stand_in)?;
        for _ in 0..DELETE_ATTEMPTS {
            let Some(current) = self.store().get(&key) else {
                return Err(Status::not_found(&resource, name));
            };
            if parse_stored(&current.bytes).is_ok() && stored_meta(&current.bytes).is_ok() {
                return Err(Status::conflict(
                    &resource,
                    name,
                    "unsafe deletion is not allowed because the object is decodable from storage",
                ));
            }
            let deleted = |revision| Deleted {
                object: stand_in.with_revision(revision),
                pending: false,
                returns_object: false,
                warnings: Vec::new(),
                audit_annotations: Vec::new(),
            };
            if dry_run {
                return Ok(deleted(current.mod_revision));
            }
            let op = Op::Delete {
                key: key.clone(),
                last: Some(stand_in.bytes.clone()),
                revision_at: Some(stand_in.rv_offset),
                expect: Expect::ModRevision(current.mod_revision),
            };
            match self.commit(vec![op]).await {
                Ok(revision) => return Ok(deleted(revision)),
                Err(TxnError::Conflict { .. }) => {}
                Err(error) => return Err(store_error(&error)),
            }
        }
        Err(Status::conflict(
            &resource,
            name,
            "the object is being modified too quickly to delete it",
        ))
    }

    /// Deletes every object in `scope` that `selection` matches and returns their last
    /// states. Objects that vanish on the way are skipped.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive; objects deleted before the error stay
    /// deleted.
    pub async fn delete_collection(
        &self,
        user: &UserInfo,
        scope: &ResourceScope,
        selection: &ListOptions,
        options: &DeleteOptions,
    ) -> Result<Vec<Bytes>, Status> {
        let stored = self.aliased(&scope.gvr).map(|alias| alias.scope(scope));
        let stored = stored.as_ref().unwrap_or(scope);
        let info = self.resource(&stored.gvr)?;
        if !info.has_verb("deletecollection") {
            return Err(Status::method_not_supported(
                &info.group_resource(),
                "deletecollection",
            ));
        }
        // What a list at this version shows: a field of the version asked for need not
        // exist in the version objects are stored in.
        let listed = self.list_served(stored, selection).await?;
        let mut deleted = Vec::with_capacity(listed.items.len());
        for key in &listed.keys {
            let relative = String::from_utf8_lossy(info.relative(key));
            let (namespace, name) = match relative.split_once('/') {
                Some((namespace, name)) if info.namespaced => (Some(namespace), name),
                _ => (None, &*relative),
            };
            let target = ResourceRef {
                gvr: scope.gvr.clone(),
                namespace: namespace.map(Into::into),
                name: name.into(),
                subresource: None,
            };
            match self.delete(user, &target, options).await {
                Ok(result) => deleted.push(result.object),
                Err(status) if status.is_not_found() => {}
                Err(status) => return Err(status),
            }
        }
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propagation_policy_sets_the_collector_finalizers() {
        use PropagationPolicy::{Background, Foreground, Orphan};
        let own = "example.com/hold";
        assert_eq!(gc_finalizers(vec![own], None), [own]);
        assert_eq!(gc_finalizers(vec![own], Some(Orphan)), [own, "orphan"]);
        assert_eq!(
            gc_finalizers(vec!["orphan"], Some(Foreground)),
            ["foregroundDeletion"]
        );
        assert_eq!(
            gc_finalizers(vec![own, "orphan", "foregroundDeletion"], Some(Background)),
            [own]
        );
        assert_eq!(gc_finalizers(vec!["orphan"], Some(Orphan)), ["orphan"]);
    }
}
