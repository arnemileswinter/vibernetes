//! The stored FlowSchemas and PriorityLevelConfigurations for the dispatcher, and what the
//! server itself keeps of them: the bootstrap objects and the `Dangling` condition.
//!
//! The parsed configuration is a cache, never a source of truth: every lookup compares it
//! with the store and rebuilds it when one of the objects changed.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_api::value::Value;
use v8s_store::Range;

use super::{Registry, UserInfo, WriteOptions, now, strategy, system_user};
use crate::flowcontrol::config::{CATCH_ALL, EXEMPT, FlowSchema, PriorityLevel};
use crate::flowcontrol::{Configuration, Load};
use crate::request_info::RequestInfo;

const GROUP: &str = "flowcontrol.apiserver.k8s.io";
const PREFIX: &str = "/flowcontrol.apiserver.k8s.io/";
const SCHEMAS: &str = "flowschemas";
const LEVELS: &str = "prioritylevelconfigurations";
/// Set to `true` on an object, the server keeps the object's spec as it ships it.
const AUTOUPDATE: &str = "/metadata/annotations/apf.kubernetes.io~1autoupdate-spec";
const DANGLING: &str = "Dangling";
/// How often the conditions are compared with the objects.
const CONDITION_PERIOD: Duration = Duration::from_secs(10);
/// The bootstrap objects are looked after every this many condition periods.
const BOOTSTRAP_EVERY: u32 = 6;

#[derive(Default)]
struct Cached {
    /// The store revision the configuration was last compared at.
    checked_at: u64,
    /// Number of stored objects and the newest of their revisions.
    fingerprint: (usize, u64),
    configuration: Arc<Configuration>,
}

#[derive(Default)]
pub(super) struct Flows(Mutex<Cached>);

impl Load for Registry {
    fn objects(&self, info: &RequestInfo) -> Option<u64> {
        let resource = self.catalog().served(&info.api_group, &info.resource)?;
        Some(self.object_count(&resource))
    }

    fn watchers(&self, info: &RequestInfo) -> usize {
        let Some(resource) = self.catalog().served(&info.api_group, &info.resource) else {
            return 0;
        };
        // A Namespace is not in the namespace its request is authorized in.
        let namespace = info.in_namespace.then_some(info.namespace.as_str());
        let changed = if info.name.is_empty() {
            resource.prefix(namespace)
        } else {
            resource.key(namespace, &info.name)
        };
        self.store().watchers_of(&changed)
    }
}

/// The resource and the object name of a stored key under [`PREFIX`].
fn resource_and_name(key: &[u8]) -> Option<(&str, &str)> {
    std::str::from_utf8(key)
        .ok()?
        .strip_prefix(PREFIX)?
        .split_once('/')
}

fn condition(dangling: bool, level: &str) -> Value {
    let (status, reason, message) = if dangling {
        (
            "True",
            "NotFound",
            format!(
                "This FlowSchema references the PriorityLevelConfiguration object named \
                 {level:?} but there is no such object"
            ),
        )
    } else {
        (
            "False",
            "Found",
            format!(
                "This FlowSchema references the PriorityLevelConfiguration object named \
                 {level:?} and it exists"
            ),
        )
    };
    json!({
        "type": DANGLING,
        "status": status,
        "lastTransitionTime": now().to_string(),
        "reason": reason,
        "message": message,
    })
}

/// Puts `condition` in the place of the one of its type among the object's conditions.
fn set_condition(object: &mut Value, condition: Value) {
    let conditions = &mut object["status"]["conditions"];
    if !conditions.is_array() {
        *conditions = Value::Array(Vec::new());
    }
    if let Some(conditions) = conditions.as_array_mut() {
        conditions.retain(|present| present["type"] != condition["type"]);
        conditions.push(condition);
    }
}

fn gvr(resource: &str) -> GroupVersionResource {
    GroupVersionResource::new(GROUP, "v1", resource)
}

impl Registry {
    /// The FlowSchemas and PriorityLevelConfigurations as they are stored now.
    #[must_use]
    pub fn flow_configuration(&self) -> Arc<Configuration> {
        let revision = self.revision();
        let mut cached = self
            .inner
            .flows
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cached.checked_at == revision && revision != 0 {
            return cached.configuration.clone();
        }
        let page = match self.store().range(Range {
            prefix: PREFIX.as_bytes(),
            ..Range::default()
        }) {
            Ok(page) => page,
            Err(error) => {
                tracing::warn!(%error, "unable to read the flow-control objects; keeping the last");
                return cached.configuration.clone();
            }
        };
        let newest = page.items.iter().map(|kv| kv.value.mod_revision).max();
        let fingerprint = (page.items.len(), newest.unwrap_or(0));
        cached.checked_at = page.revision;
        if fingerprint == cached.fingerprint && page.revision != 0 {
            return cached.configuration.clone();
        }
        let (mut schemas, mut levels) = (Vec::new(), Vec::new());
        for kv in &page.items {
            let read = match resource_and_name(&kv.key) {
                Some((SCHEMAS, _)) => {
                    FlowSchema::from_stored(&kv.value.bytes).map(|schema| schemas.push(schema))
                }
                Some((LEVELS, _)) => {
                    PriorityLevel::from_stored(&kv.value.bytes).map(|level| levels.push(level))
                }
                _ => Ok(()),
            };
            if let Err(error) = read {
                let key = String::from_utf8_lossy(&kv.key);
                tracing::warn!(%error, %key, "a stored flow-control object cannot be read; it is left out");
            }
        }
        cached.fingerprint = fingerprint;
        cached.configuration = Arc::new(Configuration::digest(page.revision, schemas, levels));
        cached.configuration.clone()
    }

    /// Looks after the flow-control objects for as long as it is polled: the bootstrap
    /// objects are there and, where marked for it, say what the server ships; every
    /// FlowSchema says whether its priority level exists.
    pub async fn maintain_flow_control(&self) {
        let user = system_user("system:apiserver");
        let mut ticks = tokio::time::interval(CONDITION_PERIOD);
        let mut pass: u32 = 0;
        loop {
            ticks.tick().await;
            if pass.is_multiple_of(BOOTSTRAP_EVERY)
                && let Err(status) = self.keep_flow_bootstrap(&user).await
            {
                tracing::warn!(%status, "unable to keep the flow-control bootstrap objects");
            }
            pass = pass.wrapping_add(1);
            if let Err(status) = self.record_dangling(&user).await {
                tracing::warn!(%status, "unable to record which flow schemas dangle");
            }
        }
    }

    /// Creates the bootstrap objects that are missing, resets the spec of those marked
    /// for it, and removes marked objects the server no longer ships.
    async fn keep_flow_bootstrap(&self, user: &UserInfo) -> Result<(), Status> {
        let options = WriteOptions::default();
        let mut shipped = BTreeSet::new();
        for wanted in strategy::bootstrap_objects(self) {
            if &*wanted.gvr.group != GROUP {
                continue;
            }
            let name = wanted.object.pointer("/metadata/name");
            let name = name.and_then(Value::as_str).unwrap_or_default().to_owned();
            shipped.insert((wanted.gvr.resource.to_string(), name.clone()));
            let scope = ResourceScope {
                gvr: wanted.gvr,
                namespace: None,
            };
            let target = scope.object(name.as_str());
            let stored = match self.get(&target) {
                Ok(stored) => stored,
                Err(status) if status.code == 404 => {
                    let body =
                        serde_json::to_vec(&wanted.object).map_err(Status::internal_error)?;
                    match self.create(user, &scope, &body, &options).await {
                        Ok(_) => {}
                        // Another server of the cluster was first.
                        Err(status) if status.is_already_exists() => {}
                        Err(status) => return Err(status),
                    }
                    continue;
                }
                Err(status) => return Err(status),
            };
            // What the mandatory objects say is fixed by their validation.
            if name == EXEMPT || name == CATCH_ALL {
                continue;
            }
            let mut live: Value =
                serde_json::from_slice(&stored).map_err(Status::internal_error)?;
            let marked = live.pointer(AUTOUPDATE).and_then(Value::as_str) == Some("true");
            if !marked || !strategy::flow_spec_differs(&live, &wanted.object) {
                continue;
            }
            live["spec"] = wanted.object["spec"].clone();
            let body = serde_json::to_vec(&live).map_err(Status::internal_error)?;
            match self.update(user, &target, &body, &options).await {
                Ok(_) => {}
                // Somebody changed the object meanwhile; the next pass sees what it is then.
                Err(status) if status.is_conflict() => {}
                Err(status) => return Err(status),
            }
        }

        let page = self
            .store()
            .range(Range {
                prefix: PREFIX.as_bytes(),
                ..Range::default()
            })
            .map_err(Status::internal_error)?;
        for kv in &page.items {
            let Some((resource, name)) = resource_and_name(&kv.key) else {
                continue;
            };
            if shipped.contains(&(resource.to_owned(), name.to_owned())) {
                continue;
            }
            let live: Value =
                serde_json::from_slice(&kv.value.bytes).map_err(Status::internal_error)?;
            if live.pointer(AUTOUPDATE).and_then(Value::as_str) != Some("true") {
                continue;
            }
            let target = ResourceScope {
                gvr: gvr(resource),
                namespace: None,
            }
            .object(name);
            match self.delete(user, &target, &DeleteOptions::default()).await {
                Ok(_) => {}
                Err(status) if status.code == 404 => {}
                Err(status) => return Err(status),
            }
        }
        Ok(())
    }

    /// Writes the `Dangling` condition of every FlowSchema whose stored condition does
    /// not say what is the case.
    async fn record_dangling(&self, user: &UserInfo) -> Result<(), Status> {
        let configuration = self.flow_configuration();
        let scope = ResourceScope {
            gvr: gvr(SCHEMAS),
            namespace: None,
        };
        for schema in &configuration.schemas {
            // A mandatory schema that is not stored has no object to carry a condition.
            if schema.uid.is_empty() || schema.recorded_dangling == Some(schema.dangling) {
                continue;
            }
            let target = scope.object(&*schema.name);
            let stored = match self.get(&target) {
                Ok(stored) => stored,
                Err(status) if status.code == 404 => continue,
                Err(status) => return Err(status),
            };
            let mut live: Value =
                serde_json::from_slice(&stored).map_err(Status::internal_error)?;
            set_condition(&mut live, condition(schema.dangling, &schema.level));
            let body = serde_json::to_vec(&live).map_err(Status::internal_error)?;
            let status = target.subresource("status");
            match self
                .update(user, &status, &body, &WriteOptions::default())
                .await
            {
                Ok(_) => {}
                Err(status) if status.is_conflict() || status.code == 404 => {}
                Err(status) => return Err(status),
            }
        }
        Ok(())
    }
}
