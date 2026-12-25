//! A registry over the memory store for strategy tests.

use serde_json::Value;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_store::{Config, Memory, Store};

use crate::registry::{Registry, UserInfo, WriteOptions};

pub(super) struct Fixture {
    pub registry: Registry,
    pub user: UserInfo,
    gvr: GroupVersionResource,
    namespace: Option<&'static str>,
}

impl Fixture {
    /// For a resource in the namespace `default`, or a cluster-scoped one.
    pub(super) async fn new(group: &'static str, resource: &'static str) -> Self {
        let store = Store::open(
            Box::new(Memory::new()),
            Registry::store_config(Config::default()),
        )
        .unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        let gvr = GroupVersionResource::from_static(group, "v1", resource);
        let namespace = registry
            .resource(&gvr)
            .unwrap()
            .namespaced
            .then_some("default");
        Self {
            registry,
            user: crate::registry::system_user("test"),
            gvr,
            namespace,
        }
    }

    fn scope(&self) -> ResourceScope {
        ResourceScope {
            gvr: self.gvr.clone(),
            namespace: self.namespace.map(Into::into),
        }
    }

    pub(super) fn target(&self, name: &str, subresource: Option<&str>) -> ResourceRef {
        let mut target = self.scope().object(name);
        target.subresource = subresource.map(Into::into);
        target
    }

    pub(super) async fn create(&self, body: Value) -> Result<Value, Status> {
        let options = WriteOptions::default();
        self.registry
            .create(
                &self.user,
                &self.scope(),
                body.to_string().as_bytes(),
                &options,
            )
            .await
            .map(|w| serde_json::from_slice(&w.object).unwrap())
    }

    /// Replaces the object named in `body`, through `subresource` if one is given.
    pub(super) async fn update(
        &self,
        subresource: Option<&str>,
        body: &Value,
    ) -> Result<Value, Status> {
        let name = body["metadata"]["name"].as_str().unwrap();
        let options = WriteOptions::default();
        self.registry
            .update(
                &self.user,
                &self.target(name, subresource),
                body.to_string().as_bytes(),
                &options,
            )
            .await
            .map(|w| serde_json::from_slice(&w.object).unwrap())
    }
}

/// The causes of a 422, as `field: body` lines.
pub(super) fn causes(status: &Status) -> Vec<String> {
    assert_eq!(status.code, 422, "{status:?}");
    let details = status.details.as_ref().unwrap();
    details
        .causes
        .iter()
        .map(|c| format!("{}: {}", c.field, c.message))
        .collect()
}
