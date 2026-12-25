use std::sync::Arc;

use serde_json::{Value, json};
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_store::{Config, Memory, Store};

use super::*;
use crate::registry::WriteOptions;

pub(super) static NAMESPACES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "namespaces");
pub(super) static CONFIGMAPS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "configmaps");

/// A registry with the default namespaces and the given plugins.
pub(super) struct Fixture {
    pub registry: Registry,
    pub user: UserInfo,
}

impl Fixture {
    pub async fn new(steps: Vec<Step>) -> Self {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        registry.set_admission(Arc::new(Chain::new(steps)));
        Self {
            registry,
            user: crate::registry::system_user("test"),
        }
    }

    pub async fn create_as(
        &self,
        user: &UserInfo,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        body: Value,
    ) -> Result<Value, Status> {
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        self.registry
            .create(
                user,
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| serde_json::from_slice(&written.object).unwrap())
    }

    pub async fn create(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        body: Value,
    ) -> Result<Value, Status> {
        self.create_as(&self.user, gvr, namespace, body).await
    }

    pub async fn update(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        body: Value,
    ) -> Result<Value, Status> {
        let name = body["metadata"]["name"].as_str().unwrap().to_owned();
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        self.registry
            .update(
                &self.user,
                &scope.object(name),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| serde_json::from_slice(&written.object).unwrap())
    }

    pub async fn delete(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<(), Status> {
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        self.registry
            .delete(&self.user, &scope.object(name), &DeleteOptions::default())
            .await
            .map(|_| ())
    }
}

#[tokio::test]
async fn namespace_lifecycle_guards_namespaces() {
    let f = Fixture::new(vec![Step::sync(NamespaceLifecycle)]).await;

    for name in ["default", "kube-system", "kube-public"] {
        let refused = f.delete(&NAMESPACES, None, name).await.unwrap_err();
        assert_eq!(refused.code, 403);
        assert_eq!(
            refused.message,
            format!("namespaces \"{name}\" is forbidden: this namespace may not be deleted")
        );
    }

    let missing = f
        .create(
            &CONFIGMAPS,
            Some("nowhere"),
            json!({"metadata": {"name": "a"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code, 404);
    assert_eq!(missing.message, "namespaces \"nowhere\" not found");

    f.create(&NAMESPACES, None, json!({"metadata": {"name": "team"}}))
        .await
        .unwrap();
    f.create(
        &CONFIGMAPS,
        Some("team"),
        json!({"metadata": {"name": "a"}}),
    )
    .await
    .unwrap();
    f.delete(&NAMESPACES, None, "team").await.unwrap();
    let refused = f
        .create(
            &CONFIGMAPS,
            Some("team"),
            json!({"metadata": {"generateName": "b-"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "configmaps \"b-\" is forbidden: unable to create new content in namespace team because \
         it is being terminated"
    );
    let cause = &refused.details.unwrap().causes[0];
    assert_eq!(cause.cause_type, "NamespaceTerminating");
    assert_eq!(cause.field, "metadata.namespace");

    // What is already there can still be changed and removed.
    f.update(
        &CONFIGMAPS,
        Some("team"),
        json!({"metadata": {"name": "a"}, "data": {"k": "v"}}),
    )
    .await
    .unwrap();
    f.delete(&CONFIGMAPS, Some("team"), "a").await.unwrap();
}
