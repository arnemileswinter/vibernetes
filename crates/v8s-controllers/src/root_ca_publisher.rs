//! Publishes the bundle that verifies the API server as the `kube-root-ca.crt` ConfigMap of
//! every namespace and keeps it that way.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use bytes::Bytes;
use k8s_openapi::api::core::v1::ConfigMap;
use tokio::sync::{mpsc, watch};
use v8s_api::client::cache::{Change, ObjectKey, Store, reflect};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, ListWatch, ListWatchOptions, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

use crate::framework::{Context, Error, Informer, Reconciler, Shutdown, rewritten};
use crate::serviceaccount::{NAMESPACES, is_active, namespace_is_terminating};

pub(crate) const CONFIG_MAPS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "configmaps");

pub const CONFIG_MAP_NAME: &str = "kube-root-ca.crt";
const DATA_KEY: &str = "ca.crt";
const DESCRIPTION_ANNOTATION: &str = "kubernetes.io/description";
const DESCRIPTION: &str = "Contains a CA bundle that can be used to verify the kube-apiserver \
                           when using internal endpoints such as the internal service IP or \
                           kubernetes.default.svc. No other usage is guaranteed across \
                           distributions of Kubernetes clusters.";

/// What the ConfigMap has to become, or `None` when it already publishes `root_ca`.
fn published(current: &ConfigMap, root_ca: &str) -> Option<ConfigMap> {
    let data = BTreeMap::from([(DATA_KEY.to_owned(), root_ca.to_owned())]);
    let described = current
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(DESCRIPTION_ANNOTATION))
        .is_some_and(|d| !d.is_empty());
    if current.data.as_ref() == Some(&data) && described {
        return None;
    }
    let mut new = current.clone();
    new.data = Some(data);
    new.metadata
        .annotations
        .get_or_insert_default()
        .insert(DESCRIPTION_ANNOTATION.to_owned(), DESCRIPTION.to_owned());
    Some(new)
}

pub struct RootCaPublisher {
    client: Arc<dyn Client>,
    /// Lists and watches what this controller follows itself.
    follower: Arc<dyn Client>,
    namespaces: Arc<Informer>,
    /// Only the ConfigMaps called [`CONFIG_MAP_NAME`]: one per namespace.
    config_maps: Store<ObjectKey>,
    /// PEM certificates. A new value is published to every namespace.
    root_ca: watch::Receiver<Arc<str>>,
    /// Keys of namespaces.
    queue: WorkQueue<ObjectKey>,
    /// True once [`RootCaPublisher::run`] was told to stop: nothing fills the ConfigMaps
    /// from then on, and a worker must not wait for them.
    stopped: watch::Sender<bool>,
}

impl RootCaPublisher {
    #[must_use]
    pub fn new(ctx: &Context, root_ca: watch::Receiver<Arc<str>>) -> Arc<Self> {
        let publisher = Arc::new(Self {
            client: ctx.client_for("root-ca-cert-publisher"),
            follower: ctx.follower_for("root-ca-cert-publisher"),
            namespaces: ctx.informers.informer(&NAMESPACES),
            config_maps: Store::default(),
            root_ca,
            queue: WorkQueue::default(),
            stopped: watch::Sender::new(false),
        });
        let weak: Weak<Self> = Arc::downgrade(&publisher);
        publisher.namespaces.on_change(move |change| {
            if let Some(publisher) = weak.upgrade()
                && let Change::Added { key, new } | Change::Updated { key, new, .. } = change
                && is_active(new)
            {
                publisher.queue.add(key.clone());
            }
        });
        publisher
    }

    fn on_config_map_change(&self, change: &Change<ObjectKey>) {
        if let Change::Updated { key, .. } | Change::Deleted { key, .. } = change {
            self.queue.add(ObjectKey::new("", &key.namespace));
        }
    }

    /// Follows the published ConfigMaps and the root CA until shutdown. The workers wait
    /// for this to have started.
    pub async fn run(self: Arc<Self>, mut shutdown: Shutdown) {
        // One undelivered change per namespace is the most a burst of namespace creations
        // leaves behind between two polls.
        let (changes, mut changed) = mpsc::channel(64);
        let source = ListWatch::new(
            self.follower.clone(),
            ResourceScope::all(CONFIG_MAPS),
            ListWatchOptions {
                field_selector: Some(format!("metadata.name={CONFIG_MAP_NAME}")),
                ..ListWatchOptions::default()
            },
        );
        let reflecting = reflect(source, &self.config_maps, changes);
        let enqueueing = async {
            while let Some(change) = changed.recv().await {
                self.on_config_map_change(&change);
            }
        };
        let mut root_ca = self.root_ca.clone();
        let republishing = async {
            while root_ca.changed().await.is_ok() {
                for namespace in self.namespaces.list() {
                    self.queue.add(ObjectKey::of(&namespace));
                }
            }
        };
        tokio::select! {
            _ = async { tokio::join!(reflecting, enqueueing, republishing) } => {}
            _ = shutdown.wait_for(|stop| *stop) => {}
        }
        self.stopped.send_replace(true);
    }

    /// Creates or corrects the ConfigMap of `namespace`.
    async fn publish(&self, namespace: &str) -> Result<(), Status> {
        let mut stopped = self.stopped.subscribe();
        tokio::select! {
            () = self.config_maps.wait_synced() => {}
            _ = stopped.wait_for(|stop| *stop) => return Ok(()),
        }
        let root_ca = self.root_ca.borrow().clone();
        let scope = ResourceScope::namespaced(CONFIG_MAPS, namespace);
        let Some(stored) = self
            .config_maps
            .get(&ObjectKey::new(namespace, CONFIG_MAP_NAME))
        else {
            let body = serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": CONFIG_MAP_NAME,
                    "namespace": namespace,
                    "annotations": {DESCRIPTION_ANNOTATION: DESCRIPTION},
                },
                "data": {DATA_KEY: &*root_ca},
            });
            return match self
                .client
                .create(
                    &scope,
                    Bytes::from(body.to_string()),
                    &WriteOptions::default(),
                )
                .await
            {
                Ok(_) => Ok(()),
                Err(status)
                    if status.is_not_found()
                        || status.is_already_exists()
                        || namespace_is_terminating(&status) =>
                {
                    Ok(())
                }
                Err(status) => Err(status),
            };
        };
        let current: ConfigMap = stored
            .decode()
            .map_err(|e| Status::internal_error(format_args!("decoding ConfigMap: {e}")))?;
        let Some(new) = published(&current, &root_ca) else {
            return Ok(());
        };
        let body = rewritten(&stored, &new)
            .map_err(|e| Status::internal_error(format_args!("encoding request: {e}")))?;
        self.client
            .update(
                &scope.object(CONFIG_MAP_NAME),
                body,
                &WriteOptions::default(),
            )
            .await
            .map(drop)
    }
}

impl Reconciler for RootCaPublisher {
    fn name(&self) -> &'static str {
        "root-ca-certificate-publisher-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.namespaces]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move { Ok(self.publish(&key.name).await?) })
    }
}

#[cfg(test)]
mod tests;
