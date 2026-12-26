//! Asks the container runtime how it is and what it has. Nothing here waits for the API.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use k8s_openapi::api::core::v1::{
    ContainerImage, NodeFeatures, NodeRuntimeHandler, NodeRuntimeHandlerFeatures,
};
use tokio::sync::Notify;
use tokio::time::{MissedTickBehavior, interval};

use super::{RUNTIME_CHECK_PERIOD, RuntimeHealth, reported_images};
use crate::cri::Runtime;
use crate::supervision;

/// What the runtime last told about itself, as the node status reports it.
#[derive(Clone, Default)]
pub(super) struct Told {
    pub(super) version: String,
    /// Largest first.
    pub(super) images: Vec<ContainerImage>,
    pub(super) handlers: Vec<NodeRuntimeHandler>,
    pub(super) features: Option<NodeFeatures>,
}

pub(super) struct RuntimeCheck<R> {
    runtime: Arc<R>,
    health: Arc<RuntimeHealth>,
    told: Mutex<Told>,
    turned: Notify,
}

impl<R: Runtime> RuntimeCheck<R> {
    pub(super) fn new(runtime: Arc<R>, health: Arc<RuntimeHealth>) -> Self {
        Self {
            runtime,
            health,
            told: Mutex::default(),
            turned: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Told> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn told(&self) -> Told {
        self.lock().clone()
    }

    /// Resolves when the node became fit for pods, or unfit, since the last call.
    pub(super) async fn turned(&self) {
        self.turned.notified().await;
    }

    pub(super) async fn check(&self) {
        self.check_health().await;
        self.check_contents().await;
    }

    /// Checks again and again until it is dropped. A runtime that lists nothing any more
    /// is still asked how it is.
    pub(super) async fn keep(&self) {
        let mut health_due = interval(RUNTIME_CHECK_PERIOD);
        health_due.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut contents_due = interval(RUNTIME_CHECK_PERIOD);
        contents_due.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let health = async {
            let mut was_ready = false;
            loop {
                health_due.tick().await;
                self.check_health().await;
                let ready = self.health.is_ready();
                if ready != was_ready {
                    was_ready = ready;
                    self.turned.notify_one();
                }
            }
        };
        let contents = async {
            loop {
                contents_due.tick().await;
                self.check_contents().await;
            }
        };
        tokio::join!(health, contents);
    }

    async fn check_health(&self) {
        let asking = async {
            self.health.asked();
            self.health.observe(&self.runtime.status().await);
        };
        supervision::contained("runtime check", "", asking).await;
    }

    async fn check_contents(&self) {
        supervision::contained("runtime contents", "", self.ask_contents()).await;
    }

    async fn ask_contents(&self) {
        if self.lock().version.is_empty() {
            match self.runtime.version().await {
                Ok(version) => {
                    self.lock().version =
                        format!("{}://{}", version.runtime_name, version.runtime_version);
                }
                Err(error) => tracing::warn!(%error, "container runtime version unavailable"),
            }
        }
        match self.runtime.list_images().await {
            Ok(images) => self.lock().images = reported_images(images),
            Err(error) => tracing::debug!(%error, "images of the node not listed"),
        }
        match self.runtime.runtime_handlers().await {
            Ok(handlers) => {
                self.lock().handlers = handlers
                    .into_iter()
                    .map(|handler| {
                        let features = handler.features.unwrap_or_default();
                        NodeRuntimeHandler {
                            name: Some(handler.name),
                            features: Some(NodeRuntimeHandlerFeatures {
                                recursive_read_only_mounts: Some(
                                    features.recursive_read_only_mounts,
                                ),
                                user_namespaces: Some(features.user_namespaces),
                            }),
                        }
                    })
                    .collect();
            }
            Err(error) => tracing::debug!(%error, "runtime handlers not listed"),
        }
        match self.runtime.runtime_features().await {
            Ok(features) => {
                self.lock().features = features.map(|features| NodeFeatures {
                    supplemental_groups_policy: Some(features.supplemental_groups_policy),
                });
            }
            Err(error) => tracing::debug!(%error, "runtime features not told"),
        }
    }
}
