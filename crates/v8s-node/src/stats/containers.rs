//! The containers of the node's pods and what the runtime says they use.
//!
//! The runtime is asked per container, not per sandbox: containerd answers for all
//! sandboxes or, when it cannot read the cgroup of one, for none.

use std::collections::HashMap;

use crate::cri::{Runtime, RuntimeError, v1};
use crate::pod::runtime_pod::POD_UID_LABEL;

pub(super) struct Used {
    pub container: v1::Container,
    /// `None` when the runtime did not say.
    pub usage: Option<v1::ContainerStats>,
}

/// What runs of one pod.
#[derive(Default)]
pub(super) struct OfPod {
    /// The id of its newest ready sandbox.
    pub sandbox: Option<String>,
    /// Those that run.
    pub containers: Vec<Used>,
    /// Those that do not, or not any more.
    pub idle: Vec<Used>,
}

/// What the runtime told of the pods, by uid, and what it failed to tell.
#[derive(Default)]
pub(super) struct Told {
    pub pods: HashMap<String, OfPod>,
    pub failures: Vec<String>,
}

impl Told {
    fn or_failure<T: Default>(&mut self, what: &str, told: Result<T, RuntimeError>) -> T {
        told.unwrap_or_else(|error| {
            self.failures.push(format!("{what}: {error}"));
            T::default()
        })
    }

    pub(super) async fn by<R: Runtime>(runtime: &R) -> Self {
        let mut told = Self::default();
        let mut sandboxes = told.or_failure("sandboxes", runtime.list_pod_sandbox(None).await);
        let containers = told.or_failure("containers", runtime.list_containers(None).await);
        let usage = told.or_failure("container usage", runtime.list_container_stats().await);
        let mut usage: HashMap<String, v1::ContainerStats> = usage
            .into_iter()
            .filter_map(|stats| Some((stats.attributes.as_ref()?.id.clone(), stats)))
            .collect();

        let ready = i32::from(v1::PodSandboxState::SandboxReady);
        sandboxes.retain(|sandbox| sandbox.state == ready);
        sandboxes.sort_by_key(|sandbox| sandbox.created_at);
        for sandbox in sandboxes {
            if let Some(uid) = sandbox.metadata.map(|metadata| metadata.uid) {
                told.pods.entry(uid).or_default().sandbox = Some(sandbox.id);
            }
        }
        let running = i32::from(v1::ContainerState::ContainerRunning);
        for container in containers {
            if let Some(uid) = container.labels.get(POD_UID_LABEL).cloned() {
                let usage = usage.remove(&container.id);
                let of_pod = told.pods.entry(uid).or_default();
                let list = if container.state == running {
                    &mut of_pod.containers
                } else {
                    &mut of_pod.idle
                };
                list.push(Used { container, usage });
            }
        }
        told
    }
}
