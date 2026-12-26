//! Removes what stopped containers and sandboxes leave in the runtime: everything of pods
//! that are gone, and of the others all but the newest instances.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::Config;
use crate::cri::{Runtime, RuntimeError, v1};
use crate::events::{EventRecorder, WARNING, node_reference};
use crate::pod::directory::PodDirectory;
use crate::pod::runtime_pod::{POD_NAME_LABEL, POD_NAMESPACE_LABEL, POD_UID_LABEL};
use crate::sys::Place;

pub(crate) const PERIOD: Duration = Duration::from_secs(60);

struct Dead {
    id: String,
    created_at: i64,
    log: Option<PathBuf>,
}

fn label(container: &v1::Container, key: &str) -> String {
    container.labels.get(key).cloned().unwrap_or_default()
}

/// Removes a container's log and what was rotated out of it.
fn remove_log(logs_dir: &Path, log: &Path) {
    let place = Place::of(logs_dir, log);
    // The directory stays open to the end, and with it the path through it.
    let Ok((_dir, log)) = place.and_then(|place| place.through_parent()) else {
        return;
    };
    let (Some(dir), Some(name)) = (log.parent(), log.file_name()) else {
        return;
    };
    let name = name.to_string_lossy();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with(&*name) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

pub(crate) struct ContainerGc<R> {
    runtime: Arc<R>,
    pods: Arc<PodDirectory>,
    events: EventRecorder,
    node_name: String,
    pod_logs_dir: PathBuf,
    max_per_container: Option<usize>,
    max_total: Option<usize>,
}

impl<R: Runtime> ContainerGc<R> {
    pub(crate) fn new(
        runtime: Arc<R>,
        pods: Arc<PodDirectory>,
        events: EventRecorder,
        config: &Config,
    ) -> Self {
        let bound = |limit: Option<u32>| limit.map(|l| usize::try_from(l).unwrap_or(usize::MAX));
        Self {
            runtime,
            pods,
            events,
            node_name: config.node_name.clone(),
            pod_logs_dir: config.pod_logs_dir.clone(),
            max_per_container: bound(config.max_dead_containers_per_container),
            max_total: bound(config.max_dead_containers),
        }
    }

    /// Whether everything of the pod goes: always when the pod is gone, and with
    /// `finished_too` also when it has finished.
    fn is_removable(&self, uid: &str, finished_too: bool) -> bool {
        if !self.pods.is_synced() {
            return false;
        }
        match self.pods.is_finished(uid) {
            None => true,
            Some(finished) => finished && finished_too,
        }
    }

    fn dead(&self, container: &v1::Container) -> Dead {
        let uid = label(container, POD_UID_LABEL);
        let log = container.metadata.as_ref().filter(|_| !uid.is_empty());
        let log = log.map(|metadata| {
            let namespace = label(container, POD_NAMESPACE_LABEL);
            let pod = label(container, POD_NAME_LABEL);
            self.pod_logs_dir
                .join(format!("{namespace}_{pod}_{uid}"))
                .join(&metadata.name)
                .join(format!("{}.log", metadata.attempt))
        });
        Dead {
            id: container.id.clone(),
            created_at: container.created_at,
            log,
        }
    }

    /// Removes the containers of these pods, which have stopped for good, and their logs.
    ///
    /// # Errors
    /// When the runtime does not tell what it holds.
    pub(crate) async fn clear(&self, uids: &[String]) -> Result<(), RuntimeError> {
        let running = i32::from(v1::ContainerState::ContainerRunning);
        let containers = self.runtime.list_containers(None).await?;
        let dead: Vec<Dead> = containers
            .iter()
            .filter(|c| c.state != running && uids.contains(&label(c, POD_UID_LABEL)))
            .map(|container| self.dead(container))
            .collect();
        self.remove(&dead).await;
        Ok(())
    }

    async fn remove(&self, dead: &[Dead]) {
        for container in dead {
            match self.runtime.remove_container(&container.id).await {
                Err(error) if !error.is_not_found() => {
                    tracing::debug!(%error, id = %container.id, "removing container failed");
                }
                _ => {
                    if let Some(log) = &container.log {
                        remove_log(&self.pod_logs_dir, log);
                    }
                }
            }
        }
    }

    /// Removes the oldest of `unit` beyond its `keep` newest.
    async fn keep_newest(&self, unit: &mut Vec<Dead>, keep: usize) {
        if unit.len() > keep {
            let removed = unit.split_off(keep);
            self.remove(&removed).await;
        }
    }

    async fn collect_containers(&self, containers: &[v1::Container], finished_too: bool) {
        let running = i32::from(v1::ContainerState::ContainerRunning);
        let mut units: HashMap<(String, String), Vec<Dead>> = HashMap::new();
        for container in containers.iter().filter(|c| c.state != running) {
            let name = container.metadata.clone().unwrap_or_default().name;
            let unit = units.entry((label(container, POD_UID_LABEL), name));
            unit.or_default().push(self.dead(container));
        }
        let mut kept: Vec<Vec<Dead>> = Vec::with_capacity(units.len());
        for ((uid, _), mut unit) in units {
            if self.is_removable(&uid, finished_too) {
                self.remove(&unit).await;
                continue;
            }
            unit.sort_by_key(|dead| std::cmp::Reverse(dead.created_at));
            if let Some(keep) = self.max_per_container {
                self.keep_newest(&mut unit, keep).await;
            }
            kept.push(unit);
        }
        let Some(max) = self.max_total else { return };
        let total = |kept: &[Vec<Dead>]| kept.iter().map(Vec::len).sum::<usize>();
        if total(&kept) <= max {
            return;
        }
        let per_unit = (max / kept.len().max(1)).max(1);
        for unit in &mut kept {
            self.keep_newest(unit, per_unit).await;
        }
        if total(&kept) > max {
            let mut all: Vec<Dead> = kept.into_iter().flatten().collect();
            all.sort_by_key(|dead| std::cmp::Reverse(dead.created_at));
            self.keep_newest(&mut all, max).await;
        }
    }

    async fn collect_sandboxes(
        &self,
        sandboxes: Vec<v1::PodSandbox>,
        containers: &[v1::Container],
        finished_too: bool,
    ) {
        let ready = i32::from(v1::PodSandboxState::SandboxReady);
        let holding: HashSet<&str> = containers
            .iter()
            .map(|c| c.pod_sandbox_id.as_str())
            .collect();
        let mut by_pod: HashMap<String, Vec<v1::PodSandbox>> = HashMap::new();
        for sandbox in sandboxes {
            let uid = sandbox.metadata.clone().unwrap_or_default().uid;
            by_pod.entry(uid).or_default().push(sandbox);
        }
        for (uid, mut sandboxes) in by_pod {
            sandboxes.sort_by_key(|sandbox| std::cmp::Reverse(sandbox.created_at));
            let keep = usize::from(!self.is_removable(&uid, finished_too));
            for sandbox in sandboxes.iter().skip(keep) {
                if sandbox.state == ready
                    || holding.contains(sandbox.id.as_str())
                    || self.runtime.is_creating_in(&sandbox.id)
                {
                    continue;
                }
                if self.runtime.stop_pod_sandbox(&sandbox.id).await.is_ok()
                    && let Err(error) = self.runtime.remove_pod_sandbox(&sandbox.id).await
                {
                    tracing::debug!(%error, id = %sandbox.id, "removing sandbox failed");
                }
            }
        }
    }

    /// One pass over the runtime. With `finished_too`, pods that have finished lose their
    /// last containers and sandboxes as well; that is how disk space is won back.
    ///
    /// # Errors
    /// When the runtime does not tell what it holds.
    pub(crate) async fn collect(&self, finished_too: bool) -> Result<(), RuntimeError> {
        let containers = self.runtime.list_containers(None).await?;
        self.collect_containers(&containers, finished_too).await;
        let containers = self.runtime.list_containers(None).await?;
        let sandboxes = self.runtime.list_pod_sandbox(None).await?;
        self.collect_sandboxes(sandboxes, &containers, finished_too)
            .await;
        Ok(())
    }

    pub(crate) async fn run(self: Arc<Self>) {
        loop {
            tokio::time::sleep(PERIOD).await;
            if let Err(error) = self.collect(false).await {
                tracing::warn!(%error, "container garbage collection failed");
                self.events.record(
                    &node_reference(&self.node_name),
                    WARNING,
                    "ContainerGCFailed",
                    error.to_string(),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
