//! Liveness, readiness and startup probes: one task per probed container and probe kind,
//! and the latest result of each.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Container, Pod, Probe};
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use super::action::{self, ActionResult, TlsConnector};
use super::actions::{ProbeOutcome, ProbeView, is_restartable_init};
use super::expansion::expand_command;
use super::runtime_pod::{RuntimePod, State, uid};
use crate::Clock;
use crate::cri::Runtime;
use crate::events::{EventRecorder, WARNING, pod_reference};
use crate::supervision;

/// How long a crashed probe worker stays away before the pod's sync starts a new one.
const CRASH_PAUSE: Duration = Duration::from_secs(10);

const USER_AGENT: &str = "kube-probe/1.38";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Liveness,
    Readiness,
    Startup,
}

impl Kind {
    fn title(self) -> &'static str {
        match self {
            Self::Liveness => "Liveness",
            Self::Readiness => "Readiness",
            Self::Startup => "Startup",
        }
    }
}

struct Entry {
    pod_uid: String,
    outcome: Option<ProbeOutcome>,
    task: AbortHandle,
}

pub(crate) struct ProbeManager<R> {
    runtime: Arc<R>,
    events: EventRecorder,
    clock: Clock,
    tls: Option<Arc<dyn TlsConnector>>,
    /// By container id and probe kind.
    entries: Mutex<HashMap<(String, Kind), Entry>>,
    /// Wakes probes that wait for a container's startup probe to pass.
    started: Notify,
}

/// One probe of one container instance.
struct Target {
    pod: Arc<Pod>,
    container: Container,
    probe: Probe,
    kind: Kind,
    container_id: String,
    /// Unix nanoseconds.
    started_at: i64,
    host: Option<String>,
    field_path: String,
    /// Wakes the pod's worker when a result changes.
    poke: Arc<Notify>,
}

fn seconds(value: Option<i32>, default: u64, minimum: u64) -> Duration {
    let value = value.and_then(|v| u64::try_from(v).ok()).unwrap_or(default);
    Duration::from_secs(value.max(minimum))
}

impl<R: Runtime> ProbeManager<R> {
    pub(crate) fn new(
        runtime: Arc<R>,
        events: EventRecorder,
        clock: Clock,
        tls: Option<Arc<dyn TlsConnector>>,
    ) -> Self {
        Self {
            runtime,
            events,
            clock,
            tls,
            entries: Mutex::new(HashMap::new()),
            started: Notify::new(),
        }
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<(String, Kind), Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn outcome(&self, container_id: &str, kind: Kind) -> Option<ProbeOutcome> {
        self.entries()
            .get(&(container_id.to_owned(), kind))
            .and_then(|e| e.outcome)
    }

    /// Starts the probes of the pod's running containers that are not probed yet and
    /// stops those of containers that no longer run. A terminating pod keeps only its
    /// readiness probes.
    pub(crate) fn reconcile(
        self: &Arc<Self>,
        pod: &Arc<Pod>,
        status: &RuntimePod,
        host: Option<&str>,
        terminating: bool,
        poke: &Arc<Notify>,
    ) {
        let Some(spec) = pod.spec.as_ref() else {
            return;
        };
        let probed = spec.containers.iter().map(|c| (c, "containers")).chain(
            spec.init_containers
                .iter()
                .flatten()
                .filter(|c| is_restartable_init(c))
                .map(|c| (c, "initContainers")),
        );
        let mut wanted: Vec<(String, Kind)> = Vec::new();
        let mut entries = self.entries();
        for (container, list) in probed {
            let Some(record) = status
                .find(&container.name)
                .filter(|r| r.state == State::Running)
            else {
                continue;
            };
            let kinds = [
                (Kind::Liveness, container.liveness_probe.as_ref()),
                (Kind::Readiness, container.readiness_probe.as_ref()),
                (Kind::Startup, container.startup_probe.as_ref()),
            ];
            for (kind, probe) in kinds {
                let Some(probe) = probe else { continue };
                if terminating && kind != Kind::Readiness {
                    continue;
                }
                let key = (record.id.clone(), kind);
                wanted.push(key.clone());
                if entries.contains_key(&key) {
                    continue;
                }
                let target = Target {
                    pod: pod.clone(),
                    container: container.clone(),
                    probe: probe.clone(),
                    kind,
                    container_id: record.id.clone(),
                    started_at: record.started_at,
                    host: host.map(ToOwned::to_owned),
                    field_path: format!("spec.{list}{{{}}}", container.name),
                    poke: poke.clone(),
                };
                let (this, crashed, poke) = (self.clone(), key.clone(), poke.clone());
                let task = tokio::spawn(async move {
                    let ended = supervision::isolated(this.clone().run(target)).await;
                    if let Err(error) = ended {
                        supervision::crashed("probe worker", &crashed.0, &error);
                        // Without its entry the probe is started again by the pod's next
                        // sync; until then the container keeps its last result.
                        tokio::time::sleep(CRASH_PAUSE).await;
                        supervision::restarted("probe worker");
                        this.entries().remove(&crashed);
                        poke.notify_one();
                    }
                })
                .abort_handle();
                entries.insert(
                    key,
                    Entry {
                        pod_uid: uid(pod).to_owned(),
                        outcome: None,
                        task,
                    },
                );
            }
        }
        entries.retain(|key, entry| {
            let keep = entry.pod_uid != uid(pod) || wanted.contains(key);
            if !keep {
                entry.task.abort();
            }
            keep
        });
    }

    /// Stops every probe of the pod.
    pub(crate) fn forget(&self, pod_uid: &str) {
        crate::metrics::probes_forget(pod_uid);
        self.entries().retain(|_, entry| {
            let keep = entry.pod_uid != pod_uid;
            if !keep {
                entry.task.abort();
            }
            keep
        });
    }

    async fn probe_once(&self, target: &Target, timeout: Duration) -> ActionResult {
        let probe = &target.probe;
        let pod_host = || {
            target
                .host
                .clone()
                .ok_or_else(|| ActionResult::failure("the pod has no address yet"))
        };
        let named = |host: Option<&str>| match host {
            Some(host) if !host.is_empty() => Ok(host.to_owned()),
            _ => pod_host(),
        };
        if let Some(exec) = &probe.exec {
            let command = expand_command(
                exec.command.as_deref().unwrap_or_default(),
                target.container.env.as_deref().unwrap_or_default(),
            );
            let command = match command {
                Ok(command) => command,
                Err(error) => return ActionResult::failure(error.to_string()),
            };
            return action::exec(&*self.runtime, &target.container_id, command, timeout).await;
        }
        if let Some(http) = &probe.http_get {
            let host = match named(http.host.as_deref()) {
                Ok(host) => host,
                Err(failure) => return failure,
            };
            return match action::resolve_port(&http.port, &target.container) {
                Ok(port) => {
                    action::http_get(http, &host, port, USER_AGENT, self.tls.as_ref(), timeout)
                        .await
                }
                Err(message) => ActionResult::failure(message),
            };
        }
        if let Some(tcp) = &probe.tcp_socket {
            let host = match named(tcp.host.as_deref()) {
                Ok(host) => host,
                Err(failure) => return failure,
            };
            return match action::resolve_port(&tcp.port, &target.container) {
                Ok(port) => action::tcp(&host, port, timeout).await,
                Err(message) => ActionResult::failure(message),
            };
        }
        if let Some(grpc) = &probe.grpc {
            let host = match pod_host() {
                Ok(host) => host,
                Err(failure) => return failure,
            };
            let Ok(port) = u16::try_from(grpc.port) else {
                return ActionResult::failure(format!("invalid port number: {}", grpc.port));
            };
            let service = grpc.service.as_deref().unwrap_or_default();
            let tls = if grpc.mode.as_deref() == Some("TLS") {
                let Some(tls) = &self.tls else {
                    return ActionResult::failure("this agent cannot speak TLS to containers");
                };
                Some(tls)
            } else {
                None
            };
            return action::grpc(&host, port, service, tls, timeout).await;
        }
        ActionResult::failure("probe has no action")
    }

    /// Records a result; true when it differs from the one before.
    fn set(&self, target: &Target, outcome: ProbeOutcome) -> bool {
        let mut entries = self.entries();
        let Some(entry) = entries.get_mut(&(target.container_id.clone(), target.kind)) else {
            return false;
        };
        let changed = entry.outcome != Some(outcome);
        entry.outcome = Some(outcome);
        changed
    }

    async fn run(self: Arc<Self>, target: Target) {
        let probe = &target.probe;
        let period = seconds(probe.period_seconds, 10, 1);
        let timeout = seconds(probe.timeout_seconds, 1, 1);
        let initial_delay = seconds(probe.initial_delay_seconds, 0, 0);
        let failure_threshold = probe.failure_threshold.unwrap_or(3).max(1);
        let success_threshold = probe.success_threshold.unwrap_or(1).max(1);
        let gated = target.kind != Kind::Startup && target.container.startup_probe.is_some();

        let running_for = self.clock.unix_nanos().saturating_sub(target.started_at);
        let running_for = Duration::from_nanos(u64::try_from(running_for).unwrap_or(0));
        tokio::time::sleep(initial_delay.saturating_sub(running_for)).await;

        let mut last: Option<bool> = None;
        let mut streak = 0;
        loop {
            if gated
                && self.outcome(&target.container_id, Kind::Startup) != Some(ProbeOutcome::Success)
            {
                tokio::select! {
                    () = self.started.notified() => {}
                    () = tokio::time::sleep(period) => {}
                }
                continue;
            }
            let started = Instant::now();
            let result = self.probe_once(&target, timeout).await;
            let container = &target.container.name;
            crate::metrics::probed(&target.pod, container, target.kind.title(), result.success);
            if result.success {
                let took = started.elapsed();
                crate::metrics::probe_took(&target.pod, container, target.kind.title(), took);
            }
            if last == Some(result.success) {
                streak += 1;
            } else {
                last = Some(result.success);
                streak = 1;
            }
            if result.warning {
                self.events.record(
                    &pod_reference(&target.pod, Some(target.field_path.clone())),
                    WARNING,
                    "ProbeWarning",
                    format!("{} probe warning: {}", target.kind.title(), result.output),
                );
            }
            if !result.success {
                self.events.record(
                    &pod_reference(&target.pod, Some(target.field_path.clone())),
                    WARNING,
                    "Unhealthy",
                    format!("{} probe failed: {}", target.kind.title(), result.output),
                );
            }
            let threshold = if result.success {
                success_threshold
            } else {
                failure_threshold
            };
            if streak >= threshold {
                let outcome = if result.success {
                    ProbeOutcome::Success
                } else {
                    ProbeOutcome::Failure
                };
                if self.set(&target, outcome) {
                    target.poke.notify_one();
                }
                match (target.kind, outcome) {
                    (Kind::Startup, ProbeOutcome::Success) => {
                        self.started.notify_waiters();
                        return;
                    }
                    // The container is restarted for this; its successor is probed anew.
                    (Kind::Startup | Kind::Liveness, ProbeOutcome::Failure) => return,
                    _ => {}
                }
            }
            tokio::time::sleep(period).await;
        }
    }
}

impl<R: Runtime> ProbeView for ProbeManager<R> {
    fn liveness(&self, container_id: &str) -> Option<ProbeOutcome> {
        self.outcome(container_id, Kind::Liveness)
    }

    fn startup(&self, container_id: &str) -> Option<ProbeOutcome> {
        self.outcome(container_id, Kind::Startup)
    }

    fn readiness(&self, container_id: &str) -> Option<ProbeOutcome> {
        self.outcome(container_id, Kind::Readiness)
    }
}
