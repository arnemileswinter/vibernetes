//! Taking the node down: pods are stopped in two turns, the critical ones last, each turn
//! within its share of the time the machine grants.

use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use tokio::time::Instant;

use crate::Config;
use crate::node::Alerts;
use crate::pod::admission::{Obstacle, Rejection};
use crate::pod::directory::{PodDirectory, Termination};
use crate::pod::runtime_pod::uid;
use crate::systemd::Systemd;

const REJECTION_REASON: &str = "NodeShutdown";
const REJECTION_MESSAGE: &str = "Pod was rejected as the node is shutting down.";
const REASON: &str = "Terminated";
const MESSAGE: &str = "Pod was terminated in response to imminent node shutdown.";
/// Pods of at least this priority keep the node working and stop last.
const CRITICAL_PRIORITY: i32 = 2_000_000_000;
const POLL: Duration = Duration::from_millis(250);
/// What pods killed at the end of their time get to be reported and cleared up after.
const AFTERMATH: Duration = Duration::from_secs(5);

/// The rejection of every pod once the node is going down.
pub(crate) fn admit(alerts: &Alerts) -> Option<Rejection> {
    alerts.is_shutting_down().then(|| Rejection {
        reason: REJECTION_REASON.to_owned(),
        message: REJECTION_MESSAGE.to_owned(),
        obstacle: Obstacle::Blocked,
    })
}

fn is_critical(pod: &Pod) -> bool {
    pod.spec.as_ref().and_then(|s| s.priority).unwrap_or(0) >= CRITICAL_PRIORITY
}

/// Whether systemd is taking the whole machine down, as opposed to stopping or restarting
/// this service alone, which leaves the pods running for the next start.
pub async fn machine_is_stopping() -> bool {
    match Systemd::new().state().await {
        Ok(state) => state == "stopping",
        Err(error) => {
            tracing::warn!(%error, "cannot ask systemd whether the machine is going down");
            false
        }
    }
}

/// Stops the node's pods ahead of the machine going down. Whoever learns of the shutdown
/// calls [`NodeShutdown::terminate_pods`] and holds the machine up until it returns.
pub struct NodeShutdown {
    pods: Arc<PodDirectory>,
    alerts: Arc<Alerts>,
    /// Time for the pods that are not critical, then for the critical ones.
    turns: [Duration; 2],
}

impl NodeShutdown {
    pub(crate) fn new(pods: Arc<PodDirectory>, alerts: Arc<Alerts>, config: &Config) -> Self {
        let critical = config
            .shutdown_grace_period_critical_pods
            .min(config.shutdown_grace_period);
        Self {
            pods,
            alerts,
            turns: [config.shutdown_grace_period - critical, critical],
        }
    }

    /// Marks the node as going down, so that it reports not ready and admits no pod, and
    /// fails its pods. Returns when their containers have stopped and their volumes are
    /// unmounted, or when the time is up.
    pub async fn terminate_pods(&self) {
        self.alerts.set_shutting_down();
        let mut told = Vec::new();
        for (critical, turn) in [false, true].into_iter().zip(self.turns) {
            let pods: Vec<Arc<Pod>> = self
                .pods
                .unfinished()
                .into_iter()
                .filter(|pod| is_critical(pod) == critical)
                .collect();
            if pods.is_empty() {
                continue;
            }
            let turn_seconds = i64::try_from(turn.as_secs()).unwrap_or(i64::MAX);
            tracing::info!(
                pods = pods.len(),
                critical,
                ?turn,
                "stopping pods for shutdown"
            );
            for pod in &pods {
                // A pod gets the time it asks for, as far as the turn allows.
                let own = pod
                    .spec
                    .as_ref()
                    .and_then(|s| s.termination_grace_period_seconds);
                self.pods.terminate(
                    uid(pod),
                    Termination {
                        reason: REASON.to_owned(),
                        message: MESSAGE.to_owned(),
                        grace_seconds: own.map_or(turn_seconds, |own| own.min(turn_seconds)),
                        disruption: Some(MESSAGE.to_owned()),
                    },
                );
            }
            // The driver of a volume runs in a later turn than the pods that use it.
            if !self.settled(&pods, turn).await {
                tracing::warn!(critical, "pods did not stop within their time");
            }
            told.extend(pods);
        }
        self.settled(&told, AFTERMATH).await;
    }

    /// Waits for the pods, so long at most. Returns whether all are done with.
    async fn settled(&self, pods: &[Arc<Pod>], patience: Duration) -> bool {
        let waiting = || {
            pods.iter()
                .any(|pod| self.pods.stopping(uid(pod)).is_some())
        };
        let began = Instant::now();
        while waiting() {
            if began.elapsed() >= patience {
                return false;
            }
            tokio::time::sleep(POLL).await;
        }
        true
    }
}
