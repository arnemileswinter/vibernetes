//! Taking the node down: pods are stopped in two turns, the critical ones last, each turn
//! within its share of the time the machine grants.

use std::pin::pin;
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
/// How often a process that is stopping asks whether the machine is, too.
const ASK_AGAIN: Duration = Duration::from_secs(1);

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

/// For a process that was asked to stop: whether systemd is taking the whole machine down,
/// as opposed to stopping or restarting this service alone, which leaves the pods running
/// for the next start. A shutdown may begin during a restart, so this returns `false` only
/// once `may_leave` has resolved and the machine is still not going down.
pub async fn machine_goes_down(may_leave: impl Future<Output = ()>) -> bool {
    goes_down(machine_is_stopping, may_leave).await
}

async fn goes_down<Answer: Future<Output = bool>>(
    is_stopping: impl Fn() -> Answer,
    may_leave: impl Future<Output = ()>,
) -> bool {
    let mut may_leave = pin!(may_leave);
    let mut leaving = false;
    loop {
        if is_stopping().await {
            return true;
        }
        if leaving {
            return false;
        }
        tokio::select! {
            () = &mut may_leave => leaving = true,
            () = tokio::time::sleep(ASK_AGAIN) => {}
        }
    }
}

/// Whether systemd is taking the whole machine down right now.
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
    /// fails its pods. Returns when their containers have stopped, their volumes are
    /// unmounted and the API knows of it, or when the time is up.
    pub async fn terminate_pods(&self) {
        self.alerts.set_shutting_down();
        let began = Instant::now();
        let all: Duration = self.turns.iter().sum();
        // An agent that has just started finds the pods of the one before it first.
        let [ordinary, critical] = self.turns;
        within(ordinary, || self.pods.is_synced()).await;
        let turns = [ordinary.saturating_sub(began.elapsed()), critical];
        let mut told = Vec::new();
        for (critical, turn) in [false, true].into_iter().zip(turns) {
            let pods: Vec<Arc<Pod>> = self
                .pods
                .unfinished()
                .into_iter()
                .filter(|pod| is_critical(pod) == critical)
                .collect();
            if pods.is_empty() {
                continue;
            }
            let turn_seconds = turn.as_millis().div_ceil(1000);
            let turn_seconds = i64::try_from(turn_seconds).unwrap_or(i64::MAX);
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
            let stopped = || {
                let mut pods = pods.iter();
                pods.all(|pod| self.pods.stopping(uid(pod)).is_none())
            };
            if !within(turn, stopped).await {
                tracing::warn!(critical, "pods did not stop within their time");
            }
            told.extend(pods);
        }
        let left = || (all + AFTERMATH).saturating_sub(began.elapsed());
        let over = || told.iter().all(|pod| self.pods.is_over(uid(pod)));
        if !within(left(), over).await {
            tracing::warn!("not every pod was stopped and reported to the API in time");
        }
        let cleared = || told.iter().all(|pod| self.pods.is_cleared(uid(pod)));
        if !within(left(), cleared).await {
            tracing::info!("the next start clears up what is left of the pods' networks");
        }
    }
}

/// Waits until it is `done`, so long at most. Returns whether it is.
async fn within(patience: Duration, done: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    while !done() {
        if began.elapsed() >= patience {
            return false;
        }
        tokio::time::sleep(POLL).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// What a process does that is asked to stop at 0 s and may leave after `leaves`, on a
    /// machine that goes down after `down`: whether it stops the pods, and when it knows.
    async fn asked(leaves: u64, down: Option<u64>) -> (bool, u64) {
        let began = Instant::now();
        let is_stopping =
            || async { down.is_some_and(|down| began.elapsed() >= Duration::from_secs(down)) };
        let leaves = tokio::time::sleep(Duration::from_secs(leaves));
        let stops = goes_down(is_stopping, leaves).await;
        (stops, began.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_machine_that_goes_down_ends_the_pods() {
        // A stop or a restart of the unit alone.
        assert_eq!(asked(0, None).await, (false, 0));
        assert_eq!(asked(40, None).await, (false, 40));
        // The machine goes down, and that is why the unit stops.
        assert_eq!(asked(0, Some(0)).await, (true, 0));
        // It goes down while a restart is under way.
        assert_eq!(asked(40, Some(7)).await, (true, 7));
        assert_eq!(asked(40, Some(40)).await, (true, 40));
    }

    #[tokio::test(start_paused = true)]
    async fn a_shutdown_that_begins_as_the_process_leaves_is_noticed() {
        let asked = Cell::new(0);
        let is_stopping = || {
            asked.set(asked.get() + 1);
            let stopping = asked.get() == 2;
            async move { stopping }
        };
        assert!(goes_down(is_stopping, std::future::ready(())).await);
    }
}
