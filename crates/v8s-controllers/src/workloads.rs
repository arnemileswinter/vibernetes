//! The workload controllers as one unit: what the server starts.

use std::sync::Arc;

use tokio::task::JoinSet;

use crate::cronjob::CronJobController;
use crate::daemonset::DaemonSetController;
use crate::deployment::DeploymentController;
use crate::disruption::{DisruptionController, ScaleTargets, StaleDisruptionCleaner};
use crate::framework::{Context, Reconciler, Shutdown, run_workers};
use crate::job::JobController;
use crate::replicaset::{Kind, ReplicaSetController};
use crate::statefulset::{SetDefaults, StatefulSetController};

/// Workers per controller unless told otherwise.
pub const DEFAULT_WORKERS: usize = 2;

/// Every workload controller, reading from the informers of `ctx`. `scale_targets` tells the
/// disruption controller where the owners of pods live that it does not cache,
/// `set_defaults` the StatefulSet controller what the API server defaults.
#[must_use]
pub fn controllers(
    ctx: &Context,
    scale_targets: Arc<dyn ScaleTargets>,
    set_defaults: SetDefaults,
) -> Vec<Arc<dyn Reconciler>> {
    let jobs = JobController::new(ctx);
    vec![
        ReplicaSetController::new(ctx, Kind::ReplicaSet),
        ReplicaSetController::new(ctx, Kind::ReplicationController),
        DeploymentController::new(ctx),
        StatefulSetController::new(ctx, set_defaults),
        DaemonSetController::new(ctx),
        jobs.orphan_pods(),
        jobs,
        CronJobController::new(ctx),
        DisruptionController::new(ctx, scale_targets),
        StaleDisruptionCleaner::new(ctx),
    ]
}

/// Runs the workload controllers until shutdown. Whoever owns `ctx` runs [`Context::run`]
/// beside this, once for all controllers of the process.
pub async fn run(
    ctx: &Context,
    scale_targets: Arc<dyn ScaleTargets>,
    set_defaults: SetDefaults,
    workers: usize,
    shutdown: Shutdown,
) {
    let mut tasks = JoinSet::new();
    for controller in controllers(ctx, scale_targets, set_defaults) {
        tasks.spawn(run_workers(
            ctx.informers.clone(),
            controller,
            workers,
            shutdown.clone(),
        ));
    }
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::disruption::tests::BuiltinScaleTargets;
    use crate::framework::resource::{DEPLOYMENTS, JOBS, STATEFUL_SETS};
    use crate::framework::testing::{Harness, pod_template};

    #[tokio::test(start_paused = true)]
    async fn the_controllers_work_side_by_side_on_one_set_of_caches() {
        let mut h = Harness::new();
        let all = controllers(&h.ctx, Arc::new(BuiltinScaleTargets), |_| {});
        let mut names: Vec<&str> = all.iter().map(|controller| controller.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len(), "one name per controller");
        for controller in all {
            h.start(controller);
        }

        let workload = |api_version: &str, kind: &str, name: &str, labels: serde_json::Value| {
            json!({
                "apiVersion": api_version,
                "kind": kind,
                "metadata": {"name": name},
                "spec": {
                    "replicas": 2,
                    "selector": {"matchLabels": labels},
                    "template": pod_template(&labels),
                },
            })
        };
        h.create(
            &DEPLOYMENTS,
            "ns",
            &workload("apps/v1", "Deployment", "web", json!({"app": "web"})),
        )
        .await;
        let mut db = workload("apps/v1", "StatefulSet", "db", json!({"app": "db"}));
        db["spec"]["serviceName"] = "db".into();
        db["spec"]["podManagementPolicy"] = "Parallel".into();
        h.create(&STATEFUL_SETS, "ns", &db).await;
        let mut template = pod_template(&json!({"app": "once"}));
        template["spec"]["restartPolicy"] = "Never".into();
        let job = json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {"name": "once"},
            "spec": {"completions": 1, "parallelism": 1, "template": template},
        });
        h.create(&JOBS, "ns", &job).await;
        h.settle().await;
        h.settle().await;

        let mut owners: Vec<String> = h
            .pods("ns")
            .await
            .iter()
            .filter_map(|pod| pod.meta.controller().map(|owner| owner.kind.to_string()))
            .collect();
        owners.sort();
        assert_eq!(
            owners,
            [
                "Job",
                "ReplicaSet",
                "ReplicaSet",
                "StatefulSet",
                "StatefulSet"
            ]
        );
        h.stop().await;
    }
}
