//! The storage controllers as one unit: what the server starts.

use std::sync::Arc;

use tokio::task::JoinSet;

use crate::attachdetach::{AttachDetachController, Sha256};
use crate::ephemeral_volume::EphemeralVolumeController;
use crate::framework::{Context, Reconciler, Shutdown, run_workers};
use crate::pv_binder::PvBinder;
use crate::pv_protection::PvProtectionController;
use crate::pvc_protection::PvcProtectionController;
use crate::vac_protection::VacProtectionController;
use crate::volume_expansion::VolumeExpansionController;

/// Every storage controller, reading from the informers of `ctx`. `sha256` names the
/// VolumeAttachments the way CSI node plugins and attachers expect.
#[must_use]
pub fn controllers(ctx: &Context, sha256: Sha256) -> Vec<Arc<dyn Reconciler>> {
    vec![
        PvBinder::new(ctx),
        PvProtectionController::new(ctx),
        PvcProtectionController::new(ctx),
        VacProtectionController::new(ctx),
        AttachDetachController::new(ctx, sha256),
        VolumeExpansionController::new(ctx),
        EphemeralVolumeController::new(ctx),
    ]
}

/// Runs the storage controllers until shutdown. Whoever owns `ctx` runs [`Context::run`]
/// beside this, once for all controllers of the process.
pub async fn run(ctx: &Context, sha256: Sha256, workers: usize, shutdown: Shutdown) {
    let mut tasks = JoinSet::new();
    for controller in controllers(ctx, sha256) {
        // The binder decides for all claims and volumes at once; two workers could hand
        // one volume to two claims.
        let workers = if controller.name() == BINDER {
            1
        } else {
            workers
        };
        tasks.spawn(run_workers(
            ctx.informers.clone(),
            controller,
            workers,
            shutdown.clone(),
        ));
    }
    while tasks.join_next().await.is_some() {}
}

const BINDER: &str = "persistentvolume-binder";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::testing::Harness;

    #[tokio::test(start_paused = true)]
    async fn every_controller_has_its_own_name_and_the_binder_is_among_them() {
        let harness = Harness::new();
        let all = controllers(&harness.ctx, |_| [0; 32]);
        let mut names: Vec<&str> = all.iter().map(|controller| controller.name()).collect();
        assert!(names.contains(&BINDER));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
        harness.stop().await;
    }
}
