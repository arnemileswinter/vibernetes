//! `running_managed_controllers`, under the upstream name. Upstream reports this controller
//! alone and those of cloud providers.

use v8s_metrics::{Gauge, GaugeVec, Group};

static RUNNING: GaugeVec<2> = GaugeVec::new(
    "running_managed_controllers",
    "Indicates where instances of a controller are currently running",
    ["name", "manager"],
    4,
    (),
);

pub static METRICS: Group = Group(&[&RUNNING]);

/// A controller that runs until this is dropped.
pub(super) struct Running(Gauge);

impl Running {
    pub(super) fn start(controller: &str) -> Self {
        let gauge = RUNNING.with(&[controller, "kube-controller-manager"]);
        gauge.inc();
        Self(gauge)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.dec();
    }
}
