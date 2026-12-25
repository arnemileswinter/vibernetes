//! Tests of the scheduler through its public surface.
#![allow(
    clippy::unwrap_used,
    clippy::needless_pass_by_value,
    reason = "test helpers fail by panicking and take JSON literals by value"
)]

mod end_to_end;
mod fit_error;
mod inter_pod_affinity;
mod node_affinity;
mod node_ports;
mod node_resources;
mod placement_property;
mod preemption;
mod queue;
mod scoring;
mod support;
mod taint_toleration;
mod topology_spread;
