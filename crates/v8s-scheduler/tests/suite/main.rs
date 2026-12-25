//! Tests of the scheduler through its public surface.
#![allow(
    clippy::unwrap_used,
    clippy::needless_pass_by_value,
    clippy::type_complexity,
    reason = "test helpers fail by panicking and take JSON literals by value; tables are tuples"
)]

mod config;
mod deferred_pod_scheduling;
mod dra_allocator;
mod dra_end_to_end;
mod dra_extra_resources;
mod dynamic_resources;
mod end_to_end;
mod extenders;
mod fit_error;
mod inter_pod_affinity;
mod node_affinity;
mod node_declared_features;
mod node_ports;
mod node_resources;
mod node_volume_limits;
mod placement_property;
mod preemption;
mod queue;
mod scoring;
mod support;
mod taint_toleration;
mod topology_spread;
mod volume_binding;
mod volume_restrictions;
mod volume_zone;
