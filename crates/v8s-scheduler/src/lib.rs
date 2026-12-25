//! Pod scheduler: places pending pods on nodes with the semantics of the upstream default
//! profile.
//!
//! The decision is pure and public for testing and fuzzing: [`framework::place`] takes a
//! pod and a [`model::Snapshot`] of the cluster and returns a node or the reason there is
//! none; [`preemption::preempt`] finds pods to evict.

pub mod framework;
pub mod model;
pub mod plugins;
pub mod preemption;
pub mod queue;
pub mod resources;
mod view;
