//! Pod scheduler: places pending pods on nodes with the semantics of the upstream one, by
//! its default profile or by those of a [`Configuration`].
//!
//! [`run`] is the scheduler. The decision itself is pure and public for testing and
//! fuzzing: [`framework::place`] takes a pod and a [`model::Snapshot`] of the cluster and
//! returns a node or the reason there is none; [`preemption::preempt`] finds pods to evict.

mod cache;
pub mod config;
pub mod dra;
mod events;
mod extender;
pub mod framework;
pub mod metrics;
pub mod model;
pub mod plugins;
pub mod preemption;
pub mod queue;
pub mod resources;
mod scheduler;
mod unread;
mod view;
pub mod volumes;

pub use config::{ConfigError, Configuration, Connection, Tls};
pub use extender::Endpoint;
pub use scheduler::{Config, run};
