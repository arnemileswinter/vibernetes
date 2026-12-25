//! Built-in controllers.

use std::sync::Arc;

use v8s_api::time::Time;

pub mod discovery;
pub mod framework;
pub mod namespace;
pub mod replicaset;

/// The wall clock controllers stamp objects with and measure object ages against.
pub type Now = Arc<dyn Fn() -> Time + Send + Sync>;
