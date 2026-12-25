//! Built-in controllers.

use std::sync::Arc;

use v8s_api::time::Time;

pub mod cidr;
pub mod clusterroleaggregation;
pub mod daemonset;
pub mod deployment;
pub mod discovery;
pub mod endpoints;
pub mod endpointslice;
pub mod endpointslice_mirroring;
pub mod framework;
pub mod garbagecollector;
pub mod kubernetes_service;
pub mod namespace;
pub mod nodeipam;
pub mod nodelifecycle;
pub mod podgc;
pub mod replicaset;
pub mod resourcequota;
pub mod root_ca_publisher;
pub mod serviceaccount;
pub mod serviceaccount_token;
pub mod tainteviction;
pub mod ttlafterfinished;

/// The wall clock controllers stamp objects with and measure object ages against.
pub type Now = Arc<dyn Fn() -> Time + Send + Sync>;
