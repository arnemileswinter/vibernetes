//! Node agent: CRI, pod lifecycle, volumes, probes, streaming.

mod agent;
mod api;
mod clock;
mod config;
mod container_gc;
pub mod cri;
mod dra;
mod events;
mod eviction;
mod image_gc;
pub mod kubelet_api;
mod log_rotation;
pub mod metrics;
pub mod network;
pub mod node;
mod pod;
mod pods_cgroup;
mod shutdown;
mod spdy;
mod stats;
mod supervision;
mod sys;
mod volume;

pub use agent::{Agent, AgentStopped};
pub use clock::Clock;
pub use config::{Config, KUBERNETES_VERSION, Reserved, Taint};
pub use eviction::{Amount, EvictionConfig, Signal, Threshold};
pub use pod::host::PodView;
pub use pods_cgroup::CgroupSetupError;
pub use shutdown::NodeShutdown;
pub use supervision::ended_tasks;
pub use volume::csi::Sha256;
