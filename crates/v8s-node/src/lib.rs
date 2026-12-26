//! Node agent: CRI, pod lifecycle, volumes, probes, streaming.

mod agent;
mod api;
mod clock;
mod cluster_dns;
mod config;
mod container_gc;
pub mod cri;
mod devices;
mod dra;
mod events;
mod eviction;
mod flags;
mod image_gc;
pub mod kernel_settings;
pub mod kubelet_api;
mod log_rotation;
pub mod metrics;
pub mod network;
pub mod node;
mod oom;
mod passed;
mod pod;
mod pod_resources;
mod pods_api;
mod pods_cgroup;
pub mod resolv_conf;
mod resource_managers;
mod shutdown;
mod slices;
mod spdy;
mod stats;
mod supervision;
mod swap;
mod sys;
mod systemd;
mod teardown;
mod volume;

pub use agent::{Agent, AgentStopped};
pub use clock::Clock;
pub use cluster_dns::{ClusterDns, SharedClusterDns};
pub use config::{Config, KUBERNETES_VERSION, Reserved, Taint};
pub use eviction::{Amount, EvictionConfig, Signal, Threshold};
pub use flags::NodeFlags;
pub use passed::passed_file;
pub use pod::host::PodView;
pub use pod::static_pods::StaticPodCheck;
pub use pods_cgroup::CgroupSetupError;
pub use resource_managers::{
    CpuOptions, CpuPolicy, MemoryPolicy, Policies, TopologyOptions, TopologyPolicy, TopologyScope,
};
pub use shutdown::{NodeShutdown, machine_goes_down, machine_is_stopping};
pub use swap::{SwapBehavior, SwapError, UnknownSwapBehavior};
pub use sys::remove_root;
pub use teardown::{TeardownReport, teardown};
pub use volume::csi::Sha256;
