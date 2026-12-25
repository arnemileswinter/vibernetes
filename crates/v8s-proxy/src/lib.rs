//! Service proxy: the node's dataplane for Services, in nftables.
//!
//! [`run`] follows Services, EndpointSlices, this node's Node object and the ServiceCIDRs
//! through the API client and keeps one nftables table per address family, named
//! `v8s-proxy`, equal to what they ask for. [`Status`] is how the rest of the agent sees
//! the proxy's health and counters.

mod cache;
mod conntrack;
mod endpoints;
mod healthcheck;
mod latency;
mod listen;
mod listeners;
mod metrics;
mod netfilter;
mod nft;
pub mod open_files;
mod plan;
mod proxy;
mod proxy_health;
pub mod responder;
mod ruleset;
mod status;
mod tables;
mod transaction;

#[cfg(test)]
mod kernel;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trace;

pub use self::conntrack::UdpFlows;
pub use self::latency::Durations;
pub use self::listen::listen;
pub use self::listeners::{At, Listeners};
pub use self::proxy::{ConfigError, NodePortAddresses, ProxyConfig, Shutdown, run};
pub use self::proxy_health::{HEALTHZ_PORT, local_healthz};
pub use self::ruleset::{Cidr, TABLE};
pub use self::status::{Answers, Health, Metrics, Status};
pub use self::tables::{Look, Owner, Stage, TableId, Tables};
