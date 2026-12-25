//! Pod lifecycle: from a Pod object to sandboxes and containers in the runtime.

pub(crate) mod action;
pub(crate) mod actions;
pub(crate) mod admission;
pub(crate) mod allocation;
pub(crate) mod apparmor;
pub(crate) mod backoff;
pub(crate) mod credential_provider;
pub(crate) mod declared_features;
pub(crate) mod directory;
pub(crate) mod dns;
pub(crate) mod downward;
pub(crate) mod env;
pub(crate) mod expansion;
pub(crate) mod extra_resources;
pub(crate) mod generate;
pub(crate) mod host;
pub(crate) mod hosts;
pub(crate) mod image;
pub(crate) mod manager;
pub(crate) mod preemption;
pub(crate) mod probe;
pub(crate) mod probe_tls;
pub(crate) mod publish;
pub(crate) mod pulled_images;
pub(crate) mod resize;
pub(crate) mod resources;
pub(crate) mod runtime_pod;
pub(crate) mod security;
pub(crate) mod static_pods;
pub(crate) mod status;
pub(crate) mod stop_signal;
pub(crate) mod sync;
pub(crate) mod userns;
pub(crate) mod worker;

#[cfg(test)]
pub(crate) mod every_field;
#[cfg(test)]
pub(crate) mod tests;
