//! The fields of the Summary API document the metrics are derived from.

use k8s_openapi::jiff::Timestamp;
use serde::{Deserialize, Deserializer};

/// A timestamp as milliseconds since the Unix epoch; zero when absent or unreadable.
fn millis<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
    let text = Option::<String>::deserialize(deserializer)?;
    Ok(text
        .and_then(|text| text.parse::<Timestamp>().ok())
        .map_or(0, Timestamp::as_millisecond))
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct Summary {
    #[serde(default)]
    pub node: Node,
    #[serde(default)]
    pub pods: Vec<Pod>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct Node {
    pub cpu: Option<Cpu>,
    pub memory: Option<Memory>,
    pub swap: Option<Swap>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct PodRef {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub namespace: String,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct Pod {
    #[serde(rename = "podRef", default)]
    pub pod_ref: PodRef,
    #[serde(default)]
    pub containers: Vec<Container>,
    pub cpu: Option<Cpu>,
    pub memory: Option<Memory>,
    pub swap: Option<Swap>,
    pub network: Option<Network>,
    #[serde(rename = "volume", default)]
    pub volumes: Vec<Volume>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Container {
    #[serde(default)]
    pub name: String,
    #[serde(default, deserialize_with = "millis")]
    pub start_time: i64,
    pub cpu: Option<Cpu>,
    pub memory: Option<Memory>,
    pub swap: Option<Swap>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Cpu {
    #[serde(default, deserialize_with = "millis")]
    pub time: i64,
    pub usage_core_nano_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Memory {
    #[serde(default, deserialize_with = "millis")]
    pub time: i64,
    pub usage_bytes: Option<u64>,
    pub working_set_bytes: Option<u64>,
    pub rss_bytes: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Swap {
    #[serde(default, deserialize_with = "millis")]
    pub time: i64,
    pub swap_usage_bytes: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Fs {
    pub available_bytes: Option<u64>,
    pub capacity_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub inodes_free: Option<u64>,
    pub inodes: Option<u64>,
    pub inodes_used: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Interface {
    #[serde(default)]
    pub name: String,
    pub rx_bytes: Option<u64>,
    pub rx_errors: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub tx_errors: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct Network {
    #[serde(default, deserialize_with = "millis")]
    pub time: i64,
    /// The default interface, which the document also lists among `interfaces`.
    #[serde(flatten)]
    pub default: Interface,
    #[serde(default)]
    pub interfaces: Vec<Interface>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct Volume {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "pvcRef")]
    pub pvc: Option<PodRef>,
    #[serde(flatten)]
    pub fs: Fs,
}

/// Nanoseconds of CPU as the seconds the formats carry.
pub(super) fn seconds(nanos: u64) -> f64 {
    nanos as f64 / 1e9
}

pub(super) fn float(value: u64) -> f64 {
    value as f64
}
