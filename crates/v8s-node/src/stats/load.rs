//! Swap, IO and pressure stall figures in the shape of the stats summary.

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use serde::Serialize;

use super::cgroup::{Memory, Pressure, Stall};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct PsiStats {
    pub full: PsiData,
    pub some: PsiData,
}

/// `total` is in the kernel's microseconds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct PsiData {
    pub total: u64,
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
}

impl From<Stall> for PsiData {
    fn from(stall: Stall) -> Self {
        Self {
            total: stall.total_micros,
            avg10: stall.avg10,
            avg60: stall.avg60,
            avg300: stall.avg300,
        }
    }
}

impl From<Pressure> for PsiStats {
    fn from(pressure: Pressure) -> Self {
        Self {
            full: pressure.full.into(),
            some: pressure.some.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct IoStats {
    pub time: Time,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psi: Option<PsiStats>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SwapStats {
    pub time: Time,
    /// Only of cgroups with a limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_available_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_usage_bytes: Option<u64>,
}

impl SwapStats {
    /// `None` where the kernel does not account swap.
    pub(super) fn of(memory: &Memory, time: Time) -> Option<Self> {
        let usage = memory.swap?;
        Some(Self {
            time,
            swap_available_bytes: memory.swap_limit.map(|limit| limit.saturating_sub(usage)),
            swap_usage_bytes: Some(usage),
        })
    }
}
