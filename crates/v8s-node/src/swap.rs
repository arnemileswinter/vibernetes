//! Swap on the node. A node on a machine with swap keeps it from its pods, or with
//! `LimitedSwap` shares it among the containers of burstable pods by the memory they
//! request. It can be told not to start on such a machine at all.

use std::path::Path;
use std::str::FromStr;

use k8s_openapi::api::core::v1::Pod;

use crate::events::{EventRecorder, WARNING, node_reference};
use crate::eviction::is_critical;
use crate::node::Machine;
use crate::pod::resources::{QosClass, qos_class};
use crate::{Config, sys};

/// What the pods of a node with swap get of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SwapBehavior {
    #[default]
    NoSwap,
    LimitedSwap,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no swap behavior: NoSwap or LimitedSwap")]
pub struct UnknownSwapBehavior(String);

impl FromStr for SwapBehavior {
    type Err = UnknownSwapBehavior;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "NoSwap" => Ok(Self::NoSwap),
            "LimitedSwap" => Ok(Self::LimitedSwap),
            other => Err(UnknownSwapBehavior(other.to_owned())),
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SwapError {
    #[error(
        "swap is on and the node is configured not to start with it (fail-swap-on): turn \
         swap off, or drop that setting"
    )]
    On,
    #[error("whether swap is on cannot be told: reading {path}: {reason}")]
    Unreadable { path: String, reason: String },
}

/// The size of the machine's swap by its `/proc/meminfo`, 0 without any.
pub(crate) fn capacity_bytes(meminfo: &str) -> u64 {
    meminfo
        .lines()
        .find(|line| line.starts_with("SwapTotal:"))
        .and_then(|line| line.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map_or(0, |kib| kib.saturating_mul(1024))
}

/// Whether `/proc/swaps` lists a swap area below its header.
fn is_on(swaps: &str) -> bool {
    swaps.lines().skip(1).any(|line| !line.trim().is_empty())
}

/// Refuses a machine with swap on when the node is configured not to start with it;
/// that it cannot be told then counts as swap being on. Otherwise swap that is on is
/// only pointed out.
pub(crate) fn check(config: &Config, host_root: &Path) -> Result<(), SwapError> {
    let path = host_root.join("proc/swaps");
    let on = match std::fs::read_to_string(&path) {
        Ok(swaps) => is_on(&swaps),
        // A kernel built without swap has no such file.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) if config.fail_swap_on => {
            return Err(SwapError::Unreadable {
                path: path.display().to_string(),
                reason: error.to_string(),
            });
        }
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "whether swap is on cannot be told");
            false
        }
    };
    match (on, config.fail_swap_on, config.swap_behavior) {
        (true, true, _) => Err(SwapError::On),
        (true, false, SwapBehavior::NoSwap) => {
            tracing::warn!(
                "swap is on: pods are kept from it, but memory figures of the node and \
                 its eviction thresholds do not account for what the system swaps"
            );
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Sends an event when the machine has swap and its kernel cannot keep memory-backed
/// volumes out of it.
pub(crate) fn warn_of_volumes(config: &Config, machine: &Machine, events: &EventRecorder) {
    if machine.swap_bytes == 0 || sys::tmpfs_avoids_swap(&config.root_dir) {
        return;
    }
    events.record(
        &node_reference(&config.node_name),
        WARNING,
        "PossibleMemoryBackedVolumesOnDisk",
        "The tmpfs noswap option is not supported. Memory-backed volumes (e.g. secrets, \
         emptyDirs, etc.) might be swapped to disk and should no longer be considered secure.",
    );
}

/// The swap the pods of the node share: all of it under `LimitedSwap`, none otherwise.
pub(crate) fn shared_bytes(config: &Config, machine_swap_bytes: u64) -> u64 {
    match config.swap_behavior {
        SwapBehavior::NoSwap => 0,
        SwapBehavior::LimitedSwap => machine_swap_bytes,
    }
}

/// Whether the containers of the pod may swap at all on a node that shares
/// `shared_swap_bytes` among its pods: only those of burstable pods that are not critical.
pub(crate) fn allowed(pod: &Pod, shared_swap_bytes: u64) -> bool {
    shared_swap_bytes != 0 && !is_critical(pod) && qos_class(pod) == QosClass::Burstable
}

/// How much swap a container may use: its share of `shared_swap_bytes` by the part of
/// the node's memory it requests. None for a pod that is not burstable or is critical,
/// and none for a container that requests no memory or as much as its limit.
pub(crate) fn limit_bytes(
    pod: &Pod,
    memory_request: i64,
    memory_limit: i64,
    node_memory_bytes: i64,
    shared_swap_bytes: u64,
) -> u64 {
    if shared_swap_bytes == 0
        || is_critical(pod)
        || qos_class(pod) != QosClass::Burstable
        || memory_request <= 0
        || memory_request == memory_limit
        || node_memory_bytes <= 0
        || memory_request > node_memory_bytes
    {
        return 0;
    }
    let share = u128::from(memory_request.unsigned_abs()) * u128::from(shared_swap_bytes)
        / u128::from(node_memory_bytes.unsigned_abs());
    u64::try_from(share).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use v8s_api::client::fake::FakeClient;
    use v8s_api::client::{Client, ListOptions};
    use v8s_api::ident::ResourceScope;

    use super::*;
    use crate::Clock;
    use crate::api::EVENTS;

    const GI: i64 = 1 << 30;

    #[allow(
        clippy::needless_pass_by_value,
        reason = "the JSON built here borrows it"
    )]
    fn pod(spec: serde_json::Value) -> Pod {
        serde_json::from_value(json!({"metadata": {"name": "p", "uid": "u"}, "spec": spec}))
            .unwrap()
    }

    fn burstable() -> Pod {
        pod(json!({"containers": [{"name": "c", "image": "i",
            "resources": {"requests": {"memory": "1Gi"}}}]}))
    }

    #[test]
    fn swap_is_read_from_the_kernel() {
        assert_eq!(
            capacity_bytes("MemTotal: 8 kB\nSwapTotal:       2097148 kB\nSwapFree: 0 kB\n"),
            2_097_148 * 1024
        );
        assert_eq!(capacity_bytes("MemTotal: 8 kB\n"), 0);
        let header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
        assert!(!is_on(header));
        assert!(!is_on(""));
        assert!(is_on(&format!(
            "{header}/dev/sda2 partition 2097148 0 -2\n"
        )));
    }

    #[test]
    fn a_machine_with_swap_is_refused_unless_configured() {
        let root = std::env::temp_dir().join(format!("v8s-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("proc")).unwrap();
        let mut config = Config::new("n1", Vec::new());
        config.fail_swap_on = true;
        assert_eq!(check(&config, &root), Ok(()));
        std::fs::write(
            root.join("proc/swaps"),
            "Filename Type Size Used Priority\n",
        )
        .unwrap();
        assert_eq!(check(&config, &root), Ok(()));
        std::fs::write(
            root.join("proc/swaps"),
            "Filename Type Size Used Priority\n/swapfile file 1024 0 -2\n",
        )
        .unwrap();
        assert_eq!(check(&config, &root), Err(SwapError::On));
        config.fail_swap_on = false;
        assert_eq!(check(&config, &root), Ok(()));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn volumes_that_may_be_swapped_out_are_told() {
        let mut config = Config::new("n1", Vec::new());
        // Nothing can be mounted there, as with a kernel that lacks the option.
        config.root_dir = "/nonexistent".into();
        let mut machine = Machine {
            cpus: 1,
            memory_bytes: 1,
            ephemeral_storage_bytes: 1,
            machine_id: String::new(),
            system_uuid: String::new(),
            boot_id: String::new(),
            kernel_version: String::new(),
            os_image: String::new(),
            hugepages: Vec::new(),
            swap_bytes: 0,
        };
        for (swap_bytes, expected) in [(0, 0), (1 << 30, 1)] {
            machine.swap_bytes = swap_bytes;
            let client = Arc::new(FakeClient::new());
            let (events, task) = EventRecorder::new(client.clone(), Clock::system(), "n1");
            warn_of_volumes(&config, &machine, &events);
            drop(events);
            task.await;
            let scope = ResourceScope::all(EVENTS);
            let sent = client.list(&scope, &ListOptions::default()).await;
            assert_eq!(sent.unwrap().items.len(), expected);
        }
    }

    #[test]
    fn swap_is_shared_only_when_asked_for() {
        let mut config = Config::new("n1", Vec::new());
        assert_eq!(shared_bytes(&config, 4096), 0);
        config.swap_behavior = "LimitedSwap".parse().unwrap();
        assert_eq!(shared_bytes(&config, 4096), 4096);
        assert!("Unlimited".parse::<SwapBehavior>().is_err());
    }

    #[test]
    fn burstable_containers_get_swap_by_their_memory_request() {
        let swap = 4 * GI.unsigned_abs();
        // A quarter of the node's memory: a quarter of its swap.
        assert_eq!(
            limit_bytes(&burstable(), GI, 2 * GI, 4 * GI, swap),
            GI.unsigned_abs()
        );
        assert_eq!(
            limit_bytes(&burstable(), GI, 0, 4 * GI, swap),
            GI.unsigned_abs()
        );
        assert_eq!(limit_bytes(&burstable(), GI, 0, 4 * GI, 0), 0);
        // As much requested as allowed, or nothing requested: none.
        assert_eq!(limit_bytes(&burstable(), GI, GI, 4 * GI, swap), 0);
        assert_eq!(limit_bytes(&burstable(), 0, 0, 4 * GI, swap), 0);

        let best_effort = pod(json!({"containers": [{"name": "c", "image": "i"}]}));
        assert_eq!(limit_bytes(&best_effort, GI, 0, 4 * GI, swap), 0);
        let mut critical = burstable();
        critical.spec.as_mut().unwrap().priority = Some(2_000_000_000);
        assert_eq!(limit_bytes(&critical, GI, 0, 4 * GI, swap), 0);
    }
}
