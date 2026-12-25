//! The claims prepared on this node: which pods use each, which devices its drivers
//! prepared, and whether the drivers have been asked yet. Every change that must
//! survive a restart is written to the checkpoint before it is acted on.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use super::checkpoint::{
    CheckpointError, Checkpointer, ClaimInfoState, Device, DriverState, Member,
};
use super::claim::Claim;

pub(super) const SKIP_ALL: &str = "All";
pub(super) const SKIP_PREPARE: &str = "NodePrepareResources";
pub(super) const SKIP_UNPREPARE: &str = "NodeUnprepareResources";

impl DriverState {
    /// Whether none of the driver's devices of the claim want this node operation.
    pub(super) fn skips(&self, operation: &str) -> bool {
        self.skip_node_operations
            .iter()
            .any(|skipped| skipped == SKIP_ALL || skipped == operation)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ClaimInfo {
    pub state: ClaimInfoState,
    /// The drivers prepared the claim since this agent started. A restarted agent asks
    /// them again; preparing is idempotent.
    pub prepared: bool,
    /// Its last pod is letting go of it; it cannot be prepared for another until that
    /// is done.
    pub unpreparing: bool,
}

/// The node operations each driver of the claim is spared: those every one of its devices
/// in the claim opted out of.
fn driver_states(claim: &Claim) -> BTreeMap<String, DriverState> {
    let mut devices: BTreeMap<&str, usize> = BTreeMap::new();
    let mut skipped: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
    for result in claim.results() {
        *devices.entry(&result.driver).or_default() += 1;
        if result.skip_node_operations.is_empty() {
            continue;
        }
        let counts = skipped.entry(&result.driver).or_default();
        if result.skip_node_operations.iter().any(|op| op == SKIP_ALL) {
            *counts.entry(SKIP_ALL).or_default() += 1;
            continue;
        }
        for operation in &result.skip_node_operations {
            *counts.entry(operation).or_default() += 1;
        }
    }
    devices
        .into_iter()
        .map(|(driver, total)| {
            let mut operations = Vec::new();
            if let Some(counts) = skipped.get(driver) {
                let all = counts.get(SKIP_ALL).copied().unwrap_or(0);
                if all == total {
                    operations.push(SKIP_ALL.to_owned());
                } else {
                    // Sorted, as the keys of the map are.
                    for (operation, count) in counts {
                        if *operation != SKIP_ALL && count + all == total {
                            operations.push((*operation).to_owned());
                        }
                    }
                }
            }
            let state = DriverState {
                devices: Vec::new(),
                skip_node_operations: operations,
            };
            (driver.to_owned(), state)
        })
        .collect()
}

impl ClaimInfo {
    /// `None` when the claim is not allocated.
    pub(super) fn from_claim(claim: &Claim) -> Option<Self> {
        claim.allocation()?;
        Some(Self {
            state: ClaimInfoState {
                claim_uid: claim.uid().to_owned(),
                claim_name: claim.name().to_owned(),
                namespace: claim.namespace().to_owned(),
                pod_uids: BTreeMap::new(),
                driver_state: driver_states(claim),
            },
            prepared: false,
            unpreparing: false,
        })
    }

    fn from_state(state: ClaimInfoState) -> Self {
        Self {
            state,
            prepared: false,
            unpreparing: false,
        }
    }

    pub(super) fn add_device(&mut self, driver: &str, device: Device) {
        self.state
            .driver_state
            .entry(driver.to_owned())
            .or_default()
            .devices
            .push(device);
    }

    pub(super) fn reset_devices(&mut self, driver: &str) {
        if let Some(state) = self.state.driver_state.get_mut(driver) {
            state.devices.clear();
        }
    }

    pub(super) fn add_pod(&mut self, pod_uid: &str) {
        self.state.pod_uids.insert(pod_uid.to_owned(), Member {});
    }

    pub(super) fn has_pod(&self, pod_uid: &str) -> bool {
        self.state.pod_uids.contains_key(pod_uid)
    }

    pub(super) fn remove_pod(&mut self, pod_uid: &str) {
        self.state.pod_uids.remove(pod_uid);
    }

    /// The CDI devices of a request; of every request when `request` is empty. A device
    /// that names no request belongs to all of them.
    pub(super) fn cdi_devices(&self, request: &str) -> impl Iterator<Item = &String> {
        self.state
            .driver_state
            .values()
            .flat_map(|driver| &driver.devices)
            .filter(move |device| {
                request.is_empty()
                    || device.request_names.is_empty()
                    || device.request_names.iter().any(|name| name == request)
            })
            .flat_map(|device| &device.cdi_device_ids)
    }
}

fn key(namespace: &str, name: &str) -> String {
    format!("{namespace}/{name}")
}

/// At most the claims of the pods the node admits; nothing else adds entries.
pub(super) struct ClaimInfoCache {
    checkpointer: Checkpointer,
    claims: HashMap<String, ClaimInfo>,
}

impl ClaimInfoCache {
    /// The cache as the checkpoint in `dir` left it.
    pub(super) fn load(dir: &Path) -> Result<Self, CheckpointError> {
        let checkpointer = Checkpointer::new(dir);
        let claims = match checkpointer.load() {
            Ok(claims) => claims,
            Err(error) => {
                checkpointer.set_aside();
                return Err(error);
            }
        };
        Ok(Self {
            checkpointer,
            claims: claims
                .into_iter()
                .map(|state| {
                    (
                        key(&state.namespace, &state.claim_name),
                        ClaimInfo::from_state(state),
                    )
                })
                .collect(),
        })
    }

    pub(super) fn empty(dir: &Path) -> Self {
        Self {
            checkpointer: Checkpointer::new(dir),
            claims: HashMap::new(),
        }
    }

    pub(super) fn add(&mut self, info: ClaimInfo) {
        self.claims
            .insert(key(&info.state.namespace, &info.state.claim_name), info);
    }

    pub(super) fn get(&self, namespace: &str, name: &str) -> Option<&ClaimInfo> {
        self.claims.get(&key(namespace, name))
    }

    pub(super) fn get_mut(&mut self, namespace: &str, name: &str) -> Option<&mut ClaimInfo> {
        self.claims.get_mut(&key(namespace, name))
    }

    pub(super) fn delete(&mut self, namespace: &str, name: &str) {
        self.claims.remove(&key(namespace, name));
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &ClaimInfo> {
        self.claims.values()
    }

    pub(super) fn claim_names_for_pod(&self, pod_uid: &str) -> Vec<String> {
        self.claims
            .values()
            .filter(|info| info.has_pod(pod_uid))
            .map(|info| info.state.claim_name.clone())
            .collect()
    }

    pub(super) fn sync_to_checkpoint(&self) -> Result<(), CheckpointError> {
        let mut claims: Vec<ClaimInfoState> = self
            .claims
            .values()
            .map(|info| info.state.clone())
            .collect();
        claims.sort_by(|a, b| (&a.namespace, &a.claim_name).cmp(&(&b.namespace, &b.claim_name)));
        self.checkpointer.store(claims)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn claim(results: &[(&str, &[&str])]) -> Claim {
        let results: Vec<_> = results
            .iter()
            .map(|(driver, skip)| json!({"driver": driver, "skipNodeOperations": skip}))
            .collect();
        serde_json::from_value(json!({
            "metadata": {"name": "c", "namespace": "ns", "uid": "uid"},
            "status": {"allocation": {"devices": {"results": results}}},
        }))
        .unwrap()
    }

    #[test]
    fn a_claim_without_allocation_has_no_claim_info() {
        let unallocated: Claim =
            serde_json::from_value(json!({"metadata": {"name": "c"}})).unwrap();
        assert!(ClaimInfo::from_claim(&unallocated).is_none());
        let empty: Claim = serde_json::from_value(
            json!({"metadata": {"name": "c"}, "status": {"allocation": {}}}),
        )
        .unwrap();
        let info = ClaimInfo::from_claim(&empty).unwrap();
        assert!(info.state.driver_state.is_empty() && !info.prepared);
    }

    #[test]
    fn a_driver_is_spared_the_operations_all_its_devices_opt_out_of() {
        let info = ClaimInfo::from_claim(&claim(&[
            ("driver-a", &["All"]),
            ("driver-a", &["All"]),
            ("driver-b", &["All"]),
            ("driver-b", &[]),
            ("driver-c", &["NodeUnprepareResources"]),
            ("driver-d", &["All"]),
            ("driver-d", &["NodeUnprepareResources"]),
            ("driver-e", &["NodeUnprepareResources"]),
            ("driver-e", &[]),
            ("driver-f", &["UnknownRpcCall"]),
            ("driver-g", &["All", "NodePrepareResources"]),
            ("driver-g", &["NodePrepareResources"]),
            ("driver-h", &["NodeUnprepareResources"]),
            ("driver-h", &["All", "NodePrepareResources"]),
        ]))
        .unwrap();
        let skipped = |driver: &str| info.state.driver_state[driver].skip_node_operations.clone();
        assert_eq!(skipped("driver-a"), ["All"]);
        assert!(skipped("driver-b").is_empty());
        assert_eq!(skipped("driver-c"), ["NodeUnprepareResources"]);
        assert_eq!(skipped("driver-d"), ["NodeUnprepareResources"]);
        assert!(skipped("driver-e").is_empty());
        assert_eq!(skipped("driver-f"), ["UnknownRpcCall"]);
        assert!(!info.state.driver_state["driver-f"].skips(SKIP_PREPARE));
        assert!(!info.state.driver_state["driver-f"].skips(SKIP_UNPREPARE));
        assert_eq!(skipped("driver-g"), ["NodePrepareResources"]);
        assert_eq!(skipped("driver-h"), ["NodeUnprepareResources"]);
        assert!(info.state.driver_state["driver-a"].skips(SKIP_PREPARE));
        assert!(info.state.driver_state["driver-a"].skips(SKIP_UNPREPARE));
    }

    #[test]
    fn pods_and_devices_of_a_claim() {
        let mut info = ClaimInfo::from_claim(&claim(&[("driver-a", &[])])).unwrap();
        assert!(!info.has_pod("pod-1"));
        info.add_pod("pod-1");
        info.add_pod("pod-1");
        assert!(info.has_pod("pod-1"));
        assert_eq!(info.state.pod_uids.len(), 1);
        info.remove_pod("pod-1");
        assert!(!info.has_pod("pod-1"));

        let device = |name: &str, requests: &[&str]| Device {
            pool_name: "pool".to_owned(),
            device_name: name.to_owned(),
            share_id: None,
            request_names: requests.iter().map(|r| (*r).to_owned()).collect(),
            cdi_device_ids: vec![format!("vendor.com/class={name}")],
        };
        info.add_device("driver-a", device("dev-1", &["req-1"]));
        info.add_device("driver-a", device("dev-2", &["req-2"]));
        info.add_device("driver-b", device("dev-3", &[]));
        let devices = |request: &str| -> Vec<&str> {
            info.cdi_devices(request).map(String::as_str).collect()
        };
        assert_eq!(
            devices(""),
            [
                "vendor.com/class=dev-1",
                "vendor.com/class=dev-2",
                "vendor.com/class=dev-3"
            ]
        );
        assert_eq!(
            devices("req-2"),
            ["vendor.com/class=dev-2", "vendor.com/class=dev-3"]
        );
        info.reset_devices("driver-a");
        assert_eq!(info.cdi_devices("").count(), 1);
    }

    #[test]
    fn the_cache_comes_back_from_its_checkpoint_unprepared() {
        let dir = std::env::temp_dir().join(format!("v8s-dra-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cache = ClaimInfoCache::load(&dir).unwrap();
        let mut info = ClaimInfo::from_claim(&claim(&[("driver-a", &[])])).unwrap();
        info.add_pod("pod-1");
        info.prepared = true;
        cache.add(info);
        assert_eq!(cache.claim_names_for_pod("pod-1"), ["c"]);
        assert!(cache.claim_names_for_pod("pod-2").is_empty());
        cache.sync_to_checkpoint().unwrap();

        let mut restored = ClaimInfoCache::load(&dir).unwrap();
        let info = restored.get("ns", "c").unwrap();
        assert!(info.has_pod("pod-1") && !info.prepared && !info.unpreparing);
        assert!(restored.get("other", "c").is_none());
        restored.delete("ns", "c");
        assert_eq!(restored.iter().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
