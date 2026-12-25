//! Upstream feature gates that validation and defaulting consult, at their v1.38 defaults.
//! Gates that upstream has removed after graduation are always on and have no entry.

#![allow(dead_code, reason = "shared by strategies that are still landing")]

pub(super) const CONTAINER_RESTART_RULES: bool = true;
pub(super) const DYNAMIC_CONTAINERS: bool = false;
pub(super) const DYNAMIC_NODE_LOCAL_EPHEMERAL_VOLUMES: bool = false;
pub(super) const ENV_FILES: bool = true;
pub(super) const IMAGE_VOLUME_WITH_DIGEST: bool = false;
pub(super) const IN_PLACE_POD_VERTICAL_SCALING_MEMORY_BACKED_VOLUMES: bool = true;
pub(super) const MATCH_LABEL_KEYS_IN_POD_TOPOLOGY_SPREAD: bool = true;
pub(super) const MATCH_LABEL_KEYS_IN_POD_TOPOLOGY_SPREAD_SELECTOR_MERGE: bool = true;
pub(super) const PER_POD_PID_LIMIT: bool = false;
pub(super) const POD_CERTIFICATE_MLDSA: bool = true;
pub(super) const POD_DELETION_COST: bool = true;
pub(super) const POD_LEVEL_RESOURCES_FIX_INIT_CONTAINER_LIMITS: bool = true;
pub(super) const RESTART_ALL_CONTAINERS_ON_CONTAINER_EXITS: bool = true;
pub(super) const SECURITY_PROFILE_OCI: bool = false;
pub(super) const USER_NAMESPACES_HOST_NETWORK_SUPPORT: bool = false;
pub(super) const WORKLOAD_CONTROLLED_SWAP: bool = false;
