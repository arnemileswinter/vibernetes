//! Upstream feature gates that validation and defaulting consult, at their v1.38 defaults.
//! Gates that upstream has removed after graduation are always on and have no entry.

pub(super) const CGROUP_NAMESPACES_SUPPORT: bool = false;
pub(super) const CGROUP_OPTIONS: bool = false;
pub(super) const CONDITIONAL_AUTHORIZATION: bool = false;
pub(super) const CONTAINER_RESTART_RULES: bool = true;
pub(super) const CROSS_NAMESPACE_VOLUME_DATA_SOURCE: bool = false;
pub(super) const CSI_VOLUME_HEALTH: bool = false;
pub(super) const DYNAMIC_NODE_LOCAL_EPHEMERAL_VOLUMES: bool = false;
pub(super) const ENV_FILES: bool = true;
pub(super) const EVICTION_REQUEST_API: bool = false;
pub(super) const GENERIC_WORKLOAD: bool = false;
pub(super) const H2C_CONTAINER_PROBE: bool = true;
pub(super) const IMAGE_VOLUME_WITH_DIGEST: bool = false;
pub(super) const MATCH_LABEL_KEYS_IN_POD_TOPOLOGY_SPREAD: bool = true;
pub(super) const MATCH_LABEL_KEYS_IN_POD_TOPOLOGY_SPREAD_SELECTOR_MERGE: bool = true;
pub(super) const MUTABLE_PV_NODE_AFFINITY: bool = false;
pub(super) const NETWORK_ISOLATED_PODS: bool = false;
pub(super) const PER_POD_PID_LIMIT: bool = false;
pub(super) const POD_CERTIFICATE_MLDSA: bool = true;
pub(super) const POD_DELETION_COST: bool = true;
pub(super) const POD_LEVEL_RESOURCES_FIX_INIT_CONTAINER_LIMITS: bool = true;
pub(super) const RESTART_ALL_CONTAINERS_ON_CONTAINER_EXITS: bool = true;
pub(super) const SECURITY_PROFILE_OCI: bool = false;
pub(super) const SELINUX_MOUNT: bool = true;
pub(super) const TAINT_TOLERATION_COMPARISON_OPERATORS: bool = false;
pub(super) const USER_NAMESPACES_HOST_NETWORK_SUPPORT: bool = false;
pub(super) const VOLUME_BIND_MOUNT_OPTIONS: bool = false;
pub(super) const WORKLOAD_CONTROLLED_SWAP: bool = false;
pub(super) const POD_FAILURE_POLICY_NAME: bool = false;
pub(super) const WORKLOAD_WITH_JOB: bool = false;
