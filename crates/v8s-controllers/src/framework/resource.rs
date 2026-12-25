//! The resources controllers read and write.

use v8s_api::ident::GroupVersionResource;

pub static PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
pub static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
pub static EVENTS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "events");
pub static PERSISTENT_VOLUME_CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumeclaims");
pub static REPLICATION_CONTROLLERS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "replicationcontrollers");
pub static REPLICA_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "replicasets");
pub static DEPLOYMENTS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "deployments");
pub static STATEFUL_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "statefulsets");
pub static DAEMON_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "daemonsets");
pub static CONTROLLER_REVISIONS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "controllerrevisions");
pub static JOBS: GroupVersionResource = GroupVersionResource::from_static("batch", "v1", "jobs");
pub static CRON_JOBS: GroupVersionResource =
    GroupVersionResource::from_static("batch", "v1", "cronjobs");
pub static POD_DISRUPTION_BUDGETS: GroupVersionResource =
    GroupVersionResource::from_static("policy", "v1", "poddisruptionbudgets");
