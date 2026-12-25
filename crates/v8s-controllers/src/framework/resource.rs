//! The resources controllers read and write.

use v8s_api::ident::GroupVersionResource;

pub static PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
pub static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
pub static EVENTS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "events");
pub static PERSISTENT_VOLUME_CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumeclaims");
pub static PERSISTENT_VOLUMES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumes");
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
pub static STORAGE_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "storageclasses");
pub static CSI_DRIVERS: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "csidrivers");
pub static VOLUME_ATTACHMENTS: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "volumeattachments");
pub static SECRETS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "secrets");
pub static CERTIFICATE_SIGNING_REQUESTS: GroupVersionResource =
    GroupVersionResource::from_static("certificates.k8s.io", "v1", "certificatesigningrequests");
pub static POD_CERTIFICATE_REQUESTS: GroupVersionResource =
    GroupVersionResource::from_static("certificates.k8s.io", "v1", "podcertificaterequests");
pub static SUBJECT_ACCESS_REVIEWS: GroupVersionResource =
    GroupVersionResource::from_static("authorization.k8s.io", "v1", "subjectaccessreviews");
pub static RESOURCE_CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");
pub static RESOURCE_CLAIM_TEMPLATES: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaimtemplates");
pub static RESOURCE_SLICES: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceslices");
pub static DEVICE_TAINT_RULES: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "devicetaintrules");
pub static VOLUME_ATTRIBUTES_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "volumeattributesclasses");
